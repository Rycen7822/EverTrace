package mcp

import (
	"fmt"
	"math"
	"slices"
	"unicode/utf8"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/edge/ipc"
	"evertrace/memory/procedure"
)

const (
	EnvelopeSchemaVersion  uint32 = 1
	SearchHardBytes               = 4_800
	GetHardBytes                  = 9_600
	AddOrganizeTargetBytes        = 2_400
	NextRefLimit                  = 8
	maxPreTrimNextRefs            = 32
)

func PresentResult(envelope *ipc.McpResultEnvelope, action model.McpAction, targetBytes int) {
	if envelope == nil {
		return
	}
	envelope.SchemaVersion = EnvelopeSchemaVersion
	normalizeEnvelopeSlices(envelope)
	BoundResult(envelope, action, targetBytes)
}

// BoundResult packs envelope items and metadata into budget/hardBytes using
// single-pass incremental byte tracking rather than O(N^2) full re-marshaling.
func BoundResult(envelope *ipc.McpResultEnvelope, action model.McpAction, targetBytes int) {
	if envelope == nil {
		return
	}
	normalizeEnvelopeSlices(envelope)

	hardBytes := SearchHardBytes
	if action == model.McpActionGet {
		hardBytes = GetHardBytes
	}
	targetBytes = max(targetBytes, 0)
	budget := min(targetBytes, hardBytes)
	procBudget := budget
	if targetBytes == 0 {
		procBudget = hardBytes
	}

	cur := canonicalBytes(envelope)
	if cur <= budget && len(envelope.NextRefs) <= NextRefLimit {
		return
	}

	// Pass 1: for search, omit lower evidence_surface quotes first (preserving top quote).
	if action == model.McpActionSearch && cur > budget {
		ev, surfCount := envelope.Items.Evidence, 0
		for _, it := range ev {
			if it.Kind == "evidence_surface" {
				surfCount++
			}
		}
		for i := len(ev) - 1; i >= 0 && cur > budget && surfCount >= 2; i-- {
			if ev[i].Kind != "evidence_surface" || ev[i].ObjectRevisionRef == nil || *ev[i].ObjectRevisionRef == "" {
				continue
			}
			ref := *ev[i].ObjectRevisionRef
			cur -= removedElemBytes(ev[i], len(ev))
			ev = append(ev[:i], ev[i+1:]...)
			surfCount--
			cur += prependNextRef(envelope, ref, false)
			markSearchOmitted(envelope)
		}
		envelope.Items.Evidence = ev
	}

	// Pass 2: trim/drop non-procedure partitions from lowest to highest priority.
	for _, part := range []*codec.NonNilSlice[ipc.McpItem]{
		&envelope.Items.Evidence, &envelope.Items.Warnings, &envelope.Items.NormativeConstraints,
	} {
		if cur <= budget {
			break
		}
		cur = trimPartition(envelope, part, action, cur, budget, action == model.McpActionSearch, true)
	}

	// Pass 3: cap NextRefs at 8 and aggregate metadata if still above hardBytes.
	if len(envelope.NextRefs) > NextRefLimit {
		envelope.Warnings = append(envelope.Warnings, fmt.Sprintf("next_refs_omitted:%d", len(envelope.NextRefs)-NextRefLimit))
		envelope.NextRefs = envelope.NextRefs[:NextRefLimit]
		envelope.Truncated = true
	}
	cur = canonicalBytes(envelope)
	if cur > hardBytes && len(envelope.Warnings) > 0 {
		envelope.Warnings = codec.NonNilSlice[string]{fmt.Sprintf("warnings_aggregated:%d", len(envelope.Warnings))}
		envelope.Truncated = true
		cur = canonicalBytes(envelope)
	}
	if cur > hardBytes && len(envelope.NextRefs) > 1 {
		omitted := 0
		for cur > hardBytes && len(envelope.NextRefs) > 1 {
			longest := 0
			for i := 1; i < len(envelope.NextRefs); i++ {
				if len(envelope.NextRefs[i]) > len(envelope.NextRefs[longest]) {
					longest = i
				}
			}
			cur -= removedElemBytes(envelope.NextRefs[longest], len(envelope.NextRefs))
			envelope.NextRefs = append(envelope.NextRefs[:longest], envelope.NextRefs[longest+1:]...)
			omitted++
		}
		if omitted > 0 {
			envelope.Warnings = append(envelope.Warnings, fmt.Sprintf("next_refs_aggregated:%d", omitted))
			envelope.Truncated = true
			cur = canonicalBytes(envelope)
		}
	}
	if cur > hardBytes && envelope.AuditRef != nil {
		envelope.AuditRef = nil
		envelope.Warnings = append(envelope.Warnings, "audit_ref_omitted")
		envelope.Truncated = true
		cur = canonicalBytes(envelope)
	}

	// Pass 4: compact procedure cards before dropping them against procBudget.
	if procs := envelope.Items.Procedures; len(procs) > 0 && cur > procBudget {
		for i := len(procs) - 1; i >= 0 && cur > procBudget; i-- {
			oldSz := canonicalBytes(procs[i])
			if procedure.CompactProcedureCard(&procs[i]) {
				cur += canonicalBytes(procs[i]) - oldSz + prependNextRef(envelope, itemRef(procs[i], true), true)
				markSearchOmitted(envelope)
			}
		}
		for i := len(procs) - 1; i >= 0 && cur > procBudget; i-- {
			if canonicalBytes(procs[i]) > procBudget {
				card := procs[i]
				cur -= removedElemBytes(card, len(procs))
				procs = append(procs[:i], procs[i+1:]...)
				cur += prependNextRef(envelope, itemRef(card, true), true)
				markSearchOmitted(envelope)
			}
		}
		for len(procs) > 0 && cur > procBudget {
			last := procs[len(procs)-1]
			cur -= removedElemBytes(last, len(procs))
			procs = procs[:len(procs)-1]
			cur += prependNextRef(envelope, itemRef(last, true), true)
			markSearchOmitted(envelope)
		}
		envelope.Items.Procedures = procs
	}

	// Pass 5: final exact canonical-byte safety check & hard fallback.
	if cur = canonicalBytes(envelope); cur > hardBytes {
		envelope.Warnings = codec.NonNilSlice[string]{"output_hard_truncated"}
		envelope.NextRefs = codec.NonNilSlice[string]{}
		envelope.AuditRef = nil
		envelope.Truncated = true
		cur = canonicalBytes(envelope)
	}
	if cur > hardBytes {
		envelope.Scope = "scope_omitted"
		envelope.Truncated = true
		cur = canonicalBytes(envelope)
	}
	for _, part := range []*codec.NonNilSlice[ipc.McpItem]{
		&envelope.Items.Evidence, &envelope.Items.Warnings, &envelope.Items.NormativeConstraints, &envelope.Items.Procedures,
	} {
		if cur <= hardBytes {
			break
		}
		cur = trimPartition(envelope, part, action, cur, hardBytes, false, false)
	}
}

func trimPartition(
	env *ipc.McpResultEnvelope,
	part *codec.NonNilSlice[ipc.McpItem],
	action model.McpAction,
	cur, limit int,
	skipSurface, recordRefs bool,
) int {
	items := *part
	for i := len(items) - 1; i >= 0 && cur > limit; i-- {
		if skipSurface && items[i].Kind == "evidence_surface" {
			continue
		}
		if items[i].Text != nil && len(*items[i].Text) > 0 {
			if saved, ok := fitItemText(&items[i], canonicalBytes(items[i]), cur-limit); ok {
				cur -= saved
				if recordRefs && action == model.McpActionSearch {
					cur += appendNextRef(&env.NextRefs, itemRef(items[i], true))
				}
				markTrimmed(env, action)
				continue
			}
		}
		removed := items[i]
		cur -= removedElemBytes(removed, len(items))
		items = append(items[:i], items[i+1:]...)
		if recordRefs {
			cur += appendNextRef(&env.NextRefs, itemRef(removed, action == model.McpActionSearch))
		}
		markTrimmed(env, action)
	}
	*part = items
	return cur
}

func fitItemText(item *ipc.McpItem, oldSz, excess int) (int, bool) {
	orig, empty := *item.Text, ""
	item.Text = &empty
	emptySz := canonicalBytes(*item)
	if oldSz-emptySz < excess {
		item.Text = &orig
		return 0, false
	}
	lo, hi := 0, len(orig)
	for lo < hi {
		mid := (lo + hi + 1) / 2
		for mid > 0 && !utf8.RuneStart(orig[mid]) {
			mid--
		}
		if mid == lo {
			break
		}
		cand := orig[:mid]
		item.Text = &cand
		if oldSz-canonicalBytes(*item) >= excess {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	trunc := orig[:lo]
	item.Text = &trunc
	if newSz := canonicalBytes(*item); oldSz-newSz >= excess {
		return oldSz - newSz, true
	}
	item.Text = &empty
	return oldSz - emptySz, true
}

func EnvelopeBytes(envelope *ipc.McpResultEnvelope) int { return canonicalBytes(envelope) }

func canonicalBytes(v any) int {
	b, err := codec.MarshalCanonical(v)
	if err != nil {
		return math.MaxInt
	}
	return len(b)
}

func removedElemBytes(elem any, sliceLen int) int {
	if sliceLen > 1 {
		return canonicalBytes(elem) + 1
	}
	return canonicalBytes(elem)
}

func normalizeEnvelopeSlices(env *ipc.McpResultEnvelope) {
	for _, p := range []*codec.NonNilSlice[ipc.McpItem]{
		&env.Items.NormativeConstraints, &env.Items.Procedures, &env.Items.Evidence, &env.Items.Warnings,
	} {
		if *p == nil {
			*p = codec.NonNilSlice[ipc.McpItem]{}
		}
	}
	for _, p := range []*codec.NonNilSlice[string]{&env.Warnings, &env.NextRefs} {
		if *p == nil {
			*p = codec.NonNilSlice[string]{}
		}
	}
}

func markTrimmed(env *ipc.McpResultEnvelope, action model.McpAction) {
	if action == model.McpActionSearch {
		markSearchOmitted(env)
		return
	}
	env.Truncated = true
}

func markSearchOmitted(env *ipc.McpResultEnvelope) {
	env.Truncated = true
	if env.Status == ipc.McpStatusOk {
		env.Status = ipc.McpStatusPartial
	}
	if env.Completeness == "complete" {
		env.Completeness = "partial"
	}
}

func appendNextRef(refs *codec.NonNilSlice[string], ref string) int {
	if ref == "" || len(*refs) >= maxPreTrimNextRefs || slices.Contains(*refs, ref) {
		return 0
	}
	delta := canonicalBytes(ref)
	if len(*refs) > 0 {
		delta++
	}
	*refs = append(*refs, ref)
	return delta
}

func prependNextRef(env *ipc.McpResultEnvelope, ref string, capped bool) int {
	if ref == "" {
		return 0
	}
	if idx := slices.Index(env.NextRefs, ref); idx >= 0 {
		if idx > 0 {
			env.NextRefs = append(codec.NonNilSlice[string]{ref}, append(env.NextRefs[:idx], env.NextRefs[idx+1:]...)...)
		}
		return 0
	}
	delta := canonicalBytes(ref)
	if len(env.NextRefs) > 0 {
		delta++
	}
	env.NextRefs = append(codec.NonNilSlice[string]{ref}, env.NextRefs...)
	if capped && len(env.NextRefs) > NextRefLimit {
		delta -= canonicalBytes(env.NextRefs[NextRefLimit]) + 1
		env.NextRefs = env.NextRefs[:NextRefLimit]
	}
	return delta
}

func itemRef(it ipc.McpItem, preferRevision bool) string {
	if preferRevision && it.ObjectRevisionRef != nil && *it.ObjectRevisionRef != "" {
		return *it.ObjectRevisionRef
	}
	if it.ObjectRef != nil {
		return *it.ObjectRef
	}
	return ""
}
