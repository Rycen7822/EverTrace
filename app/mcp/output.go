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
	EnvelopeSchemaVersion uint32 = 1

	SearchHardBytes = 4_800

	GetHardBytes = 9_600

	AddOrganizeTargetBytes = 2_400

	NextRefLimit = 8

	maxPreTrimNextRefs = 32
)

// ProcedureDeliveryAck holds surviving tracked procedure revisions to acknowledge
// via HandleMcpReturned only after evertrace-mcp flushes stdout.
type ProcedureDeliveryAck struct {
	RequestID   model.RequestID
	RevisionIDs []model.RevisionID
}

func PresentResult(envelope *ipc.McpResultEnvelope, action model.McpAction, targetBytes int) {
	if envelope == nil {
		return
	}
	envelope.SchemaVersion = EnvelopeSchemaVersion
	normalizeEnvelopeSlices(envelope)
	BoundResult(envelope, action, targetBytes)
}

func BoundResult(envelope *ipc.McpResultEnvelope, action model.McpAction, targetBytes int) {
	if envelope == nil {
		return
	}
	normalizeEnvelopeSlices(envelope)

	hardBytes := SearchHardBytes
	if action == model.McpActionGet {
		hardBytes = GetHardBytes
	}
	if targetBytes < 0 {
		targetBytes = 0
	}
	budget := min(targetBytes, hardBytes)

	for envelopeBytes(envelope) > budget {
		omitted := action == model.McpActionSearch && omitLowerSourceQuote(envelope)
		if !omitted && !trimOneItem(envelope, action) {
			break
		}
		if action == model.McpActionSearch {
			markSearchOmitted(envelope)
		} else {
			envelope.Truncated = true
		}
	}

	if len(envelope.NextRefs) > NextRefLimit {
		omitted := len(envelope.NextRefs) - NextRefLimit
		envelope.NextRefs = envelope.NextRefs[:NextRefLimit]
		envelope.Warnings = append(envelope.Warnings, fmt.Sprintf("next_refs_omitted:%d", omitted))
		envelope.Truncated = true
	}

	if len(envelope.Warnings) > 0 && envelopeBytes(envelope) > hardBytes {
		omitted := len(envelope.Warnings)
		envelope.Warnings = codec.NonNilSlice[string]{fmt.Sprintf("warnings_aggregated:%d", omitted)}
		envelope.Truncated = true
	}

	if envelopeBytes(envelope) > hardBytes {
		omitted := 0
		for envelopeBytes(envelope) > hardBytes && len(envelope.NextRefs) > 1 {
			longestIdx := 0
			for i := 1; i < len(envelope.NextRefs); i++ {
				if len(envelope.NextRefs[i]) > len(envelope.NextRefs[longestIdx]) {
					longestIdx = i
				}
			}
			envelope.NextRefs = append(envelope.NextRefs[:longestIdx], envelope.NextRefs[longestIdx+1:]...)
			omitted++
		}
		if omitted > 0 {
			envelope.Warnings = append(envelope.Warnings, fmt.Sprintf("next_refs_aggregated:%d", omitted))
			envelope.Truncated = true
		}
	}

	if envelopeBytes(envelope) > hardBytes && envelope.AuditRef != nil {
		envelope.AuditRef = nil
		envelope.Warnings = append(envelope.Warnings, "audit_ref_omitted")
		envelope.Truncated = true
	}

	if len(envelope.Items.Procedures) > 0 {
		for i := len(envelope.Items.Procedures) - 1; i >= 0; i-- {
			cardBudget := budget
			if targetBytes == 0 && !ipc.IsTrackedProcedureCard(envelope.Items.Procedures[i]) {
				cardBudget = hardBytes
			}
			if envelopeBytes(envelope) <= cardBudget {
				continue
			}
			if targetBytes == 0 && ipc.IsTrackedProcedureCard(envelope.Items.Procedures[i]) {
				continue
			}
			if procedure.CompactProcedureCard(&envelope.Items.Procedures[i]) {
				prependNextRef(envelope, procedureCardRef(envelope.Items.Procedures[i]))
				markSearchOmitted(envelope)
			}
		}
	}

	for len(envelope.Items.Procedures) > 0 {
		curBytes := envelopeBytes(envelope)
		dropIdx := selectProcedureToDrop(envelope.Items.Procedures, curBytes, budget, hardBytes, targetBytes == 0)
		if dropIdx < 0 {
			break
		}
		card := envelope.Items.Procedures[dropIdx]
		envelope.Items.Procedures = append(envelope.Items.Procedures[:dropIdx], envelope.Items.Procedures[dropIdx+1:]...)
		prependNextRef(envelope, procedureCardRef(card))
		markSearchOmitted(envelope)
	}

	if envelopeBytes(envelope) > hardBytes {
		envelope.Warnings = codec.NonNilSlice[string]{"output_hard_truncated"}
		envelope.NextRefs = codec.NonNilSlice[string]{}
		envelope.AuditRef = nil
		envelope.Truncated = true
	}

	if envelopeBytes(envelope) > hardBytes {
		envelope.Scope = "scope_omitted"
		envelope.Truncated = true
	}

	for envelopeBytes(envelope) > hardBytes && forceTrimAnyItem(envelope) {
		envelope.Truncated = true
		if action == model.McpActionSearch {
			markSearchOmitted(envelope)
		}
	}
}

// ExtractProcedureDeliveryAck returns an ack only for finalized Search envelopes with 1..2 surviving usage_tracked procedure cards.
func ExtractProcedureDeliveryAck(action model.McpAction, envelope *ipc.McpResultEnvelope) *ProcedureDeliveryAck {
	if action != model.McpActionSearch || envelope == nil || len(envelope.Items.Procedures) == 0 || len(envelope.Items.Procedures) > 2 {
		return nil
	}
	revs := make([]model.RevisionID, 0, len(envelope.Items.Procedures))
	seen := make(map[model.RevisionID]struct{}, len(envelope.Items.Procedures))
	for _, card := range envelope.Items.Procedures {
		if !ipc.IsTrackedProcedureCard(card) || card.ObjectRevisionRef == nil {
			continue
		}
		rev, err := model.ParseRevisionID(*card.ObjectRevisionRef)
		if err != nil {
			continue
		}
		if _, dup := seen[rev]; dup {
			continue
		}
		seen[rev] = struct{}{}
		revs = append(revs, rev)
	}
	if len(revs) == 0 || len(revs) > 2 {
		return nil
	}
	return &ProcedureDeliveryAck{
		RequestID:   envelope.RequestID,
		RevisionIDs: revs,
	}
}

func EnvelopeBytes(envelope *ipc.McpResultEnvelope) int {
	return envelopeBytes(envelope)
}

func envelopeBytes(envelope *ipc.McpResultEnvelope) int {
	b, err := codec.MarshalCanonical(envelope)
	if err != nil {
		return math.MaxInt
	}
	return len(b)
}

func normalizeEnvelopeSlices(env *ipc.McpResultEnvelope) {
	if env.Items.NormativeConstraints == nil {
		env.Items.NormativeConstraints = codec.NonNilSlice[ipc.McpItem]{}
	}
	if env.Items.Procedures == nil {
		env.Items.Procedures = codec.NonNilSlice[ipc.McpItem]{}
	}
	if env.Items.Evidence == nil {
		env.Items.Evidence = codec.NonNilSlice[ipc.McpItem]{}
	}
	if env.Items.Warnings == nil {
		env.Items.Warnings = codec.NonNilSlice[ipc.McpItem]{}
	}
	if env.Warnings == nil {
		env.Warnings = codec.NonNilSlice[string]{}
	}
	if env.NextRefs == nil {
		env.NextRefs = codec.NonNilSlice[string]{}
	}
}

func omitLowerSourceQuote(envelope *ipc.McpResultEnvelope) bool {
	lastIdx := -1
	count := 0
	for i := len(envelope.Items.Evidence) - 1; i >= 0; i-- {
		if envelope.Items.Evidence[i].Kind == "evidence_surface" {
			if lastIdx < 0 {
				lastIdx = i
			}
			count++
		}
	}
	if lastIdx < 0 || count < 2 {
		return false
	}
	item := envelope.Items.Evidence[lastIdx]
	if item.ObjectRevisionRef == nil || *item.ObjectRevisionRef == "" {
		return false
	}
	ref := *item.ObjectRevisionRef
	envelope.Items.Evidence = append(envelope.Items.Evidence[:lastIdx], envelope.Items.Evidence[lastIdx+1:]...)
	prependNextRefUncapped(envelope, ref)
	return true
}

func trimOneItem(envelope *ipc.McpResultEnvelope, action model.McpAction) bool {
	trimmable := func(item ipc.McpItem) bool {
		return action != model.McpActionSearch || item.Kind != "evidence_surface"
	}
	partitions := []*codec.NonNilSlice[ipc.McpItem]{
		&envelope.Items.Evidence,
		&envelope.Items.Warnings,
		&envelope.Items.NormativeConstraints,
	}
	for _, part := range partitions {
		items := *part
		for i := len(items) - 1; i >= 0; i-- {
			if !trimmable(items[i]) {
				continue
			}
			if items[i].Text != nil && len(*items[i].Text) > 0 {
				truncated := halveUTF8(*items[i].Text)
				items[i].Text = &truncated
				if action == model.McpActionSearch {
					noteTrimmedItem(&envelope.NextRefs, items[i], action)
				}
				return true
			}
		}
		for i := len(items) - 1; i >= 0; i-- {
			if !trimmable(items[i]) {
				continue
			}
			removed := items[i]
			*part = append(items[:i], items[i+1:]...)
			noteTrimmedItem(&envelope.NextRefs, removed, action)
			return true
		}
	}
	return false
}

func forceTrimAnyItem(envelope *ipc.McpResultEnvelope) bool {
	partitions := []*codec.NonNilSlice[ipc.McpItem]{
		&envelope.Items.Evidence,
		&envelope.Items.Warnings,
		&envelope.Items.NormativeConstraints,
		&envelope.Items.Procedures,
	}
	for _, part := range partitions {
		items := *part
		for i := len(items) - 1; i >= 0; i-- {
			if items[i].Text != nil && len(*items[i].Text) > 0 {
				truncated := halveUTF8(*items[i].Text)
				items[i].Text = &truncated
				return true
			}
		}
		if len(items) > 0 {
			*part = items[:len(items)-1]
			return true
		}
	}
	return false
}

func halveUTF8(s string) string {
	keep := len(s) / 2
	for keep > 0 && !utf8.RuneStart(s[keep]) {
		keep--
	}
	return s[:keep]
}

func markSearchOmitted(envelope *ipc.McpResultEnvelope) {
	envelope.Truncated = true
	if envelope.Status == ipc.McpStatusOk {
		envelope.Status = ipc.McpStatusPartial
	}
	if envelope.Completeness == "complete" {
		envelope.Completeness = "partial"
	}
}

func noteTrimmedItem(nextRefs *codec.NonNilSlice[string], item ipc.McpItem, action model.McpAction) {
	var ref string
	if action == model.McpActionSearch {
		if item.ObjectRevisionRef != nil && *item.ObjectRevisionRef != "" {
			ref = *item.ObjectRevisionRef
		} else if item.ObjectRef != nil {
			ref = *item.ObjectRef
		}
	} else if item.ObjectRef != nil {
		ref = *item.ObjectRef
	}
	if ref == "" || len(*nextRefs) >= maxPreTrimNextRefs || slices.Contains(*nextRefs, ref) {
		return
	}
	*nextRefs = append(*nextRefs, ref)
}

func prependNextRefUncapped(envelope *ipc.McpResultEnvelope, ref string) {
	if ref == "" {
		return
	}
	out := make(codec.NonNilSlice[string], 0, len(envelope.NextRefs)+1)
	out = append(out, ref)
	for _, existing := range envelope.NextRefs {
		if existing != ref {
			out = append(out, existing)
		}
	}
	envelope.NextRefs = out
}

func prependNextRef(envelope *ipc.McpResultEnvelope, ref string) {
	prependNextRefUncapped(envelope, ref)
	if len(envelope.NextRefs) > NextRefLimit {
		envelope.NextRefs = envelope.NextRefs[:NextRefLimit]
	}
}

func procedureCardRef(card ipc.McpItem) string {
	if card.ObjectRevisionRef != nil && *card.ObjectRevisionRef != "" {
		return *card.ObjectRevisionRef
	}
	if card.ObjectRef != nil {
		return *card.ObjectRef
	}
	return ""
}

func selectProcedureToDrop(cards []ipc.McpItem, curBytes, budget, hardBytes int, zeroBudget bool) int {
	if zeroBudget {
		for i := len(cards) - 1; i >= 0; i-- {
			if ipc.IsTrackedProcedureCard(cards[i]) {
				return i
			}
		}
		if curBytes <= hardBytes {
			return -1
		}
		budget = hardBytes
	}
	if curBytes <= budget {
		return -1
	}
	for i := len(cards) - 1; i >= 0; i-- {
		if b, err := codec.MarshalCanonical(cards[i]); err == nil && len(b) > budget {
			return i
		}
	}
	return len(cards) - 1
}
