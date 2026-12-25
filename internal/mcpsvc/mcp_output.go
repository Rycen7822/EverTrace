package mcpsvc

import (
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"unicode/utf8"

	"evertrace/internal/codec"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
	"evertrace/internal/procedure"
)

const (
	// EnvelopeSchemaVersion is the closed MCP result envelope schema version.
	EnvelopeSchemaVersion uint32 = 1

	// SearchHardBytes is the hard ceiling for Search, Add, and Organize envelopes.
	SearchHardBytes = 4_800

	// GetHardBytes is the hard ceiling for Get envelopes.
	GetHardBytes = 9_600

	// AddOrganizeTargetBytes is the default target byte budget for Add and Organize.
	AddOrganizeTargetBytes = 2_400

	// NextRefLimit caps continuation references in McpResultEnvelope.NextRefs.
	NextRefLimit = 8

	// maxPreTrimNextRefs caps accumulated continuation refs before final truncation.
	maxPreTrimNextRefs = 32
)

// ProcedureDeliveryAck carries the exact surviving tracked procedure revisions
// that must be acknowledged via Command::McpReturned ONLY AFTER evertrace-mcp
// successfully flushes stdout.
type ProcedureDeliveryAck struct {
	RequestID   model.RequestID
	RevisionIDs []model.RevisionID
}

// PresentResult ensures non-nil envelope slices and bounds envelope deterministically
// to targetBytes and the action's hard ceiling (4,800 B Search/Add/Organize, 9,600 B Get).
func PresentResult(envelope *ipc.McpResultEnvelope, action model.McpAction, targetBytes int) {
	if envelope == nil {
		return
	}
	envelope.SchemaVersion = EnvelopeSchemaVersion
	normalizeEnvelopeSlices(envelope)
	BoundResult(envelope, action, targetBytes)
}

// BoundResult applies the deterministic EverTrace MCP output compaction cascade
// (mirroring crates/evertraced/src/mcp_output.rs):
//  1. Omit lower evidence_surface quotes (Search), else halve/drop evidence -> warnings -> normative_constraints.
//  2. Cap next_refs to 8 (emitting next_refs_omitted:<n>).
//  3. Aggregate warnings if still > hardBytes.
//  4. Drop longest next_refs (keeping up to 1) if still > hardBytes.
//  5. Drop audit_ref if still > hardBytes.
//  6. Compact procedure cards into snippet->get cards before dropping any card;
//     tracked cards obey search_token_budget==0 while untracked cards remain bounded only by hardBytes.
//  7. Drop excess procedure cards (pushing ref to next_refs[0]).
//  8. Hard fallback: warnings=["output_hard_truncated"], clear next_refs/audit_ref, scope="scope_omitted".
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

	// Stage 1: trim non-procedure partitions while above budget.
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

	// Stage 2: enforce next_refs <= 8.
	if len(envelope.NextRefs) > NextRefLimit {
		omitted := len(envelope.NextRefs) - NextRefLimit
		envelope.NextRefs = envelope.NextRefs[:NextRefLimit]
		envelope.Warnings = append(envelope.Warnings, fmt.Sprintf("next_refs_omitted:%d", omitted))
		envelope.Truncated = true
	}

	// Stage 3: aggregate warnings if still > hardBytes.
	if len(envelope.Warnings) > 0 && envelopeBytes(envelope) > hardBytes {
		omitted := len(envelope.Warnings)
		envelope.Warnings = codec.NonNilSlice[string]{fmt.Sprintf("warnings_aggregated:%d", omitted)}
		envelope.Truncated = true
	}

	// Stage 4: drop longest next_refs (preserving at least 1) if still > hardBytes.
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

	// Stage 5: drop audit_ref if still > hardBytes.
	if envelopeBytes(envelope) > hardBytes && envelope.AuditRef != nil {
		envelope.AuditRef = nil
		envelope.Warnings = append(envelope.Warnings, "audit_ref_omitted")
		envelope.Truncated = true
	}

	// Stage 6: compact procedure cards into snippet->get cards before dropping any card.
	// When targetBytes == 0 (search_token_budget == 0), tracked procedure cards must be
	// dropped completely while untracked skill cards stay governed by hardBytes (05cdbcfe).
	if len(envelope.Items.Procedures) > 0 {
		for i := len(envelope.Items.Procedures) - 1; i >= 0; i-- {
			cardBudget := budget
			if targetBytes == 0 && !isTrackedProcedureCard(envelope.Items.Procedures[i]) {
				cardBudget = hardBytes
			}
			if envelopeBytes(envelope) <= cardBudget {
				continue
			}
			if targetBytes == 0 && isTrackedProcedureCard(envelope.Items.Procedures[i]) {
				// Zero budget immediately drops tracked cards in Stage 7 rather than keeping a compacted tracked card.
				continue
			}
			if procedure.CompactProcedureCard(&envelope.Items.Procedures[i]) {
				prependNextRef(envelope, procedureCardRef(envelope.Items.Procedures[i]))
				markSearchOmitted(envelope)
			}
		}
	}

	// Stage 7: drop excess procedure cards while over budget.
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

	// Stage 8: hard fallback clearing warnings, next_refs, audit_ref.
	if envelopeBytes(envelope) > hardBytes {
		envelope.Warnings = codec.NonNilSlice[string]{"output_hard_truncated"}
		envelope.NextRefs = codec.NonNilSlice[string]{}
		envelope.AuditRef = nil
		envelope.Truncated = true
	}

	// Stage 9: omit oversized scope if still above hardBytes.
	if envelopeBytes(envelope) > hardBytes {
		envelope.Scope = "scope_omitted"
		envelope.Truncated = true
	}

	// Stage 10: ultimate hard-cap safeguard in case a lone untrimmable evidence_surface
	// item itself exceeds hardBytes.
	for envelopeBytes(envelope) > hardBytes && forceTrimAnyItem(envelope) {
		envelope.Truncated = true
		if action == model.McpActionSearch {
			markSearchOmitted(envelope)
		}
	}
}

// ExtractProcedureDeliveryAck inspects a finalized (post-bounding) Search envelope
// and returns a ProcedureDeliveryAck ONLY when 1..=2 surviving procedure cards have
// `usage_tracked == true` and valid RFC9562 RevisionIDs in ObjectRevisionRef.
func ExtractProcedureDeliveryAck(action model.McpAction, envelope *ipc.McpResultEnvelope) *ProcedureDeliveryAck {
	if action != model.McpActionSearch || envelope == nil || len(envelope.Items.Procedures) == 0 || len(envelope.Items.Procedures) > 2 {
		return nil
	}
	revs := make([]model.RevisionID, 0, len(envelope.Items.Procedures))
	seen := make(map[model.RevisionID]struct{}, len(envelope.Items.Procedures))
	for _, card := range envelope.Items.Procedures {
		if !isTrackedProcedureCard(card) || card.ObjectRevisionRef == nil {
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

// EnvelopeBytes returns the exact canonical JSON byte length of envelope.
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

func isTrackedProcedureCard(card ipc.McpItem) bool {
	if card.Text == nil || *card.Text == "" {
		return false
	}
	var probe struct {
		UsageTracked bool `json:"usage_tracked"`
	}
	if err := json.Unmarshal([]byte(*card.Text), &probe); err != nil {
		return false
	}
	return probe.UsageTracked
}

func selectProcedureToDrop(cards []ipc.McpItem, curBytes, budget, hardBytes int, zeroBudget bool) int {
	if zeroBudget {
		// Under search_token_budget == 0, always drop tracked cards first;
		// untracked cards are only dropped if envelope exceeds hardBytes.
		for i := len(cards) - 1; i >= 0; i-- {
			if isTrackedProcedureCard(cards[i]) {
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
