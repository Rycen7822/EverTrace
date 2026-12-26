package migrate

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"

	"evertrace/internal/canonical"
	"evertrace/internal/model"
	"evertrace/internal/store"
)

const maxSearchTextBytes = 16 * 1024

// computeSuppressionRefHash computes the exact Rust ContentSpanV2 ETC1 suppression hash
// matching crates/evertrace-store/src/query/derive.rs:19-46.
func computeSuppressionRefHash(
	sourceKind string,
	identityDomain string,
	sourceRecordIdentity string,
	canonicalizationVersion uint32,
	protectedText string,
) (string, error) {
	if canonicalizationVersion == 0 {
		canonicalizationVersion = 1
	}
	spanFP, err := model.DerivePayloadFingerprint(canonicalizationVersion, []byte(protectedText), nil)
	if err != nil {
		return "", err
	}
	spanIdentity := hex.EncodeToString(spanFP[:])
	digest, err := canonical.SHA256("evertrace_default_retrieval_suppression_ref", 2, canonical.Seq(
		canonical.String(sourceKind),
		canonical.String(identityDomain),
		canonical.String(sourceRecordIdentity),
		canonical.Uint64(uint64(canonicalizationVersion)),
		canonical.String(spanIdentity),
	))
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(digest[:]), nil
}

// shouldIndexSurfaceForSearch matches Rust query/derive.rs:762-768:
// session transcripts only index observation_role == "message" in search_docs/search_fts.
func shouldIndexSurfaceForSearch(sourceKind, observationRole string) bool {
	if model.EvidenceSourceKind(sourceKind).IsSessionTranscript() {
		return observationRole == string(model.ObservationRoleMessage)
	}
	return true
}

func normalizedSearchLifecycle(value string) string {
	switch value {
	case "closed", "completed", "failed", "abandoned", "interrupted", "superseded",
		"deprecated", "removed", "accepted", "rejected", "expired",
		"rolled_back", "suspended":
		return "terminal"
	case "":
		return "unknown"
	default:
		return "active"
	}
}

func boundedSearchText(identifier string, values []string) string {
	var b strings.Builder
	b.WriteString(identifier)
	for _, v := range values {
		if v == "" {
			continue
		}
		if b.Len()+1+len(v) > maxSearchTextBytes {
			remain := maxSearchTextBytes - b.Len() - 1
			if remain > 0 {
				if remain > len(v) {
					remain = len(v)
				}
				// Step back to a valid UTF-8 rune boundary.
				for remain > 0 && !utf8.RuneStart(v[remain]) {
					remain--
				}
				if remain > 0 {
					b.WriteByte(' ')
					b.WriteString(v[:remain])
				}
			}
			break
		}
		b.WriteByte(' ')
		b.WriteString(v)
	}
	return b.String()
}

type searchRebuildInputs struct {
	atoms            []store.Atom
	procedures       []store.Procedure
	proposals        []convertedProposalRow
	episodes         []migratedEpisodeInfo
	digests          []migratedDigestInfo
	tasks            []store.Task
	workstreams      []store.Workstream
	attempts         []store.WorkAttempt
	artifacts        []store.WorkArtifact
	results          []store.ResultEvidence
	coreMemberships  []store.CoreMembership
	supportContracts []store.SupportContract
	sourceRecords    []store.SourceRecord
	suppressedHashes map[string]bool
}

type convertedProposalRow struct {
	Row       store.Proposal
	Converted *convertedProposal
}

type migratedEpisodeInfo struct {
	Row        store.WorkEpisode
	PhaseGoal  string
	PhaseLabel string
	AcceptBnd  string
	ExpectedTr string
	Targets    []string
	OpenLoops  []string
	FailRefs   []string
	IntRefs    []string
	CompRefs   []string
	SelRefs    []string
	VerRefs    []string
	DigestRefs []string
}

type migratedDigestInfo struct {
	Row        store.SemanticDigest
	KeyInsight string
	Approach   string
	Deltas     [6][]digestDeltaItem
	DirectRefs []string
}

type digestDeltaItem struct {
	Label      string
	Value      string
	DirectRefs []string
}

// rebuildSearchIndex materializes search_docs + search_fts (using store.NormalizeIndexText
// CJK bigram/unigram + ASCII-fold pre-tokenization) inside the single atomic migration tx,
// then runs FTS5 optimize.
func rebuildSearchIndex(tx *store.Tx, in *searchRebuildInputs) error {
	// Index digests by episode_id for closed episode search text enrichment.
	digestsByID := make(map[string]*migratedDigestInfo, len(in.digests))
	for i := range in.digests {
		d := &in.digests[i]
		digestsByID[d.Row.SemanticDigestID] = d
	}

	// 1. Atoms
	for _, a := range in.atoms {
		fields := extractAtomSearchFields(a)
		doc := newObjectSearchDoc(
			"search:object:object:atom:atom_revision:"+a.RevisionID,
			a.RevisionID, a.AtomID, "atom_revision",
			a.IsCurrent, normalizedSearchLifecycle(a.LifecycleStatus),
			a.CreatedAtUS, boundedSearchText(a.AtomID, fields), a.UpdatedSeq,
		)
		doc.Epistemic = strPtr(a.EpistemicStatus)
		doc.Authority = strPtr(a.Authority)
		doc.TaskID = a.TaskID
		doc.RepositoryID = a.RepositoryID
		doc.WorktreeID = a.WorktreeID
		if _, err := tx.UpsertSearchDoc(doc); err != nil {
			return fmt.Errorf("migrate: index atom %s: %w", a.RevisionID, err)
		}
	}

	// 2. Procedures
	for _, p := range in.procedures {
		fields := extractProcedureSearchFields(p)
		doc := newObjectSearchDoc(
			"search:object:object:procedure:"+p.ProcedureID+":"+p.RevisionID,
			p.RevisionID, p.ProcedureID, "procedure_revision",
			p.IsCurrent, normalizedSearchLifecycle(p.PublicationState),
			p.CreatedAtUS, boundedSearchText(p.ProcedureID, fields), p.UpdatedSeq,
		)
		doc.RepositoryID = p.RepositoryID
		doc.WorktreeID = p.WorktreeID
		if _, err := tx.UpsertSearchDoc(doc); err != nil {
			return fmt.Errorf("migrate: index procedure %s: %w", p.RevisionID, err)
		}
	}

	// 3. Procedure Proposals (matching derive.rs:647-670)
	for _, pr := range in.proposals {
		if pr.Converted == nil || pr.Converted.Proposal.Payload.Kind != model.ProposalTargetProcedure ||
			pr.Converted.Proposal.Payload.Procedure == nil {
			continue
		}
		fields := extractProcedureProposalSearchFields(pr.Converted.Proposal.Payload.Procedure)
		if len(fields) == 0 {
			continue
		}
		doc := newObjectSearchDoc(
			"search:object:object:revision_proposal:revision_proposal_revision:"+pr.Row.ProposalRevisionID,
			pr.Row.ProposalRevisionID, pr.Row.ProposalID, "revision_proposal_revision",
			pr.Row.IsCurrent, normalizedSearchLifecycle(pr.Row.Status),
			pr.Row.CreatedAtUS, boundedSearchText(pr.Row.ProposalID, fields), pr.Row.UpdatedSeq,
		)
		doc.Epistemic = strPtr("unverified")
		doc.Authority = strPtr("agent_inferred")
		doc.RepositoryID = pr.Row.RepositoryID
		doc.WorktreeID = pr.Row.WorktreeID
		doc.TaskID = pr.Row.TaskID
		if _, err := tx.UpsertSearchDoc(doc); err != nil {
			return fmt.Errorf("migrate: index proposal %s: %w", pr.Row.ProposalRevisionID, err)
		}
	}

	// 4. Closed Work Episodes ONLY (never open episodes, matching Trap T-33 & derive.rs:421).
	for _, ep := range in.episodes {
		if ep.Row.LifecycleStatus != "closed" {
			continue
		}
		fields := buildClosedEpisodeSearchFields(ep, digestsByID)
		doc := newObjectSearchDoc(
			"search:object:object:work:work_episode:"+ep.Row.RevisionID,
			ep.Row.RevisionID, ep.Row.EpisodeID, "work_episode",
			ep.Row.IsCurrent, "terminal",
			0, boundedSearchText(ep.Row.EpisodeID, fields), ep.Row.UpdatedSeq,
		)
		doc.TaskID = strPtr(ep.Row.TaskID)
		doc.RepositoryID = ep.Row.RepositoryID
		doc.WorktreeID = ep.Row.WorktreeID
		doc.SourceSequence = ep.Row.SourceWatermark
		doc.TimeDomain = "source_sequence"
		if _, err := tx.UpsertSearchDoc(doc); err != nil {
			return fmt.Errorf("migrate: index work_episode %s: %w", ep.Row.RevisionID, err)
		}
	}

	// 5. Semantic Digests
	for _, d := range in.digests {
		if d.Row.Status == "rejected_invalid" {
			continue
		}
		fields := buildDigestSearchFields(d)
		doc := newObjectSearchDoc(
			"search:object:object:work:semantic_digest:"+d.Row.SemanticDigestID,
			d.Row.SemanticDigestID, d.Row.SemanticDigestID, "semantic_digest",
			true, "active",
			d.Row.CreatedAtUS, boundedSearchText(d.Row.SemanticDigestID, fields), d.Row.UpdatedSeq,
		)
		doc.Epistemic = strPtr("derived")
		doc.Authority = strPtr("agent_inferred")
		doc.TaskID = d.Row.TaskID
		doc.RepositoryID = d.Row.RepositoryID
		doc.WorktreeID = d.Row.WorktreeID
		if _, err := tx.UpsertSearchDoc(doc); err != nil {
			return fmt.Errorf("migrate: index semantic_digest %s: %w", d.Row.SemanticDigestID, err)
		}
	}

	// 6. Tasks & Workstreams
	for _, tk := range in.tasks {
		doc := newObjectSearchDoc(
			"search:object:object:work:task:"+tk.RevisionID,
			tk.RevisionID, tk.TaskID, "task",
			tk.IsCurrent, normalizedSearchLifecycle(tk.Lifecycle),
			tk.CreatedAtUS, boundedSearchText(tk.TaskID, []string{tk.CanonicalGoal}), tk.UpdatedSeq,
		)
		doc.TaskID = strPtr(tk.TaskID)
		if _, err := tx.UpsertSearchDoc(doc); err != nil {
			return fmt.Errorf("migrate: index task %s: %w", tk.RevisionID, err)
		}
	}

	for _, ws := range in.workstreams {
		fields := extractWorkstreamSearchFields(ws.PayloadJSON)
		doc := newObjectSearchDoc(
			"search:object:object:work:workstream:"+ws.RevisionID,
			ws.RevisionID, ws.WorkstreamID, "workstream",
			ws.IsCurrent, normalizedSearchLifecycle(ws.Status),
			0, boundedSearchText(ws.WorkstreamID, fields), ws.UpdatedSeq,
		)
		doc.TaskID = strPtr(ws.TaskID)
		doc.RepositoryID = ws.RepositoryID
		doc.WorktreeID = ws.WorktreeID
		if _, err := tx.UpsertSearchDoc(doc); err != nil {
			return fmt.Errorf("migrate: index workstream %s: %w", ws.RevisionID, err)
		}
	}

	// 7. Work Attempts, Artifacts (SAFE fields only — never external_reference!), Results, Core Memberships, Support Contracts
	for _, att := range in.attempts {
		fields := extractAttemptSearchFields(att.PayloadJSON)
		doc := newObjectSearchDoc(
			"search:object:object:work:attempt:"+att.RevisionID,
			att.RevisionID, att.AttemptID, "attempt",
			att.IsCurrent, normalizedSearchLifecycle(att.LifecycleStatus),
			0, boundedSearchText(att.AttemptID, fields), att.UpdatedSeq,
		)
		doc.TaskID = strPtr(att.TaskID)
		doc.RepositoryID = att.RepositoryID
		doc.WorktreeID = att.WorktreeID
		if _, err := tx.UpsertSearchDoc(doc); err != nil {
			return fmt.Errorf("migrate: index attempt %s: %w", att.RevisionID, err)
		}
	}

	for _, art := range in.artifacts {
		// Security invariant (Trap T-33): NEVER index WorkArtifact.external_reference.
		fields := extractSafeArtifactSearchFields(art.PayloadJSON)
		doc := newObjectSearchDoc(
			"search:object:object:work:work_artifact:"+art.RevisionID,
			art.RevisionID, art.WorkArtifactID, "work_artifact",
			art.IsCurrent, "active",
			art.CreatedAtUS, boundedSearchText(art.WorkArtifactID, fields), art.UpdatedSeq,
		)
		doc.TaskID = art.TaskID
		doc.RepositoryID = art.RepositoryID
		doc.WorktreeID = art.WorktreeID
		if _, err := tx.UpsertSearchDoc(doc); err != nil {
			return fmt.Errorf("migrate: index work_artifact %s: %w", art.RevisionID, err)
		}
	}

	for _, res := range in.results {
		doc := newObjectSearchDoc(
			"search:object:object:work:result_evidence:"+res.RevisionID,
			res.RevisionID, res.ResultEvidenceID, "result_evidence",
			res.IsCurrent, "active",
			res.CreatedAtUS, res.ResultEvidenceID, res.UpdatedSeq,
		)
		if _, err := tx.UpsertSearchDoc(doc); err != nil {
			return fmt.Errorf("migrate: index result_evidence %s: %w", res.RevisionID, err)
		}
	}

	for _, cm := range in.coreMemberships {
		lc := "deprecated"
		if cm.Active {
			lc = "active"
		}
		doc := newObjectSearchDoc(
			"search:object:object:atom:core_membership:"+cm.MembershipRevisionID,
			cm.MembershipRevisionID, cm.CoreMembershipID, "core_membership",
			cm.IsCurrent, normalizedSearchLifecycle(lc),
			0, cm.CoreMembershipID, cm.UpdatedSeq,
		)
		doc.RepositoryID = cm.RepositoryID
		if _, err := tx.UpsertSearchDoc(doc); err != nil {
			return fmt.Errorf("migrate: index core_membership %s: %w", cm.MembershipRevisionID, err)
		}
	}

	for _, sc := range in.supportContracts {
		doc := newObjectSearchDoc(
			"search:object:object:atom:global_support_contract:"+sc.SupportContractRevisionID,
			sc.SupportContractRevisionID, sc.SupportContractRevisionID, "global_support_contract",
			true, "active",
			0, sc.SupportContractRevisionID, sc.UpdatedSeq,
		)
		if _, err := tx.UpsertSearchDoc(doc); err != nil {
			return fmt.Errorf("migrate: index support_contract %s: %w", sc.SupportContractRevisionID, err)
		}
	}

	// 8. Eligible Evidence Surfaces from migrated source_records
	for _, rec := range in.sourceRecords {
		if rec.SurfaceText == nil || *rec.SurfaceText == "" || rec.SurfaceSpanHash == nil {
			continue
		}
		if !shouldIndexSurfaceForSearch(rec.SourceKind, rec.ObservationRole) {
			continue
		}
		if rec.SuppressionRefHash != nil && in.suppressedHashes[*rec.SuppressionRefHash] {
			continue
		}
		srRole, trust, comp := extractSurfaceMeta(rec.SurfaceJSON)
		retComp := "partial"
		if comp == "" || comp == "complete" {
			retComp = "complete"
		}
		td := "source_sequence"
		if rec.EventTimeUS > 0 {
			td = "event_time"
		}
		candRef := fmt.Sprintf("evc:%s:1:%s", rec.SourceObservationID, *rec.SurfaceSpanHash)
		doc := store.SearchDoc{
			DocID:                 "search:evidence:" + rec.SourceObservationID + ":" + *rec.SurfaceSpanHash,
			RowVariant:            "evidence_surface",
			CandidateID:           strPtr(candRef),
			SourceRef:             strPtr(rec.SourceObservationID),
			SourceKind:            strPtr("evidence_surface"),
			InstructionAuthority:  "none",
			SourceRole:            nonEmptyStrPtr(srRole),
			ContentTrust:          nonEmptyStrPtr(trust),
			CaptureCompleteness:   nonEmptyStrPtr(comp),
			TaskID:                rec.TaskID,
			RepositoryID:          rec.RepositoryID,
			WorktreeID:            rec.WorktreeID,
			EventTimeUS:           rec.EventTimeUS,
			RecordedAtUS:          rec.RecordedAtUS,
			SourceSequence:        rec.SourceSequence,
			TimeDomain:            td,
			RetrievalCompleteness: retComp,
			SuppressionRefHash:    rec.SuppressionRefHash,
			Text:                  *rec.SurfaceText,
			UpdatedSeq:            rec.UpdatedSeq,
		}
		if _, err := tx.UpsertSearchDoc(doc); err != nil {
			return fmt.Errorf("migrate: index evidence_surface %s: %w", rec.SourceObservationID, err)
		}
	}

	// Merge FTS5 segments cleanly inside the migration transaction.
	if err := tx.Conn().Exec(`INSERT INTO search_fts(search_fts) VALUES('optimize')`); err != nil {
		return fmt.Errorf("migrate: optimize search_fts: %w", err)
	}
	return nil
}

func newObjectSearchDoc(
	docID, candidateID, sourceRef, objectKind string,
	isCurrent bool,
	lifecycle string,
	eventTimeUS int64,
	text string,
	updatedSeq int64,
) store.SearchDoc {
	return store.SearchDoc{
		DocID:                 docID,
		RowVariant:            "object",
		CandidateID:           strPtr(candidateID),
		SourceRef:             strPtr(sourceRef),
		SourceKind:            strPtr("object_projection"),
		ObjectKind:            strPtr(objectKind),
		Currentness:           strPtr(currentnessStr(isCurrent)),
		Lifecycle:             strPtr(lifecycle),
		InstructionAuthority:  "none",
		EventTimeUS:           eventTimeUS,
		TimeDomain:            timeDomainFromEvent(eventTimeUS),
		RetrievalCompleteness: "complete",
		Text:                  text,
		UpdatedSeq:            updatedSeq,
	}
}

func currentnessStr(isCurrent bool) string {
	if isCurrent {
		return "current"
	}
	return "historical"
}

func timeDomainFromEvent(eventTimeUS int64) string {
	if eventTimeUS > 0 {
		return "event_time"
	}
	return "none"
}

func extractAtomSearchFields(a store.Atom) []string {
	fields := []string{a.Text, a.Subject, a.Predicate}
	var payload struct {
		Value struct {
			Object     *string `json:"object"`
			Qualifiers []struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			} `json:"qualifiers"`
		} `json:"value"`
	}
	if err := json.Unmarshal([]byte(a.PayloadJSON), &payload); err == nil {
		if payload.Value.Object != nil && *payload.Value.Object != "" {
			fields = append(fields, *payload.Value.Object)
		}
		for _, q := range payload.Value.Qualifiers {
			fields = append(fields, q.Name, q.Value)
		}
	}
	return fields
}

func extractProcedureSearchFields(p store.Procedure) []string {
	fields := []string{p.Title, p.Summary}
	var payload struct {
		Draft struct {
			When struct {
				Stage    string   `json:"stage"`
				Goals    []string `json:"goals"`
				Targets  []string `json:"targets"`
				Signals  []string `json:"signals"`
				Requires []string `json:"requires"`
				Excludes []string `json:"excludes"`
			} `json:"when"`
			Actions struct {
				Stages []string `json:"stages"`
				Avoid  []string `json:"avoid"`
			} `json:"actions"`
			Pitfalls []string `json:"pitfalls"`
		} `json:"draft"`
	}
	if err := json.Unmarshal([]byte(p.PayloadJSON), &payload); err == nil {
		d := payload.Draft
		fields = append(fields, d.When.Stage)
		fields = append(fields, d.When.Goals...)
		fields = append(fields, d.When.Targets...)
		fields = append(fields, d.When.Signals...)
		fields = append(fields, d.When.Requires...)
		fields = append(fields, d.When.Excludes...)
		fields = append(fields, d.Actions.Stages...)
		fields = append(fields, d.Actions.Avoid...)
		fields = append(fields, d.Pitfalls...)
	}
	return fields
}

func extractProcedureProposalSearchFields(pp *model.ProcedureProposalPayload) []string {
	fields := []string{"Unaccepted method hypothesis; effectiveness unverified."}
	if pp.Operation == model.ProposalOpDeprecate {
		if pp.Reason != "" {
			fields = append(fields, pp.Reason)
		}
		return fields
	}
	if pp.Draft == nil {
		return nil
	}
	d := pp.Draft
	fields = append(fields, d.Title, d.Summary, d.When.Stage)
	fields = append(fields, d.When.Goals...)
	fields = append(fields, d.When.Signals...)
	fields = append(fields, d.When.Targets...)
	fields = append(fields, d.When.Requires...)
	fields = append(fields, d.When.Excludes...)
	fields = append(fields, d.Pitfalls...)
	fields = append(fields, d.EvidenceRefs...)
	return fields
}

func buildClosedEpisodeSearchFields(ep migratedEpisodeInfo, digestsByID map[string]*migratedDigestInfo) []string {
	fields := []string{ep.PhaseGoal, ep.PhaseLabel}
	var validDigests []*migratedDigestInfo
	for _, ref := range ep.DigestRefs {
		if d, ok := digestsByID[ref]; ok && d.Row.Status != "rejected_invalid" {
			validDigests = append(validDigests, d)
		}
	}
	for _, d := range validDigests {
		fields = append(fields, "digest:"+d.Row.SemanticDigestID)
		if d.KeyInsight != "" {
			fields = append(fields, d.KeyInsight)
		}
	}
	for prio := 0; prio < 6; prio++ {
		for _, d := range validDigests {
			for _, item := range d.Deltas[prio] {
				fields = append(fields, item.Label+": "+item.Value)
				fields = append(fields, item.DirectRefs...)
			}
		}
	}
	for _, d := range validDigests {
		if d.Approach != "" {
			fields = append(fields, d.Approach)
		}
		fields = append(fields, d.DirectRefs...)
	}
	fields = append(fields, ep.AcceptBnd, ep.ExpectedTr)
	fields = append(fields, ep.Targets...)
	fields = append(fields, ep.OpenLoops...)
	fields = append(fields, ep.FailRefs...)
	fields = append(fields, ep.IntRefs...)
	fields = append(fields, ep.CompRefs...)
	fields = append(fields, ep.SelRefs...)
	fields = append(fields, ep.VerRefs...)
	return fields
}

func buildDigestSearchFields(d migratedDigestInfo) []string {
	var fields []string
	if d.KeyInsight != "" {
		fields = append(fields, d.KeyInsight)
	}
	for prio := 0; prio < 3; prio++ {
		for _, item := range d.Deltas[prio] {
			fields = append(fields, item.Label, item.Value)
		}
	}
	if d.Approach != "" {
		fields = append(fields, d.Approach)
	}
	for prio := 3; prio < 6; prio++ {
		for _, item := range d.Deltas[prio] {
			fields = append(fields, item.Label, item.Value)
		}
	}
	return fields
}

func extractWorkstreamSearchFields(raw string) []string {
	var ws struct {
		RootGoal           string `json:"root_goal"`
		WorkstreamGoal     string `json:"workstream_goal"`
		TargetFamily       string `json:"target_family"`
		HypothesisOrFamily string `json:"hypothesis_or_failure_family"`
		AcceptanceBoundary string `json:"acceptance_boundary"`
	}
	if err := json.Unmarshal([]byte(raw), &ws); err != nil {
		return nil
	}
	return []string{ws.RootGoal, ws.WorkstreamGoal, ws.TargetFamily, ws.HypothesisOrFamily, ws.AcceptanceBoundary}
}

func extractAttemptSearchFields(raw string) []string {
	var att struct {
		StrategyContract struct {
			Hypothesis         string `json:"hypothesis"`
			Intervention       string `json:"intervention"`
			InterventionFamily string `json:"intervention_family"`
			ExpectedEffect     string `json:"expected_effect"`
		} `json:"strategy_contract"`
		FailureSignature *string `json:"failure_signature"`
	}
	if err := json.Unmarshal([]byte(raw), &att); err != nil {
		return nil
	}
	out := []string{
		att.StrategyContract.Hypothesis,
		att.StrategyContract.Intervention,
		att.StrategyContract.InterventionFamily,
		att.StrategyContract.ExpectedEffect,
	}
	if att.FailureSignature != nil {
		out = append(out, *att.FailureSignature)
	}
	return out
}

func extractSafeArtifactSearchFields(raw string) []string {
	var art struct {
		Revision struct {
			LogicalName string `json:"logical_name"`
			MediaType   string `json:"media_type"`
		} `json:"revision"`
	}
	if err := json.Unmarshal([]byte(raw), &art); err != nil {
		return nil
	}
	return []string{art.Revision.LogicalName, art.Revision.MediaType}
}

func extractSurfaceMeta(raw *string) (sourceRole, contentTrust, captureCompleteness string) {
	if raw == nil || *raw == "" {
		return "", "", ""
	}
	var s struct {
		SourceRole          string `json:"source_role"`
		ContentTrust        string `json:"content_trust"`
		CaptureCompleteness string `json:"capture_completeness"`
	}
	if err := json.Unmarshal([]byte(*raw), &s); err != nil {
		return "", "", ""
	}
	return s.SourceRole, s.ContentTrust, s.CaptureCompleteness
}
