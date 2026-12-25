package dream

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strconv"
	"strings"

	"github.com/ncruces/go-sqlite3"

	"evertrace/internal/codec"
	"evertrace/internal/model"
	"evertrace/internal/store"
)

type activeRepoProcedure struct {
	Revision         model.ProcedureRevision
	PublicationState model.ProcedurePublicationState
	Seq              int64
	Usage            *ProcedureUsageSummary
}

type sourceRecordInfo struct {
	ObservationID      string
	ReceiptID          string
	SourceInstanceID   string
	SourceSessionRef   string
	EventTimeUS        int64
	RepositoryID       *model.RepositoryID
	SurfaceText        *string
	SurfaceSpanHash    *string
	SuppressionRefHash *string
	SurfaceJSON        *string
	ObservationJSON    string
}

type objectDeletionRow struct {
	TargetKind                string
	TargetID                  string
	ExactRevisionIDs          []model.RevisionID
	SemanticKindHash          string
	CanonicalPayloadHash      string
	ScopeIdentityHash         string
	SourceDerivationGuardHash string
	RecordedAtUS              int64
	DeletionGeneration        int64
}

type negativePairRev struct {
	LeftRev  string
	RightRev string
}

// repoSnapshot holds the consistent read state loaded from unified evertrace.sqlite
// before dropping the read transaction prior to LLM HTTP calls, and re-loaded inside
// the final write transaction before atomic commit.
type repoSnapshot struct {
	RepoID             model.RepositoryID
	RepoKnown          bool
	RepoBlocked        bool
	RepoDisplayName    *string
	LastRunSeq         int64
	LastSucceededAtUS  *int64
	Proposals          map[model.RevisionProposalID]model.RevisionProposal
	ProposalSeqs       map[model.RevisionID]int64
	ProposalRevisions  map[model.RevisionID]model.RevisionProposal
	Atoms              map[model.AtomID]model.Atom
	AtomSeqs           map[model.RevisionID]int64
	AtomRevisions      map[model.RevisionID]model.Atom
	ActiveProcs        map[model.ProcedureID]activeRepoProcedure
	AllProcRevisions   map[model.RevisionID]model.ProcedureRevision
	Digests            map[model.SemanticDigestID]digestWithSeq
	SourceByObs        map[string]sourceRecordInfo
	SourceByReceipt    map[string]string // receipt_id -> observation_id
	Deletions          []objectDeletionRow
	DeletedExactRevs   map[model.RevisionID]struct{}
	DeletedTargets     map[string]struct{} // "<kind>:<id>"
	SuppressionHashes  map[string]struct{}
	ArtifactStatusByID map[string]string // work_artifact_id -> payload_status
	ResultEvidenceByID map[string]resultEvidenceInfo
	DormantIDs         map[string]struct{}
	ProposalAudits     map[string]store.ProposalAudit
	NegativePairs      map[string]negativePairRev
	OpenProposalFPs    map[[32]byte]struct{}
}

type digestWithSeq struct {
	Digest model.SemanticDigest
	Seq    int64
}

type resultEvidenceInfo struct {
	Completeness string
	VerifierPass bool
}

func (s *repoSnapshot) IsNegativePair(scopeKind, idA, revA, idB, revB string) bool {
	if s == nil || len(s.NegativePairs) == 0 || idA == idB {
		return false
	}
	key, _, _, swapped := store.CanonicalNegativePairKey(scopeKind, idA, idB)
	entry, ok := s.NegativePairs[key]
	if !ok {
		return false
	}
	wantLeft, wantRight := revA, revB
	if swapped {
		wantLeft, wantRight = revB, revA
	}
	return entry.LeftRev == wantLeft && entry.RightRev == wantRight
}

func (s *repoSnapshot) ProposalRecurrenceCount(proposalID string) uint16 {
	if s == nil {
		return 0
	}
	audit, ok := s.ProposalAudits[proposalID]
	if !ok || audit.RecurrenceCount <= 0 {
		return 0
	}
	if audit.RecurrenceCount > 0xFFFF {
		return 0xFFFF
	}
	return uint16(audit.RecurrenceCount)
}

func (s *repoSnapshot) IsDormant(objectID string) bool {
	if s == nil {
		return false
	}
	_, ok := s.DormantIDs[objectID]
	return ok
}

func (s *repoSnapshot) HasDeletions() bool {
	return len(s.Deletions) > 0 || len(s.SuppressionHashes) > 0
}

func (s *repoSnapshot) IsObsSuppressed(obsID string) bool {
	if s == nil {
		return false
	}
	rec, ok := s.SourceByObs[obsID]
	if !ok {
		return false
	}
	if rec.SuppressionRefHash != nil && *rec.SuppressionRefHash != "" {
		if _, suppressed := s.SuppressionHashes[*rec.SuppressionRefHash]; suppressed {
			return true
		}
	}
	return false
}

func (s *repoSnapshot) ResolveDirectObsRef(ref string) (string, bool) {
	if _, err := model.ParseSourceObservationID(ref); err == nil {
		return ref, true
	}
	if _, err := model.ParseSourceReceiptID(ref); err == nil {
		if obsID, ok := s.SourceByReceipt[ref]; ok {
			return obsID, true
		}
	}
	return "", false
}

func loadRepoSnapshot(ctx context.Context, r store.Reader, repoID model.RepositoryID, bridge ForgettingBridge) (*repoSnapshot, error) {
	conn := r.Conn()
	snap := &repoSnapshot{
		RepoID:             repoID,
		Proposals:          make(map[model.RevisionProposalID]model.RevisionProposal),
		ProposalSeqs:       make(map[model.RevisionID]int64),
		ProposalRevisions:  make(map[model.RevisionID]model.RevisionProposal),
		Atoms:              make(map[model.AtomID]model.Atom),
		AtomSeqs:           make(map[model.RevisionID]int64),
		AtomRevisions:      make(map[model.RevisionID]model.Atom),
		ActiveProcs:        make(map[model.ProcedureID]activeRepoProcedure),
		AllProcRevisions:   make(map[model.RevisionID]model.ProcedureRevision),
		Digests:            make(map[model.SemanticDigestID]digestWithSeq),
		SourceByObs:        make(map[string]sourceRecordInfo),
		SourceByReceipt:    make(map[string]string),
		DeletedExactRevs:   make(map[model.RevisionID]struct{}),
		DeletedTargets:     make(map[string]struct{}),
		SuppressionHashes:  make(map[string]struct{}),
		ArtifactStatusByID: make(map[string]string),
		ResultEvidenceByID: make(map[string]resultEvidenceInfo),
		DormantIDs:         make(map[string]struct{}),
		ProposalAudits:     make(map[string]store.ProposalAudit),
		NegativePairs:      make(map[string]negativePairRev),
		OpenProposalFPs:    make(map[[32]byte]struct{}),
	}

	repoKey := repoID.String()

	// 1. Repository status & purge check.
	if purged, err := repoIsPurged(conn, repoKey); err != nil {
		return nil, err
	} else if purged {
		snap.RepoBlocked = true
	}
	if err := loadRepositoryInfo(conn, repoKey, snap); err != nil {
		return nil, err
	}

	// 2. Last succeeded deep_dream_v1 run watermark & timestamp.
	lastSeq, lastAt, err := repoLastSucceededRun(conn, repoKey)
	if err != nil {
		return nil, err
	}
	snap.LastRunSeq = lastSeq
	snap.LastSucceededAtUS = lastAt

	// 3. Load proposals (current + historical revisions for parent-chain anti-thrashing).
	if err := loadProposalsInto(conn, snap); err != nil {
		return nil, err
	}

	// 4. Load atoms (all revisions for pre-flight ref resolution + current active atoms).
	if err := loadAtomsInto(conn, snap); err != nil {
		return nil, err
	}

	// 5. Load procedures & usage/negative telemetry for repo.
	if err := loadProceduresInto(conn, repoKey, snap); err != nil {
		return nil, err
	}

	// 6. Load valid semantic digests for repo.
	if err := loadDigestsInto(conn, repoKey, snap); err != nil {
		return nil, err
	}

	// 7. Load source records (observations, receipts, surfaces, suppression_ref_hash).
	if err := loadSourceRecordsInto(conn, snap); err != nil {
		return nil, err
	}

	// 8. Load object_deletions & suppression_hashes.
	if err := loadDeletionsInto(conn, snap); err != nil {
		return nil, err
	}

	// 9. Load work_artifacts & result_evidence (for objective evidence & existence checks).
	if err := loadArtifactsAndResultsInto(conn, snap); err != nil {
		return nil, err
	}

	// 10. Load unified vitality: dormant IDs (via ForgettingBridge or SQLite), proposal_audits, deep_dream_negative_pairs.
	if bridge != nil {
		dormant, err := bridge.DormantIDs(ctx)
		if err != nil {
			return nil, err
		}
		for id := range dormant {
			snap.DormantIDs[id] = struct{}{}
		}
	} else {
		if err := loadDormantIDsFromDB(conn, snap.DormantIDs); err != nil {
			return nil, err
		}
	}
	if err := loadProposalAuditsInto(conn, snap.ProposalAudits); err != nil {
		return nil, err
	}
	if err := loadNegativePairsInto(conn, snap.NegativePairs); err != nil {
		return nil, err
	}

	return snap, nil
}

func repoIsPurged(conn *sqlite3.Conn, repoKey string) (bool, error) {
	stmt, _, err := conn.Prepare(`SELECT 1 FROM scope_purges WHERE repository_id = ? LIMIT 1`)
	if err != nil {
		return false, err
	}
	defer stmt.Close()
	stmt.BindText(1, repoKey)
	if stmt.Step() {
		return true, nil
	}
	return false, stmt.Err()
}

func loadRepositoryInfo(conn *sqlite3.Conn, repoKey string, snap *repoSnapshot) error {
	stmt, _, err := conn.Prepare(`
		SELECT current_path, user_disabled, trust_revoked
		FROM repositories WHERE repository_id = ?
	`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	stmt.BindText(1, repoKey)
	if stmt.Step() {
		snap.RepoKnown = true
		snap.RepoDisplayName = repositoryDisplayName(stmt.ColumnText(0))
		if stmt.ColumnInt64(1) != 0 || stmt.ColumnInt64(2) != 0 {
			snap.RepoBlocked = true
		}
		return nil
	}
	return stmt.Err()
}

func parseSucceededAtUS(job store.Job) *int64 {
	if job.TerminalJSON != nil && *job.TerminalJSON != "" {
		var term JobTerminalAudit
		if json.Unmarshal([]byte(*job.TerminalJSON), &term) == nil && term.ResultRef != nil {
			prefix := job.TargetRevision + ":"
			if rest, ok := strings.CutPrefix(*term.ResultRef, prefix); ok {
				if tsStr, _, ok := strings.Cut(rest, ":"); ok {
					if ts, err := strconv.ParseInt(tsStr, 10, 64); err == nil {
						return &ts
					}
				}
			}
		}
	}
	if job.OccurredAtUS > 0 {
		ts := job.OccurredAtUS
		return &ts
	}
	return nil
}

func repoLastSucceededRun(conn *sqlite3.Conn, repoKey string) (int64, *int64, error) {
	stmt, _, err := conn.Prepare(`
		SELECT target_watermark, updated_seq, occurred_at_us, terminal_json, target_revision
		FROM jobs
		WHERE kind = ? AND target_revision = ? AND state = 'succeeded'
	`)
	if err != nil {
		return 0, nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, Kind)
	stmt.BindText(2, repoKey)
	var lastSeq int64
	var lastAt *int64
	for stmt.Step() {
		wm := stmt.ColumnInt64(0)
		updSeq := stmt.ColumnInt64(1)
		occ := stmt.ColumnInt64(2)
		var termPtr *string
		if stmt.ColumnType(3) != sqlite3.NULL {
			t := stmt.ColumnText(3)
			termPtr = &t
		}
		tRev := stmt.ColumnText(4)
		if wm > lastSeq {
			lastSeq = wm
		}
		if updSeq > lastSeq {
			lastSeq = updSeq
		}
		if at := parseSucceededAtUS(store.Job{
			TargetRevision: tRev,
			OccurredAtUS:   occ,
			TerminalJSON:   termPtr,
		}); at != nil {
			if lastAt == nil || *at > *lastAt {
				v := *at
				lastAt = &v
			}
		}
	}
	return lastSeq, lastAt, stmt.Err()
}

func repoHasActiveJob(conn *sqlite3.Conn, repoKey string) (bool, error) {
	stmt, _, err := conn.Prepare(`
		SELECT 1 FROM jobs
		WHERE kind = ? AND target_revision = ? AND state IN ('queued', 'leased')
		LIMIT 1
	`)
	if err != nil {
		return false, err
	}
	defer stmt.Close()
	stmt.BindText(1, Kind)
	stmt.BindText(2, repoKey)
	if stmt.Step() {
		return true, nil
	}
	return false, stmt.Err()
}

func loadProposalsInto(conn *sqlite3.Conn, snap *repoSnapshot) error {
	stmt, _, err := conn.Prepare(`
		SELECT is_current, updated_seq, payload_json
		FROM proposals
	`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for stmt.Step() {
		isCur := stmt.ColumnInt64(0) != 0
		seq := stmt.ColumnInt64(1)
		raw := stmt.ColumnText(2)
		var p model.RevisionProposal
		if err := json.Unmarshal([]byte(raw), &p); err != nil {
			continue
		}
		snap.ProposalRevisions[p.ProposalRevisionID] = p
		snap.ProposalSeqs[p.ProposalRevisionID] = seq
		if isCur {
			snap.Proposals[p.ProposalID] = p
			if p.Status.IsOpen() {
				snap.OpenProposalFPs[p.Fingerprint] = struct{}{}
			}
		}
	}
	return stmt.Err()
}

func loadAtomsInto(conn *sqlite3.Conn, snap *repoSnapshot) error {
	stmt, _, err := conn.Prepare(`
		SELECT is_current, updated_seq, payload_json
		FROM atoms
	`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for stmt.Step() {
		isCur := stmt.ColumnInt64(0) != 0
		seq := stmt.ColumnInt64(1)
		raw := stmt.ColumnText(2)
		var a model.Atom
		if err := json.Unmarshal([]byte(raw), &a); err != nil {
			continue
		}
		snap.AtomRevisions[a.RevisionID] = a
		snap.AtomSeqs[a.RevisionID] = seq
		if isCur {
			snap.Atoms[a.AtomID] = a
		}
	}
	return stmt.Err()
}

func loadProcedureUsageSummaries(conn *sqlite3.Conn, procRevs map[model.RevisionID]model.ProcedurePublicationState) (map[model.RevisionID]*ProcedureUsageSummary, error) {
	if len(procRevs) == 0 {
		return nil, nil
	}
	summaries := make(map[model.RevisionID]*ProcedureUsageSummary, len(procRevs))
	for revID, pub := range procRevs {
		pubStr := string(pub)
		summaries[revID] = &ProcedureUsageSummary{
			PublicationState: &pubStr,
		}
	}

	// Aggregate procedure_usages (is_current = 1).
	uStmt, _, err := conn.Prepare(`
		SELECT procedure_revision_id, outcome_supported, payload_json
		FROM procedure_usages
		WHERE is_current = 1
	`)
	if err != nil {
		return nil, err
	}
	for uStmt.Step() {
		revID := model.RevisionID(uStmt.ColumnText(0))
		sum, ok := summaries[revID]
		if !ok {
			continue
		}
		sum.RoutedCount++
		if uStmt.ColumnText(1) == string(model.ProcTruthTrue) {
			sum.PositiveCount++
		}
		var u struct {
			Stage model.ProcedureUsageStage `json:"stage"`
		}
		if json.Unmarshal([]byte(uStmt.ColumnText(2)), &u) == nil {
			if u.Stage.Rank() >= model.UsageStageAction.Rank() {
				sum.ExecutedCount++
			}
		}
	}
	uErr := uStmt.Err()
	uStmt.Close()
	if uErr != nil {
		return nil, uErr
	}

	// Aggregate procedure_negative_evidence.
	quarantineKeys := make(map[model.RevisionID]map[string]struct{})
	nStmt, _, err := conn.Prepare(`
		SELECT procedure_revision_id, level, review_status, updated_seq, payload_json
		FROM procedure_negative_evidence
	`)
	if err != nil {
		return nil, err
	}
	for nStmt.Step() {
		revID := model.RevisionID(nStmt.ColumnText(0))
		sum, ok := summaries[revID]
		if !ok {
			continue
		}
		level := model.ProcedureNegativeLevel(nStmt.ColumnText(1))
		reviewStatus := model.ProcedureNegativeReviewStatus(nStmt.ColumnText(2))
		seq := nStmt.ColumnInt64(3)
		switch reviewStatus {
		case "", model.ProcNegReviewPending:
			sum.NegativePendingCount++
		case model.ProcNegReviewUpheld:
			sum.NegativeUpheldCount++
		case model.ProcNegReviewDismissed, model.ProcNegReviewSuperseded:
			continue
		default:
			continue
		}
		if level == model.ProcNegativeIneffective {
			sum.IneffectiveCount++
		} else {
			sum.HarmfulCount++
		}
		if seq > sum.LatestNegativeSeq {
			sum.LatestNegativeSeq = seq
		}
		var neg struct {
			AttributionBasis model.ProcedureAttributionBasis `json:"attribution_basis"`
			LocalContext     *model.ProcedureLocalContext    `json:"local_context"`
		}
		if json.Unmarshal([]byte(nStmt.ColumnText(4)), &neg) == nil {
			if neg.AttributionBasis == model.AttributionResolvedLocalized && neg.LocalContext != nil {
				b, _ := codec.MarshalCanonical(neg.LocalContext)
				if quarantineKeys[revID] == nil {
					quarantineKeys[revID] = make(map[string]struct{})
				}
				quarantineKeys[revID][string(b)] = struct{}{}
			}
		}
	}
	nErr := nStmt.Err()
	nStmt.Close()
	if nErr != nil {
		return nil, nErr
	}

	for revID, qset := range quarantineKeys {
		if sum, ok := summaries[revID]; ok {
			sum.QuarantinedContexts = uint32(len(qset))
		}
	}
	return summaries, nil
}

func loadProceduresInto(conn *sqlite3.Conn, repoKey string, snap *repoSnapshot) error {
	stmt, _, err := conn.Prepare(`
		SELECT is_current, repository_id, publication_state, updated_seq, payload_json
		FROM procedures
	`)
	if err != nil {
		return err
	}
	type activeCand struct {
		rev model.ProcedureRevision
		pub model.ProcedurePublicationState
		seq int64
	}
	activeCands := make(map[model.ProcedureID]activeCand)
	activePubByRev := make(map[model.RevisionID]model.ProcedurePublicationState)
	for stmt.Step() {
		isCur := stmt.ColumnInt64(0) != 0
		var rowRepo string
		if stmt.ColumnType(1) != sqlite3.NULL {
			rowRepo = stmt.ColumnText(1)
		}
		pub := model.ProcedurePublicationState(stmt.ColumnText(2))
		seq := stmt.ColumnInt64(3)
		raw := stmt.ColumnText(4)
		var rev model.ProcedureRevision
		if err := json.Unmarshal([]byte(raw), &rev); err != nil {
			continue
		}
		snap.AllProcRevisions[rev.RevisionID] = rev
		if !isCur {
			continue
		}
		pRepo, _, ok := scopeRepoAndWorktree(rev.Draft.Scope)
		if !ok || (pRepo.String() != repoKey && rowRepo != repoKey) {
			continue
		}
		if pub != model.ProcedureActiveProbationary && pub != model.ProcedureActiveStable {
			continue
		}
		prev, exists := activeCands[rev.ProcedureID]
		if !exists || rev.RevisionGeneration > prev.rev.RevisionGeneration {
			activeCands[rev.ProcedureID] = activeCand{rev: rev, pub: pub, seq: seq}
		}
	}
	if err := stmt.Err(); err != nil {
		stmt.Close()
		return err
	}
	stmt.Close()

	for _, c := range activeCands {
		activePubByRev[c.rev.RevisionID] = c.pub
	}
	summaries, err := loadProcedureUsageSummaries(conn, activePubByRev)
	if err != nil {
		return err
	}
	for pid, c := range activeCands {
		snap.ActiveProcs[pid] = activeRepoProcedure{
			Revision:         c.rev,
			PublicationState: c.pub,
			Seq:              c.seq,
			Usage:            summaries[c.rev.RevisionID],
		}
	}
	return nil
}

func loadDigestsInto(conn *sqlite3.Conn, repoKey string, snap *repoSnapshot) error {
	stmt, _, err := conn.Prepare(`
		SELECT updated_seq, payload_json
		FROM semantic_digests
		WHERE repository_id = ? AND status <> ?
	`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	stmt.BindText(1, repoKey)
	stmt.BindText(2, string(model.DigestStatusRejectedInvalid))
	for stmt.Step() {
		seq := stmt.ColumnInt64(0)
		raw := stmt.ColumnText(1)
		var d model.SemanticDigest
		if err := json.Unmarshal([]byte(raw), &d); err != nil {
			continue
		}
		if d.Status == model.DigestStatusRejectedInvalid || d.RepositoryID == nil || *d.RepositoryID != snap.RepoID {
			continue
		}
		snap.Digests[d.SemanticDigestID] = digestWithSeq{Digest: d, Seq: seq}
	}
	return stmt.Err()
}

func loadSourceRecordsInto(conn *sqlite3.Conn, snap *repoSnapshot) error {
	stmt, _, err := conn.Prepare(`
		SELECT source_observation_id, source_receipt_id, source_instance_id, source_session_ref,
		       event_time_us, repository_id, surface_text, surface_span_hash, suppression_ref_hash,
		       surface_json, observation_json
		FROM source_records
	`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for stmt.Step() {
		obsID := stmt.ColumnText(0)
		recID := stmt.ColumnText(1)
		info := sourceRecordInfo{
			ObservationID:    obsID,
			ReceiptID:        recID,
			SourceInstanceID: stmt.ColumnText(2),
			SourceSessionRef: stmt.ColumnText(3),
			EventTimeUS:      stmt.ColumnInt64(4),
			ObservationJSON:  stmt.ColumnText(10),
		}
		if stmt.ColumnType(5) != sqlite3.NULL {
			if rid, err := model.ParseRepositoryID(stmt.ColumnText(5)); err == nil {
				info.RepositoryID = &rid
			}
		}
		if stmt.ColumnType(6) != sqlite3.NULL {
			t := stmt.ColumnText(6)
			info.SurfaceText = &t
		}
		if stmt.ColumnType(7) != sqlite3.NULL {
			h := stmt.ColumnText(7)
			info.SurfaceSpanHash = &h
		}
		if stmt.ColumnType(8) != sqlite3.NULL {
			sh := stmt.ColumnText(8)
			info.SuppressionRefHash = &sh
		}
		if stmt.ColumnType(9) != sqlite3.NULL {
			sj := stmt.ColumnText(9)
			info.SurfaceJSON = &sj
		}
		snap.SourceByObs[obsID] = info
		snap.SourceByReceipt[recID] = obsID
	}
	return stmt.Err()
}

func loadDeletionsInto(conn *sqlite3.Conn, snap *repoSnapshot) error {
	stmt, _, err := conn.Prepare(`
		SELECT target_kind, target_id, exact_revision_ids_json,
		       semantic_kind_hash, canonical_payload_hash, scope_identity_hash,
		       source_derivation_guard_hash, recorded_at_us, deletion_generation
		FROM object_deletions
	`)
	if err != nil {
		return err
	}
	for stmt.Step() {
		kind := stmt.ColumnText(0)
		tid := stmt.ColumnText(1)
		var exactStrs []string
		_ = json.Unmarshal([]byte(stmt.ColumnText(2)), &exactStrs)
		exactRevs := make([]model.RevisionID, 0, len(exactStrs))
		for _, r := range exactStrs {
			if rev, err := model.ParseRevisionID(r); err == nil {
				exactRevs = append(exactRevs, rev)
				snap.DeletedExactRevs[rev] = struct{}{}
			}
		}
		row := objectDeletionRow{
			TargetKind:                kind,
			TargetID:                  tid,
			ExactRevisionIDs:          exactRevs,
			SemanticKindHash:          stmt.ColumnText(3),
			CanonicalPayloadHash:      stmt.ColumnText(4),
			ScopeIdentityHash:         stmt.ColumnText(5),
			SourceDerivationGuardHash: stmt.ColumnText(6),
			RecordedAtUS:              stmt.ColumnInt64(7),
			DeletionGeneration:        stmt.ColumnInt64(8),
		}
		snap.Deletions = append(snap.Deletions, row)
		snap.DeletedTargets[kind+":"+tid] = struct{}{}
	}
	if err := stmt.Err(); err != nil {
		stmt.Close()
		return err
	}
	stmt.Close()

	hStmt, _, err := conn.Prepare(`SELECT ref_hash FROM suppression_hashes`)
	if err != nil {
		return err
	}
	defer hStmt.Close()
	for hStmt.Step() {
		snap.SuppressionHashes[hStmt.ColumnText(0)] = struct{}{}
	}
	return hStmt.Err()
}

func loadArtifactsAndResultsInto(conn *sqlite3.Conn, snap *repoSnapshot) error {
	aStmt, _, err := conn.Prepare(`SELECT work_artifact_id, payload_status FROM work_artifacts WHERE is_current = 1`)
	if err != nil {
		return err
	}
	for aStmt.Step() {
		snap.ArtifactStatusByID[aStmt.ColumnText(0)] = aStmt.ColumnText(1)
	}
	if err := aStmt.Err(); err != nil {
		aStmt.Close()
		return err
	}
	aStmt.Close()

	rStmt, _, err := conn.Prepare(`SELECT result_evidence_id, completeness, payload_json FROM result_evidence WHERE is_current = 1`)
	if err != nil {
		return err
	}
	defer rStmt.Close()
	for rStmt.Step() {
		rid := rStmt.ColumnText(0)
		comp := rStmt.ColumnText(1)
		var meta struct {
			VerifierReceipt *struct {
				Status string `json:"status"`
			} `json:"verifier_receipt"`
		}
		passed := false
		if json.Unmarshal([]byte(rStmt.ColumnText(2)), &meta) == nil && meta.VerifierReceipt != nil {
			passed = meta.VerifierReceipt.Status == "passed"
		}
		snap.ResultEvidenceByID[rid] = resultEvidenceInfo{
			Completeness: comp,
			VerifierPass: passed,
		}
	}
	return rStmt.Err()
}

func loadDormantIDsFromDB(conn *sqlite3.Conn, out map[string]struct{}) error {
	stmt, _, err := conn.Prepare(`SELECT object_id FROM memory_vitality WHERE state = 'dormant'`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for stmt.Step() {
		out[stmt.ColumnText(0)] = struct{}{}
	}
	return stmt.Err()
}

func loadProposalAuditsInto(conn *sqlite3.Conn, out map[string]store.ProposalAudit) error {
	stmt, _, err := conn.Prepare(`
		SELECT proposal_id, proposal_revision_id, deep_dream_ignore_count,
		       recurrence_count, last_recurred_at_us, updated_at_us
		FROM proposal_audits
	`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for stmt.Step() {
		pa := store.ProposalAudit{
			ProposalID:           stmt.ColumnText(0),
			ProposalRevisionID:   stmt.ColumnText(1),
			DeepDreamIgnoreCount: stmt.ColumnInt64(2),
			RecurrenceCount:      stmt.ColumnInt64(3),
			LastRecurredAtUS:     stmt.ColumnInt64(4),
			UpdatedAtUS:          stmt.ColumnInt64(5),
		}
		out[pa.ProposalID] = pa
	}
	return stmt.Err()
}

func loadNegativePairsInto(conn *sqlite3.Conn, out map[string]negativePairRev) error {
	stmt, _, err := conn.Prepare(`
		SELECT pair_key, left_rev, right_rev
		FROM deep_dream_negative_pairs
	`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for stmt.Step() {
		out[stmt.ColumnText(0)] = negativePairRev{
			LeftRev:  stmt.ColumnText(1),
			RightRev: stmt.ColumnText(2),
		}
	}
	return stmt.Err()
}

// --- Deletion Admission Classification ---

type deletionAdmissionKind uint8

const (
	deletionClear deletionAdmissionKind = iota
	deletionHistoricalConflict
	deletionFixedSuppression
)

// AtomDeletionGuards computes content-free ObjectDeletionGuards matching
// model.DeriveObjectDeletionGuards for a descriptive/normative atom draft.
func AtomDeletionGuards(atomID model.AtomID, draft model.AtomDraft, sourceCohortRefs []string) (model.ObjectDeletionGuards, error) {
	digest, err := draft.SemanticDigest()
	if err != nil {
		return model.ObjectDeletionGuards{}, err
	}
	kindJSON, err := json.Marshal(draft.Kind)
	if err != nil {
		return model.ObjectDeletionGuards{}, err
	}
	scopeJSON, err := codec.MarshalCanonical(draft.Scope)
	if err != nil {
		return model.ObjectDeletionGuards{}, err
	}
	return model.DeriveObjectDeletionGuards(
		model.ObjectDeletionTarget{Kind: model.ProposalTargetAtom, AtomID: atomID},
		string(kindJSON),
		[]string{hex.EncodeToString(digest[:])},
		string(scopeJSON),
		sortedUniqueStrings(sourceCohortRefs),
	)
}

func classifyProposalDeletion(snap *repoSnapshot, proposal model.RevisionProposal) deletionAdmissionKind {
	if snap == nil || !snap.HasDeletions() {
		return deletionClear
	}

	// 1. Forgotten target / base / predecessor / merge-input / relation revision check.
	if proposal.TargetID != nil {
		if _, del := snap.DeletedTargets[string(proposal.TargetKind)+":"+proposal.TargetID.String()]; del {
			return deletionFixedSuppression
		}
	}
	if proposal.BaseRevisionID != nil {
		if _, del := snap.DeletedExactRevs[*proposal.BaseRevisionID]; del {
			return deletionFixedSuppression
		}
	}
	if proposal.Payload.Kind == model.ProposalTargetAtom && proposal.Payload.Atom != nil {
		pl := proposal.Payload.Atom
		for _, rev := range pl.MergedRevisionRefs {
			if _, del := snap.DeletedExactRevs[rev]; del {
				return deletionFixedSuppression
			}
		}
		if pl.Draft != nil {
			for _, rev := range slices.Concat(pl.Draft.SupersedesRevisionRefs, pl.Draft.SupportsRevisionRefs, pl.Draft.ContradictsRevisionRefs) {
				if _, del := snap.DeletedExactRevs[rev]; del {
					return deletionFixedSuppression
				}
			}
		}
	}
	if proposal.Payload.Kind == model.ProposalTargetProcedure && proposal.Payload.Procedure != nil {
		pl := proposal.Payload.Procedure
		for _, rev := range pl.MergedRevisionRefs {
			if _, del := snap.DeletedExactRevs[rev]; del {
				return deletionFixedSuppression
			}
		}
		if pl.Draft != nil {
			for _, rev := range pl.Draft.SupportRevisionRefs {
				if _, del := snap.DeletedExactRevs[rev]; del {
					return deletionFixedSuppression
				}
			}
		}
	}

	// 2. Check whether any directly cited source observation/receipt in proposal
	//    source_cohort_refs or evidence_refs is suppressed in suppression_hashes.
	checkRefSuppressed := func(ref string) bool {
		if obsID, ok := snap.ResolveDirectObsRef(ref); ok {
			if snap.IsObsSuppressed(obsID) {
				return true
			}
		}
		if rev, err := model.ParseRevisionID(ref); err == nil {
			if _, del := snap.DeletedExactRevs[rev]; del {
				return true
			}
		}
		return false
	}
	allSourceRefs := make([]string, 0, len(proposal.SourceCohortRefs)+len(proposal.EvidenceRefs))
	allSourceRefs = append(allSourceRefs, proposal.SourceCohortRefs...)
	allSourceRefs = append(allSourceRefs, proposal.EvidenceRefs...)
	if proposal.Payload.Kind == model.ProposalTargetAtom && proposal.Payload.Atom != nil && proposal.Payload.Atom.Draft != nil {
		for _, obs := range proposal.Payload.Atom.Draft.SourceObservationRefs {
			allSourceRefs = append(allSourceRefs, obs.String())
		}
		allSourceRefs = append(allSourceRefs, proposal.Payload.Atom.Draft.EvidenceRefs...)
	}
	if proposal.Payload.Kind == model.ProposalTargetProcedure && proposal.Payload.Procedure != nil && proposal.Payload.Procedure.Draft != nil {
		allSourceRefs = append(allSourceRefs, proposal.Payload.Procedure.Draft.EvidenceRefs...)
	}
	for _, ref := range allSourceRefs {
		if checkRefSuppressed(ref) {
			return deletionFixedSuppression
		}
	}

	// 3. Create proposal tombstone guard comparison (matching Rust classify_deletion_candidate).
	if proposal.Operation != model.ProposalOpCreate || proposal.TargetID != nil || proposal.BaseRevisionID != nil {
		return deletionClear
	}
	var family string
	var semanticKind, canonicalPayload, scopeIdentity string
	switch proposal.Payload.Kind {
	case model.ProposalTargetAtom:
		if proposal.Payload.Atom == nil || proposal.Payload.Atom.Draft == nil {
			return deletionClear
		}
		family = "atom"
		digest, err := proposal.Payload.Atom.Draft.SemanticDigest()
		if err != nil {
			return deletionFixedSuppression
		}
		canonicalPayload = hex.EncodeToString(digest[:])
		kb, _ := json.Marshal(proposal.Payload.Atom.Draft.Kind)
		sb, _ := codec.MarshalCanonical(proposal.Payload.Atom.Draft.Scope)
		semanticKind = string(kb)
		scopeIdentity = string(sb)
	case model.ProposalTargetProcedure:
		if proposal.Payload.Procedure == nil || proposal.Payload.Procedure.Draft == nil {
			return deletionClear
		}
		family = "procedure"
		db, err := codec.MarshalCanonical(proposal.Payload.Procedure.Draft)
		if err != nil {
			return deletionFixedSuppression
		}
		canonicalPayload = string(db)
		kb, _ := json.Marshal(proposal.Payload.Procedure.Draft.Kind)
		sb, _ := codec.MarshalCanonical(proposal.Payload.Procedure.Draft.Scope)
		semanticKind = string(kb)
		scopeIdentity = string(sb)
	default:
		return deletionClear
	}

	var familyDeletions []objectDeletionRow
	for _, d := range snap.Deletions {
		if d.TargetKind == family {
			familyDeletions = append(familyDeletions, d)
		}
	}
	if len(familyDeletions) == 0 {
		return deletionClear
	}

	// Derive candidate guards once using first deletion's valid target ID (DeriveObjectDeletionGuards only hashes kind name).
	var target model.ObjectDeletionTarget
	switch family {
	case "atom":
		aid, err := model.ParseAtomID(familyDeletions[0].TargetID)
		if err != nil {
			aid = model.NewAtomID()
		}
		target = model.ObjectDeletionTarget{Kind: model.ProposalTargetAtom, AtomID: aid}
	case "procedure":
		pid, err := model.ParseProcedureID(familyDeletions[0].TargetID)
		if err != nil {
			pid = model.NewProcedureID()
		}
		target = model.ObjectDeletionTarget{Kind: model.ProposalTargetProcedure, ProcedureID: pid}
	}
	guards, err := model.DeriveObjectDeletionGuards(
		target,
		semanticKind,
		[]string{canonicalPayload},
		scopeIdentity,
		proposal.SourceCohortRefs,
	)
	if err != nil {
		return deletionFixedSuppression
	}

	hasConflict := false
	for _, del := range familyDeletions {
		if guards.SemanticKindHash != del.SemanticKindHash || guards.ScopeIdentityHash != del.ScopeIdentityHash {
			continue
		}
		if guards.CanonicalPayloadHash == del.CanonicalPayloadHash ||
			guards.SourceDerivationGuardHash == del.SourceDerivationGuardHash {
			return deletionFixedSuppression
		}
		hasConflict = true
	}
	if hasConflict {
		return deletionHistoricalConflict
	}
	return deletionClear
}

// --- Persistence Row Conversion Helpers ---

func proposalToStoreRow(snap *repoSnapshot, p model.RevisionProposal, isCurrent bool, occurredAtUS int64) (store.Proposal, error) {
	raw, err := codec.MarshalCanonical(p)
	if err != nil {
		return store.Proposal{}, err
	}
	var targetID, baseRevID, accAuth, scopeKind, repoID, wtID, taskID *string
	if p.TargetID != nil {
		s := p.TargetID.String()
		targetID = &s
	}
	if p.BaseRevisionID != nil {
		s := p.BaseRevisionID.String()
		baseRevID = &s
	}
	if p.Acceptance != nil {
		s := string(p.Acceptance.AuthorityBasis.Kind)
		accAuth = &s
	}
	if sc, ok := proposalResolvedScope(snap, p); ok {
		sk := string(sc.Kind)
		scopeKind = &sk
		if sc.RepositoryID != "" {
			s := sc.RepositoryID.String()
			repoID = &s
		}
		if sc.WorktreeID != "" {
			s := sc.WorktreeID.String()
			wtID = &s
		}
		if sc.TaskID != "" {
			s := sc.TaskID.String()
			taskID = &s
		}
	}
	return store.Proposal{
		ProposalRevisionID:  p.ProposalRevisionID.String(),
		ProposalID:          p.ProposalID.String(),
		IsCurrent:           isCurrent,
		TargetKind:          string(p.TargetKind),
		TargetID:            targetID,
		BaseRevisionID:      baseRevID,
		Operation:           string(p.Operation),
		Status:              string(p.Status),
		CreatedBy:           string(p.CreatedBy),
		AcceptanceAuthority: accAuth,
		ReviewReason:        p.ReviewReason,
		ScopeKind:           scopeKind,
		RepositoryID:        repoID,
		WorktreeID:          wtID,
		TaskID:              taskID,
		CreatedAtUS:         p.CreatedAtUS,
		OccurredAtUS:        occurredAtUS,
		IngestedAtUS:        occurredAtUS,
		PayloadJSON:         string(raw),
	}, nil
}

func proposalResolvedScope(snap *repoSnapshot, p model.RevisionProposal) (model.Scope, bool) {
	switch p.Payload.Kind {
	case model.ProposalTargetAtom:
		if p.Payload.Atom != nil && p.Payload.Atom.Draft != nil {
			return p.Payload.Atom.Draft.Scope, true
		}
		if snap != nil && p.BaseRevisionID != nil {
			if base, ok := snap.AtomRevisions[*p.BaseRevisionID]; ok {
				return base.Scope, true
			}
		}
	case model.ProposalTargetProcedure:
		if p.Payload.Procedure != nil && p.Payload.Procedure.Draft != nil {
			return p.Payload.Procedure.Draft.Scope, true
		}
		if snap != nil && p.BaseRevisionID != nil {
			if base, ok := snap.AllProcRevisions[*p.BaseRevisionID]; ok {
				return base.Draft.Scope, true
			}
		}
	case model.ProposalTargetCoreMembership:
		if p.Payload.CoreMembership != nil {
			return p.Payload.CoreMembership.ScopeIdentity.AsScope(), true
		}
	}
	return model.Scope{}, false
}

func atomToStoreRow(a model.Atom, isCurrent bool, occurredAtUS int64) (store.Atom, error) {
	raw, err := codec.MarshalCanonical(a)
	if err != nil {
		return store.Atom{}, err
	}
	var parentRev, repoID, wtID, taskID *string
	if a.ParentRevisionID != nil {
		s := a.ParentRevisionID.String()
		parentRev = &s
	}
	if a.Scope.RepositoryID != "" {
		s := a.Scope.RepositoryID.String()
		repoID = &s
	}
	if a.Scope.WorktreeID != "" {
		s := a.Scope.WorktreeID.String()
		wtID = &s
	}
	if a.Scope.TaskID != "" {
		s := a.Scope.TaskID.String()
		taskID = &s
	}
	return store.Atom{
		RevisionID:       a.RevisionID.String(),
		AtomID:           a.AtomID.String(),
		IsCurrent:        isCurrent,
		ParentRevisionID: parentRev,
		Kind:             string(a.Kind),
		ScopeKind:        string(a.Scope.Kind),
		RepositoryID:     repoID,
		WorktreeID:       wtID,
		TaskID:           taskID,
		LifecycleStatus:  string(a.LifecycleStatus),
		EpistemicStatus:  string(a.EpistemicStatus),
		Authority:        string(a.Authority),
		Subject:          a.Value.Subject,
		Predicate:        a.Value.Predicate,
		Text:             a.Value.Text,
		CreatedAtUS:      a.CreatedAtUS,
		OccurredAtUS:     occurredAtUS,
		IngestedAtUS:     occurredAtUS,
		PayloadJSON:      string(raw),
	}, nil
}

func atomToSearchDoc(a model.Atom, occurredAtUS int64) store.SearchDoc {
	var repoID, wtID, taskID *string
	if a.Scope.RepositoryID != "" {
		s := a.Scope.RepositoryID.String()
		repoID = &s
	}
	if a.Scope.WorktreeID != "" {
		s := a.Scope.WorktreeID.String()
		wtID = &s
	}
	if a.Scope.TaskID != "" {
		s := a.Scope.TaskID.String()
		taskID = &s
	}
	revID := a.RevisionID.String()
	atomID := a.AtomID.String()
	objKind := "atom_revision"
	cur := "current"
	life := string(a.LifecycleStatus)
	epi := string(a.EpistemicStatus)
	auth := string(a.Authority)
	return store.SearchDoc{
		DocID:                 revID,
		RowVariant:            "object",
		CandidateID:           &revID,
		SourceRef:             &atomID,
		ObjectKind:            &objKind,
		Currentness:           &cur,
		Lifecycle:             &life,
		Epistemic:             &epi,
		Authority:             &auth,
		InstructionAuthority:  string(model.InstructionAuthorityNone),
		RepositoryID:          repoID,
		WorktreeID:            wtID,
		TaskID:                taskID,
		EventTimeUS:           a.CreatedAtUS,
		RecordedAtUS:          occurredAtUS,
		TimeDomain:            "event_time",
		RetrievalCompleteness: "complete",
		Text:                  atomSearchText(a.Value),
	}
}
