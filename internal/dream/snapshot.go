package dream

import (
	"context"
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
	RawRepositoryID    string
	WorktreeID         string
	TaskID             string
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

// proposalSuppressionKey identifies a rejected proposal's permanent
// anti-reproposal suppression key: (fingerprint, source_cohort_hash, base_revision_id),
// matching governance.ComputeSuppressionKey and extract.proposalSuppressionKey.
type proposalSuppressionKey struct {
	Fingerprint      [32]byte
	SourceCohortHash [32]byte
	HasBaseRevision  bool
	BaseRevisionID   model.RevisionID
}

func computeProposalSuppressionKey(p model.RevisionProposal) proposalSuppressionKey {
	k := proposalSuppressionKey{
		Fingerprint:      p.Fingerprint,
		SourceCohortHash: p.SourceCohortHash,
	}
	if p.BaseRevisionID != nil {
		k.HasBaseRevision = true
		k.BaseRevisionID = *p.BaseRevisionID
	}
	return k
}

// repoSnapshot holds the consistent read state loaded from unified evertrace.sqlite
// before dropping the read transaction prior to LLM HTTP calls, and re-loaded inside
// the final write transaction before atomic commit.
type repoSnapshot struct {
	RepoID               model.RepositoryID
	RepoKnown            bool
	RepoBlocked          bool
	RepoDisplayName      *string
	BlockedRepos         map[model.RepositoryID]struct{}
	BlockedWorktrees     map[string]struct{}
	BlockedTasks         map[string]struct{}
	BlockedSessionInsts  map[string]struct{}
	BlockedSessionIDs    map[string]struct{}
	BlockedDigests       map[model.SemanticDigestID]struct{}
	LastRunSeq           int64
	LastSucceededAtUS    *int64
	Proposals            map[model.RevisionProposalID]model.RevisionProposal
	ProposalSeqs         map[model.RevisionID]int64
	ProposalRevisions    map[model.RevisionID]model.RevisionProposal
	Atoms                map[model.AtomID]model.Atom
	AtomSeqs             map[model.RevisionID]int64
	AtomRevisions        map[model.RevisionID]model.Atom
	ActiveProcs          map[model.ProcedureID]activeRepoProcedure
	AllProcRevisions     map[model.RevisionID]model.ProcedureRevision
	Digests              map[model.SemanticDigestID]digestWithSeq
	SourceByObs          map[string]sourceRecordInfo
	SourceByReceipt      map[string]string // receipt_id -> observation_id
	Deletions            []objectDeletionRow
	DeletedExactRevs     map[model.RevisionID]struct{}
	DeletedTargets       map[string]struct{} // "<kind>:<id>"
	SuppressionHashes    map[string]struct{}
	SuppressedTargets    map[string]struct{} // "<kind>:<id>" from suppression_hashes
	ArtifactStatusByID   map[string]string   // work_artifact_id -> payload_status
	ResultEvidenceByID   map[string]resultEvidenceInfo
	DormantIDs           map[string]struct{}
	ProposalAudits       map[string]store.ProposalAudit
	NegativePairs        map[string]negativePairRev
	OpenProposalFPs      map[[32]byte]struct{} // Pending, Validating, or Deferred current proposal fingerprints
	RejectedProposalKeys map[proposalSuppressionKey]struct{}
	AcceptedProposalFPs  map[[32]byte]struct{}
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

func isDreamSessionBlocked(bodyState, accessDecision string) bool {
	switch bodyState {
	case "blocked_untrusted", "blocked_unapproved", "blocked_scope_unresolved":
		return true
	}
	return accessDecision == "revoked"
}

func (s *repoSnapshot) IsRepoBlocked(repoID model.RepositoryID) bool {
	if s == nil {
		return true
	}
	_, blocked := s.BlockedRepos[repoID]
	return blocked
}

func (s *repoSnapshot) IsRepoIDStringBlocked(raw string) bool {
	if s == nil {
		return true
	}
	if raw == "" {
		return false
	}
	rid, err := model.ParseRepositoryID(raw)
	if err != nil {
		return true
	}
	_, blocked := s.BlockedRepos[rid]
	return blocked
}

func (s *repoSnapshot) IsWorktreeBlocked(wtID string) bool {
	if s == nil || wtID == "" {
		return false
	}
	_, blocked := s.BlockedWorktrees[wtID]
	return blocked
}

func (s *repoSnapshot) IsTaskBlocked(taskID string) bool {
	if s == nil || taskID == "" {
		return false
	}
	_, blocked := s.BlockedTasks[taskID]
	return blocked
}

func (s *repoSnapshot) IsScopeBlocked(sc model.Scope) bool {
	if s == nil {
		return true
	}
	if sc.RepositoryID != "" && s.IsRepoBlocked(sc.RepositoryID) {
		return true
	}
	if sc.WorktreeID != "" && s.IsWorktreeBlocked(sc.WorktreeID.String()) {
		return true
	}
	if sc.TaskID != "" && s.IsTaskBlocked(sc.TaskID.String()) {
		return true
	}
	return false
}

func (s *repoSnapshot) IsSourceRecordBlocked(rec sourceRecordInfo) bool {
	if s == nil {
		return true
	}
	if rec.SuppressionRefHash != nil && *rec.SuppressionRefHash != "" {
		if _, suppressed := s.SuppressionHashes[*rec.SuppressionRefHash]; suppressed {
			return true
		}
	}
	if rec.RawRepositoryID != "" {
		if rec.RepositoryID == nil {
			return true
		}
		if _, blocked := s.BlockedRepos[*rec.RepositoryID]; blocked {
			return true
		}
	}
	if rec.WorktreeID != "" && s.IsWorktreeBlocked(rec.WorktreeID) {
		return true
	}
	if rec.TaskID != "" && s.IsTaskBlocked(rec.TaskID) {
		return true
	}
	if rec.SourceInstanceID != "" {
		if _, blocked := s.BlockedSessionInsts[rec.SourceInstanceID]; blocked {
			return true
		}
	}
	if rec.SourceSessionRef != "" {
		if _, blocked := s.BlockedSessionIDs[rec.SourceSessionRef]; blocked {
			return true
		}
	}
	return false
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
	if ev, err := model.ParseEvidenceCandidateRef(ref); err == nil {
		return ev.ObservationID.String(), true
	}
	if _, err := model.ParseSourceReceiptID(ref); err == nil {
		if s != nil {
			if obsID, ok := s.SourceByReceipt[ref]; ok {
				return obsID, true
			}
		}
	}
	return "", false
}

// IsDirectRefExfilBlocked fails closed whenever a cited obs:/src:/candidate ref
// is missing from source_records, suppressed in suppression_hashes, bound to a
// blocked/purged repository/worktree/task, or tied to a revoked/blocked session,
// or whenever a cited RevisionID is present in object_deletions.
func (s *repoSnapshot) IsDirectRefExfilBlocked(ref string) bool {
	if s == nil {
		return true
	}
	if ref == "" {
		return false
	}
	if _, err := model.ParseSourceObservationID(ref); err == nil {
		rec, ok := s.SourceByObs[ref]
		if !ok {
			return true
		}
		return s.IsSourceRecordBlocked(rec)
	}
	if ev, err := model.ParseEvidenceCandidateRef(ref); err == nil {
		rec, ok := s.SourceByObs[ev.ObservationID.String()]
		if !ok {
			return true
		}
		return s.IsSourceRecordBlocked(rec)
	}
	if _, err := model.ParseSourceReceiptID(ref); err == nil {
		obsID, ok := s.SourceByReceipt[ref]
		if !ok {
			return true
		}
		rec, ok := s.SourceByObs[obsID]
		if !ok {
			return true
		}
		return s.IsSourceRecordBlocked(rec)
	}
	if rev, err := model.ParseRevisionID(ref); err == nil {
		if _, del := s.DeletedExactRevs[rev]; del {
			return true
		}
	}
	return false
}

func (s *repoSnapshot) IsDigestSecondaryBlocked(digID model.SemanticDigestID) bool {
	if s == nil {
		return true
	}
	_, blocked := s.BlockedDigests[digID]
	return blocked
}

func loadRepoSnapshot(ctx context.Context, r store.Reader, repoID model.RepositoryID, bridge ForgettingBridge) (*repoSnapshot, error) {
	conn := r.Conn()
	snap := &repoSnapshot{
		RepoID:               repoID,
		BlockedRepos:         make(map[model.RepositoryID]struct{}),
		BlockedWorktrees:     make(map[string]struct{}),
		BlockedTasks:         make(map[string]struct{}),
		BlockedSessionInsts:  make(map[string]struct{}),
		BlockedSessionIDs:    make(map[string]struct{}),
		BlockedDigests:       make(map[model.SemanticDigestID]struct{}),
		Proposals:            make(map[model.RevisionProposalID]model.RevisionProposal),
		ProposalSeqs:         make(map[model.RevisionID]int64),
		ProposalRevisions:    make(map[model.RevisionID]model.RevisionProposal),
		Atoms:                make(map[model.AtomID]model.Atom),
		AtomSeqs:             make(map[model.RevisionID]int64),
		AtomRevisions:        make(map[model.RevisionID]model.Atom),
		ActiveProcs:          make(map[model.ProcedureID]activeRepoProcedure),
		AllProcRevisions:     make(map[model.RevisionID]model.ProcedureRevision),
		Digests:              make(map[model.SemanticDigestID]digestWithSeq),
		SourceByObs:          make(map[string]sourceRecordInfo),
		SourceByReceipt:      make(map[string]string),
		DeletedExactRevs:     make(map[model.RevisionID]struct{}),
		DeletedTargets:       make(map[string]struct{}),
		SuppressionHashes:    make(map[string]struct{}),
		SuppressedTargets:    make(map[string]struct{}),
		ArtifactStatusByID:   make(map[string]string),
		ResultEvidenceByID:   make(map[string]resultEvidenceInfo),
		DormantIDs:           make(map[string]struct{}),
		ProposalAudits:       make(map[string]store.ProposalAudit),
		NegativePairs:        make(map[string]negativePairRev),
		OpenProposalFPs:      make(map[[32]byte]struct{}),
		RejectedProposalKeys: make(map[proposalSuppressionKey]struct{}),
		AcceptedProposalFPs:  make(map[[32]byte]struct{}),
	}

	repoKey := repoID.String()

	// 1. Repository status, purge check, and all blocked repos/worktrees/tasks/sessions.
	if err := loadBlockedScopesAndSessionsInto(conn, snap); err != nil {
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

func loadBlockedScopesAndSessionsInto(conn *sqlite3.Conn, snap *repoSnapshot) error {
	// 1a. All purged repositories in scope_purges.
	pStmt, _, err := conn.Prepare(`SELECT repository_id FROM scope_purges`)
	if err != nil {
		return err
	}
	for pStmt.Step() {
		raw := pStmt.ColumnText(0)
		if rid, parseErr := model.ParseRepositoryID(raw); parseErr == nil {
			snap.BlockedRepos[rid] = struct{}{}
			if rid == snap.RepoID {
				snap.RepoBlocked = true
			}
		} else if raw == snap.RepoID.String() {
			snap.RepoBlocked = true
		}
	}
	pErr := pStmt.Err()
	pStmt.Close()
	if pErr != nil {
		return pErr
	}

	// 1b. All repositories: target metadata + every disabled/trust_revoked repo.
	rStmt, _, err := conn.Prepare(`
		SELECT repository_id, current_path, user_disabled, trust_revoked
		FROM repositories
	`)
	if err != nil {
		return err
	}
	for rStmt.Step() {
		raw := rStmt.ColumnText(0)
		rid, parseErr := model.ParseRepositoryID(raw)
		if parseErr != nil {
			continue
		}
		if rid == snap.RepoID {
			snap.RepoKnown = true
			snap.RepoDisplayName = repositoryDisplayName(rStmt.ColumnText(1))
		}
		if rStmt.ColumnInt64(2) != 0 || rStmt.ColumnInt64(3) != 0 {
			snap.BlockedRepos[rid] = struct{}{}
			if rid == snap.RepoID {
				snap.RepoBlocked = true
			}
		}
	}
	rErr := rStmt.Err()
	rStmt.Close()
	if rErr != nil {
		return rErr
	}

	// 1c. All worktrees owned by any blocked/purged repository.
	wtStmt, _, err := conn.Prepare(`SELECT worktree_id, repository_id FROM worktrees`)
	if err != nil {
		return err
	}
	for wtStmt.Step() {
		wtID := wtStmt.ColumnText(0)
		repoStr := wtStmt.ColumnText(1)
		if wtID != "" && snap.IsRepoIDStringBlocked(repoStr) {
			snap.BlockedWorktrees[wtID] = struct{}{}
		}
	}
	wtErr := wtStmt.Err()
	wtStmt.Close()
	if wtErr != nil {
		return wtErr
	}

	// 1d. All tasks bound via workstreams to any blocked repo or worktree.
	wsStmt, _, err := conn.Prepare(`SELECT task_id, repository_id, worktree_id FROM workstreams`)
	if err != nil {
		return err
	}
	for wsStmt.Step() {
		taskID := wsStmt.ColumnText(0)
		if taskID == "" {
			continue
		}
		var repoStr, wtStr string
		if wsStmt.ColumnType(1) != sqlite3.NULL {
			repoStr = wsStmt.ColumnText(1)
		}
		if wsStmt.ColumnType(2) != sqlite3.NULL {
			wtStr = wsStmt.ColumnText(2)
		}
		if snap.IsRepoIDStringBlocked(repoStr) || snap.IsWorktreeBlocked(wtStr) {
			snap.BlockedTasks[taskID] = struct{}{}
		}
	}
	wsErr := wsStmt.Err()
	wsStmt.Close()
	if wsErr != nil {
		return wsErr
	}

	// 1e. All blocked/revoked sessions (or sessions targeting a blocked repo/worktree).
	sStmt, _, err := conn.Prepare(`
		SELECT source_key, session_id, source_instance_id, body_state, access_decision,
		       resolved_repository_id, resolved_worktree_id,
		       prospective_repository_id, prospective_worktree_id
		FROM sessions
	`)
	if err != nil {
		return err
	}
	defer sStmt.Close()
	for sStmt.Step() {
		sourceKey := sStmt.ColumnText(0)
		sessionID := sStmt.ColumnText(1)
		var sourceInstID, accDec, resRepo, resWt, prosRepo, prosWt string
		if sStmt.ColumnType(2) != sqlite3.NULL {
			sourceInstID = sStmt.ColumnText(2)
		}
		bodyState := sStmt.ColumnText(3)
		if sStmt.ColumnType(4) != sqlite3.NULL {
			accDec = sStmt.ColumnText(4)
		}
		if sStmt.ColumnType(5) != sqlite3.NULL {
			resRepo = sStmt.ColumnText(5)
		}
		if sStmt.ColumnType(6) != sqlite3.NULL {
			resWt = sStmt.ColumnText(6)
		}
		if sStmt.ColumnType(7) != sqlite3.NULL {
			prosRepo = sStmt.ColumnText(7)
		}
		if sStmt.ColumnType(8) != sqlite3.NULL {
			prosWt = sStmt.ColumnText(8)
		}
		blocked := isDreamSessionBlocked(bodyState, accDec) ||
			snap.IsRepoIDStringBlocked(resRepo) ||
			snap.IsRepoIDStringBlocked(prosRepo) ||
			snap.IsWorktreeBlocked(resWt) ||
			snap.IsWorktreeBlocked(prosWt)
		if !blocked {
			continue
		}
		if sourceKey != "" {
			snap.BlockedSessionInsts[sourceKey] = struct{}{}
			snap.BlockedSessionIDs[sourceKey] = struct{}{}
		}
		if sourceInstID != "" {
			snap.BlockedSessionInsts[sourceInstID] = struct{}{}
		}
		if sessionID != "" {
			snap.BlockedSessionIDs[sessionID] = struct{}{}
		}
	}
	return sStmt.Err()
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
			switch p.Status {
			case model.ProposalStatusPending, model.ProposalStatusValidating, model.ProposalStatusDeferred:
				snap.OpenProposalFPs[p.Fingerprint] = struct{}{}
			case model.ProposalStatusRejected:
				snap.RejectedProposalKeys[computeProposalSuppressionKey(p)] = struct{}{}
			case model.ProposalStatusAccepted:
				snap.AcceptedProposalFPs[p.Fingerprint] = struct{}{}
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
	bStmt, _, err := conn.Prepare(`
		SELECT semantic_digest_id, repository_id, worktree_id, task_id
		FROM semantic_digests
	`)
	if err != nil {
		return err
	}
	for bStmt.Step() {
		digID, parseErr := model.ParseSemanticDigestID(bStmt.ColumnText(0))
		if parseErr != nil {
			continue
		}
		var dRepo, dWt, dTask string
		if bStmt.ColumnType(1) != sqlite3.NULL {
			dRepo = bStmt.ColumnText(1)
		}
		if bStmt.ColumnType(2) != sqlite3.NULL {
			dWt = bStmt.ColumnText(2)
		}
		if bStmt.ColumnType(3) != sqlite3.NULL {
			dTask = bStmt.ColumnText(3)
		}
		if snap.IsRepoIDStringBlocked(dRepo) || snap.IsWorktreeBlocked(dWt) || snap.IsTaskBlocked(dTask) {
			snap.BlockedDigests[digID] = struct{}{}
		}
	}
	bErr := bStmt.Err()
	bStmt.Close()
	if bErr != nil {
		return bErr
	}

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
		       event_time_us, repository_id, worktree_id, task_id,
		       surface_text, surface_span_hash, suppression_ref_hash,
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
			ObservationJSON:  stmt.ColumnText(12),
		}
		if stmt.ColumnType(5) != sqlite3.NULL {
			rawRepo := stmt.ColumnText(5)
			info.RawRepositoryID = rawRepo
			if rid, err := model.ParseRepositoryID(rawRepo); err == nil {
				info.RepositoryID = &rid
			}
		}
		if stmt.ColumnType(6) != sqlite3.NULL {
			info.WorktreeID = stmt.ColumnText(6)
		}
		if stmt.ColumnType(7) != sqlite3.NULL {
			info.TaskID = stmt.ColumnText(7)
		}
		if stmt.ColumnType(8) != sqlite3.NULL {
			t := stmt.ColumnText(8)
			info.SurfaceText = &t
		}
		if stmt.ColumnType(9) != sqlite3.NULL {
			h := stmt.ColumnText(9)
			info.SurfaceSpanHash = &h
		}
		if stmt.ColumnType(10) != sqlite3.NULL {
			sh := stmt.ColumnText(10)
			info.SuppressionRefHash = &sh
		}
		if stmt.ColumnType(11) != sqlite3.NULL {
			sj := stmt.ColumnText(11)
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

	hStmt, _, err := conn.Prepare(`SELECT ref_hash, target_kind, target_id FROM suppression_hashes`)
	if err != nil {
		return err
	}
	defer hStmt.Close()
	for hStmt.Step() {
		snap.SuppressionHashes[hStmt.ColumnText(0)] = struct{}{}
		tk := hStmt.ColumnText(1)
		tid := hStmt.ColumnText(2)
		if tk != "" && tid != "" {
			snap.SuppressedTargets[tk+":"+tid] = struct{}{}
		}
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

// AtomDeletionGuards computes content-free ObjectDeletionGuards using the shared
// canonical model helper matching ForgetObject, ReviewService, and extract.
func AtomDeletionGuards(atomID model.AtomID, draft model.AtomDraft, sourceCohortRefs []string) (model.ObjectDeletionGuards, error) {
	return model.DeriveAtomDeletionGuards(atomID, draft.Kind, draft.Value, draft.Scope, sourceCohortRefs)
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
			relRevs := slices.Concat(
				pl.Draft.SupersedesRevisionRefs,
				pl.Draft.SupportsRevisionRefs,
				pl.Draft.ContradictsRevisionRefs,
				pl.Draft.Value.CriticalRevisionRefs,
			)
			for _, rev := range relRevs {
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

	// 3. Create proposal tombstone guard comparison via the shared canonical helper.
	family, guards, ok, err := model.DeriveProposalDeletionGuards(proposal)
	if err != nil {
		return deletionFixedSuppression
	}
	if !ok {
		return deletionClear
	}

	// Optional secondary cohort check when Atom Create draft carries SourceObservationRefs
	// that differ from proposal.SourceCohortRefs.
	var draftSourceGuardHash string
	if proposal.Payload.Kind == model.ProposalTargetAtom &&
		proposal.Payload.Atom != nil &&
		proposal.Payload.Atom.Draft != nil &&
		len(proposal.Payload.Atom.Draft.SourceObservationRefs) > 0 {
		d := proposal.Payload.Atom.Draft
		obsCohort := make([]string, len(d.SourceObservationRefs))
		for i, o := range d.SourceObservationRefs {
			obsCohort[i] = o.String()
		}
		if dg, dgErr := model.DeriveAtomDeletionGuards(
			model.AtomID("atom:01900000-0000-7000-8000-000000000000"),
			d.Kind, d.Value, d.Scope, obsCohort,
		); dgErr == nil {
			draftSourceGuardHash = dg.SourceDerivationGuardHash
		}
	}

	hasConflict := false
	for _, del := range snap.Deletions {
		if del.TargetKind != family {
			continue
		}
		if guards.SemanticKindHash != del.SemanticKindHash || guards.ScopeIdentityHash != del.ScopeIdentityHash {
			continue
		}
		if guards.CanonicalPayloadHash == del.CanonicalPayloadHash ||
			guards.SourceDerivationGuardHash == del.SourceDerivationGuardHash ||
			(draftSourceGuardHash != "" && draftSourceGuardHash == del.SourceDerivationGuardHash) {
			return deletionFixedSuppression
		}
		hasConflict = true
	}
	if hasConflict {
		return deletionHistoricalConflict
	}
	return deletionClear
}

// --- Pre-HTTP & Phase-3 Exfiltration Gate Helpers ---

func proposalAllCitedRefs(p model.RevisionProposal) []string {
	refs := make([]string, 0, len(p.EvidenceRefs)+len(p.SourceCohortRefs)+4)
	refs = append(refs, p.EvidenceRefs...)
	refs = append(refs, p.SourceCohortRefs...)
	if p.Payload.Kind == model.ProposalTargetAtom && p.Payload.Atom != nil && p.Payload.Atom.Draft != nil {
		for _, obs := range p.Payload.Atom.Draft.SourceObservationRefs {
			refs = append(refs, obs.String())
		}
		refs = append(refs, p.Payload.Atom.Draft.EvidenceRefs...)
	}
	if p.Payload.Kind == model.ProposalTargetProcedure && p.Payload.Procedure != nil && p.Payload.Procedure.Draft != nil {
		refs = append(refs, p.Payload.Procedure.Draft.EvidenceRefs...)
	}
	return refs
}

func atomAllCitedRefs(a model.Atom) []string {
	refs := make([]string, 0, len(a.SourceObservationRefs)+len(a.EvidenceRefs))
	for _, obs := range a.SourceObservationRefs {
		refs = append(refs, obs.String())
	}
	refs = append(refs, a.EvidenceRefs...)
	return refs
}

func procAllCitedRefs(pr model.ProcedureRevision) []string {
	return pr.Draft.EvidenceRefs
}

func areCitedRefsExfilBlocked(snap *repoSnapshot, refs []string) bool {
	if snap == nil {
		return true
	}
	hasDigestRef := false
	hasCleanDigest := false
	hasNonDigestRef := false
	for _, r := range refs {
		if r == "" {
			continue
		}
		if snap.IsDirectRefExfilBlocked(r) {
			return true
		}
		if digID, err := model.ParseSemanticDigestID(r); err == nil {
			hasDigestRef = true
			if snap.IsDigestSecondaryBlocked(digID) {
				return true
			}
			if entry, ok := snap.Digests[digID]; ok && !DigestHasSuppressedDirectRef(snap, entry.Digest) {
				hasCleanDigest = true
			}
			continue
		}
		hasNonDigestRef = true
	}
	return hasDigestRef && !hasNonDigestRef && !hasCleanDigest
}

func atomMatchesObjectDeletionGuards(snap *repoSnapshot, a model.Atom) bool {
	cohort := make([]string, 0, len(a.SourceObservationRefs))
	for _, obs := range a.SourceObservationRefs {
		cohort = append(cohort, obs.String())
	}
	guards, err := model.DeriveAtomDeletionGuards(a.AtomID, a.Kind, a.Value, a.Scope, cohort)
	if err != nil {
		return false
	}
	for _, del := range snap.Deletions {
		if del.TargetKind != "atom" {
			continue
		}
		if guards.SemanticKindHash != del.SemanticKindHash || guards.ScopeIdentityHash != del.ScopeIdentityHash {
			continue
		}
		if guards.CanonicalPayloadHash == del.CanonicalPayloadHash {
			return true
		}
		if len(cohort) > 0 && guards.SourceDerivationGuardHash == del.SourceDerivationGuardHash {
			return true
		}
	}
	return false
}

func procMatchesObjectDeletionGuards(snap *repoSnapshot, pr model.ProcedureRevision) bool {
	guards, err := model.DeriveProcedureDeletionGuards(pr.ProcedureID, pr.Draft, pr.Draft.EvidenceRefs)
	if err != nil {
		return false
	}
	for _, del := range snap.Deletions {
		if del.TargetKind != "procedure" {
			continue
		}
		if guards.SemanticKindHash != del.SemanticKindHash || guards.ScopeIdentityHash != del.ScopeIdentityHash {
			continue
		}
		if guards.CanonicalPayloadHash == del.CanonicalPayloadHash {
			return true
		}
		if len(pr.Draft.EvidenceRefs) > 0 && guards.SourceDerivationGuardHash == del.SourceDerivationGuardHash {
			return true
		}
	}
	return false
}

// isProposalExfilBlocked fails closed whenever p targets or cites a deleted
// object/revision, suppressed source ref, blocked/purged repository/worktree/task,
// or revoked/blocked session.
func isProposalExfilBlocked(snap *repoSnapshot, p model.RevisionProposal) bool {
	if snap == nil || snap.RepoBlocked {
		return true
	}
	if sc, ok := proposalResolvedScope(snap, p); ok && snap.IsScopeBlocked(sc) {
		return true
	}
	if classifyProposalDeletion(snap, p) == deletionFixedSuppression {
		return true
	}
	if p.TargetID != nil {
		if _, sup := snap.SuppressedTargets[string(p.TargetKind)+":"+p.TargetID.String()]; sup {
			return true
		}
	}
	if p.BaseRevisionID != nil {
		if baseAtom, ok := snap.AtomRevisions[*p.BaseRevisionID]; ok && isAtomExfilBlocked(snap, baseAtom) {
			return true
		}
		if baseProc, ok := snap.AllProcRevisions[*p.BaseRevisionID]; ok && isProcExfilBlocked(snap, baseProc) {
			return true
		}
	}
	if p.Payload.Kind == model.ProposalTargetAtom && p.Payload.Atom != nil {
		for _, rev := range p.Payload.Atom.MergedRevisionRefs {
			if a, ok := snap.AtomRevisions[rev]; ok && isAtomExfilBlocked(snap, a) {
				return true
			}
		}
	}
	if p.Payload.Kind == model.ProposalTargetProcedure && p.Payload.Procedure != nil {
		for _, rev := range p.Payload.Procedure.MergedRevisionRefs {
			if pr, ok := snap.AllProcRevisions[rev]; ok && isProcExfilBlocked(snap, pr) {
				return true
			}
		}
	}
	return areCitedRefsExfilBlocked(snap, proposalAllCitedRefs(p))
}

// isAtomExfilBlocked fails closed whenever a matches object_deletions, carries
// a blocked scope, or cites any suppressed/missing/blocked-repo/blocked-session ref.
func isAtomExfilBlocked(snap *repoSnapshot, a model.Atom) bool {
	if snap == nil || snap.RepoBlocked {
		return true
	}
	if snap.IsScopeBlocked(a.Scope) {
		return true
	}
	if _, del := snap.DeletedTargets["atom:"+a.AtomID.String()]; del {
		return true
	}
	if _, sup := snap.SuppressedTargets["atom:"+a.AtomID.String()]; sup {
		return true
	}
	if _, del := snap.DeletedExactRevs[a.RevisionID]; del {
		return true
	}
	if a.ParentRevisionID != nil {
		if _, del := snap.DeletedExactRevs[*a.ParentRevisionID]; del {
			return true
		}
	}
	relRevs := slices.Concat(
		a.SupersedesRevisionRefs,
		a.SupportsRevisionRefs,
		a.ContradictsRevisionRefs,
		a.Value.CriticalRevisionRefs,
	)
	for _, rev := range relRevs {
		if _, del := snap.DeletedExactRevs[rev]; del {
			return true
		}
	}
	if len(snap.Deletions) > 0 && atomMatchesObjectDeletionGuards(snap, a) {
		return true
	}
	return areCitedRefsExfilBlocked(snap, atomAllCitedRefs(a))
}

// isProcExfilBlocked fails closed whenever pr matches object_deletions, carries
// a blocked scope, or cites any suppressed/missing/blocked-repo/blocked-session ref.
func isProcExfilBlocked(snap *repoSnapshot, pr model.ProcedureRevision) bool {
	if snap == nil || snap.RepoBlocked {
		return true
	}
	if snap.IsScopeBlocked(pr.Draft.Scope) {
		return true
	}
	if _, del := snap.DeletedTargets["procedure:"+pr.ProcedureID.String()]; del {
		return true
	}
	if _, sup := snap.SuppressedTargets["procedure:"+pr.ProcedureID.String()]; sup {
		return true
	}
	if _, del := snap.DeletedExactRevs[pr.RevisionID]; del {
		return true
	}
	if pr.ParentRevisionID != nil {
		if _, del := snap.DeletedExactRevs[*pr.ParentRevisionID]; del {
			return true
		}
	}
	for _, rev := range pr.Draft.SupportRevisionRefs {
		if _, del := snap.DeletedExactRevs[rev]; del {
			return true
		}
	}
	if len(snap.Deletions) > 0 && procMatchesObjectDeletionGuards(snap, pr) {
		return true
	}
	return areCitedRefsExfilBlocked(snap, procAllCitedRefs(pr))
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
