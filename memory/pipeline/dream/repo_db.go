package dream

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"strings"

	"github.com/ncruces/go-sqlite3"

	"evertrace/core/model"
	"evertrace/memory/pipeline/extract"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
)

type deletionAdmissionKind = extract.AdmissionDecision

const (
	deletionClear              = extract.AdmissionClear
	deletionFixedSuppression   = extract.AdmissionFixedSuppression
	deletionHistoricalConflict = extract.AdmissionHistoricalConflict
)

type activeRepoProcedure struct {
	Revision         model.ProcedureRevision
	PublicationState model.ProcedurePublicationState
	Seq              int64
}

type atomWithSeq struct {
	Atom model.Atom
	Seq  int64
}

type proposalWithMeta struct {
	Proposal        model.RevisionProposal
	Seq             int64
	RecurrenceCount uint16
}

type digestWithSeq struct {
	Digest model.SemanticDigest
	Seq    int64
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

type negPairChecker interface {
	HasMatchingNegativePair(scopeKind, idA, revA, idB, revB string) (bool, error)
}

type repoDB struct {
	r                 store.Reader
	RepoID            model.RepositoryID
	repoKey           string
	RepoBlocked       bool
	RepoDisplayName   *string
	LastRunSeq        int64
	LastSucceededAtUS *int64

	Deletions         []objectDeletionRow
	DeletionSpecs     []extract.DeletionGuardSpec
	DeletedExactRevs  map[model.RevisionID]struct{}
	DeletedTargets    map[string]struct{}
	SuppressionHashes map[string]struct{}
	SuppressedTargets map[string]struct{}
	DormantIDs        map[string]struct{}

	// Lazy per-tx caches for touched rows only (never full-DB preloaded).
	repoBlockedCache  map[string]bool
	wtBlockedCache    map[string]bool
	taskBlockedCache  map[string]bool
	sessBlockedCache  map[string]bool
	sourceByObsCache  map[string]*sourceRecordInfo
	receiptToObsCache map[string]string
	digestCache       map[model.SemanticDigestID]*digestWithSeq
	digestSecBlocked  map[model.SemanticDigestID]bool
	atomRevCache      map[model.RevisionID]*model.Atom
	procRevCache      map[model.RevisionID]*model.ProcedureRevision
	propRevCache      map[model.RevisionID]*model.RevisionProposal

	repoDigestsLoaded bool
	repoDigests       []digestWithSeq
	activeAtomsLoaded bool
	activeAtoms       []atomWithSeq
	activeProcsLoaded bool
	activeProcs       []activeRepoProcedure
}

func openRepoDB(ctx context.Context, r store.Reader, repoID model.RepositoryID, bridge ForgettingBridge) (*repoDB, error) {
	conn := r.Conn()
	repoKey := repoID.String()

	blocked, err := store.IsRepositoryBlocked(r, repoKey)
	if err != nil {
		return nil, err
	}
	lastSeq, lastAt, err := repoLastSucceededRun(conn, repoKey)
	if err != nil {
		return nil, err
	}

	db := &repoDB{
		r:                 r,
		RepoID:            repoID,
		repoKey:           repoKey,
		RepoBlocked:       blocked,
		RepoDisplayName:   store.RepositoryDisplayName(r, repoKey),
		LastRunSeq:        lastSeq,
		LastSucceededAtUS: lastAt,
		DeletedExactRevs:  make(map[model.RevisionID]struct{}),
		DeletedTargets:    make(map[string]struct{}),
		SuppressionHashes: make(map[string]struct{}),
		SuppressedTargets: make(map[string]struct{}),
		DormantIDs:        make(map[string]struct{}),
		repoBlockedCache:  map[string]bool{repoKey: blocked},
		wtBlockedCache:    make(map[string]bool),
		taskBlockedCache:  make(map[string]bool),
		sessBlockedCache:  make(map[string]bool),
		sourceByObsCache:  make(map[string]*sourceRecordInfo),
		receiptToObsCache: make(map[string]string),
		digestCache:       make(map[model.SemanticDigestID]*digestWithSeq),
		digestSecBlocked:  make(map[model.SemanticDigestID]bool),
		atomRevCache:      make(map[model.RevisionID]*model.Atom),
		procRevCache:      make(map[model.RevisionID]*model.ProcedureRevision),
		propRevCache:      make(map[model.RevisionID]*model.RevisionProposal),
	}

	if err := loadDeletionsInto(conn, db); err != nil {
		return nil, err
	}

	if bridge != nil {
		dormant, err := bridge.DormantIDs(ctx)
		if err != nil {
			return nil, err
		}
		for id := range dormant {
			db.DormantIDs[id] = struct{}{}
		}
	} else {
		if err := sqlite.ForEach(conn, `
			SELECT atom_id FROM atoms WHERE is_current = 1 AND repository_id = ? AND vitality_state = 'dormant'
			UNION ALL
			SELECT procedure_id FROM procedures WHERE is_current = 1 AND repository_id = ? AND vitality_state = 'dormant'
		`, func(stmt *sqlite3.Stmt) error {
			db.DormantIDs[stmt.ColumnText(0)] = struct{}{}
			return nil
		}, repoKey, repoKey); err != nil {
			return nil, err
		}
	}
	return db, nil
}

func loadDeletionsInto(conn *sqlite3.Conn, db *repoDB) error {
	if err := sqlite.ForEach(conn, `
		SELECT target_kind, target_id, exact_revision_ids_json,
		       semantic_kind_hash, canonical_payload_hash, scope_identity_hash,
		       source_derivation_guard_hash, recorded_at_us, deletion_generation
		FROM object_deletions
	`, func(stmt *sqlite3.Stmt) error {
		kind, tid := stmt.ColumnText(0), stmt.ColumnText(1)
		var exactStrs []string
		_ = json.Unmarshal([]byte(stmt.ColumnText(2)), &exactStrs)
		exactRevs := make([]model.RevisionID, 0, len(exactStrs))
		for _, raw := range exactStrs {
			if rev, err := model.ParseRevisionID(raw); err == nil {
				exactRevs = append(exactRevs, rev)
				db.DeletedExactRevs[rev] = struct{}{}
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
		db.Deletions = append(db.Deletions, row)
		db.DeletionSpecs = append(db.DeletionSpecs, extract.DeletionGuardSpec{
			TargetKind:                kind,
			SemanticKindHash:          row.SemanticKindHash,
			CanonicalPayloadHash:      row.CanonicalPayloadHash,
			ScopeIdentityHash:         row.ScopeIdentityHash,
			SourceDerivationGuardHash: row.SourceDerivationGuardHash,
		})
		db.DeletedTargets[kind+":"+tid] = struct{}{}
		return nil
	}); err != nil {
		return err
	}

	return sqlite.ForEach(conn, `SELECT ref_hash, target_kind, target_id FROM suppression_hashes`, func(stmt *sqlite3.Stmt) error {
		db.SuppressionHashes[stmt.ColumnText(0)] = struct{}{}
		if tk, tid := stmt.ColumnText(1), stmt.ColumnText(2); tk != "" && tid != "" {
			db.SuppressedTargets[tk+":"+tid] = struct{}{}
		}
		return nil
	})
}

func parseSucceededAtUS(job store.Job) *int64 {
	if term, ok := store.DecodeTerminalAudit(job.TerminalJSON); ok && term.ResultRef != nil {
		prefix := job.TargetRevision + ":"
		if rest, ok := strings.CutPrefix(*term.ResultRef, prefix); ok {
			if tsStr, _, ok := strings.Cut(rest, ":"); ok {
				if ts, err := strconv.ParseInt(tsStr, 10, 64); err == nil {
					return &ts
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
	var lastSeq int64
	var lastAt *int64
	err := sqlite.ForEach(conn, `
		SELECT target_watermark, updated_seq, occurred_at_us, terminal_json, target_revision
		FROM jobs
		WHERE kind = ? AND target_revision = ? AND state = 'succeeded'
	`, func(stmt *sqlite3.Stmt) error {
		wm := stmt.ColumnInt64(0)
		updSeq := stmt.ColumnInt64(1)
		if wm > lastSeq {
			lastSeq = wm
		}
		if updSeq > lastSeq {
			lastSeq = updSeq
		}
		if at := parseSucceededAtUS(store.Job{
			TargetRevision: stmt.ColumnText(4),
			OccurredAtUS:   stmt.ColumnInt64(2),
			TerminalJSON:   sqlite.ScanNullText(stmt, 3),
		}); at != nil && (lastAt == nil || *at > *lastAt) {
			v := *at
			lastAt = &v
		}
		return nil
	}, Kind, repoKey)
	return lastSeq, lastAt, err
}

func repoHasActiveJob(conn *sqlite3.Conn, repoKey string) (bool, error) {
	n, err := sqlite.QuerySingleInt64(conn, `
		SELECT EXISTS (
			SELECT 1 FROM jobs
			WHERE kind = ? AND target_revision = ? AND state IN ('queued', 'leased')
		)
	`, Kind, repoKey)
	return n != 0, err
}

// ---- Targeted per-repo SQLite listings (Phase 1 / on-demand) ----

func (db *repoDB) listOpenAgentProposals() []proposalWithMeta {
	var out []proposalWithMeta
	_ = sqlite.ForEach(db.r.Conn(), `
		SELECT p.payload_json, p.updated_seq, p.recurrence_count
		FROM proposals p
		LEFT JOIN atoms a ON p.repository_id IS NULL AND p.target_kind = 'atom' AND a.revision_id = p.base_revision_id
		LEFT JOIN procedures pr ON p.repository_id IS NULL AND p.target_kind = 'procedure' AND pr.revision_id = p.base_revision_id
		WHERE p.is_current = 1
		  AND p.created_by = 'agent'
		  AND p.status IN ('pending', 'validating', 'deferred')
		  AND p.target_kind IN ('atom', 'procedure')
		  AND (p.repository_id = ? OR (p.repository_id IS NULL AND (a.repository_id = ? OR pr.repository_id = ?)))
	`, func(stmt *sqlite3.Stmt) error {
		var p model.RevisionProposal
		if json.Unmarshal([]byte(stmt.ColumnText(0)), &p) != nil {
			return nil
		}
		rec := stmt.ColumnInt64(2)
		if rec < 0 {
			rec = 0
		} else if rec > 0xFFFF {
			rec = 0xFFFF
		}
		out = append(out, proposalWithMeta{
			Proposal:        p,
			Seq:             stmt.ColumnInt64(1),
			RecurrenceCount: uint16(rec),
		})
		return nil
	}, db.repoKey, db.repoKey, db.repoKey)
	return out
}

func (db *repoDB) listActiveAtoms() []atomWithSeq {
	if db.activeAtomsLoaded {
		return db.activeAtoms
	}
	db.activeAtomsLoaded = true
	_ = sqlite.ForEach(db.r.Conn(), `
		SELECT payload_json, updated_seq
		FROM atoms
		WHERE is_current = 1
		  AND lifecycle_status = 'active'
		  AND scope_kind IN ('repository', 'worktree')
		  AND repository_id = ?
	`, func(stmt *sqlite3.Stmt) error {
		var a model.Atom
		if json.Unmarshal([]byte(stmt.ColumnText(0)), &a) == nil && a.LifecycleStatus == model.AtomLifecycleActive {
			db.activeAtoms = append(db.activeAtoms, atomWithSeq{Atom: a, Seq: stmt.ColumnInt64(1)})
			cp := a
			db.atomRevCache[a.RevisionID] = &cp
		}
		return nil
	}, db.repoKey)
	return db.activeAtoms
}

func (db *repoDB) listActiveProcs() []activeRepoProcedure {
	if db.activeProcsLoaded {
		return db.activeProcs
	}
	db.activeProcsLoaded = true
	_ = sqlite.ForEach(db.r.Conn(), `
		SELECT payload_json, publication_state, updated_seq
		FROM procedures
		WHERE is_current = 1
		  AND publication_state IN ('active_probationary', 'active_stable')
		  AND scope_kind IN ('repository', 'worktree')
		  AND repository_id = ?
	`, func(stmt *sqlite3.Stmt) error {
		var pr model.ProcedureRevision
		if json.Unmarshal([]byte(stmt.ColumnText(0)), &pr) != nil {
			return nil
		}
		db.activeProcs = append(db.activeProcs, activeRepoProcedure{
			Revision:         pr,
			PublicationState: model.ProcedurePublicationState(stmt.ColumnText(1)),
			Seq:              stmt.ColumnInt64(2),
		})
		cp := pr
		db.procRevCache[pr.RevisionID] = &cp
		return nil
	}, db.repoKey)
	return db.activeProcs
}

func (db *repoDB) listRepoDigests() []digestWithSeq {
	if db.repoDigestsLoaded {
		return db.repoDigests
	}
	db.repoDigestsLoaded = true
	_ = sqlite.ForEach(db.r.Conn(), `
		SELECT updated_seq, payload_json
		FROM semantic_digests
		WHERE repository_id = ? AND status <> ?
	`, func(stmt *sqlite3.Stmt) error {
		var d model.SemanticDigest
		if json.Unmarshal([]byte(stmt.ColumnText(1)), &d) != nil {
			return nil
		}
		if d.Status == model.DigestStatusRejectedInvalid || d.RepositoryID == nil || *d.RepositoryID != db.RepoID {
			return nil
		}
		entry := digestWithSeq{Digest: d, Seq: stmt.ColumnInt64(0)}
		db.repoDigests = append(db.repoDigests, entry)
		cp := entry
		db.digestCache[d.SemanticDigestID] = &cp
		return nil
	}, db.repoKey, string(model.DigestStatusRejectedInvalid))
	return db.repoDigests
}

// ---- Indexed single-row SQLite lookups ----

func (db *repoDB) getCurrentProposal(id model.RevisionProposalID) (model.RevisionProposal, bool) {
	p, err := extract.LoadCurrentProposal(db.r, id)
	if err != nil || p == nil {
		return model.RevisionProposal{}, false
	}
	return *p, true
}

func (db *repoDB) getProposalRev(revID model.RevisionID) (model.RevisionProposal, bool) {
	if cached, ok := db.propRevCache[revID]; ok {
		if cached == nil {
			return model.RevisionProposal{}, false
		}
		return *cached, true
	}
	var found *model.RevisionProposal
	_ = sqlite.ForEach(db.r.Conn(), `SELECT payload_json FROM proposals WHERE proposal_revision_id = ? LIMIT 1`, func(stmt *sqlite3.Stmt) error {
		var p model.RevisionProposal
		if json.Unmarshal([]byte(stmt.ColumnText(0)), &p) == nil {
			found = &p
		}
		return nil
	}, revID.String())
	db.propRevCache[revID] = found
	if found == nil {
		return model.RevisionProposal{}, false
	}
	return *found, true
}

func (db *repoDB) getCurrentAtom(id model.AtomID) (model.Atom, bool) {
	a, err := extract.LoadCurrentAtom(db.r, id)
	if err != nil || a == nil {
		return model.Atom{}, false
	}
	return *a, true
}

func (db *repoDB) getAtomRev(revID model.RevisionID) (model.Atom, bool) {
	if cached, ok := db.atomRevCache[revID]; ok {
		if cached == nil {
			return model.Atom{}, false
		}
		return *cached, true
	}
	a, err := extract.LoadAtomByRevision(db.r, revID)
	if err != nil || a == nil {
		db.atomRevCache[revID] = nil
		return model.Atom{}, false
	}
	db.atomRevCache[revID] = a
	return *a, true
}

func (db *repoDB) getCurrentActiveProc(id model.ProcedureID) (activeRepoProcedure, bool) {
	var out activeRepoProcedure
	var found bool
	_ = sqlite.ForEach(db.r.Conn(), `
		SELECT payload_json, publication_state, updated_seq
		FROM procedures
		WHERE procedure_id = ? AND is_current = 1
		  AND publication_state IN ('active_probationary', 'active_stable')
		LIMIT 1
	`, func(stmt *sqlite3.Stmt) error {
		var pr model.ProcedureRevision
		if json.Unmarshal([]byte(stmt.ColumnText(0)), &pr) == nil {
			out = activeRepoProcedure{
				Revision:         pr,
				PublicationState: model.ProcedurePublicationState(stmt.ColumnText(1)),
				Seq:              stmt.ColumnInt64(2),
			}
			found = true
		}
		return nil
	}, id.String())
	return out, found
}

func (db *repoDB) getProcRev(revID model.RevisionID) (model.ProcedureRevision, bool) {
	if cached, ok := db.procRevCache[revID]; ok {
		if cached == nil {
			return model.ProcedureRevision{}, false
		}
		return *cached, true
	}
	var found *model.ProcedureRevision
	_ = sqlite.ForEach(db.r.Conn(), `SELECT payload_json FROM procedures WHERE revision_id = ? LIMIT 1`, func(stmt *sqlite3.Stmt) error {
		var pr model.ProcedureRevision
		if json.Unmarshal([]byte(stmt.ColumnText(0)), &pr) == nil {
			found = &pr
		}
		return nil
	}, revID.String())
	db.procRevCache[revID] = found
	if found == nil {
		return model.ProcedureRevision{}, false
	}
	return *found, true
}

func (db *repoDB) getDigest(id model.SemanticDigestID) (digestWithSeq, bool) {
	if cached, ok := db.digestCache[id]; ok {
		if cached == nil {
			return digestWithSeq{}, false
		}
		return *cached, true
	}
	var found *digestWithSeq
	_ = sqlite.ForEach(db.r.Conn(), `
		SELECT updated_seq, payload_json
		FROM semantic_digests
		WHERE semantic_digest_id = ? AND repository_id = ? AND status <> ?
		LIMIT 1
	`, func(stmt *sqlite3.Stmt) error {
		var d model.SemanticDigest
		if json.Unmarshal([]byte(stmt.ColumnText(1)), &d) == nil &&
			d.Status != model.DigestStatusRejectedInvalid &&
			d.RepositoryID != nil && *d.RepositoryID == db.RepoID {
			found = &digestWithSeq{Digest: d, Seq: stmt.ColumnInt64(0)}
		}
		return nil
	}, id.String(), db.repoKey, string(model.DigestStatusRejectedInvalid))
	db.digestCache[id] = found
	if found == nil {
		return digestWithSeq{}, false
	}
	return *found, true
}

func (db *repoDB) getSourceByObs(obsID string) (sourceRecordInfo, bool) {
	if cached, ok := db.sourceByObsCache[obsID]; ok {
		if cached == nil {
			return sourceRecordInfo{}, false
		}
		return *cached, true
	}
	var found *sourceRecordInfo
	_ = sqlite.ForEach(db.r.Conn(), `
		SELECT source_observation_id, source_receipt_id, source_instance_id, source_session_ref,
		       event_time_us, repository_id, worktree_id, task_id,
		       surface_text, surface_span_hash, suppression_ref_hash, surface_json, observation_json
		FROM source_records
		WHERE source_observation_id = ?
		LIMIT 1
	`, func(stmt *sqlite3.Stmt) error {
		rec := sourceRecordInfo{
			ObservationID:      stmt.ColumnText(0),
			ReceiptID:          stmt.ColumnText(1),
			SourceInstanceID:   stmt.ColumnText(2),
			SourceSessionRef:   stmt.ColumnText(3),
			EventTimeUS:        stmt.ColumnInt64(4),
			RawRepositoryID:    nullTextVal(stmt, 5),
			WorktreeID:         nullTextVal(stmt, 6),
			TaskID:             nullTextVal(stmt, 7),
			SurfaceText:        sqlite.ScanNullText(stmt, 8),
			SurfaceSpanHash:    sqlite.ScanNullText(stmt, 9),
			SuppressionRefHash: sqlite.ScanNullText(stmt, 10),
			SurfaceJSON:        sqlite.ScanNullText(stmt, 11),
			ObservationJSON:    stmt.ColumnText(12),
		}
		if rec.RawRepositoryID != "" {
			if rid, err := model.ParseRepositoryID(rec.RawRepositoryID); err == nil {
				rec.RepositoryID = &rid
			}
		}
		found = &rec
		db.receiptToObsCache[rec.ReceiptID] = rec.ObservationID
		return nil
	}, obsID)
	db.sourceByObsCache[obsID] = found
	if found == nil {
		return sourceRecordInfo{}, false
	}
	return *found, true
}

func (db *repoDB) ResolveDirectObsRef(ref string) (string, bool) {
	if _, err := model.ParseSourceObservationID(ref); err == nil {
		return ref, true
	}
	if ev, err := model.ParseEvidenceCandidateRef(ref); err == nil {
		return ev.ObservationID.String(), true
	}
	if _, err := model.ParseSourceReceiptID(ref); err == nil && db != nil {
		if obsID, cached := db.receiptToObsCache[ref]; cached {
			return obsID, obsID != ""
		}
		var obsID string
		_ = sqlite.ForEach(db.r.Conn(), `SELECT source_observation_id FROM source_records WHERE source_receipt_id = ? LIMIT 1`, func(stmt *sqlite3.Stmt) error {
			obsID = stmt.ColumnText(0)
			return nil
		}, ref)
		db.receiptToObsCache[ref] = obsID
		return obsID, obsID != ""
	}
	return "", false
}

func (db *repoDB) IsNegativePair(scopeKind, idA, revA, idB, revB string) bool {
	if db == nil || idA == idB {
		return false
	}
	if checker, ok := db.r.(negPairChecker); ok {
		matched, err := checker.HasMatchingNegativePair(scopeKind, idA, revA, idB, revB)
		return err == nil && matched
	}
	return false
}

func (db *repoDB) IsDormant(objectID string) bool {
	if db == nil {
		return false
	}
	_, ok := db.DormantIDs[objectID]
	return ok
}

func (db *repoDB) HasDeletions() bool {
	return len(db.Deletions) > 0 || len(db.SuppressionHashes) > 0
}

func (db *repoDB) hasOpenAtomProposal(atom model.Atom) bool {
	var open bool
	_ = sqlite.ForEach(db.r.Conn(), `
		SELECT payload_json FROM proposals
		WHERE is_current = 1 AND target_kind = 'atom' AND status IN ('pending', 'validating')
		  AND (target_id = ? OR operation = 'merge')
	`, func(stmt *sqlite3.Stmt) error {
		if open {
			return nil
		}
		var p model.RevisionProposal
		if json.Unmarshal([]byte(stmt.ColumnText(0)), &p) == nil && proposalAlreadyOpenForAtom(p, atom) {
			open = true
		}
		return nil
	}, atom.AtomID.String())
	return open
}

func (db *repoDB) hasOpenProcedureProposal(proc model.ProcedureRevision) bool {
	var open bool
	_ = sqlite.ForEach(db.r.Conn(), `
		SELECT payload_json FROM proposals
		WHERE is_current = 1 AND target_kind = 'procedure' AND status IN ('pending', 'validating')
		  AND (target_id = ? OR operation = 'merge')
	`, func(stmt *sqlite3.Stmt) error {
		if open {
			return nil
		}
		var p model.RevisionProposal
		if json.Unmarshal([]byte(stmt.ColumnText(0)), &p) == nil && proposalAlreadyOpenForProcedure(p, proc) {
			open = true
		}
		return nil
	}, proc.ProcedureID.String())
	return open
}

func (db *repoDB) evidenceExists(ref string) bool {
	if _, err := model.ParseSourceReceiptID(ref); err == nil {
		_, ok := db.ResolveDirectObsRef(ref)
		return ok
	}
	if _, err := model.ParseSourceObservationID(ref); err == nil {
		_, ok := db.getSourceByObs(ref)
		return ok
	}
	if digID, err := model.ParseSemanticDigestID(ref); err == nil {
		_, ok := db.getDigest(digID)
		return ok
	}
	if revID, err := model.ParseRevisionID(ref); err == nil {
		_, ok := db.getAtomRev(revID)
		return ok
	}
	return false
}

func (db *repoDB) objectiveEvidenceExists(ref string) bool {
	obsID := ref
	if _, err := model.ParseSourceReceiptID(ref); err == nil {
		var ok bool
		obsID, ok = db.ResolveDirectObsRef(ref)
		if !ok {
			return false
		}
	} else if _, err := model.ParseSourceObservationID(ref); err != nil {
		return false
	}
	rec, ok := db.getSourceByObs(obsID)
	if !ok || rec.ObservationJSON == "" {
		return false
	}
	var obs struct {
		SourceRole   model.SourceRole   `json:"source_role"`
		ContentTrust model.ContentTrust `json:"content_trust"`
	}
	if json.Unmarshal([]byte(rec.ObservationJSON), &obs) != nil {
		return false
	}
	return (obs.SourceRole == model.SourceRoleTool || obs.SourceRole == model.SourceRoleHost) &&
		obs.ContentTrust == model.ContentTrustObserved
}

// ---- Direct SQLite Scope / Session / Exfiltration / Deletion Guards ----

func (db *repoDB) IsRepoIDStringBlocked(raw string) bool {
	if db == nil {
		return true
	}
	if raw == "" {
		return false
	}
	if blocked, ok := db.repoBlockedCache[raw]; ok {
		return blocked
	}
	if _, err := model.ParseRepositoryID(raw); err != nil {
		db.repoBlockedCache[raw] = true
		return true
	}
	blocked, err := store.IsRepositoryBlocked(db.r, raw)
	if err != nil {
		return true
	}
	db.repoBlockedCache[raw] = blocked
	return blocked
}

func (db *repoDB) IsRepoBlocked(repoID model.RepositoryID) bool {
	return db.IsRepoIDStringBlocked(repoID.String())
}

func (db *repoDB) IsWorktreeBlocked(wtID string) bool {
	if db == nil || wtID == "" {
		return false
	}
	if blocked, ok := db.wtBlockedCache[wtID]; ok {
		return blocked
	}
	var blocked bool
	_ = sqlite.ForEach(db.r.Conn(), `SELECT repository_id FROM worktrees WHERE worktree_id = ?`, func(stmt *sqlite3.Stmt) error {
		if !blocked && db.IsRepoIDStringBlocked(stmt.ColumnText(0)) {
			blocked = true
		}
		return nil
	}, wtID)
	db.wtBlockedCache[wtID] = blocked
	return blocked
}

func (db *repoDB) IsTaskBlocked(taskID string) bool {
	if db == nil || taskID == "" {
		return false
	}
	if blocked, ok := db.taskBlockedCache[taskID]; ok {
		return blocked
	}
	var blocked bool
	checkRow := func(stmt *sqlite3.Stmt) error {
		if blocked {
			return nil
		}
		if db.IsRepoIDStringBlocked(nullTextVal(stmt, 0)) || db.IsWorktreeBlocked(nullTextVal(stmt, 1)) {
			blocked = true
		}
		return nil
	}
	_ = sqlite.ForEach(db.r.Conn(), `SELECT repository_id, worktree_id FROM work_episodes WHERE task_id = ?`, checkRow, taskID)
	if !blocked {
		_ = sqlite.ForEach(db.r.Conn(), `SELECT repository_id, worktree_id FROM work_bindings WHERE primary_task_id = ?`, checkRow, taskID)
	}
	db.taskBlockedCache[taskID] = blocked
	return blocked
}

func (db *repoDB) IsScopeBlocked(sc model.Scope) bool {
	if db == nil {
		return true
	}
	if sc.RepositoryID != "" && db.IsRepoBlocked(sc.RepositoryID) {
		return true
	}
	if sc.WorktreeID != "" && db.IsWorktreeBlocked(sc.WorktreeID.String()) {
		return true
	}
	if sc.TaskID != "" && db.IsTaskBlocked(sc.TaskID.String()) {
		return true
	}
	return false
}

func (db *repoDB) isSessionKeyBlocked(key string, byInst bool) bool {
	if key == "" {
		return false
	}
	cacheKey := "s:" + key
	if byInst {
		cacheKey = "i:" + key
	}
	if blocked, ok := db.sessBlockedCache[cacheKey]; ok {
		return blocked
	}
	query := `SELECT body_state, access_decision, resolved_repository_id, resolved_worktree_id,
	                 prospective_repository_id, prospective_worktree_id, metadata_json
	          FROM sessions WHERE source_key = ? OR session_id = ?`
	if byInst {
		query = `SELECT body_state, access_decision, resolved_repository_id, resolved_worktree_id,
		                prospective_repository_id, prospective_worktree_id, metadata_json
		         FROM sessions WHERE source_key = ? OR source_instance_id = ?`
	}
	var blocked bool
	_ = sqlite.ForEach(db.r.Conn(), query, func(stmt *sqlite3.Stmt) error {
		if blocked {
			return nil
		}
		if store.IsSessionBlocked(stmt.ColumnText(0), nullTextVal(stmt, 1)) ||
			db.IsRepoIDStringBlocked(nullTextVal(stmt, 2)) ||
			db.IsWorktreeBlocked(nullTextVal(stmt, 3)) ||
			db.IsRepoIDStringBlocked(nullTextVal(stmt, 4)) ||
			db.IsWorktreeBlocked(nullTextVal(stmt, 5)) {
			blocked = true
			return nil
		}
		if raw := stmt.ColumnText(6); raw != "" {
			var meta struct {
				RepositoryReadRestrictions []string `json:"repository_read_restrictions"`
			}
			if json.Unmarshal([]byte(raw), &meta) == nil {
				for _, rid := range meta.RepositoryReadRestrictions {
					if db.IsRepoIDStringBlocked(rid) {
						blocked = true
						break
					}
				}
			}
		}
		return nil
	}, key, key)
	db.sessBlockedCache[cacheKey] = blocked
	return blocked
}

func (db *repoDB) IsSourceRecordBlocked(rec sourceRecordInfo) bool {
	if db == nil {
		return true
	}
	if rec.SuppressionRefHash != nil && *rec.SuppressionRefHash != "" {
		if _, suppressed := db.SuppressionHashes[*rec.SuppressionRefHash]; suppressed {
			return true
		}
	}
	if rec.RawRepositoryID != "" {
		if rec.RepositoryID == nil || db.IsRepoBlocked(*rec.RepositoryID) {
			return true
		}
	}
	if rec.WorktreeID != "" && db.IsWorktreeBlocked(rec.WorktreeID) {
		return true
	}
	if rec.TaskID != "" && db.IsTaskBlocked(rec.TaskID) {
		return true
	}
	if db.isSessionKeyBlocked(rec.SourceInstanceID, true) || db.isSessionKeyBlocked(rec.SourceSessionRef, false) {
		return true
	}
	return false
}

func (db *repoDB) IsObsSuppressed(obsID string) bool {
	if db == nil || len(db.SuppressionHashes) == 0 {
		return false
	}
	rec, ok := db.getSourceByObs(obsID)
	if !ok || rec.SuppressionRefHash == nil || *rec.SuppressionRefHash == "" {
		return false
	}
	_, suppressed := db.SuppressionHashes[*rec.SuppressionRefHash]
	return suppressed
}

func (db *repoDB) IsDirectRefExfilBlocked(ref string) bool {
	if db == nil {
		return true
	}
	if ref == "" {
		return false
	}
	if _, err := model.ParseSourceObservationID(ref); err == nil {
		rec, ok := db.getSourceByObs(ref)
		return !ok || db.IsSourceRecordBlocked(rec)
	}
	if ev, err := model.ParseEvidenceCandidateRef(ref); err == nil {
		rec, ok := db.getSourceByObs(ev.ObservationID.String())
		return !ok || db.IsSourceRecordBlocked(rec)
	}
	if _, err := model.ParseSourceReceiptID(ref); err == nil {
		obsID, ok := db.ResolveDirectObsRef(ref)
		if !ok {
			return true
		}
		rec, ok := db.getSourceByObs(obsID)
		return !ok || db.IsSourceRecordBlocked(rec)
	}
	if rev, err := model.ParseRevisionID(ref); err == nil {
		_, del := db.DeletedExactRevs[rev]
		return del
	}
	return false
}

func (db *repoDB) IsDigestSecondaryBlocked(digID model.SemanticDigestID) bool {
	if db == nil {
		return true
	}
	if blocked, ok := db.digestSecBlocked[digID]; ok {
		return blocked
	}
	var blocked bool
	_ = sqlite.ForEach(db.r.Conn(), `
		SELECT repository_id, worktree_id, task_id FROM semantic_digests WHERE semantic_digest_id = ? LIMIT 1
	`, func(stmt *sqlite3.Stmt) error {
		if db.IsRepoIDStringBlocked(nullTextVal(stmt, 0)) ||
			db.IsWorktreeBlocked(nullTextVal(stmt, 1)) ||
			db.IsTaskBlocked(nullTextVal(stmt, 2)) {
			blocked = true
		}
		return nil
	}, digID.String())
	db.digestSecBlocked[digID] = blocked
	return blocked
}

func classifyProposalDeletion(db *repoDB, proposal model.RevisionProposal) deletionAdmissionKind {
	if db == nil || !db.HasDeletions() {
		return deletionClear
	}
	if proposal.TargetID != nil {
		if _, del := db.DeletedTargets[string(proposal.TargetKind)+":"+proposal.TargetID.String()]; del {
			return deletionFixedSuppression
		}
	}
	if proposal.BaseRevisionID != nil {
		if _, del := db.DeletedExactRevs[*proposal.BaseRevisionID]; del {
			return deletionFixedSuppression
		}
	}
	if extract.ProposalHasDeletedRevisionRef(proposal, func(rev model.RevisionID) bool {
		_, del := db.DeletedExactRevs[rev]
		return del
	}) {
		return deletionFixedSuppression
	}
	for _, ref := range proposalAllCitedRefs(proposal) {
		if obsID, ok := db.ResolveDirectObsRef(ref); ok && db.IsObsSuppressed(obsID) {
			return deletionFixedSuppression
		}
		if rev, err := model.ParseRevisionID(ref); err == nil {
			if _, del := db.DeletedExactRevs[rev]; del {
				return deletionFixedSuppression
			}
		}
	}

	family, guards, ok, err := model.DeriveProposalDeletionGuards(proposal)
	if err != nil {
		return deletionFixedSuppression
	}
	if !ok {
		return deletionClear
	}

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
	return extract.MatchDeletionGuards(family, guards, draftSourceGuardHash, db.DeletionSpecs, nil)
}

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

func areCitedRefsExfilBlocked(db *repoDB, refs []string) bool {
	if db == nil {
		return true
	}
	hasDigestRef, hasCleanDigest, hasNonDigestRef := false, false, false
	for _, r := range refs {
		if r == "" {
			continue
		}
		if db.IsDirectRefExfilBlocked(r) {
			return true
		}
		if digID, err := model.ParseSemanticDigestID(r); err == nil {
			hasDigestRef = true
			if db.IsDigestSecondaryBlocked(digID) {
				return true
			}
			if entry, ok := db.getDigest(digID); ok && !DigestHasSuppressedDirectRef(db, entry.Digest) {
				hasCleanDigest = true
			}
			continue
		}
		hasNonDigestRef = true
	}
	return hasDigestRef && !hasNonDigestRef && !hasCleanDigest
}

func isProposalExfilBlocked(db *repoDB, p model.RevisionProposal) bool {
	if db == nil || db.RepoBlocked {
		return true
	}
	if sc, ok := proposalResolvedScope(db, p); ok && db.IsScopeBlocked(sc) {
		return true
	}
	if classifyProposalDeletion(db, p) == deletionFixedSuppression {
		return true
	}
	if p.TargetID != nil {
		if _, sup := db.SuppressedTargets[string(p.TargetKind)+":"+p.TargetID.String()]; sup {
			return true
		}
	}
	if p.BaseRevisionID != nil {
		if baseAtom, ok := db.getAtomRev(*p.BaseRevisionID); ok && isAtomExfilBlocked(db, baseAtom) {
			return true
		}
		if baseProc, ok := db.getProcRev(*p.BaseRevisionID); ok && isProcExfilBlocked(db, baseProc) {
			return true
		}
	}
	if p.Payload.Kind == model.ProposalTargetAtom && p.Payload.Atom != nil {
		for _, rev := range p.Payload.Atom.MergedRevisionRefs {
			if a, ok := db.getAtomRev(rev); ok && isAtomExfilBlocked(db, a) {
				return true
			}
		}
	}
	if p.Payload.Kind == model.ProposalTargetProcedure && p.Payload.Procedure != nil {
		for _, rev := range p.Payload.Procedure.MergedRevisionRefs {
			if pr, ok := db.getProcRev(rev); ok && isProcExfilBlocked(db, pr) {
				return true
			}
		}
	}
	return areCitedRefsExfilBlocked(db, proposalAllCitedRefs(p))
}

func isAssetExfilBlocked(
	db *repoDB,
	kind, objectID string,
	revID model.RevisionID,
	parentRevID *model.RevisionID,
	scope model.Scope,
	relatedRevs []model.RevisionID,
	citedRefs []string,
	matchesGuard func() bool,
) bool {
	if db == nil || db.RepoBlocked || db.IsScopeBlocked(scope) {
		return true
	}
	targetKey := kind + ":" + objectID
	if _, del := db.DeletedTargets[targetKey]; del {
		return true
	}
	if _, sup := db.SuppressedTargets[targetKey]; sup {
		return true
	}
	if _, del := db.DeletedExactRevs[revID]; del {
		return true
	}
	if parentRevID != nil {
		if _, del := db.DeletedExactRevs[*parentRevID]; del {
			return true
		}
	}
	for _, rev := range relatedRevs {
		if _, del := db.DeletedExactRevs[rev]; del {
			return true
		}
	}
	if len(db.Deletions) > 0 && matchesGuard() {
		return true
	}
	return areCitedRefsExfilBlocked(db, citedRefs)
}

func isAtomExfilBlocked(db *repoDB, a model.Atom) bool {
	relRevs := slices.Concat(
		a.SupersedesRevisionRefs, a.SupportsRevisionRefs, a.ContradictsRevisionRefs, a.Value.CriticalRevisionRefs,
	)
	return isAssetExfilBlocked(db, "atom", a.AtomID.String(), a.RevisionID, a.ParentRevisionID, a.Scope,
		relRevs, atomAllCitedRefs(a), func() bool {
			cohort := make([]string, 0, len(a.SourceObservationRefs))
			for _, obs := range a.SourceObservationRefs {
				cohort = append(cohort, obs.String())
			}
			guards, err := model.DeriveAtomDeletionGuards(a.AtomID, a.Kind, a.Value, a.Scope, cohort)
			return err == nil && extract.MatchesObjectDeletionGuards("atom", guards, len(cohort) > 0, db.DeletionSpecs)
		})
}

func isProcExfilBlocked(db *repoDB, pr model.ProcedureRevision) bool {
	return isAssetExfilBlocked(db, "procedure", pr.ProcedureID.String(), pr.RevisionID, pr.ParentRevisionID, pr.Draft.Scope,
		pr.Draft.SupportRevisionRefs, procAllCitedRefs(pr), func() bool {
			guards, err := model.DeriveProcedureDeletionGuards(pr.ProcedureID, pr.Draft, pr.Draft.EvidenceRefs)
			return err == nil && extract.MatchesObjectDeletionGuards("procedure", guards, len(pr.Draft.EvidenceRefs) > 0, db.DeletionSpecs)
		})
}

func proposalResolvedScope(db *repoDB, p model.RevisionProposal) (model.Scope, bool) {
	switch p.Payload.Kind {
	case model.ProposalTargetAtom:
		if p.Payload.Atom != nil && p.Payload.Atom.Draft != nil {
			return p.Payload.Atom.Draft.Scope, true
		}
		if db != nil && p.BaseRevisionID != nil {
			if base, ok := db.getAtomRev(*p.BaseRevisionID); ok {
				return base.Scope, true
			}
		}
	case model.ProposalTargetProcedure:
		if p.Payload.Procedure != nil && p.Payload.Procedure.Draft != nil {
			return p.Payload.Procedure.Draft.Scope, true
		}
		if db != nil && p.BaseRevisionID != nil {
			if base, ok := db.getProcRev(*p.BaseRevisionID); ok {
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

func nullTextVal(stmt *sqlite3.Stmt, col int) string {
	if v := sqlite.ScanNullText(stmt, col); v != nil {
		return *v
	}
	return ""
}
