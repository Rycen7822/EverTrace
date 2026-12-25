package importer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"evertrace/internal/adapter"
	"evertrace/internal/model"
	"evertrace/internal/repo"
	"evertrace/internal/store"

	"github.com/google/uuid"
)

var errAuditRequestExists = errors.New("importer: governance audit request_id already exists")

// Admin implements AdminService for idempotent manual QueueImport and RevokeAccess
// operations (cap 16 sources per call, 2s deadline, aligned with session_import/admin.rs).
type Admin struct {
	deps *Dependencies

	mu       sync.Mutex
	results  map[string]adminCachedResult
	inflight map[string]*adminInflightCall
}

type adminCachedResult struct {
	action     string
	sourceKeys []string
	result     AdminBatchResult
}

type adminInflightCall struct {
	done chan struct{}
}

type adminStoreFlightKey struct {
	st        *store.Store
	requestID string
}

var (
	adminStoreFlightsMu sync.Mutex
	adminStoreFlights   = make(map[adminStoreFlightKey]*adminInflightCall)
)

var _ AdminService = (*Admin)(nil)

// NewAdmin constructs an AdminService backed by deps.
func NewAdmin(deps *Dependencies) *Admin {
	return &Admin{
		deps:     deps,
		results:  make(map[string]adminCachedResult),
		inflight: make(map[string]*adminInflightCall),
	}
}

// QueueImport idempotently queues up to 16 cataloged sessions for import within
// a 2-second deadline, enforcing workspace policy, host trust, and ADR-0001 #2.
func (a *Admin) QueueImport(ctx context.Context, requestID string, sourceKeys []string) (AdminBatchResult, error) {
	return a.runBatch(ctx, "queue_import", requestID, sourceKeys)
}

// RevokeAccess idempotently revokes access for up to 16 sessions, transitioning
// active body states to blocked_unapproved, recording access_decision=revoked,
// and failing any queued/leased import jobs.
func (a *Admin) RevokeAccess(ctx context.Context, requestID string, sourceKeys []string) (AdminBatchResult, error) {
	return a.runBatch(ctx, "revoke_access", requestID, sourceKeys)
}

func (a *Admin) runBatch(ctx context.Context, action, requestID string, rawKeys []string) (AdminBatchResult, error) {
	if a == nil || a.deps == nil || a.deps.Store == nil {
		return AdminBatchResult{}, ErrUnavailable
	}
	if strings.TrimSpace(requestID) == "" || len(rawKeys) == 0 {
		return AdminBatchResult{}, ErrInvalidCommand
	}
	if ctx == nil {
		ctx = context.Background()
	}

	keys := dedupeOrderedStrings(rawKeys)
	if len(keys) == 0 {
		return AdminBatchResult{}, ErrInvalidCommand
	}

	// Serialize concurrent calls for the same requestID on this Admin instance
	// and check the in-memory idempotency cache before touching SQLite.
	flight, cached, hit, err := a.acquireFlight(ctx, action, requestID, keys)
	if err != nil {
		return AdminBatchResult{}, err
	}
	if hit {
		return cached, nil
	}
	defer a.releaseFlight(requestID, flight)

	// Serialize concurrent calls for the same requestID across separate Admin
	// instances sharing the same Store so persisted audit checks never race.
	storeFlight, err := acquireAdminStoreFlight(ctx, a.deps.Store, requestID)
	if err != nil {
		return AdminBatchResult{}, err
	}
	defer releaseAdminStoreFlight(a.deps.Store, requestID, storeFlight)

	// Check persistent governance_audit_events table across ALL actions for
	// cross-restart idempotency and cross-action collision rejection.
	if persisted, found, err := a.lookupPersistedResult(ctx, action, requestID, keys); err != nil {
		return AdminBatchResult{}, err
	} else if found {
		a.cacheResult(requestID, action, keys, persisted)
		return cloneReplayedAdminBatchResult(persisted), nil
	}

	deadline := time.Now().Add(AdminBatchDeadline)
	processLimit := min(len(keys), MaxAdminBatchSources)
	toProcess := keys[:processLimit]
	remaining := append([]string(nil), keys[processLimit:]...)

	var (
		changed     []string
		unavailable []string
	)

	for i, key := range toProcess {
		if ctx.Err() != nil {
			return AdminBatchResult{}, ctx.Err()
		}
		if i > 0 && !time.Now().Before(deadline) {
			remaining = append(append([]string(nil), toProcess[i:]...), remaining...)
			break
		}

		var (
			didChange bool
			err       error
		)
		if action == "queue_import" {
			didChange, err = a.queueOne(ctx, requestID, key)
		} else {
			didChange, err = a.revokeOne(ctx, requestID, key)
		}
		if err != nil {
			if errors.Is(err, errAuditRequestExists) {
				if len(changed) == 0 {
					if persisted, found, lerr := a.lookupPersistedResult(ctx, action, requestID, keys); lerr != nil {
						return AdminBatchResult{}, lerr
					} else if found {
						a.cacheResult(requestID, action, keys, persisted)
						return cloneReplayedAdminBatchResult(persisted), nil
					}
				}
				return AdminBatchResult{}, ErrConflict
			}
			if errors.Is(err, ErrUnavailable) || errors.Is(err, store.ErrNotFound) {
				unavailable = append(unavailable, key)
				continue
			}
			return AdminBatchResult{}, err
		}
		if didChange {
			changed = append(changed, key)
		}
	}

	res := AdminBatchResult{
		Changed:     nonNilStrings(changed),
		Unavailable: nonNilStrings(unavailable),
		Remaining:   nonNilStrings(remaining),
	}
	switch {
	case len(unavailable) > 0 || len(remaining) > 0:
		res.Status = AdminStatusPartial
	case len(changed) == 0:
		res.Status = AdminStatusNoDelta
	case action == "queue_import":
		res.Status = AdminStatusQueued
	default:
		res.Status = AdminStatusRevoked
	}

	if err := a.persistResult(ctx, action, requestID, keys, res); err != nil {
		if errors.Is(err, ErrConflict) && len(changed) == 0 {
			if persisted, found, lerr := a.lookupPersistedResult(ctx, action, requestID, keys); lerr == nil && found {
				a.cacheResult(requestID, action, keys, persisted)
				return cloneReplayedAdminBatchResult(persisted), nil
			}
		}
		return AdminBatchResult{}, err
	}

	a.cacheResult(requestID, action, keys, res)
	return cloneAdminBatchResult(res), nil
}

func (a *Admin) acquireFlight(
	ctx context.Context,
	action, requestID string,
	keys []string,
) (*adminInflightCall, AdminBatchResult, bool, error) {
	for {
		a.mu.Lock()
		if cached, ok := a.results[requestID]; ok {
			a.mu.Unlock()
			if cached.action != action || !slices.Equal(cached.sourceKeys, keys) {
				return nil, AdminBatchResult{}, false, ErrConflict
			}
			return nil, cloneReplayedAdminBatchResult(cached.result), true, nil
		}
		if existing, ok := a.inflight[requestID]; ok {
			a.mu.Unlock()
			select {
			case <-existing.done:
				continue
			case <-ctx.Done():
				return nil, AdminBatchResult{}, false, ctx.Err()
			}
		}
		if a.inflight == nil {
			a.inflight = make(map[string]*adminInflightCall)
		}
		flight := &adminInflightCall{done: make(chan struct{})}
		a.inflight[requestID] = flight
		a.mu.Unlock()
		return flight, AdminBatchResult{}, false, nil
	}
}

func (a *Admin) releaseFlight(requestID string, flight *adminInflightCall) {
	a.mu.Lock()
	if a.inflight[requestID] == flight {
		delete(a.inflight, requestID)
	}
	a.mu.Unlock()
	close(flight.done)
}

func (a *Admin) cacheResult(requestID, action string, keys []string, res AdminBatchResult) {
	stored := cloneAdminBatchResult(res)
	stored.Replayed = false
	a.mu.Lock()
	if a.results == nil {
		a.results = make(map[string]adminCachedResult)
	}
	a.results[requestID] = adminCachedResult{
		action:     action,
		sourceKeys: append([]string(nil), keys...),
		result:     stored,
	}
	a.mu.Unlock()
}

func acquireAdminStoreFlight(ctx context.Context, st *store.Store, requestID string) (*adminInflightCall, error) {
	key := adminStoreFlightKey{st: st, requestID: requestID}
	for {
		adminStoreFlightsMu.Lock()
		if existing, ok := adminStoreFlights[key]; ok {
			adminStoreFlightsMu.Unlock()
			select {
			case <-existing.done:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		flight := &adminInflightCall{done: make(chan struct{})}
		adminStoreFlights[key] = flight
		adminStoreFlightsMu.Unlock()
		return flight, nil
	}
}

func releaseAdminStoreFlight(st *store.Store, requestID string, flight *adminInflightCall) {
	key := adminStoreFlightKey{st: st, requestID: requestID}
	adminStoreFlightsMu.Lock()
	if adminStoreFlights[key] == flight {
		delete(adminStoreFlights, key)
	}
	adminStoreFlightsMu.Unlock()
	close(flight.done)
}

func (a *Admin) queueOne(ctx context.Context, requestID, sourceKey string) (bool, error) {
	for attempt := 0; attempt < maxRepoViewRetries; attempt++ {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		didChange, err := a.queueOneOnce(ctx, requestID, sourceKey)
		if errors.Is(err, errRepoViewStale) {
			continue
		}
		return didChange, err
	}
	return false, ErrUnavailable
}

func (a *Admin) queueOneOnce(ctx context.Context, requestID, sourceKey string) (bool, error) {
	var (
		sess *store.Session
		wm   *store.SourceWatermark
		job  *store.Job
		view *repo.RepositoryCurrentView
	)
	if err := a.deps.Store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var err error
		sess, err = loadSessionByKey(rx.Conn(), sourceKey)
		if err != nil {
			return err
		}
		if sess == nil {
			return store.ErrNotFound
		}
		wm, err = loadWatermarkForSession(rx.Conn(), *sess)
		if err != nil {
			return err
		}
		j, err := rx.LatestJobByIdempotencyKey(JobKindSessionImport, sessionImportIdempotencyKey(sourceKey))
		if err != nil && err != store.ErrNotFound {
			return err
		}
		job = j
		view, err = loadRepositoryCurrentView(rx.Conn())
		return err
	}); err != nil {
		return false, err
	}

	if sess.SourceMissing {
		return false, ErrUnavailable
	}

	meta := decodeSessionMetadata(sess.MetadataJSON)

	// Skip if an active job is already queued or leased.
	if job != nil && (job.State == "queued" || job.State == "leased") {
		return false, nil
	}

	durableEnd := durableWatermarkEnd(wm, meta)
	// Skip if already fully imported up to file size (and no unfinished half-fence prefix).
	hasUnfinishedPrefix := meta.ProspectiveOrigin != nil && meta.ProspectiveOrigin.RecordStart != nil &&
		*meta.ProspectiveOrigin.RecordStart > 0 && durablePrefixEnd(wm, *meta.ProspectiveOrigin.RecordStart) < *meta.ProspectiveOrigin.RecordStart
	if sess.BodyState == BodyStateImported && sess.FileSize <= durableEnd && !hasUnfinishedPrefix {
		return false, nil
	}

	// Enforce workspace policy.
	pol := a.deps.livePolicy()
	wsHint := derefStr(sess.WorkspaceHint)
	if wsHint != "" {
		if !pol.AllowsWorkspacePathWithHome(wsHint, a.deps.HomeDir) {
			return false, ErrUnavailable
		}
	} else if pol.OptInOnly {
		return false, ErrUnavailable
	}

	// Enforce host trust and repository read gate (not purged, not disabled, not revoked).
	preCheckSess := *sess
	preCheckMeta := meta
	var disc *workspaceDiscoveryResult
	if wsHint != "" {
		evRef := derefStr(sess.SourceInstanceID)
		if evRef == "" {
			evRef = sess.SourceKey
		}
		d, err := discoverWorkspace(ctx, a.deps, view, wsHint, evRef, nil, 0)
		if err != nil {
			return false, err
		}
		disc = &d
		if d.Untrusted {
			if d.RevokeRepoID != nil {
				_ = a.deps.Store.WithWriteTx(ctx, func(tx *store.Tx) error {
					return markRepoTrustRevokedTx(tx, *d.RevokeRepoID, a.deps.nowUS())
				})
			}
			return false, ErrUnavailable
		}
		if d.Kind == WorkspaceResolutionUnavailable || d.Kind == WorkspaceResolutionAmbiguous {
			return false, ErrUnavailable
		}
		// Only pass already-persisted repository IDs into the pre-tx Store read gate check;
		// newly-created repository IDs have already passed live ReadAuthority trust in
		// discoverWorkspace and are reconciled & gate-checked inside WithWriteTx.
		var persistedRepoID *string
		if d.RepositoryID != nil && *d.RepositoryID != "" && view != nil {
			if _, exists := view.Repositories[model.RepositoryID(*d.RepositoryID)]; exists {
				persistedRepoID = d.RepositoryID
			}
		}
		if err := RetainReadRestrictions(&preCheckMeta, &preCheckMeta, wsHint, persistedRepoID, view, d.GitLocation); err != nil {
			return false, ErrUnavailable
		}
		if sess.WorkspaceResolutionKind != WorkspaceResolutionNonRepository && d.RepositoryID != nil {
			sess.WorkspaceResolutionKind = d.Kind
			sess.ResolvedRepositoryID = d.RepositoryID
			sess.ResolvedWorktreeID = d.WorktreeID
			if persistedRepoID != nil {
				preCheckSess.WorkspaceResolutionKind = d.Kind
				preCheckSess.ResolvedRepositoryID = persistedRepoID
				preCheckSess.ResolvedWorktreeID = d.WorktreeID
			}
		}
	}

	// Verify all already-persisted controlling repositories are not purged and pass ReadAuthority.
	if (preCheckSess.ResolvedRepositoryID != nil && *preCheckSess.ResolvedRepositoryID != "") ||
		len(preCheckMeta.RepositoryReadRestrictions) > 0 {
		allowed, err := CheckSessionReadAllowed(ctx, a.deps.Store, preCheckSess, preCheckMeta, a.deps.Authority, a.deps.gitProbe())
		if err != nil || !allowed {
			return false, ErrUnavailable
		}
	}

	// ADR-0001 #2: closed prospective origin manual QueueImport is permitted only
	// for NonRepository OR (AGY + Repository + Indexed + Approved).
	if meta.ProspectiveOrigin != nil && meta.ProspectiveOrigin.Closed {
		isAgy := sess.SourceFormat == "agy_transcript_jsonl_v1"
		isNonRepo := sess.WorkspaceResolutionKind == WorkspaceResolutionNonRepository
		isAllowedAgyClosed := isAgy &&
			sess.WorkspaceResolutionKind == WorkspaceResolutionRepository &&
			sess.MetadataState == MetadataStateIndexed
		if !isNonRepo && !isAllowedAgyClosed {
			return false, ErrUnavailable
		}
	}

	nowUS := a.deps.nowUS()
	didChange := false
	err := a.deps.Store.WithWriteTx(ctx, func(tx *store.Tx) error {
		if exists, err := auditRequestExistsTx(tx, requestID); err != nil {
			return err
		} else if exists {
			return errAuditRequestExists
		}
		// Re-read the live session row inside WithWriteTx to avoid clobbering
		// concurrent metadata/file/revocation/purge transitions.
		live, err := getLiveSessionTx(tx, sourceKey)
		if err != nil {
			return err
		}
		if live == nil {
			return store.ErrNotFound
		}
		if live.SourceMissing {
			return ErrUnavailable
		}

		latestJob, err := tx.LatestJobByIdempotencyKey(JobKindSessionImport, sessionImportIdempotencyKey(sourceKey))
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if latestJob != nil && (latestJob.State == "queued" || latestJob.State == "leased") {
			return nil
		}

		liveMeta := decodeSessionMetadata(live.MetadataJSON)
		liveWM, err := loadWatermarkForSession(tx.Conn(), *live)
		if err != nil {
			return err
		}
		if live.BodyState == BodyStateImported && isDurablyImportedThrough(liveMeta, liveWM, live.FileSize) {
			return nil
		}

		var (
			localDisc *workspaceDiscoveryResult
			liveView  *repo.RepositoryCurrentView
		)
		if disc != nil {
			cp := *disc
			localDisc = &cp
			liveView, err = persistDiscoveryResolutionTx(tx, localDisc)
			if err != nil {
				return err
			}
			if localDisc.Untrusted ||
				localDisc.Kind == WorkspaceResolutionUnavailable ||
				localDisc.Kind == WorkspaceResolutionAmbiguous {
				return ErrUnavailable
			}
			restrView := liveView
			if restrView == nil {
				restrView = view
			}
			if err := RetainReadRestrictions(&liveMeta, &liveMeta, wsHint, localDisc.RepositoryID, restrView, localDisc.GitLocation); err != nil {
				return ErrUnavailable
			}
			if live.WorkspaceResolutionKind != WorkspaceResolutionNonRepository && localDisc.RepositoryID != nil {
				live.WorkspaceResolutionKind = localDisc.Kind
				live.ResolvedRepositoryID = localDisc.RepositoryID
				live.ResolvedWorktreeID = localDisc.WorktreeID
			}
		}

		if live.ResolvedRepositoryID != nil && *live.ResolvedRepositoryID != "" && isSessionRevoked(*live) {
			return ErrUnavailable
		}
		if _, blocked, err := checkLiveSessionRepoBlockTx(tx, *live, liveMeta); err != nil {
			return err
		} else if blocked {
			return ErrUnavailable
		}

		// Re-check ADR-0001 #2 against live prospective_origin state.
		if liveMeta.ProspectiveOrigin != nil && liveMeta.ProspectiveOrigin.Closed {
			isAgy := live.SourceFormat == "agy_transcript_jsonl_v1"
			isNonRepo := live.WorkspaceResolutionKind == WorkspaceResolutionNonRepository
			isAllowedAgyClosed := isAgy &&
				live.WorkspaceResolutionKind == WorkspaceResolutionRepository &&
				live.MetadataState == MetadataStateIndexed
			if !isNonRepo && !isAllowedAgyClosed {
				return ErrUnavailable
			}
		}

		approved := AccessDecisionApproved
		live.AccessDecision = &approved
		live.BodyState = BodyStateQueued
		live.Revision++
		liveMeta.BodyStateReason = "manual_queue"
		live.MetadataJSON = encodeSessionMetadata(liveMeta)
		live.UpdatedSeq = tx.Seq()
		if err := tx.UpsertSession(*live); err != nil {
			return err
		}
		if _, err := enqueueSessionImportJob(
			tx, live.SourceKey, live.SourceRevision, live.FileSize, a.deps.liveConfigHash(), nowUS,
		); err != nil {
			return err
		}
		didChange = true
		return nil
	})
	if err != nil {
		return false, err
	}
	return didChange, nil
}

func (a *Admin) revokeOne(ctx context.Context, requestID, sourceKey string) (bool, error) {
	didChange := false
	err := a.deps.Store.WithWriteTx(ctx, func(tx *store.Tx) error {
		if exists, err := auditRequestExistsTx(tx, requestID); err != nil {
			return err
		} else if exists {
			return errAuditRequestExists
		}
		live, err := getLiveSessionTx(tx, sourceKey)
		if err != nil {
			return err
		}
		if live == nil {
			return store.ErrNotFound
		}
		instID := derefStr(live.SourceInstanceID)
		if instID == "" {
			instID = live.SourceKey
		}
		hasWM, err := hasAnyWatermark(tx.Conn(), instID)
		if err != nil {
			return err
		}
		j, err := tx.LatestJobByIdempotencyKey(JobKindSessionImport, sessionImportIdempotencyKey(sourceKey))
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		activeJob := j != nil && (j.State == "queued" || j.State == "leased")

		meta := decodeSessionMetadata(live.MetadataJSON)
		hasPriorAdmission := live.AccessDecision != nil || meta.ProspectiveOrigin != nil || hasWM
		if !hasPriorAdmission {
			return ErrUnavailable
		}

		alreadyRevoked := isSessionRevoked(*live) &&
			live.BodyState == BodyStateBlockedUnapproved && !activeJob
		if alreadyRevoked {
			return nil
		}

		revoked := AccessDecisionRevoked
		live.AccessDecision = &revoked
		live.BodyState = normalizeRevokedBodyState(live.BodyState)
		if meta.ProspectiveOrigin != nil {
			meta.ProspectiveOrigin.Closed = true
			live.ProspectiveOriginClosed = boolPtr(true)
		}
		meta.BodyStateReason = "revoked"
		live.Revision++
		live.MetadataJSON = encodeSessionMetadata(meta)
		live.UpdatedSeq = tx.Seq()
		if err := tx.UpsertSession(*live); err != nil {
			return err
		}
		if _, err := failActiveSessionImportJobs(tx, live.SourceKey, "revoked"); err != nil {
			return err
		}
		didChange = true
		return nil
	})
	if err != nil {
		return false, err
	}
	return didChange, nil
}

type adminAuditPayload struct {
	SourceKeys []string         `json:"source_keys"`
	Result     AdminBatchResult `json:"result"`
}

func auditRequestExistsTx(tx *store.Tx, requestID string) (bool, error) {
	stmt, _, err := tx.Conn().Prepare(
		`SELECT 1 FROM governance_audit_events WHERE request_id = ? LIMIT 1`,
	)
	if err != nil {
		return false, err
	}
	defer stmt.Close()
	stmt.BindText(1, requestID)
	if stmt.Step() {
		return true, nil
	}
	return false, stmt.Err()
}

func adminAuditTargetID(keys []string) string {
	if len(keys) == 1 {
		return keys[0]
	}
	return "batch"
}

func (a *Admin) lookupPersistedResult(
	ctx context.Context,
	action, requestID string,
	keys []string,
) (AdminBatchResult, bool, error) {
	var (
		found      bool
		act        string
		targetKind string
		targetID   string
		payload    string
	)
	err := a.deps.Store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		stmt, _, err := rx.Conn().Prepare(`
			SELECT action, target_kind, target_id, payload_json
			FROM governance_audit_events
			WHERE request_id = ?
		`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		stmt.BindText(1, requestID)
		if stmt.Step() {
			found = true
			act = stmt.ColumnText(0)
			targetKind = stmt.ColumnText(1)
			targetID = stmt.ColumnText(2)
			payload = stmt.ColumnText(3)
		}
		return stmt.Err()
	})
	if err != nil || !found {
		return AdminBatchResult{}, false, err
	}
	if act != action || targetKind != "session" || targetID != adminAuditTargetID(keys) {
		return AdminBatchResult{}, false, ErrConflict
	}
	var doc adminAuditPayload
	if err := json.Unmarshal([]byte(payload), &doc); err != nil {
		return AdminBatchResult{}, false, ErrCorrupt
	}
	if !slices.Equal(doc.SourceKeys, keys) {
		return AdminBatchResult{}, false, ErrConflict
	}
	doc.Result.Changed = nonNilStrings(doc.Result.Changed)
	doc.Result.Unavailable = nonNilStrings(doc.Result.Unavailable)
	doc.Result.Remaining = nonNilStrings(doc.Result.Remaining)
	return doc.Result, true, nil
}

func (a *Admin) persistResult(ctx context.Context, action, requestID string, keys []string, res AdminBatchResult) error {
	payloadBytes, err := json.Marshal(adminAuditPayload{
		SourceKeys: keys,
		Result:     res,
	})
	if err != nil {
		return err
	}
	u, err := uuid.NewV7()
	if err != nil {
		return err
	}
	targetID := adminAuditTargetID(keys)
	return a.deps.Store.WithWriteTx(ctx, func(tx *store.Tx) error {
		_, err := tx.InsertGovernanceAuditEvent(store.GovernanceAuditEvent{
			AuditID:      "audit:" + u.String(),
			RequestID:    requestID,
			Actor:        "cli_admin",
			Action:       action,
			TargetKind:   "session",
			TargetID:     targetID,
			OccurredAtUS: a.deps.nowUS(),
			UpdatedSeq:   tx.Seq(),
			PayloadJSON:  string(payloadBytes),
		})
		if errors.Is(err, store.ErrConflict) {
			return fmt.Errorf("%w: %v", ErrConflict, err)
		}
		return err
	})
}

func cloneAdminBatchResult(res AdminBatchResult) AdminBatchResult {
	return AdminBatchResult{
		Status:      res.Status,
		Changed:     cloneStringsNonNil(res.Changed),
		Unavailable: cloneStringsNonNil(res.Unavailable),
		Remaining:   cloneStringsNonNil(res.Remaining),
		Replayed:    res.Replayed,
	}
}

func cloneReplayedAdminBatchResult(res AdminBatchResult) AdminBatchResult {
	out := cloneAdminBatchResult(res)
	out.Replayed = true
	return out
}

func cloneStringsNonNil(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func dedupeOrderedStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" {
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

// Helper for compile-time verification of model usage.
var _ = model.TrustTrusted
var _ = adapter.HostCodex
