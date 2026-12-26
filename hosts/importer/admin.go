package importer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"evertrace/core/model"
	"evertrace/hosts/repo"
	"evertrace/storage/store"

	"github.com/google/uuid"
)

type Admin struct {
	deps *Dependencies
}

var _ AdminService = (*Admin)(nil)

func NewAdmin(deps *Dependencies) *Admin {
	return &Admin{deps: deps}
}

func (a *Admin) QueueImport(ctx context.Context, requestID string, sourceKeys []string) (AdminBatchResult, error) {
	return a.runBatch(ctx, "queue_import", requestID, sourceKeys)
}

func (a *Admin) RevokeAccess(ctx context.Context, requestID string, sourceKeys []string) (AdminBatchResult, error) {
	return a.runBatch(ctx, "revoke_access", requestID, sourceKeys)
}

type adminAuditPayload struct {
	SourceKeys []string         `json:"source_keys"`
	Result     AdminBatchResult `json:"result"`
}

type queuedKeyProbe struct {
	key          string
	wsHint       string
	disc         *workspaceDiscoveryResult
	revokeRepoID *string
	unavailable  bool
	noop         bool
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

	limit := min(len(keys), MaxAdminBatchSources)
	toProcess := keys[:limit]
	baseRemaining := keys[limit:]

	var finalRes AdminBatchResult
	err := retryOnStaleRepoView(ctx, func(_ int) error {
		remaining := append([]string(nil), baseRemaining...)
		var (
			probed []queuedKeyProbe
			view   *repo.RepositoryCurrentView
		)
		if action == "queue_import" {
			var replayed *AdminBatchResult
			var err error
			probed, remaining, view, replayed, err = a.probeQueueKeys(ctx, action, requestID, keys, toProcess, remaining)
			if err != nil {
				return err
			}
			if replayed != nil {
				finalRes = *replayed
				return nil
			}
		}

		nowUS := a.deps.nowUS()
		return a.deps.Store.WithWriteTx(ctx, func(tx *store.Tx) error {
			if ev, err := tx.GetGovernanceAuditByRequestID(requestID); err == nil && ev != nil {
				persisted, derr := decodePersistedAuditResult(ev, action, keys)
				if derr != nil {
					return derr
				}
				persisted.Replayed = true
				finalRes = persisted
				return nil
			} else if err != nil && !errors.Is(err, store.ErrNotFound) {
				return err
			}

			changed, unavailable := []string{}, []string{}
			persistedByWS := make(map[string]workspaceDiscoveryResult)
			applyItem := func(key string, fn func() (bool, error)) error {
				didChange, err := fn()
				if errors.Is(err, ErrUnavailable) || errors.Is(err, store.ErrNotFound) {
					unavailable = append(unavailable, key)
					return nil
				}
				if err != nil {
					return err
				}
				if didChange {
					changed = append(changed, key)
				}
				return nil
			}

			if action == "queue_import" {
				for _, p := range probed {
					if p.revokeRepoID != nil {
						if _, err := tx.MarkRepositoryTrustRevoked(*p.revokeRepoID, nowUS); err != nil {
							return err
						}
					}
					if p.unavailable {
						unavailable = append(unavailable, p.key)
						continue
					}
					if p.noop {
						continue
					}
					if err := applyItem(p.key, func() (bool, error) {
						return a.queueOneTx(tx, view, p, persistedByWS, nowUS)
					}); err != nil {
						return err
					}
				}
			} else {
				for _, key := range toProcess {
					if err := applyItem(key, func() (bool, error) { return revokeOneTx(tx, key) }); err != nil {
						return err
					}
				}
			}

			res := AdminBatchResult{Changed: changed, Unavailable: unavailable, Remaining: nonNilStrings(remaining)}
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
			if err := insertAdminAuditTx(tx, action, requestID, keys, res, nowUS); err != nil {
				return err
			}
			finalRes = res
			return nil
		})
	})
	if err != nil {
		return AdminBatchResult{}, err
	}
	return finalRes, nil
}

func (a *Admin) probeQueueKeys(
	ctx context.Context,
	action, requestID string,
	allKeys, toProcess, remaining []string,
) ([]queuedKeyProbe, []string, *repo.RepositoryCurrentView, *AdminBatchResult, error) {
	type seedRow struct {
		sess *store.Session
		wm   *store.SourceWatermark
		job  *store.Job
	}
	seeds := make(map[string]seedRow, len(toProcess))
	var (
		view     *repo.RepositoryCurrentView
		existing *store.GovernanceAuditEvent
	)
	if err := a.deps.Store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		ev, err := rx.GetGovernanceAuditByRequestID(requestID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if ev != nil {
			existing = ev
			return nil
		}
		for _, key := range toProcess {
			sess, err := getSessionOpt(rx, key)
			if err != nil || sess == nil {
				if err != nil {
					return err
				}
				continue
			}
			wm, err := loadWatermarkForSession(rx.Conn(), *sess)
			if err != nil {
				return err
			}
			job, err := rx.LatestJobByIdempotencyKey(JobKindSessionImport, sessionImportIdempotencyKey(key))
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return err
			}
			seeds[key] = seedRow{sess: sess, wm: wm, job: job}
		}
		view, err = loadRepositoryCurrentView(rx.Conn())
		return err
	}); err != nil {
		return nil, nil, nil, nil, err
	}
	if existing != nil {
		res, err := decodePersistedAuditResult(existing, action, allKeys)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		res.Replayed = true
		return nil, nil, nil, &res, nil
	}

	pol := a.deps.livePolicy()
	deadline := time.Now().Add(AdminBatchDeadline)
	probed := make([]queuedKeyProbe, 0, len(toProcess))
	for i, key := range toProcess {
		if ctx.Err() != nil {
			return nil, nil, nil, nil, ctx.Err()
		}
		if i > 0 && !time.Now().Before(deadline) {
			remaining = append(append([]string(nil), toProcess[i:]...), remaining...)
			break
		}
		seed, ok := seeds[key]
		if !ok || seed.sess == nil || seed.sess.SourceMissing {
			probed = append(probed, queuedKeyProbe{key: key, unavailable: true})
			continue
		}
		sess := *seed.sess
		meta := decodeSessionMetadata(sess.MetadataJSON)
		if isActiveJob(seed.job) || (sess.BodyState == BodyStateImported && durableWatermarkEnd(seed.wm) >= sess.FileSize) {
			probed = append(probed, queuedKeyProbe{key: key, noop: true})
			continue
		}
		wsHint := derefStr(sess.WorkspaceHint)
		if (wsHint != "" && !pol.AllowsWorkspacePathWithHome(wsHint, a.deps.HomeDir)) || (wsHint == "" && pol.OptInOnly) {
			probed = append(probed, queuedKeyProbe{key: key, unavailable: true})
			continue
		}
		p, err := a.probeQueueWorkspace(ctx, view, sess, meta, wsHint)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		probed = append(probed, p)
	}
	return probed, remaining, view, nil, nil
}

func (a *Admin) probeQueueWorkspace(
	ctx context.Context,
	view *repo.RepositoryCurrentView,
	sess store.Session,
	meta SessionMetadataBlob,
	wsHint string,
) (queuedKeyProbe, error) {
	p := queuedKeyProbe{key: sess.SourceKey, wsHint: wsHint}
	preCheckSess, preCheckMeta := sess, meta
	if wsHint != "" {
		d, err := discoverWorkspace(ctx, a.deps, view, wsHint, sessionInstanceID(sess), nil, 0)
		if err != nil {
			return p, err
		}
		if d.Untrusted || d.Kind == WorkspaceResolutionUnavailable || d.Kind == WorkspaceResolutionAmbiguous {
			p.unavailable, p.revokeRepoID = true, d.RevokeRepoID
			return p, nil
		}
		p.disc = &d
		var persistedRepoID *string
		if d.RepositoryID != nil && *d.RepositoryID != "" && view != nil {
			if _, exists := view.Repositories[model.RepositoryID(*d.RepositoryID)]; exists {
				persistedRepoID = d.RepositoryID
			}
		}
		if err := RetainReadRestrictions(&preCheckMeta, &preCheckMeta, wsHint, persistedRepoID, view, d.GitLocation); err != nil {
			p.unavailable = true
			return p, nil
		}
		if sess.WorkspaceResolutionKind != WorkspaceResolutionNonRepository && d.RepositoryID != nil {
			sess.WorkspaceResolutionKind, sess.ResolvedRepositoryID, sess.ResolvedWorktreeID = d.Kind, d.RepositoryID, d.WorktreeID
			if persistedRepoID != nil {
				preCheckSess.WorkspaceResolutionKind, preCheckSess.ResolvedRepositoryID, preCheckSess.ResolvedWorktreeID = d.Kind, persistedRepoID, d.WorktreeID
			}
		}
	}
	if (preCheckSess.ResolvedRepositoryID != nil && *preCheckSess.ResolvedRepositoryID != "") ||
		len(preCheckMeta.RepositoryReadRestrictions) > 0 {
		allowed, err := CheckSessionReadAllowed(
			ctx, a.deps.Store, preCheckSess, preCheckMeta, a.deps.Authority, a.deps.gitProbe(),
		)
		if err != nil || !allowed {
			p.unavailable = true
			return p, nil
		}
	}
	if !allowsClosedProspectiveManualQueue(a.deps, sess, meta) {
		p.unavailable = true
	}
	return p, nil
}

func (a *Admin) queueOneTx(
	tx *store.Tx,
	view *repo.RepositoryCurrentView,
	p queuedKeyProbe,
	persistedByWS map[string]workspaceDiscoveryResult,
	nowUS int64,
) (bool, error) {
	live, err := getLiveSessionTx(tx, p.key)
	if err != nil || live == nil {
		if err != nil {
			return false, err
		}
		return false, store.ErrNotFound
	}
	if live.SourceMissing {
		return false, ErrUnavailable
	}
	latestJob, err := tx.LatestJobByIdempotencyKey(JobKindSessionImport, sessionImportIdempotencyKey(p.key))
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return false, err
	}
	if isActiveJob(latestJob) {
		return false, nil
	}
	liveMeta := decodeSessionMetadata(live.MetadataJSON)
	liveWM, err := loadWatermarkForSession(tx.Conn(), *live)
	if err != nil {
		return false, err
	}
	if live.BodyState == BodyStateImported && durableWatermarkEnd(liveWM) >= live.FileSize {
		return false, nil
	}

	if p.disc != nil {
		localDisc, ok := persistedByWS[p.wsHint]
		var liveView *repo.RepositoryCurrentView
		if !ok {
			localDisc = *p.disc
			liveView, err = persistDiscoveryResolutionTx(tx, &localDisc)
			if err != nil {
				return false, err
			}
			persistedByWS[p.wsHint] = localDisc
		}
		if localDisc.Untrusted || localDisc.Kind == WorkspaceResolutionUnavailable || localDisc.Kind == WorkspaceResolutionAmbiguous {
			return false, ErrUnavailable
		}
		restrView := liveView
		if restrView == nil {
			restrView = view
		}
		if err := RetainReadRestrictions(&liveMeta, &liveMeta, p.wsHint, localDisc.RepositoryID, restrView, localDisc.GitLocation); err != nil {
			return false, ErrUnavailable
		}
		if live.WorkspaceResolutionKind != WorkspaceResolutionNonRepository && localDisc.RepositoryID != nil {
			live.WorkspaceResolutionKind, live.ResolvedRepositoryID, live.ResolvedWorktreeID = localDisc.Kind, localDisc.RepositoryID, localDisc.WorktreeID
		}
	}

	if (live.ResolvedRepositoryID != nil && *live.ResolvedRepositoryID != "" && isSessionRevoked(*live)) ||
		!allowsClosedProspectiveManualQueue(a.deps, *live, liveMeta) {
		return false, ErrUnavailable
	}
	if _, blocked, err := checkLiveSessionRepoBlockTx(tx, *live, liveMeta); err != nil {
		return false, err
	} else if blocked {
		return false, ErrUnavailable
	}

	approved := AccessDecisionApproved
	live.AccessDecision = &approved
	live.BodyState = BodyStateQueued
	live.Revision++
	liveMeta.BodyStateReason = "manual_queue"
	_, err = commitSessionTx(tx, live, liveMeta, true, a.deps.liveConfigHash(), nowUS)
	return err == nil, err
}

func revokeOneTx(tx *store.Tx, sourceKey string) (bool, error) {
	live, err := getLiveSessionTx(tx, sourceKey)
	if err != nil || live == nil {
		if err != nil {
			return false, err
		}
		return false, store.ErrNotFound
	}
	hasWM, err := hasAnyWatermark(tx.Conn(), sessionInstanceID(*live))
	if err != nil {
		return false, err
	}
	j, err := tx.LatestJobByIdempotencyKey(JobKindSessionImport, sessionImportIdempotencyKey(sourceKey))
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return false, err
	}
	meta := decodeSessionMetadata(live.MetadataJSON)
	if live.AccessDecision == nil && meta.ProspectiveOrigin == nil && !hasWM {
		return false, ErrUnavailable
	}
	if isSessionRevoked(*live) && live.BodyState == BodyStateBlockedUnapproved && !isActiveJob(j) {
		return false, nil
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
	if _, err := commitSessionTx(tx, live, meta, false, [32]byte{}, 0); err != nil {
		return false, err
	}
	_, err = failActiveSessionImportJobs(tx, live.SourceKey, "revoked")
	return err == nil, err
}

func allowsClosedProspectiveManualQueue(deps *Dependencies, sess store.Session, meta SessionMetadataBlob) bool {
	if meta.ProspectiveOrigin == nil || !meta.ProspectiveOrigin.Closed ||
		sess.WorkspaceResolutionKind == WorkspaceResolutionNonRepository {
		return true
	}
	return deps.isAgySourceFormat(sess.SourceFormat) &&
		sess.WorkspaceResolutionKind == WorkspaceResolutionRepository &&
		sess.MetadataState == MetadataStateIndexed
}

func adminAuditTargetID(keys []string) string {
	if len(keys) == 1 {
		return keys[0]
	}
	return "batch"
}

func decodePersistedAuditResult(ev *store.GovernanceAuditEvent, action string, keys []string) (AdminBatchResult, error) {
	if ev.Action != action || ev.TargetKind != "session" || ev.TargetID != adminAuditTargetID(keys) {
		return AdminBatchResult{}, ErrConflict
	}
	var doc adminAuditPayload
	if err := json.Unmarshal([]byte(ev.PayloadJSON), &doc); err != nil {
		return AdminBatchResult{}, ErrCorrupt
	}
	if !slices.Equal(doc.SourceKeys, keys) {
		return AdminBatchResult{}, ErrConflict
	}
	doc.Result.Changed = nonNilStrings(doc.Result.Changed)
	doc.Result.Unavailable = nonNilStrings(doc.Result.Unavailable)
	doc.Result.Remaining = nonNilStrings(doc.Result.Remaining)
	return doc.Result, nil
}

func insertAdminAuditTx(tx *store.Tx, action, requestID string, keys []string, res AdminBatchResult, nowUS int64) error {
	payloadBytes, err := json.Marshal(adminAuditPayload{SourceKeys: keys, Result: res})
	if err != nil {
		return err
	}
	u, err := uuid.NewV7()
	if err != nil {
		return err
	}
	_, err = tx.InsertGovernanceAuditEvent(store.GovernanceAuditEvent{
		AuditID: "audit:" + u.String(), RequestID: requestID, Actor: "cli_admin",
		Action: action, TargetKind: "session", TargetID: adminAuditTargetID(keys),
		OccurredAtUS: nowUS, UpdatedSeq: tx.Seq(), PayloadJSON: string(payloadBytes),
	})
	if errors.Is(err, store.ErrConflict) {
		return fmt.Errorf("%w: %v", ErrConflict, err)
	}
	return err
}

func dedupeOrderedStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" {
			continue
		}
		if _, dup := seen[s]; !dup {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}
