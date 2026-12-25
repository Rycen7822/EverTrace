package governance

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"evertrace/internal/canonical"
	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/model"
	"evertrace/internal/security"
	"evertrace/internal/store"
	"github.com/google/uuid"
	"github.com/ncruces/go-sqlite3"
)

// MaxFrontierRetries is the bounded optimistic-concurrency retry count when live
// background ticks advance the store frontier while a reviewed proposal itself
// remains unchanged (commit f96f5d09).
const MaxFrontierRetries = 3

// ReviewActionStatus is the outcome status of a human governance mutation.
type ReviewActionStatus string

const (
	ReviewStatusApplied     ReviewActionStatus = "applied"
	ReviewStatusNoDelta     ReviewActionStatus = "no_delta"
	ReviewStatusConflict    ReviewActionStatus = "conflict"
	ReviewStatusUnavailable ReviewActionStatus = "unavailable"
	ReviewStatusUnknown     ReviewActionStatus = "unknown"
)

// ReviewActionResult is returned by Web review, authoring, and procedure actions.
type ReviewActionResult struct {
	Status             ReviewActionStatus `json:"status"`
	CurrentRevisionRef string             `json:"current_revision_ref,omitempty"`
	AuditEventRef      string             `json:"audit_event_ref,omitempty"`
	Reason             string             `json:"reason,omitempty"`
}

// ReviewAccessChecker is an optional pluggable access gate (e.g. wired to
// internal/repo.RepositoryReadAuthority in Wave 3/4). When nil, neutral access
// is permitted unless a repository is disabled/purged in SQLite.
type ReviewAccessChecker interface {
	CanAccessRepository(ctx context.Context, repoID model.RepositoryID) (bool, error)
	CanAccessScope(ctx context.Context, scope model.Scope) (bool, error)
}

// ReviewCoreMembership represents an immutable revision of an L3 Core membership.
type ReviewCoreMembership struct {
	CoreMembershipID               model.CoreMembershipID              `json:"core_membership_id"`
	MembershipRevisionID           model.RevisionID                    `json:"membership_revision_id"`
	AtomRevisionID                 model.RevisionID                    `json:"atom_revision_id"`
	ScopeIdentity                  model.CoreScopeIdentity             `json:"scope_identity"`
	SupportContractRef             model.RevisionID                    `json:"support_contract_ref"`
	AuthorizationRevisionRefs      codec.NonNilSlice[model.RevisionID] `json:"authorization_revision_refs"`
	SupersedesMembershipRevisionID *model.RevisionID                   `json:"supersedes_membership_revision_id,omitempty"`
	CreatedByAcceptanceRef         model.RevisionID                    `json:"created_by_acceptance_ref"`
	Active                         bool                                `json:"active"`
}

// Validate enforces CoreMembership domain invariants.
func (m ReviewCoreMembership) Validate() error {
	if err := m.CoreMembershipID.Validate(); err != nil {
		return err
	}
	if err := m.MembershipRevisionID.Validate(); err != nil {
		return err
	}
	if err := m.AtomRevisionID.Validate(); err != nil {
		return err
	}
	if err := m.ScopeIdentity.Validate(); err != nil {
		return err
	}
	if err := m.SupportContractRef.Validate(); err != nil {
		return err
	}
	if err := m.CreatedByAcceptanceRef.Validate(); err != nil {
		return err
	}
	if !m.Active && m.SupersedesMembershipRevisionID == nil {
		return model.NewError(model.ErrorInvalidInput, "inactive core membership must supersede a prior revision")
	}
	if m.SupersedesMembershipRevisionID != nil && *m.SupersedesMembershipRevisionID == m.MembershipRevisionID {
		return model.NewError(model.ErrorInvalidInput, "core membership cannot supersede itself")
	}
	if len(m.AuthorizationRevisionRefs) == 0 || !revStrictlySorted(m.AuthorizationRevisionRefs) {
		return model.NewError(model.ErrorInvalidInput, "core membership requires sorted unique authorization_revision_refs")
	}
	return nil
}

// WithdrawalSuccessor produces the inactive successor revision for core withdrawal.
func (m ReviewCoreMembership) WithdrawalSuccessor(newRevID, withdrawnAtomRevID, acceptedProposalRevID model.RevisionID) ReviewCoreMembership {
	prev := m.MembershipRevisionID
	next := m
	next.MembershipRevisionID = newRevID
	next.AtomRevisionID = withdrawnAtomRevID
	next.SupersedesMembershipRevisionID = &prev
	next.CreatedByAcceptanceRef = acceptedProposalRevID
	next.Active = false
	return next
}

// ReviewSupportThreshold defines minimum surviving support required for a contract.
type ReviewSupportThreshold struct {
	MinimumSurvivingSupport uint16 `json:"minimum_surviving_support"`
	RequireAuthorization    bool   `json:"require_authorization"`
}

// ReviewSupportState classifies a Global or Core support contract validation state.
type ReviewSupportState string

const (
	SupportStateValid               ReviewSupportState = "valid"
	SupportStateRevalidationPending ReviewSupportState = "revalidation_pending"
	SupportStateInsufficient        ReviewSupportState = "insufficient"
	SupportStateInvalidated         ReviewSupportState = "invalidated"
)

// ReviewSupportContract is persisted in support_contracts.contract_json.
type ReviewSupportContract struct {
	SupportContractRevisionID        model.RevisionID                    `json:"support_contract_revision_id"`
	SuccessorRevisionOrMembershipRef string                              `json:"successor_revision_or_membership_ref"`
	SupportRevisionRefs              codec.NonNilSlice[model.RevisionID] `json:"support_revision_refs"`
	AuthorizationRevisionRefs        codec.NonNilSlice[model.RevisionID] `json:"authorization_revision_refs"`
	EvidenceCohortHash               [32]byte                            `json:"evidence_cohort_hash"`
	SupportThresholdSnapshot         ReviewSupportThreshold              `json:"support_threshold_snapshot"`
	PromotionProposalRevisionID      model.RevisionID                    `json:"promotion_proposal_revision_id"`
	PromotionValidatorRevision       uint32                              `json:"promotion_validator_revision"`
	ApplicabilityContractHash        [32]byte                            `json:"applicability_contract_hash"`
	CreatedAtUS                      int64                               `json:"created_at_us"`
}

// ReviewSupportValidation is persisted in support_contracts.validation_json.
type ReviewSupportValidation struct {
	ValidationRevisionID model.RevisionID                    `json:"validation_revision_id"`
	SupportContractRef   model.RevisionID                    `json:"support_contract_ref"`
	SuccessorRef         string                              `json:"successor_ref"`
	DependencyGeneration uint64                              `json:"dependency_generation"`
	State                ReviewSupportState                  `json:"state"`
	ProvenanceDegraded   bool                                `json:"provenance_degraded"`
	SurvivingSupportRefs codec.NonNilSlice[model.RevisionID] `json:"surviving_support_refs"`
	InvalidOrMissingRefs codec.NonNilSlice[model.RevisionID] `json:"invalid_or_missing_refs"`
	TriggerRefs          codec.NonNilSlice[string]           `json:"trigger_refs"`
	ValidatorRevision    uint32                              `json:"validator_revision"`
	CreatedAtUS          int64                               `json:"created_at_us"`
}

// ReviewOption configures ReviewService.
type ReviewOption func(*ReviewService)

// WithReviewClock overrides the wall clock used by ReviewService.
func WithReviewClock(fn func() time.Time) ReviewOption {
	return func(s *ReviewService) {
		if fn != nil {
			s.clock = fn
		}
	}
}

// WithReviewDeviceKey configures the device key used for secret redaction on
// MCP add and work_annotation payloads.
func WithReviewDeviceKey(key *security.DeviceKey) ReviewOption {
	return func(s *ReviewService) {
		s.deviceKey = key
	}
}

// WithReviewConfigHash sets the active effective configuration hash attached to
// scheduled follow-up jobs (e.g. core_automatic_v1).
func WithReviewConfigHash(hash [32]byte) ReviewOption {
	return func(s *ReviewService) {
		s.configHash = hash
	}
}

// WithReviewGlobalPromotion configures global promotion levels (manual/semi_auto/full_auto).
func WithReviewGlobalPromotion(cfg config.GlobalPromotionConfig) ReviewOption {
	return func(s *ReviewService) {
		s.globalPromotion = cfg
	}
}

// WithReviewAccessChecker attaches an optional repository/scope read authority gate.
func WithReviewAccessChecker(ac ReviewAccessChecker) ReviewOption {
	return func(s *ReviewService) {
		s.access = ac
	}
}

// ReviewService implements Governance Shard G1: proposal FSM, Web review actions
// (Accept/Merge/Edit-and-Accept/Reject/Defer/Recheck), Web Atom & Seeded Runbook
// authoring, MCP add/organize, live core_memberships & support_contracts, and
// normative/descriptive resolvers backed directly by internal/store.
type ReviewService struct {
	store           *store.Store
	clock           func() time.Time
	deviceKey       *security.DeviceKey
	configHash      [32]byte
	globalPromotion config.GlobalPromotionConfig
	access          ReviewAccessChecker

	// Test hook invoked right before entering WithWriteTx on each optimistic
	// concurrency attempt to deterministically test MaxFrontierRetries=3.
	revBeforeCommitHook func(attempt int)
}

// NewReviewService constructs a self-contained Governance Shard G1 ReviewService.
func NewReviewService(st *store.Store, opts ...ReviewOption) *ReviewService {
	svc := &ReviewService{
		store: st,
		clock: time.Now,
		globalPromotion: config.GlobalPromotionConfig{
			Atom:           config.PromotionSemiAuto,
			Procedure:      config.PromotionSemiAuto,
			CoreMembership: config.PromotionManual,
		},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(svc)
		}
	}
	return svc
}

func (s *ReviewService) revNowUS() int64 {
	return s.clock().UnixMicro()
}

func (s *ReviewService) revCanAccessScope(ctx context.Context, r store.Reader, scope model.Scope) (bool, error) {
	if scope.RepositoryID != "" {
		purged, err := revIsRepoPurged(r, scope.RepositoryID)
		if err != nil {
			return false, err
		}
		if purged {
			return false, nil
		}
		userDisabled, trustRevoked, repoFound, err := revGetRepoFlags(r, scope.RepositoryID)
		if err != nil {
			return false, err
		}
		if repoFound && (userDisabled || trustRevoked) {
			return false, nil
		}
	}
	if s.access != nil {
		if scope.RepositoryID != "" {
			ok, err := s.access.CanAccessRepository(ctx, scope.RepositoryID)
			if err != nil || !ok {
				return ok, err
			}
		}
		return s.access.CanAccessScope(ctx, scope)
	}
	return true, nil
}

// --- Unexported rev* SQLite & Domain Helpers (Zero Symbol Collision with G2) ---

type revSupportContractRow struct {
	Contract   ReviewSupportContract
	Validation *ReviewSupportValidation
	UpdatedSeq int64
}

type revProcedureWithState struct {
	Revision         model.ProcedureRevision
	PublicationState model.ProcedurePublicationState
	SupportState     *string
	IsCurrent        bool
}

func revStrPtr(s string) *string { return &s }

func revNormalizeStrings(vals []string) codec.NonNilSlice[string] {
	if len(vals) == 0 {
		return codec.NonNilSlice[string]{}
	}
	cp := make([]string, 0, len(vals))
	for _, v := range vals {
		if v != "" {
			cp = append(cp, v)
		}
	}
	sort.Strings(cp)
	cp = slices.Compact(cp)
	return codec.NonNilSlice[string](cp)
}

func revNormalizeRevisions(vals []model.RevisionID) codec.NonNilSlice[model.RevisionID] {
	if len(vals) == 0 {
		return codec.NonNilSlice[model.RevisionID]{}
	}
	cp := append([]model.RevisionID(nil), vals...)
	slices.Sort(cp)
	cp = slices.Compact(cp)
	return codec.NonNilSlice[model.RevisionID](cp)
}

func revNormalizeObservations(vals []model.SourceObservationID) codec.NonNilSlice[model.SourceObservationID] {
	if len(vals) == 0 {
		return codec.NonNilSlice[model.SourceObservationID]{}
	}
	cp := append([]model.SourceObservationID(nil), vals...)
	slices.Sort(cp)
	cp = slices.Compact(cp)
	return codec.NonNilSlice[model.SourceObservationID](cp)
}

func revNormalizeProvenance(vals []model.AtomProvenance) codec.NonNilSlice[model.AtomProvenance] {
	order := func(p model.AtomProvenance) int {
		switch p {
		case model.ProvenanceObservedExec:
			return 0
		case model.ProvenanceObservedHost:
			return 1
		case model.ProvenanceUserAsserted:
			return 2
		case model.ProvenanceAgentClaimed:
			return 3
		case model.ProvenanceLlmDerived:
			return 4
		default:
			return 99
		}
	}
	cp := append([]model.AtomProvenance(nil), vals...)
	slices.SortFunc(cp, func(a, b model.AtomProvenance) int {
		return order(a) - order(b)
	})
	cp = slices.Compact(cp)
	return codec.NonNilSlice[model.AtomProvenance](cp)
}

func revStrictlySorted[T ~string](vals []T) bool {
	for i := 1; i < len(vals); i++ {
		if vals[i-1] >= vals[i] {
			return false
		}
	}
	return true
}

func revNewAuditID() (string, error) {
	u, err := uuid.NewV7()
	if err != nil {
		return "", err
	}
	return "audit:" + u.String(), nil
}

// revDeriveAuditObservationID deterministically derives an obs:<64hex> observation
// identifier and 32-byte message hash from a governance audit record, eliminating
// Rust's synthetic SourceReceipt + FS CAS ceremony while satisfying strict
// model.Atom / model.RevisionProposal validation.
func revDeriveAuditObservationID(schemaTag, auditID, requestID string, extra ...string) (model.SourceObservationID, [32]byte, error) {
	items := make([]canonical.Value, 0, 2+len(extra))
	items = append(items, canonical.String(auditID), canonical.String(requestID))
	for _, e := range extra {
		items = append(items, canonical.String(e))
	}
	digest, err := canonical.SHA256(schemaTag, 1, canonical.Seq(items...))
	if err != nil {
		return "", [32]byte{}, err
	}
	return model.SourceObservationIDFromDigest(digest), digest, nil
}

func revGetFrontier(r store.Reader) (uint64, error) {
	stmt, _, err := r.Conn().Prepare(`SELECT seq_counter FROM store_meta WHERE id = 1`)
	if err != nil {
		return 0, err
	}
	defer stmt.Close()
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return 0, err
		}
		return 0, store.ErrNotFound
	}
	v := stmt.ColumnInt64(0)
	if v < 0 {
		return 0, store.ErrStoreCorrupt
	}
	return uint64(v), nil
}

func revIsRepoPurged(r store.Reader, repoID model.RepositoryID) (bool, error) {
	stmt, _, err := r.Conn().Prepare(`SELECT 1 FROM scope_purges WHERE repository_id = ? LIMIT 1`)
	if err != nil {
		return false, err
	}
	defer stmt.Close()
	stmt.BindText(1, repoID.String())
	if stmt.Step() {
		return true, nil
	}
	return false, stmt.Err()
}

func revGetRepoFlags(r store.Reader, repoID model.RepositoryID) (userDisabled, trustRevoked, found bool, err error) {
	stmt, _, err := r.Conn().Prepare(`SELECT user_disabled, trust_revoked FROM repositories WHERE repository_id = ?`)
	if err != nil {
		return false, false, false, err
	}
	defer stmt.Close()
	stmt.BindText(1, repoID.String())
	if !stmt.Step() {
		return false, false, false, stmt.Err()
	}
	return stmt.ColumnInt64(0) != 0, stmt.ColumnInt64(1) != 0, true, nil
}

func revIsObjectDeleted(r store.Reader, targetKind, targetID string) (bool, error) {
	stmt, _, err := r.Conn().Prepare(`SELECT 1 FROM object_deletions WHERE target_kind = ? AND target_id = ? LIMIT 1`)
	if err != nil {
		return false, err
	}
	defer stmt.Close()
	stmt.BindText(1, targetKind)
	stmt.BindText(2, targetID)
	if stmt.Step() {
		return true, nil
	}
	return false, stmt.Err()
}

func revFindAuditByRequestID(r store.Reader, requestID string) (*store.GovernanceAuditEvent, error) {
	stmt, _, err := r.Conn().Prepare(`
		SELECT audit_id, request_id, actor, action, target_kind, target_id,
		       review_digest, occurred_at_us, updated_seq, payload_json
		FROM governance_audit_events
		WHERE request_id = ?
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, requestID)
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return nil, err
		}
		return nil, store.ErrNotFound
	}
	var revDigest *string
	if stmt.ColumnType(6) != sqlite3.NULL {
		s := stmt.ColumnText(6)
		revDigest = &s
	}
	return &store.GovernanceAuditEvent{
		AuditID:      stmt.ColumnText(0),
		RequestID:    stmt.ColumnText(1),
		Actor:        stmt.ColumnText(2),
		Action:       stmt.ColumnText(3),
		TargetKind:   stmt.ColumnText(4),
		TargetID:     stmt.ColumnText(5),
		ReviewDigest: revDigest,
		OccurredAtUS: stmt.ColumnInt64(7),
		UpdatedSeq:   stmt.ColumnInt64(8),
		PayloadJSON:  stmt.ColumnText(9),
	}, nil
}

func revRecordAudit(
	tx *store.Tx,
	requestID, actor, action, targetKind, targetID string,
	reviewDigest *string,
	occurredAtUS int64,
	payload any,
) (string, bool, error) {
	auditID, err := revNewAuditID()
	if err != nil {
		return "", false, err
	}
	raw, err := codec.MarshalCanonical(payload)
	if err != nil {
		return "", false, err
	}
	replayed, err := tx.InsertGovernanceAuditEvent(store.GovernanceAuditEvent{
		AuditID:      auditID,
		RequestID:    requestID,
		Actor:        actor,
		Action:       action,
		TargetKind:   targetKind,
		TargetID:     targetID,
		ReviewDigest: reviewDigest,
		OccurredAtUS: occurredAtUS,
		PayloadJSON:  string(raw),
	})
	if err != nil {
		return "", false, err
	}
	if replayed {
		existing, err := revFindAuditByRequestID(tx, requestID)
		if err == nil && existing != nil {
			return existing.AuditID, true, nil
		}
	}
	return auditID, replayed, nil
}

// revScopeColumns extracts SQLite scope columns from an optional model.Scope.
func revScopeColumns(sc *model.Scope) (scopeKind, repoID, wtID, taskID *string) {
	if sc == nil {
		return nil, nil, nil, nil
	}
	k := string(sc.Kind)
	scopeKind = &k
	if sc.RepositoryID != "" {
		r := sc.RepositoryID.String()
		repoID = &r
	}
	if sc.WorktreeID != "" {
		w := sc.WorktreeID.String()
		wtID = &w
	}
	if sc.TaskID != "" {
		t := sc.TaskID.String()
		taskID = &t
	}
	return scopeKind, repoID, wtID, taskID
}

// revProposalScope resolves the scope of a proposal if directly present in its payload.
func revProposalScope(p model.RevisionProposal) *model.Scope {
	switch p.Payload.Kind {
	case model.ProposalTargetAtom:
		if p.Payload.Atom != nil {
			if p.Payload.Atom.Draft != nil {
				sc := p.Payload.Atom.Draft.Scope
				return &sc
			}
			if len(p.Payload.Atom.Drafts) > 0 {
				sc := p.Payload.Atom.Drafts[0].Scope
				return &sc
			}
		}
	case model.ProposalTargetProcedure:
		if p.Payload.Procedure != nil && p.Payload.Procedure.Draft != nil {
			sc := p.Payload.Procedure.Draft.Scope
			return &sc
		}
	case model.ProposalTargetCoreMembership:
		if p.Payload.CoreMembership != nil {
			sc := p.Payload.CoreMembership.ScopeIdentity.AsScope()
			return &sc
		}
	}
	return nil
}

func revUpsertProposalModel(tx *store.Tx, p model.RevisionProposal, isCurrent bool, occurredAtUS int64) error {
	raw, err := codec.MarshalCanonical(p)
	if err != nil {
		return err
	}
	var targetID *string
	if p.TargetID != nil {
		s := p.TargetID.String()
		targetID = &s
	}
	var baseRev *string
	if p.BaseRevisionID != nil {
		s := p.BaseRevisionID.String()
		baseRev = &s
	}
	var accAuth *string
	if p.Acceptance != nil {
		s := string(p.Acceptance.AuthorityBasis.Kind)
		accAuth = &s
	}
	sc := revProposalScope(p)
	if sc == nil && p.BaseRevisionID != nil {
		// Inherit scope from base atom/procedure for deprecate proposals so scope filters work.
		switch p.TargetKind {
		case model.ProposalTargetAtom:
			if base, _, err := revGetAtomByRevision(tx, *p.BaseRevisionID); err == nil {
				s := base.Scope
				sc = &s
			}
		case model.ProposalTargetProcedure:
			if base, _, _, err := revGetProcedureByRevision(tx, *p.BaseRevisionID); err == nil {
				s := base.Draft.Scope
				sc = &s
			}
		}
	}
	scopeKind, repoID, wtID, taskID := revScopeColumns(sc)
	if occurredAtUS == 0 {
		occurredAtUS = p.CreatedAtUS
	}
	return tx.UpsertProposal(store.Proposal{
		ProposalRevisionID:  p.ProposalRevisionID.String(),
		ProposalID:          p.ProposalID.String(),
		IsCurrent:           isCurrent,
		TargetKind:          string(p.TargetKind),
		TargetID:            targetID,
		BaseRevisionID:      baseRev,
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
	})
}

func revGetCurrentProposal(r store.Reader, id model.RevisionProposalID) (*model.RevisionProposal, int64, error) {
	stmt, _, err := r.Conn().Prepare(`
		SELECT updated_seq, payload_json
		FROM proposals
		WHERE proposal_id = ? AND is_current = 1
	`)
	if err != nil {
		return nil, 0, err
	}
	defer stmt.Close()
	stmt.BindText(1, id.String())
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return nil, 0, err
		}
		return nil, 0, store.ErrNotFound
	}
	seq := stmt.ColumnInt64(0)
	var prop model.RevisionProposal
	if err := codec.UnmarshalStrict([]byte(stmt.ColumnText(1)), &prop); err != nil {
		return nil, 0, fmt.Errorf("%w: decode proposal %s: %v", store.ErrStoreCorrupt, id, err)
	}
	return &prop, seq, nil
}

func revGetProposalByRevision(r store.Reader, revID model.RevisionID) (*model.RevisionProposal, int64, bool, error) {
	stmt, _, err := r.Conn().Prepare(`
		SELECT updated_seq, is_current, payload_json
		FROM proposals
		WHERE proposal_revision_id = ?
	`)
	if err != nil {
		return nil, 0, false, err
	}
	defer stmt.Close()
	stmt.BindText(1, revID.String())
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return nil, 0, false, err
		}
		return nil, 0, false, store.ErrNotFound
	}
	seq := stmt.ColumnInt64(0)
	isCur := stmt.ColumnInt64(1) != 0
	var prop model.RevisionProposal
	if err := codec.UnmarshalStrict([]byte(stmt.ColumnText(2)), &prop); err != nil {
		return nil, 0, false, fmt.Errorf("%w: decode proposal rev %s: %v", store.ErrStoreCorrupt, revID, err)
	}
	return &prop, seq, isCur, nil
}

func revListCurrentProposals(r store.Reader) ([]model.RevisionProposal, error) {
	stmt, _, err := r.Conn().Prepare(`
		SELECT payload_json FROM proposals
		WHERE is_current = 1
		ORDER BY updated_seq DESC, proposal_revision_id DESC
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	out := make([]model.RevisionProposal, 0)
	for stmt.Step() {
		var p model.RevisionProposal
		if err := codec.UnmarshalStrict([]byte(stmt.ColumnText(0)), &p); err != nil {
			return nil, fmt.Errorf("%w: decode proposal: %v", store.ErrStoreCorrupt, err)
		}
		out = append(out, p)
	}
	return out, stmt.Err()
}

func revUpsertAtomModel(tx *store.Tx, a model.Atom, supportState *string) error {
	raw, err := codec.MarshalCanonical(a)
	if err != nil {
		return err
	}
	var parent *string
	if a.ParentRevisionID != nil {
		s := a.ParentRevisionID.String()
		parent = &s
	}
	_, repoID, wtID, taskID := revScopeColumns(&a.Scope)
	if err := tx.UpsertAtom(store.Atom{
		RevisionID:       a.RevisionID.String(),
		AtomID:           a.AtomID.String(),
		IsCurrent:        true,
		ParentRevisionID: parent,
		Kind:             string(a.Kind),
		ScopeKind:        string(a.Scope.Kind),
		RepositoryID:     repoID,
		WorktreeID:       wtID,
		TaskID:           taskID,
		LifecycleStatus:  string(a.LifecycleStatus),
		EpistemicStatus:  string(a.EpistemicStatus),
		Authority:        string(a.Authority),
		SupportState:     supportState,
		Subject:          a.Value.Subject,
		Predicate:        a.Value.Predicate,
		Text:             a.Value.Text,
		CreatedAtUS:      a.CreatedAtUS,
		OccurredAtUS:     a.CreatedAtUS,
		IngestedAtUS:     a.CreatedAtUS,
		PayloadJSON:      string(raw),
	}); err != nil {
		return err
	}
	for _, obsID := range a.SourceObservationRefs {
		if err := tx.UpsertRelation(store.Relation{
			RelationKind: "atom_from_source_observation",
			SourceID:     a.RevisionID.String(),
			TargetID:     obsID.String(),
		}); err != nil {
			return err
		}
	}
	return revSyncAtomSearchDoc(tx, a)
}

func revSyncAtomSearchDoc(tx *store.Tx, a model.Atom) error {
	// Mark prior revision historical in search_docs if present.
	if a.ParentRevisionID != nil {
		if prevDoc, err := tx.GetSearchDoc(a.ParentRevisionID.String()); err == nil && prevDoc != nil {
			hist := "historical"
			prevDoc.Currentness = &hist
			prevDoc.UpdatedSeq = tx.Seq()
			if _, err := tx.UpsertSearchDoc(*prevDoc); err != nil {
				return err
			}
		}
	}
	_, repoID, wtID, taskID := revScopeColumns(&a.Scope)
	lifecycle := "active"
	if a.LifecycleStatus != model.AtomLifecycleActive {
		lifecycle = "terminal"
	}
	cur := "current"
	objKind := "atom_revision"
	ep := string(a.EpistemicStatus)
	auth := string(a.Authority)
	srcRef := a.AtomID.String()
	text := strings.TrimSpace(a.Value.Subject + " " + a.Value.Predicate + " " + a.Value.Text)
	if a.Value.Object != nil && *a.Value.Object != "" {
		text += " " + *a.Value.Object
	}
	_, err := tx.UpsertSearchDoc(store.SearchDoc{
		DocID:                 a.RevisionID.String(),
		RowVariant:            "object",
		CandidateID:           revStrPtr(a.RevisionID.String()),
		SourceRef:             &srcRef,
		ObjectKind:            &objKind,
		Currentness:           &cur,
		Lifecycle:             &lifecycle,
		Epistemic:             &ep,
		Authority:             &auth,
		InstructionAuthority:  string(model.InstructionAuthorityNone),
		TaskID:                taskID,
		RepositoryID:          repoID,
		WorktreeID:            wtID,
		EventTimeUS:           a.CreatedAtUS,
		RecordedAtUS:          a.CreatedAtUS,
		TimeDomain:            "recorded",
		RetrievalCompleteness: "complete",
		Text:                  text,
	})
	return err
}

func revGetCurrentAtom(r store.Reader, id model.AtomID) (*model.Atom, *string, error) {
	stmt, _, err := r.Conn().Prepare(`
		SELECT support_state, payload_json FROM atoms WHERE atom_id = ? AND is_current = 1
	`)
	if err != nil {
		return nil, nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, id.String())
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return nil, nil, err
		}
		return nil, nil, store.ErrNotFound
	}
	var sup *string
	if stmt.ColumnType(0) != sqlite3.NULL {
		s := stmt.ColumnText(0)
		sup = &s
	}
	var atom model.Atom
	if err := codec.UnmarshalStrict([]byte(stmt.ColumnText(1)), &atom); err != nil {
		return nil, nil, fmt.Errorf("%w: decode atom %s: %v", store.ErrStoreCorrupt, id, err)
	}
	return &atom, sup, nil
}

func revGetAtomByRevision(r store.Reader, revID model.RevisionID) (*model.Atom, bool, error) {
	stmt, _, err := r.Conn().Prepare(`
		SELECT is_current, payload_json FROM atoms WHERE revision_id = ?
	`)
	if err != nil {
		return nil, false, err
	}
	defer stmt.Close()
	stmt.BindText(1, revID.String())
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return nil, false, err
		}
		return nil, false, store.ErrNotFound
	}
	isCur := stmt.ColumnInt64(0) != 0
	var atom model.Atom
	if err := codec.UnmarshalStrict([]byte(stmt.ColumnText(1)), &atom); err != nil {
		return nil, false, fmt.Errorf("%w: decode atom rev %s: %v", store.ErrStoreCorrupt, revID, err)
	}
	return &atom, isCur, nil
}

func revGetAtomSupportState(r store.Reader, revID model.RevisionID) (*string, error) {
	stmt, _, err := r.Conn().Prepare(`SELECT support_state FROM atoms WHERE revision_id = ?`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, revID.String())
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return nil, err
		}
		return nil, store.ErrNotFound
	}
	if stmt.ColumnType(0) == sqlite3.NULL {
		return nil, nil
	}
	s := stmt.ColumnText(0)
	return &s, nil
}

func revListCurrentAtoms(r store.Reader) ([]model.Atom, error) {
	stmt, _, err := r.Conn().Prepare(`
		SELECT a.payload_json FROM atoms a
		WHERE a.is_current = 1
		  AND NOT EXISTS (SELECT 1 FROM object_deletions od WHERE od.target_kind = 'atom' AND od.target_id = a.atom_id)
		  AND (a.repository_id IS NULL OR NOT EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = a.repository_id))
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	out := make([]model.Atom, 0)
	for stmt.Step() {
		var a model.Atom
		if err := codec.UnmarshalStrict([]byte(stmt.ColumnText(0)), &a); err != nil {
			return nil, fmt.Errorf("%w: decode atom: %v", store.ErrStoreCorrupt, err)
		}
		out = append(out, a)
	}
	return out, stmt.Err()
}

func revUpsertProcedureModel(
	tx *store.Tx,
	pr model.ProcedureRevision,
	pubState model.ProcedurePublicationState,
	supportState *string,
) error {
	raw, err := codec.MarshalCanonical(pr)
	if err != nil {
		return err
	}
	_, repoID, wtID, _ := revScopeColumns(&pr.Draft.Scope)
	if err := tx.UpsertProcedure(store.Procedure{
		RevisionID:       pr.RevisionID.String(),
		ProcedureID:      pr.ProcedureID.String(),
		IsCurrent:        true,
		ScopeKind:        string(pr.Draft.Scope.Kind),
		RepositoryID:     repoID,
		WorktreeID:       wtID,
		PublicationState: string(pubState),
		SupportState:     supportState,
		Title:            pr.Draft.Title,
		Summary:          pr.Draft.Summary,
		CreatedAtUS:      pr.CreatedAtUS,
		OccurredAtUS:     pr.CreatedAtUS,
		IngestedAtUS:     pr.CreatedAtUS,
		PayloadJSON:      string(raw),
	}); err != nil {
		return err
	}
	return revSyncProcedureSearchDoc(tx, pr, pubState)
}

func revSyncProcedureSearchDoc(tx *store.Tx, pr model.ProcedureRevision, pubState model.ProcedurePublicationState) error {
	if pr.ParentRevisionID != nil {
		if prevDoc, err := tx.GetSearchDoc(pr.ParentRevisionID.String()); err == nil && prevDoc != nil {
			hist := "historical"
			prevDoc.Currentness = &hist
			prevDoc.UpdatedSeq = tx.Seq()
			if _, err := tx.UpsertSearchDoc(*prevDoc); err != nil {
				return err
			}
		}
	}
	_, repoID, wtID, _ := revScopeColumns(&pr.Draft.Scope)
	lifecycle := "active"
	if pubState == model.ProcedureSuperseded || pubState == model.ProcedureRolledBack || pubState == model.ProcedureSuspended {
		lifecycle = "terminal"
	}
	cur := "current"
	objKind := "procedure_revision"
	srcRef := pr.ProcedureID.String()
	parts := []string{pr.Draft.Title, pr.Draft.Summary}
	parts = append(parts, pr.Draft.Actions.Stages...)
	parts = append(parts, pr.Draft.When.Goals...)
	_, err := tx.UpsertSearchDoc(store.SearchDoc{
		DocID:                 pr.RevisionID.String(),
		RowVariant:            "object",
		CandidateID:           revStrPtr(pr.RevisionID.String()),
		SourceRef:             &srcRef,
		ObjectKind:            &objKind,
		Currentness:           &cur,
		Lifecycle:             &lifecycle,
		InstructionAuthority:  string(model.InstructionAuthorityNone),
		RepositoryID:          repoID,
		WorktreeID:            wtID,
		EventTimeUS:           pr.CreatedAtUS,
		RecordedAtUS:          pr.CreatedAtUS,
		TimeDomain:            "recorded",
		RetrievalCompleteness: "complete",
		Text:                  strings.Join(parts, "\n"),
	})
	return err
}

func revGetCurrentProcedure(r store.Reader, id model.ProcedureID) (*revProcedureWithState, error) {
	stmt, _, err := r.Conn().Prepare(`
		SELECT publication_state, support_state, payload_json
		FROM procedures WHERE procedure_id = ? AND is_current = 1
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, id.String())
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return nil, err
		}
		return nil, store.ErrNotFound
	}
	pub := model.ProcedurePublicationState(stmt.ColumnText(0))
	var sup *string
	if stmt.ColumnType(1) != sqlite3.NULL {
		s := stmt.ColumnText(1)
		sup = &s
	}
	var pr model.ProcedureRevision
	if err := codec.UnmarshalStrict([]byte(stmt.ColumnText(2)), &pr); err != nil {
		return nil, fmt.Errorf("%w: decode procedure %s: %v", store.ErrStoreCorrupt, id, err)
	}
	return &revProcedureWithState{
		Revision:         pr,
		PublicationState: pub,
		SupportState:     sup,
		IsCurrent:        true,
	}, nil
}

func revGetProcedureByRevision(r store.Reader, revID model.RevisionID) (*model.ProcedureRevision, model.ProcedurePublicationState, bool, error) {
	stmt, _, err := r.Conn().Prepare(`
		SELECT publication_state, is_current, payload_json
		FROM procedures WHERE revision_id = ?
	`)
	if err != nil {
		return nil, "", false, err
	}
	defer stmt.Close()
	stmt.BindText(1, revID.String())
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return nil, "", false, err
		}
		return nil, "", false, store.ErrNotFound
	}
	pub := model.ProcedurePublicationState(stmt.ColumnText(0))
	isCur := stmt.ColumnInt64(1) != 0
	var pr model.ProcedureRevision
	if err := codec.UnmarshalStrict([]byte(stmt.ColumnText(2)), &pr); err != nil {
		return nil, "", false, fmt.Errorf("%w: decode procedure rev %s: %v", store.ErrStoreCorrupt, revID, err)
	}
	return &pr, pub, isCur, nil
}

func revGetCurrentProcedureStateEvent(r store.Reader, procRevID model.RevisionID) (*model.ProcedureStateEvent, error) {
	stmt, _, err := r.Conn().Prepare(`
		SELECT payload_json FROM procedure_state_events
		WHERE procedure_revision_id = ? AND is_current = 1
		ORDER BY updated_seq DESC LIMIT 1
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, procRevID.String())
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return nil, err
		}
		return nil, store.ErrNotFound
	}
	var ev model.ProcedureStateEvent
	if err := codec.UnmarshalStrict([]byte(stmt.ColumnText(0)), &ev); err != nil {
		return nil, fmt.Errorf("%w: decode procedure state event: %v", store.ErrStoreCorrupt, err)
	}
	return &ev, nil
}

func revUpsertProcedureStateEventModel(tx *store.Tx, ev model.ProcedureStateEvent) error {
	if err := ev.Validate(); err != nil {
		return err
	}
	raw, err := codec.MarshalCanonical(ev)
	if err != nil {
		return err
	}
	var fromStr, resumeStr *string
	if ev.FromState != nil {
		s := string(*ev.FromState)
		fromStr = &s
	}
	if ev.ResumeState != nil {
		s := string(*ev.ResumeState)
		resumeStr = &s
	}
	return tx.UpsertProcedureStateEvent(store.ProcedureStateEvent{
		StateEventID:        ev.StateEventID.String(),
		ProcedureRevisionID: ev.ProcedureRevisionID.String(),
		FromState:           fromStr,
		ToState:             string(ev.ToState),
		Reason:              string(ev.Reason),
		ResumeState:         resumeStr,
		IsCurrent:           true,
		CreatedAtUS:         ev.CreatedAtUS,
		PayloadJSON:         string(raw),
	})
}

func revUpsertCoreMembershipModel(tx *store.Tx, cm ReviewCoreMembership, occurredAtUS int64) error {
	if err := cm.Validate(); err != nil {
		return err
	}
	raw, err := codec.MarshalCanonical(cm)
	if err != nil {
		return err
	}
	var repoID *string
	if cm.ScopeIdentity.Kind == model.ScopeRepository {
		r := cm.ScopeIdentity.RepositoryID.String()
		repoID = &r
	}
	return tx.UpsertCoreMembership(store.CoreMembership{
		MembershipRevisionID: cm.MembershipRevisionID.String(),
		CoreMembershipID:     cm.CoreMembershipID.String(),
		IsCurrent:            true,
		ScopeKind:            string(cm.ScopeIdentity.Kind),
		RepositoryID:         repoID,
		AtomRevisionID:       cm.AtomRevisionID.String(),
		SupportContractRef:   cm.SupportContractRef.String(),
		Active:               cm.Active,
		OccurredAtUS:         occurredAtUS,
		IngestedAtUS:         occurredAtUS,
		PayloadJSON:          string(raw),
	})
}

func revGetCoreMembershipByRevision(r store.Reader, revID model.RevisionID) (*ReviewCoreMembership, bool, error) {
	stmt, _, err := r.Conn().Prepare(`
		SELECT is_current, payload_json FROM core_memberships WHERE membership_revision_id = ?
	`)
	if err != nil {
		return nil, false, err
	}
	defer stmt.Close()
	stmt.BindText(1, revID.String())
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return nil, false, err
		}
		return nil, false, store.ErrNotFound
	}
	isCur := stmt.ColumnInt64(0) != 0
	var cm ReviewCoreMembership
	if err := codec.UnmarshalStrict([]byte(stmt.ColumnText(1)), &cm); err != nil {
		return nil, false, fmt.Errorf("%w: decode core membership %s: %v", store.ErrStoreCorrupt, revID, err)
	}
	return &cm, isCur, nil
}

func revListCurrentCoreMemberships(r store.Reader) ([]ReviewCoreMembership, error) {
	stmt, _, err := r.Conn().Prepare(`
		SELECT payload_json FROM core_memberships WHERE is_current = 1
		ORDER BY updated_seq DESC, membership_revision_id DESC
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	out := make([]ReviewCoreMembership, 0)
	for stmt.Step() {
		var cm ReviewCoreMembership
		if err := codec.UnmarshalStrict([]byte(stmt.ColumnText(0)), &cm); err != nil {
			return nil, fmt.Errorf("%w: decode core membership: %v", store.ErrStoreCorrupt, err)
		}
		out = append(out, cm)
	}
	return out, stmt.Err()
}

func revAnyActiveCoreMember(r store.Reader, atomRevID model.RevisionID, except *model.CoreMembershipID) (bool, error) {
	members, err := revListCurrentCoreMemberships(r)
	if err != nil {
		return false, err
	}
	for _, m := range members {
		if !m.Active || m.AtomRevisionID != atomRevID {
			continue
		}
		if except != nil && m.CoreMembershipID == *except {
			continue
		}
		return true, nil
	}
	return false, nil
}

func revUpsertSupportContractModel(tx *store.Tx, sc ReviewSupportContract, val ReviewSupportValidation) error {
	cRaw, err := codec.MarshalCanonical(sc)
	if err != nil {
		return err
	}
	vRaw, err := codec.MarshalCanonical(val)
	if err != nil {
		return err
	}
	valID := val.ValidationRevisionID.String()
	valState := string(val.State)
	valJSON := string(vRaw)
	if err := tx.UpsertSupportContract(store.SupportContract{
		SupportContractRevisionID: sc.SupportContractRevisionID.String(),
		SuccessorRef:              sc.SuccessorRevisionOrMembershipRef,
		CurrentValidationID:       &valID,
		DependencyGeneration:      int64(val.DependencyGeneration),
		ValidationState:           &valState,
		ContractJSON:              string(cRaw),
		ValidationJSON:            &valJSON,
	}); err != nil {
		return err
	}
	for _, ref := range sc.SupportRevisionRefs {
		if err := tx.UpsertRelation(store.Relation{
			RelationKind: "support_contract_supports_revision",
			SourceID:     sc.SupportContractRevisionID.String(),
			TargetID:     ref.String(),
		}); err != nil {
			return err
		}
	}
	return nil
}

func revListSupportContracts(r store.Reader) ([]revSupportContractRow, error) {
	stmt, _, err := r.Conn().Prepare(`
		SELECT contract_json, validation_json, updated_seq
		FROM support_contracts
		ORDER BY updated_seq DESC, support_contract_revision_id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	out := make([]revSupportContractRow, 0)
	for stmt.Step() {
		var sc ReviewSupportContract
		if err := codec.UnmarshalStrict([]byte(stmt.ColumnText(0)), &sc); err != nil {
			return nil, fmt.Errorf("%w: decode support contract: %v", store.ErrStoreCorrupt, err)
		}
		var val *ReviewSupportValidation
		if stmt.ColumnType(1) != sqlite3.NULL {
			var v ReviewSupportValidation
			if err := codec.UnmarshalStrict([]byte(stmt.ColumnText(1)), &v); err != nil {
				return nil, fmt.Errorf("%w: decode support validation: %v", store.ErrStoreCorrupt, err)
			}
			val = &v
		}
		out = append(out, revSupportContractRow{
			Contract:   sc,
			Validation: val,
			UpdatedSeq: stmt.ColumnInt64(2),
		})
	}
	return out, stmt.Err()
}

func revDigestRevisions(tag string, refs []model.RevisionID) ([32]byte, error) {
	sorted := revNormalizeRevisions(refs)
	items := make([]canonical.Value, len(sorted))
	for i, r := range sorted {
		items[i] = canonical.String(r.String())
	}
	return canonical.SHA256(tag, 1, canonical.Seq(items...))
}

func revCreateSupportContractTx(
	tx *store.Tx,
	successorRef string,
	supportRefs []model.RevisionID,
	proposalRevID model.RevisionID,
	applicabilityJSON string,
	threshold ReviewSupportThreshold,
	occurredAtUS int64,
) (ReviewSupportContract, ReviewSupportValidation, error) {
	sortedRefs := revNormalizeRevisions(supportRefs)
	if len(sortedRefs) == 0 || len(sortedRefs) < int(threshold.MinimumSurvivingSupport) {
		return ReviewSupportContract{}, ReviewSupportValidation{}, model.NewError(model.ErrorInvalidInput, "insufficient support_revision_refs for support contract")
	}
	cohortHash, err := revDigestRevisions("evertrace.support.cohort", sortedRefs)
	if err != nil {
		return ReviewSupportContract{}, ReviewSupportValidation{}, err
	}
	appHash, err := canonical.SHA256("evertrace.support.applicability", 1, canonical.String(applicabilityJSON))
	if err != nil {
		return ReviewSupportContract{}, ReviewSupportValidation{}, err
	}
	contractID := model.NewRevisionID()
	sc := ReviewSupportContract{
		SupportContractRevisionID:        contractID,
		SuccessorRevisionOrMembershipRef: successorRef,
		SupportRevisionRefs:              sortedRefs,
		AuthorizationRevisionRefs:        codec.NonNilSlice[model.RevisionID]{proposalRevID},
		EvidenceCohortHash:               cohortHash,
		SupportThresholdSnapshot:         threshold,
		PromotionProposalRevisionID:      proposalRevID,
		PromotionValidatorRevision:       1,
		ApplicabilityContractHash:        appHash,
		CreatedAtUS:                      occurredAtUS,
	}
	val := ReviewSupportValidation{
		ValidationRevisionID: model.NewRevisionID(),
		SupportContractRef:   contractID,
		SuccessorRef:         successorRef,
		DependencyGeneration: 1,
		State:                SupportStateValid,
		ProvenanceDegraded:   false,
		SurvivingSupportRefs: sortedRefs,
		InvalidOrMissingRefs: codec.NonNilSlice[model.RevisionID]{},
		TriggerRefs:          codec.NonNilSlice[string]{},
		ValidatorRevision:    1,
		CreatedAtUS:          occurredAtUS,
	}
	if err := revUpsertSupportContractModel(tx, sc, val); err != nil {
		return ReviewSupportContract{}, ReviewSupportValidation{}, err
	}
	return sc, val, nil
}

// revFanoutSupportPendingTx transitions every surviving support_contract depending
// on any seed revision into revalidation_pending, marks dependent Global atoms
// with support_state='revalidation_pending', and places active Global procedures
// into review_hold (with resume_state recorded).
func revFanoutSupportPendingTx(
	tx *store.Tx,
	seeds map[model.RevisionID]struct{},
	excludeSuccessors map[string]struct{},
	occurredAtUS int64,
) (updatedContracts []model.RevisionID, heldProcedures []model.ProcedureID, err error) {
	if len(seeds) == 0 {
		return nil, nil, nil
	}
	rows, err := revListSupportContracts(tx)
	if err != nil {
		return nil, nil, err
	}
	for _, row := range rows {
		if _, skip := excludeSuccessors[row.Contract.SuccessorRevisionOrMembershipRef]; skip {
			continue
		}
		var triggers []string
		for _, ref := range row.Contract.SupportRevisionRefs {
			if _, hit := seeds[ref]; hit {
				triggers = append(triggers, ref.String())
			}
		}
		if len(triggers) == 0 {
			continue
		}
		triggers = revNormalizeStrings(triggers)
		nextGen := uint64(1)
		surviving := row.Contract.SupportRevisionRefs
		invalid := codec.NonNilSlice[model.RevisionID]{}
		if row.Validation != nil {
			nextGen = row.Validation.DependencyGeneration + 1
			surviving = row.Validation.SurvivingSupportRefs
			invalid = row.Validation.InvalidOrMissingRefs
		}
		val := ReviewSupportValidation{
			ValidationRevisionID: model.NewRevisionID(),
			SupportContractRef:   row.Contract.SupportContractRevisionID,
			SuccessorRef:         row.Contract.SuccessorRevisionOrMembershipRef,
			DependencyGeneration: nextGen,
			State:                SupportStateRevalidationPending,
			ProvenanceDegraded:   false,
			SurvivingSupportRefs: surviving,
			InvalidOrMissingRefs: invalid,
			TriggerRefs:          codec.NonNilSlice[string](triggers),
			ValidatorRevision:    1,
			CreatedAtUS:          occurredAtUS,
		}
		if err := revUpsertSupportContractModel(tx, row.Contract, val); err != nil {
			return nil, nil, err
		}
		updatedContracts = append(updatedContracts, row.Contract.SupportContractRevisionID)

		// Update Global atom support_state if successor_ref is a current Global atom revision.
		if succRev, parseErr := model.ParseRevisionID(row.Contract.SuccessorRevisionOrMembershipRef); parseErr == nil {
			if atom, isCur, aErr := revGetAtomByRevision(tx, succRev); aErr == nil && isCur && atom.Scope.Kind == model.ScopeGlobal {
				pending := string(SupportStateRevalidationPending)
				if err := revUpsertAtomModel(tx, *atom, &pending); err != nil {
					return nil, nil, err
				}
			}
			// Hold active Global procedure if successor_ref is a current Global procedure revision.
			if proc, pubState, isCur, pErr := revGetProcedureByRevision(tx, succRev); pErr == nil && isCur &&
				proc.Draft.Scope.Kind == model.ScopeGlobal &&
				(pubState == model.ProcedureActiveProbationary || pubState == model.ProcedureActiveStable) {
				pending := string(SupportStateRevalidationPending)
				if err := revUpsertProcedureModel(tx, *proc, model.ProcedureReviewHold, &pending); err != nil {
					return nil, nil, err
				}
				fromS := pubState
				resumeS := pubState
				ev := model.ProcedureStateEvent{
					StateEventID:        model.NewRevisionID(),
					ProcedureRevisionID: proc.RevisionID,
					FromState:           &fromS,
					ToState:             model.ProcedureReviewHold,
					Reason:              model.ProcReasonSupportPending,
					ResumeState:         &resumeS,
					EvidenceRefs:        codec.NonNilSlice[string]{val.ValidationRevisionID.String()},
					CreatedAtUS:         occurredAtUS,
				}
				if err := revUpsertProcedureStateEventModel(tx, ev); err != nil {
					return nil, nil, err
				}
				heldProcedures = append(heldProcedures, proc.ProcedureID)
			}
		}
	}
	return updatedContracts, heldProcedures, nil
}

// ReconcileSupportContract re-evaluates a support contract's surviving vs invalid
// support atom revisions, updates its validation_state (`valid` or `insufficient`),
// and restores held Global procedures when support is valid again.
func (s *ReviewService) ReconcileSupportContract(ctx context.Context, contractRevID model.RevisionID) (*ReviewSupportValidation, error) {
	if err := contractRevID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid support_contract_revision_id")
	}
	var out *ReviewSupportValidation
	err := s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		scRow, err := tx.GetSupportContract(contractRevID.String())
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return model.NewError(model.ErrorNotFound, "support contract not found")
			}
			return err
		}
		var sc ReviewSupportContract
		if err := codec.UnmarshalStrict([]byte(scRow.ContractJSON), &sc); err != nil {
			return fmt.Errorf("%w: decode support contract: %v", store.ErrStoreCorrupt, err)
		}
		var prevVal *ReviewSupportValidation
		if scRow.ValidationJSON != nil {
			var v ReviewSupportValidation
			if err := codec.UnmarshalStrict([]byte(*scRow.ValidationJSON), &v); err == nil {
				prevVal = &v
			}
		}

		nowUS := s.revNowUS()
		surviving := make([]model.RevisionID, 0, len(sc.SupportRevisionRefs))
		invalid := make([]model.RevisionID, 0)
		for _, ref := range sc.SupportRevisionRefs {
			atom, isCur, err := revGetAtomByRevision(tx, ref)
			if err != nil || !isCur || atom.LifecycleStatus != model.AtomLifecycleActive {
				invalid = append(invalid, ref)
				continue
			}
			del, err := revIsObjectDeleted(tx, "atom", atom.AtomID.String())
			if err != nil {
				return err
			}
			if del || !atom.ValidityInterval.Contains(nowUS) {
				invalid = append(invalid, ref)
				continue
			}
			surviving = append(surviving, ref)
		}
		state := SupportStateValid
		if len(surviving) < int(sc.SupportThresholdSnapshot.MinimumSurvivingSupport) {
			state = SupportStateInsufficient
		}
		nextGen := uint64(scRow.DependencyGeneration) + 1
		if prevVal != nil && prevVal.DependencyGeneration >= nextGen {
			nextGen = prevVal.DependencyGeneration + 1
		}
		val := ReviewSupportValidation{
			ValidationRevisionID: model.NewRevisionID(),
			SupportContractRef:   sc.SupportContractRevisionID,
			SuccessorRef:         sc.SuccessorRevisionOrMembershipRef,
			DependencyGeneration: nextGen,
			State:                state,
			ProvenanceDegraded:   len(invalid) > 0,
			SurvivingSupportRefs: revNormalizeRevisions(surviving),
			InvalidOrMissingRefs: revNormalizeRevisions(invalid),
			TriggerRefs:          codec.NonNilSlice[string]{},
			ValidatorRevision:    1,
			CreatedAtUS:          nowUS,
		}
		if err := revUpsertSupportContractModel(tx, sc, val); err != nil {
			return err
		}

		// Sync dependent Global atom or procedure state.
		if succRev, parseErr := model.ParseRevisionID(sc.SuccessorRevisionOrMembershipRef); parseErr == nil {
			stStr := string(state)
			if atom, isCur, aErr := revGetAtomByRevision(tx, succRev); aErr == nil && isCur && atom.Scope.Kind == model.ScopeGlobal {
				if err := revUpsertAtomModel(tx, *atom, &stStr); err != nil {
					return err
				}
			}
			if proc, pubState, isCur, pErr := revGetProcedureByRevision(tx, succRev); pErr == nil && isCur && proc.Draft.Scope.Kind == model.ScopeGlobal {
				if state == SupportStateValid && pubState == model.ProcedureReviewHold {
					if err := revUpsertProcedureModel(tx, *proc, model.ProcedureActiveProbationary, &stStr); err != nil {
						return err
					}
					fromS := model.ProcedureReviewHold
					ev := model.ProcedureStateEvent{
						StateEventID:        model.NewRevisionID(),
						ProcedureRevisionID: proc.RevisionID,
						FromState:           &fromS,
						ToState:             model.ProcedureActiveProbationary,
						Reason:              model.ProcReasonSupportRestored,
						EvidenceRefs:        codec.NonNilSlice[string]{val.ValidationRevisionID.String()},
						CreatedAtUS:         nowUS,
					}
					if err := revUpsertProcedureStateEventModel(tx, ev); err != nil {
						return err
					}
				} else {
					if err := revUpsertProcedureModel(tx, *proc, pubState, &stStr); err != nil {
						return err
					}
				}
			}
		}
		out = &val
		return nil
	})
	return out, err
}

func revAtomSemanticStructureHash(a model.Atom) ([32]byte, error) {
	return a.Draft().SemanticDigest()
}

func revCoreWithdrawalSuccessor(base model.Atom, revID model.RevisionID, obsID model.SourceObservationID, atUS int64) (model.Atom, error) {
	if base.Authority != model.AuthorityUserExplicit ||
		base.Kind != model.AtomKindConstraint ||
		slices.Contains(base.SourceObservationRefs, obsID) {
		return model.Atom{}, model.NewError(model.ErrorConflict, "invalid core withdrawal base atom")
	}
	if atUS < base.CreatedAtUS {
		atUS = base.CreatedAtUS
	}
	parent := base.RevisionID
	next := base
	next.RevisionID = revID
	next.ParentRevisionID = &parent
	next.LifecycleStatus = model.AtomLifecycleDeprecated
	next.CreatedAtUS = atUS
	if atUS > base.ValidityInterval.ValidFromUS {
		until := atUS
		if base.ValidityInterval.ValidUntilUS != nil && *base.ValidityInterval.ValidUntilUS < until {
			until = *base.ValidityInterval.ValidUntilUS
		}
		next.ValidityInterval.ValidUntilUS = &until
	}
	next.SourceObservationRefs = revNormalizeObservations(append(slices.Clone(base.SourceObservationRefs), obsID))
	if err := base.ValidateSuccessor(next); err != nil {
		return model.Atom{}, err
	}
	return next, nil
}

func revAtomDeprecationSuccessor(base model.Atom, revID model.RevisionID, propID model.RevisionProposalID, propRevID model.RevisionID, atUS int64) (model.Atom, error) {
	if atUS < base.CreatedAtUS {
		atUS = base.CreatedAtUS
	}
	parent := base.RevisionID
	next := base
	next.RevisionID = revID
	next.ParentRevisionID = &parent
	next.LifecycleStatus = model.AtomLifecycleDeprecated
	next.AcceptedProposalID = &propID
	next.AcceptedProposalRevisionID = &propRevID
	next.CreatedAtUS = atUS
	if err := base.ValidateSuccessor(next); err != nil {
		return model.Atom{}, err
	}
	return next, nil
}
