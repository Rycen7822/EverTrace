package search

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"

	"evertrace/internal/canonical"
	"evertrace/internal/model"
	"evertrace/internal/sqliteutil"
	"evertrace/internal/store"
	"github.com/ncruces/go-sqlite3"
)

// ============================================================================
// Deterministic 56-Hex Search Cursors & 128-Hex Usage Cursors
// ============================================================================

const (
	searchCursorBytes  = 28
	searchCursorHexLen = searchCursorBytes * 2 // 56 lowercase hex
	usageCursorBytes   = 64
	usageCursorHexLen  = usageCursorBytes * 2 // 128 lowercase hex
)

// CursorBindingHash computes the ETC1 SHA-256 binding digest for a pagination cursor.
func CursorBindingHash(domain string, bindingBytes []byte) [32]byte {
	sum, err := canonical.SHA256(domain, 1, canonical.Bytes(bindingBytes))
	if err != nil {
		return [32]byte{}
	}
	return sum
}

// EncodeSearchCursor encodes a 56-char lowercase hex cursor:
// frontier:u64 BE || offset:u32 BE || bindingHash[0..16].
func EncodeSearchCursor(frontier uint64, offset uint32, bindingHash [32]byte) string {
	var raw [searchCursorBytes]byte
	binary.BigEndian.PutUint64(raw[0:8], frontier)
	binary.BigEndian.PutUint32(raw[8:12], offset)
	copy(raw[12:28], bindingHash[0:16])
	return hex.EncodeToString(raw[:])
}

// DecodeSearchCursor strictly decodes a 56-char lowercase hex search cursor.
// Rejects uppercase hex or wrong length.
func DecodeSearchCursor(token string) (frontier uint64, offset uint32, binding [16]byte, ok bool) {
	if len(token) != searchCursorHexLen || !isLowerHexString(token) {
		return 0, 0, [16]byte{}, false
	}
	raw, err := hex.DecodeString(token)
	if err != nil || len(raw) != searchCursorBytes {
		return 0, 0, [16]byte{}, false
	}
	frontier = binary.BigEndian.Uint64(raw[0:8])
	offset = binary.BigEndian.Uint32(raw[8:12])
	copy(binding[:], raw[12:28])
	return frontier, offset, binding, true
}

// EncodeUsageCursor encodes a 128-char lowercase hex cursor:
// frontier:u64 BE || revUUID:16B || bindingHash[0..32] || 0u64.
func EncodeUsageCursor(frontier uint64, revID model.RevisionID, bindingHash [32]byte) (string, error) {
	u, err := model.ParseUUIDv7(string(revID))
	if err != nil {
		return "", err
	}
	var raw [usageCursorBytes]byte
	binary.BigEndian.PutUint64(raw[0:8], frontier)
	copy(raw[8:24], u[:])
	copy(raw[24:56], bindingHash[:])
	// bytes 56..64 remain zero
	return hex.EncodeToString(raw[:]), nil
}

// DecodeUsageCursor strictly validates a 128-char lowercase hex usage cursor,
// verifying frontier, bindingHash, zeroed 8-byte trailer, and RFC9562 UUIDv7.
func DecodeUsageCursor(token string, expectedFrontier uint64, expectedBinding [32]byte) (model.RevisionID, bool) {
	if len(token) != usageCursorHexLen || !isLowerHexString(token) {
		return "", false
	}
	raw, err := hex.DecodeString(token)
	if err != nil || len(raw) != usageCursorBytes {
		return "", false
	}
	frontier := binary.BigEndian.Uint64(raw[0:8])
	if frontier != expectedFrontier {
		return "", false
	}
	for i := 0; i < 32; i++ {
		if raw[24+i] != expectedBinding[i] {
			return "", false
		}
	}
	for i := 56; i < 64; i++ {
		if raw[i] != 0 {
			return "", false
		}
	}
	u := raw[8:24]
	uuidStr := fmt.Sprintf("%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
	rev, err := model.ParseRevisionID(uuidStr)
	if err != nil {
		return "", false
	}
	return rev, true
}

func isLowerHexString(s string) bool {
	if len(s)%2 != 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// ============================================================================
// Normative Rule Context & Scoped Rule Resolution (L2 + L3 Core + Supersedes)
// ============================================================================

// ResolverContext carries scope, time, verified episode phase fields, and
// global/policy support proofs for normative rule resolution.
type ResolverContext struct {
	TaskID                     *model.TaskID
	RepositoryID               *model.RepositoryID
	WorktreeID                 *model.WorktreeID
	NowUS                      int64
	CurrentFields              model.ConstraintState
	PreviousFields             *model.ConstraintState
	GloballySupportedRevisions map[model.RevisionID]struct{}
	VerifiedPolicyRevisions    map[model.RevisionID]struct{}
	RequirePolicyProof         bool
}

// SemanticSearchResolution summarizes resolved normative states across local
// and L3 Core rules.
type SemanticSearchResolution struct {
	States                     map[string]SemanticResolution
	InheritedGlobalConstraints map[string]struct{}
	CoreMembers                map[string]CoreMemberRef
	Incomplete                 bool
}

type CoreMemberRef struct {
	Scope        model.CoreScopeIdentity
	MembershipID model.RevisionID
}

func (r SemanticSearchResolution) ActiveReferences() []string {
	out := make([]string, 0, len(r.States))
	for ref, st := range r.States {
		if st.Normative != nil && *st.Normative == NormativeActive {
			out = append(out, ref)
		}
	}
	sort.Strings(out)
	return out
}

// CurrentRuleContext constructs ResolverContext from the live execution anchor.
// Only when activeWorkspace == true and anchor strength is ExactClaim or
// ConnectionScoped are task_id and verified work_episode.phase_contract fields
// attached to CurrentFields (matching Rust search/execution.rs:15-96).
func CurrentRuleContext(
	rx *store.ReadTx,
	anchor QueryAnchor,
	activeWorkspace bool,
	temporalMode TemporalMode,
	hasQualifiers bool,
	nowUS int64,
) ResolverContext {
	bound := activeWorkspace &&
		(anchor.Strength == BindingExactClaim || anchor.Strength == BindingConnectionScoped)

	rctx := ResolverContext{
		RepositoryID:               anchor.RepositoryID,
		WorktreeID:                 anchor.WorktreeID,
		NowUS:                      nowUS,
		GloballySupportedRevisions: make(map[model.RevisionID]struct{}),
		VerifiedPolicyRevisions:    make(map[model.RevisionID]struct{}),
	}
	if bound {
		rctx.TaskID = anchor.TaskID
	}
	if bound && temporalMode == TemporalCurrent && !hasQualifiers && rx != nil && anchor.EpisodeRevisionID != nil {
		if fields, ok := loadVerifiedEpisodePhase(rx, *anchor.EpisodeRevisionID, anchor.RepositoryID, anchor.WorktreeID); ok {
			rctx.CurrentFields = fields
		}
	}
	return rctx
}

func loadVerifiedEpisodePhase(
	rx *store.ReadTx,
	episodeRevID model.RevisionID,
	repoID *model.RepositoryID,
	wtID *model.WorktreeID,
) (model.ConstraintState, bool) {
	stmt, _, err := rx.Conn().Prepare(`
		SELECT repository_id, worktree_id, payload_json
		FROM work_episodes
		WHERE revision_id = ? AND is_current = 1
	`)
	if err != nil {
		return model.ConstraintState{}, false
	}
	defer stmt.Close()
	stmt.BindText(1, episodeRevID.String())
	if !stmt.Step() {
		return model.ConstraintState{}, false
	}
	epRepo := sqliteutil.ScanNullText(stmt, 0)
	epWt := sqliteutil.ScanNullText(stmt, 1)
	payloadJSON := stmt.ColumnText(2)

	if (repoID == nil) != (epRepo == nil) || (repoID != nil && repoID.String() != *epRepo) {
		return model.ConstraintState{}, false
	}
	if (wtID == nil) != (epWt == nil) || (wtID != nil && wtID.String() != *epWt) {
		return model.ConstraintState{}, false
	}

	var ep model.WorkEpisode
	if err := json.Unmarshal([]byte(payloadJSON), &ep); err != nil {
		return model.ConstraintState{}, false
	}
	if ep.PhaseContract.PhaseKind == "" || ep.PhaseContract.PhaseKind == model.PhaseUnknown {
		return model.ConstraintState{}, false
	}
	fields := model.ConstraintState{
		Bindings: []model.ConstraintBinding{
			{Field: model.FieldPhaseKind, Value: model.TextValue(string(ep.PhaseContract.PhaseKind))},
			{Field: model.FieldPhase, Value: model.TextValue(ep.PhaseContract.PhaseLabel)},
		},
	}
	if err := fields.Validate(); err != nil {
		fields.Bindings = fields.Bindings[:1]
		if err := fields.Validate(); err != nil {
			return model.ConstraintState{}, false
		}
	}
	return fields, true
}

// NormativePrecondition evaluates scope, authority, validity, global support,
// and Kleene 3-valued ApplicabilityExpr for a normative atom revision.
func NormativePrecondition(atom model.Atom, rctx ResolverContext) NormativeResolutionState {
	if !atom.Kind.IsNormative() || atom.LifecycleStatus != model.AtomLifecycleActive {
		return NormativeInapplicable
	}
	if atom.Authority != model.AuthorityUserExplicit && atom.Authority != model.AuthorityProjectPolicy {
		return NormativeInapplicable
	}

	// Scope containment check.
	switch atom.Scope.Kind {
	case model.ScopeGlobal:
		if _, ok := rctx.GloballySupportedRevisions[atom.RevisionID]; !ok {
			return NormativeSupportUnavailable
		}
	case model.ScopeRepository:
		if rctx.RepositoryID == nil || *rctx.RepositoryID != atom.Scope.RepositoryID {
			return NormativeInapplicable
		}
	case model.ScopeWorktree:
		if rctx.RepositoryID == nil || *rctx.RepositoryID != atom.Scope.RepositoryID ||
			rctx.WorktreeID == nil || *rctx.WorktreeID != atom.Scope.WorktreeID {
			return NormativeInapplicable
		}
	case model.ScopeTask:
		if rctx.TaskID == nil || *rctx.TaskID != atom.Scope.TaskID {
			return NormativeInapplicable
		}
	default:
		return NormativeInapplicable
	}

	if !atom.ValidityInterval.Contains(rctx.NowUS) {
		return NormativeInapplicable
	}

	if atom.Authority == model.AuthorityProjectPolicy && rctx.RequirePolicyProof {
		if _, ok := rctx.VerifiedPolicyRevisions[atom.RevisionID]; !ok {
			return NormativeSupportUnavailable
		}
	}

	switch atom.ApplicabilityExpr.Evaluate(rctx.CurrentFields, rctx.PreviousFields) {
	case model.TruthTrue:
		return NormativeActive
	case model.TruthFalse:
		return NormativeInapplicable
	default:
		return NormativeApplicabilityUnknown
	}
}

type resolvedRule struct {
	atom  model.Atom
	key   model.NormativeKey
	rank  [2]uint8
	state NormativeResolutionState
}

// ScopedRuleSemantics resolves active local normative atoms + L3 Core projected
// rules (repository & global), enforces stronger-peer precedence by NormativeKey,
// and applies explicit incoming `atom_supersedes` shadowing (consuming 1 hop).
func ScopedRuleSemantics(
	ctx context.Context,
	rx *store.ReadTx,
	rctx ResolverContext,
	budget *RetrievalBudget,
	authorizer ReadAuthorizer,
) SemanticSearchResolution {
	res := SemanticSearchResolution{
		States:                     make(map[string]SemanticResolution),
		InheritedGlobalConstraints: make(map[string]struct{}),
		CoreMembers:                make(map[string]CoreMemberRef),
	}
	if rx == nil || budget == nil || budget.CandidatesRemaining == 0 {
		return res
	}
	capLimit := int(budget.CandidatesRemaining)

	rules := make(map[string]*resolvedRule)
	roots := make(map[string]struct{})
	provedCore := make(map[string]struct{})

	// 1. Load active task / worktree / repository normative atoms.
	localAtoms, truncated, err := loadScopedNormativeAtoms(rx, rctx, capLimit+1)
	if err != nil || truncated || len(localAtoms) > capLimit {
		res.Incomplete = true
		return res
	}
	for _, atomRow := range localAtoms {
		if authorizer != nil {
			allowed, authErr := authorizer.AuthorizeObject(ctx, rx, rctx.RepositoryID, "atom_revision", atomRow.AtomID, atomRow.RevisionID, atomRow.RepositoryID)
			if authErr != nil {
				res.Incomplete = true
				continue
			}
			if !allowed {
				continue
			}
		}
		atom, ok := decodeAtomPayload(atomRow)
		if !ok {
			res.Incomplete = true
			continue
		}
		state := NormativePrecondition(atom, rctx)
		if state == NormativeApplicabilityUnknown || state == NormativeSupportUnavailable {
			res.Incomplete = true
		}
		sp, ar := atom.NormativeRank()
		revStr := atom.RevisionID.String()
		roots[revStr] = struct{}{}
		rules[revStr] = &resolvedRule{
			atom:  atom,
			key:   model.NormativeKeyFromAtom(atom),
			rank:  [2]uint8{sp, ar},
			state: state,
		}
	}

	// 2. Load active L3 Core memberships (global + repository) and verify support_contracts.
	coreRows, err := loadActiveCoreMemberships(rx, rctx.RepositoryID)
	if err != nil {
		res.Incomplete = true
	} else {
		activeLocal := 0
		for _, r := range rules {
			if r.state == NormativeActive {
				activeLocal++
			}
		}
		if activeLocal+len(coreRows) > capLimit {
			res.Incomplete = true
			coreRows = nil
		}
		for _, cm := range coreRows {
			atomRow, err := getAtomByRevision(rx, cm.AtomRevisionID)
			if err != nil || !atomRow.IsCurrent {
				res.Incomplete = true
				continue
			}
			if authorizer != nil {
				allowed, authErr := authorizer.AuthorizeObject(ctx, rx, rctx.RepositoryID, "atom_revision", atomRow.AtomID, atomRow.RevisionID, atomRow.RepositoryID)
				if authErr != nil || !allowed {
					res.Incomplete = true
					continue
				}
			}
			sc, err := rx.GetSupportContract(cm.SupportContractRef)
			if err != nil || sc.ValidationState == nil || *sc.ValidationState != "valid" {
				res.Incomplete = true
				continue
			}
			atom, ok := decodeAtomPayload(*atomRow)
			if !ok {
				res.Incomplete = true
				continue
			}
			var coreScope model.CoreScopeIdentity
			if cm.ScopeKind == "global" {
				coreScope = model.GlobalCoreScope()
			} else if cm.RepositoryID != nil {
				rid, pErr := model.ParseRepositoryID(*cm.RepositoryID)
				if pErr != nil {
					res.Incomplete = true
					continue
				}
				coreScope = model.RepositoryCoreScope(rid)
			} else {
				res.Incomplete = true
				continue
			}
			evalCtx := rctx
			if atom.Scope.Kind == model.ScopeGlobal {
				supported := make(map[model.RevisionID]struct{}, len(rctx.GloballySupportedRevisions)+1)
				for k := range rctx.GloballySupportedRevisions {
					supported[k] = struct{}{}
				}
				supported[atom.RevisionID] = struct{}{}
				evalCtx.GloballySupportedRevisions = supported
			}
			state := NormativePrecondition(atom, evalCtx)
			if state == NormativeApplicabilityUnknown || state == NormativeSupportUnavailable {
				res.Incomplete = true
			}
			sp, ar := atom.NormativeRank()
			revStr := atom.RevisionID.String()
			memRev, _ := model.ParseRevisionID(cm.MembershipRevisionID)
			res.CoreMembers[revStr] = CoreMemberRef{Scope: coreScope, MembershipID: memRev}
			provedCore[revStr] = struct{}{}
			roots[revStr] = struct{}{}
			rules[revStr] = &resolvedRule{
				atom:  atom,
				key:   model.NormativeKeyFromAtom(atom),
				rank:  [2]uint8{sp, ar},
				state: state,
			}
		}
	}

	// 3. Apply explicit incoming `atom_supersedes` shadowing (consumes 1 hop).
	explicitIncomplete := applyExplicitRuleSupersedes(ctx, rx, rctx, rules, provedCore, budget, authorizer)
	if explicitIncomplete {
		res.Incomplete = true
	}

	// 4. Resolve stronger-peer shadowing across rules sharing the same NormativeKey.
	// Highest (scope.Specificity(), authorityRank) wins; weaker peers become Shadowed.
	type keyGroup struct {
		key        model.NormativeKey
		bestRank   [2]uint8
		incomplete bool
		ruleIDs    []string
	}
	var groups []*keyGroup
	findOrAddGroup := func(k model.NormativeKey) *keyGroup {
		for _, g := range groups {
			if g.key.Equal(k) {
				return g
			}
		}
		g := &keyGroup{key: k}
		groups = append(groups, g)
		return g
	}
	for id, rule := range rules {
		g := findOrAddGroup(rule.key)
		g.ruleIDs = append(g.ruleIDs, id)
		if rule.state == NormativeApplicabilityUnknown || rule.state == NormativeSupportUnavailable {
			g.incomplete = true
		}
		if rule.state == NormativeActive {
			if rankGreater(rule.rank, g.bestRank) {
				g.bestRank = rule.rank
			}
		}
	}
	for _, g := range groups {
		for _, id := range g.ruleIDs {
			rule := rules[id]
			if rule.state != NormativeActive {
				continue
			}
			if rankGreater(g.bestRank, rule.rank) {
				rule.state = NormativeShadowed
			} else if g.incomplete {
				rule.state = NormativeSupportUnavailable
				res.Incomplete = true
			}
		}
	}

	// 5. Collect surviving active rules & inherited global constraints.
	for id, cm := range res.CoreMembers {
		if r, ok := rules[id]; !ok || r.state != NormativeActive {
			delete(res.CoreMembers, id)
		} else if cm.Scope.Kind == model.ScopeGlobal {
			res.InheritedGlobalConstraints[id] = struct{}{}
		}
	}
	for id := range roots {
		r := rules[id]
		if r != nil && r.state == NormativeActive {
			st := NormativeActive
			res.States[id] = SemanticResolution{Normative: &st}
		}
	}
	return res
}

func applyExplicitRuleSupersedes(
	ctx context.Context,
	rx *store.ReadTx,
	rctx ResolverContext,
	rules map[string]*resolvedRule,
	provedCore map[string]struct{},
	budget *RetrievalBudget,
	authorizer ReadAuthorizer,
) bool {
	activeRoots := make([]string, 0, len(rules))
	for id, r := range rules {
		if r.state == NormativeActive {
			activeRoots = append(activeRoots, id)
		}
	}
	if len(activeRoots) == 0 {
		return false
	}
	sort.Strings(activeRoots)
	if budget.HopsRemaining == 0 {
		for _, id := range activeRoots {
			rules[id].state = NormativeSupportUnavailable
		}
		return true
	}
	budget.HopsRemaining--

	edges, truncated, err := QueryAdjacentRelations(rx, activeRoots, []string{AtomSupersedesRel}, RelationIncoming, 64)
	if err != nil || truncated {
		for _, id := range activeRoots {
			rules[id].state = NormativeSupportUnavailable
		}
		return true
	}
	if len(edges) == 0 {
		return false
	}

	// Map superseding_rev_id -> set of superseded target_rev_ids.
	targets := make(map[string]map[string]struct{})
	for _, e := range edges {
		if targets[e.SourceID] == nil {
			targets[e.SourceID] = make(map[string]struct{})
		}
		targets[e.SourceID][e.TargetID] = struct{}{}
	}

	shadowed := make(map[string]struct{})
	unresolved := make(map[string]struct{})

	for _, srcID := range sortedMapKeys(targets) {
		targetSet := targets[srcID]
		atomRow, err := getAtomByRevision(rx, srcID)
		if err != nil || !atomRow.IsCurrent || atomRow.LifecycleStatus != "active" {
			continue
		}
		if atomRow.EpistemicStatus != "not_applicable" || (atomRow.Authority != "user_explicit" && atomRow.Authority != "project_policy") {
			continue
		}
		if !atomScopeMatchesContext(*atomRow, rctx) {
			continue
		}

		var state NormativeResolutionState
		if existing, ok := rules[srcID]; ok {
			state = existing.state
		} else {
			if err := budget.ConsumeCandidateText(len(atomRow.Text)); err != nil {
				for tid := range targetSet {
					unresolved[tid] = struct{}{}
				}
				continue
			}
			if authorizer != nil {
				allowed, authErr := authorizer.AuthorizeObject(ctx, rx, rctx.RepositoryID, "atom_revision", atomRow.AtomID, atomRow.RevisionID, atomRow.RepositoryID)
				if authErr != nil {
					for tid := range targetSet {
						unresolved[tid] = struct{}{}
					}
					continue
				}
				if !allowed {
					continue
				}
			}
			atom, ok := decodeAtomPayload(*atomRow)
			if !ok {
				for tid := range targetSet {
					unresolved[tid] = struct{}{}
				}
				continue
			}
			state = NormativePrecondition(atom, rctx)
		}

		switch state {
		case NormativeActive:
			isCore := atomRow.ScopeKind == "global"
			if _, proved := provedCore[srcID]; !isCore || proved {
				for tid := range targetSet {
					shadowed[tid] = struct{}{}
				}
			} else {
				for tid := range targetSet {
					unresolved[tid] = struct{}{}
				}
			}
		case NormativeInapplicable, NormativeShadowed:
			// Does not shadow.
		default:
			for tid := range targetSet {
				unresolved[tid] = struct{}{}
			}
		}
	}

	for id := range shadowed {
		if r, ok := rules[id]; ok {
			r.state = NormativeShadowed
		}
	}
	incomplete := false
	for id := range unresolved {
		if r, ok := rules[id]; ok && r.state == NormativeActive {
			r.state = NormativeSupportUnavailable
			incomplete = true
		}
	}
	return incomplete
}

func rankGreater(a, b [2]uint8) bool {
	if a[0] != b[0] {
		return a[0] > b[0]
	}
	return a[1] > b[1]
}

func atomScopeMatchesContext(a store.Atom, rctx ResolverContext) bool {
	if a.TaskID != nil && (rctx.TaskID == nil || *a.TaskID != rctx.TaskID.String()) {
		return false
	}
	if a.RepositoryID != nil && (rctx.RepositoryID == nil || *a.RepositoryID != rctx.RepositoryID.String()) {
		return false
	}
	if a.WorktreeID != nil && (rctx.WorktreeID == nil || *a.WorktreeID != rctx.WorktreeID.String()) {
		return false
	}
	return true
}

func loadScopedNormativeAtoms(rx *store.ReadTx, rctx ResolverContext, limit int) ([]store.Atom, bool, error) {
	var scopeOr []string
	var args []any
	if rctx.TaskID != nil {
		scopeOr = append(scopeOr, `(scope_kind = 'task' AND task_id = ?)`)
		args = append(args, rctx.TaskID.String())
	}
	if rctx.WorktreeID != nil {
		scopeOr = append(scopeOr, `(scope_kind = 'worktree' AND worktree_id = ?)`)
		args = append(args, rctx.WorktreeID.String())
	}
	if rctx.RepositoryID != nil {
		scopeOr = append(scopeOr, `(scope_kind = 'repository' AND repository_id = ?)`)
		args = append(args, rctx.RepositoryID.String())
	}
	if len(scopeOr) == 0 {
		return nil, false, nil
	}
	args = append(args, int64(limit))
	stmt, _, err := rx.Conn().Prepare(`
		SELECT revision_id, atom_id, is_current, parent_revision_id, kind, scope_kind,
		       repository_id, worktree_id, task_id, lifecycle_status, epistemic_status,
		       authority, support_state, subject, predicate, text,
		       created_at_us, occurred_at_us, ingested_at_us, updated_seq, payload_json
		FROM atoms
		WHERE is_current = 1
		  AND lifecycle_status = 'active'
		  AND epistemic_status = 'not_applicable'
		  AND authority IN ('user_explicit', 'project_policy')
		  AND (` + joinStrings(scopeOr, ` OR `) + `)
		ORDER BY revision_id ASC
		LIMIT ?
	`)
	if err != nil {
		return nil, false, err
	}
	defer stmt.Close()
	if err := sqliteutil.BindArgs(stmt, args...); err != nil {
		return nil, false, err
	}
	var out []store.Atom
	for stmt.Step() {
		out = append(out, scanAtomRow(stmt))
	}
	if err := stmt.Err(); err != nil {
		return nil, false, err
	}
	return out, len(out) >= limit, nil
}

func loadActiveCoreMemberships(rx *store.ReadTx, repoID *model.RepositoryID) ([]store.CoreMembership, error) {
	var cond string
	var args []any
	if repoID != nil {
		cond = `(scope_kind = 'global' OR (scope_kind = 'repository' AND repository_id = ?))`
		args = append(args, repoID.String())
	} else {
		cond = `scope_kind = 'global'`
	}
	stmt, _, err := rx.Conn().Prepare(`
		SELECT membership_revision_id, core_membership_id, is_current, scope_kind, repository_id,
		       atom_revision_id, support_contract_ref, active, occurred_at_us, ingested_at_us, updated_seq, payload_json
		FROM core_memberships
		WHERE is_current = 1 AND active = 1 AND ` + cond + `
		ORDER BY membership_revision_id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	if err := sqliteutil.BindArgs(stmt, args...); err != nil {
		return nil, err
	}
	var out []store.CoreMembership
	for stmt.Step() {
		out = append(out, store.CoreMembership{
			MembershipRevisionID: stmt.ColumnText(0),
			CoreMembershipID:     stmt.ColumnText(1),
			IsCurrent:            stmt.ColumnInt64(2) != 0,
			ScopeKind:            stmt.ColumnText(3),
			RepositoryID:         sqliteutil.ScanNullText(stmt, 4),
			AtomRevisionID:       stmt.ColumnText(5),
			SupportContractRef:   stmt.ColumnText(6),
			Active:               stmt.ColumnInt64(7) != 0,
			OccurredAtUS:         stmt.ColumnInt64(8),
			IngestedAtUS:         stmt.ColumnInt64(9),
			UpdatedSeq:           stmt.ColumnInt64(10),
			PayloadJSON:          stmt.ColumnText(11),
		})
	}
	return out, stmt.Err()
}

func getAtomByRevision(rx *store.ReadTx, revID string) (*store.Atom, error) {
	stmt, _, err := rx.Conn().Prepare(`
		SELECT revision_id, atom_id, is_current, parent_revision_id, kind, scope_kind,
		       repository_id, worktree_id, task_id, lifecycle_status, epistemic_status,
		       authority, support_state, subject, predicate, text,
		       created_at_us, occurred_at_us, ingested_at_us, updated_seq, payload_json
		FROM atoms
		WHERE revision_id = ?
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, revID)
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return nil, err
		}
		return nil, store.ErrNotFound
	}
	a := scanAtomRow(stmt)
	return &a, nil
}

func scanAtomRow(stmt *sqlite3.Stmt) store.Atom {
	return store.Atom{
		RevisionID:       stmt.ColumnText(0),
		AtomID:           stmt.ColumnText(1),
		IsCurrent:        stmt.ColumnInt64(2) != 0,
		ParentRevisionID: sqliteutil.ScanNullText(stmt, 3),
		Kind:             stmt.ColumnText(4),
		ScopeKind:        stmt.ColumnText(5),
		RepositoryID:     sqliteutil.ScanNullText(stmt, 6),
		WorktreeID:       sqliteutil.ScanNullText(stmt, 7),
		TaskID:           sqliteutil.ScanNullText(stmt, 8),
		LifecycleStatus:  stmt.ColumnText(9),
		EpistemicStatus:  stmt.ColumnText(10),
		Authority:        stmt.ColumnText(11),
		SupportState:     sqliteutil.ScanNullText(stmt, 12),
		Subject:          stmt.ColumnText(13),
		Predicate:        stmt.ColumnText(14),
		Text:             stmt.ColumnText(15),
		CreatedAtUS:      stmt.ColumnInt64(16),
		OccurredAtUS:     stmt.ColumnInt64(17),
		IngestedAtUS:     stmt.ColumnInt64(18),
		UpdatedSeq:       stmt.ColumnInt64(19),
		PayloadJSON:      stmt.ColumnText(20),
	}
}

func decodeAtomPayload(row store.Atom) (model.Atom, bool) {
	if row.PayloadJSON != "" && row.PayloadJSON != "{}" {
		var atom model.Atom
		if err := json.Unmarshal([]byte(row.PayloadJSON), &atom); err == nil && atom.AtomID != "" && atom.RevisionID != "" {
			return atom, true
		}
	}
	// Synthesize model.Atom from normalized columns when payload_json is minimal.
	var scope model.Scope
	switch model.ScopeKind(row.ScopeKind) {
	case model.ScopeGlobal:
		scope = model.GlobalScope()
	case model.ScopeRepository:
		if row.RepositoryID == nil {
			return model.Atom{}, false
		}
		scope = model.RepositoryScope(model.RepositoryID(*row.RepositoryID))
	case model.ScopeWorktree:
		if row.RepositoryID == nil || row.WorktreeID == nil {
			return model.Atom{}, false
		}
		scope = model.WorktreeScope(model.RepositoryID(*row.RepositoryID), model.WorktreeID(*row.WorktreeID))
	case model.ScopeTask:
		if row.TaskID == nil {
			return model.Atom{}, false
		}
		scope = model.TaskScope(model.TaskID(*row.TaskID))
	default:
		return model.Atom{}, false
	}
	return model.Atom{
		AtomID:            model.AtomID(row.AtomID),
		RevisionID:        model.RevisionID(row.RevisionID),
		Kind:              model.AtomKind(row.Kind),
		EpistemicStatus:   model.EpistemicStatus(row.EpistemicStatus),
		LifecycleStatus:   model.AtomLifecycleStatus(row.LifecycleStatus),
		Authority:         model.AtomAuthority(row.Authority),
		Scope:             scope,
		ApplicabilityExpr: model.ApplicabilityAlways(),
		ValidityInterval:  model.ValidityInterval{ValidFromUS: 0},
		Value: model.AtomValue{
			Subject:   row.Subject,
			Predicate: row.Predicate,
			Text:      row.Text,
		},
		CreatedAtUS: row.CreatedAtUS,
	}, true
}

func joinStrings(ss []string, sep string) string {
	if len(ss) == 0 {
		return ""
	}
	total := len(sep) * (len(ss) - 1)
	for _, s := range ss {
		total += len(s)
	}
	buf := make([]byte, 0, total)
	for i, s := range ss {
		if i > 0 {
			buf = append(buf, sep...)
		}
		buf = append(buf, s...)
	}
	return string(buf)
}
