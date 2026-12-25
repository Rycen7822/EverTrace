package forgetting

import (
	"encoding/json"
	"slices"
	"sort"
	"strings"

	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/model"
	"evertrace/internal/store"
)

// ProbationaryUsageSummary summarizes current execution telemetry for a probationary procedure revision.
type ProbationaryUsageSummary struct {
	Procedure     store.Procedure
	LastExecUS    int64
	ExecutedCount uint32
	PositiveCount uint32
}

// SnapshotInput holds all deterministic inputs needed by Evaluate for one sweep.
type SnapshotInput struct {
	Proposals          []store.Proposal // is_current = 1, sorted by proposal_id ASC
	DeferredTimestamps map[string]map[string]int64
	Atoms              []store.Atom // is_current = 1, sorted by atom_id ASC
	ActiveCoreAtoms    map[string]struct{}
	TerminalTasks      map[string]int64
	ClosedWorktrees    map[string]int64
	ProbationaryProcs  []ProbationaryUsageSummary // sorted by procedure_id ASC
	SearchableProcIDs  map[string]struct{}        // active_probationary | active_stable (non-deleted)
	DeletedAtoms       map[string]struct{}
	DeletedProcedures  map[string]struct{}
	PurgedRepositories map[string]struct{}
	ExistingVitality   map[Key]store.MemoryVitality
	ExistingAudits     map[string]store.ProposalAudit
}

// ProposalExpiration pairs a governed proposal with its deterministic mechanical rejection successor.
type ProposalExpiration struct {
	Original store.Proposal
	Rejected store.Proposal
	Reason   string
}

// Plan is the pure deterministic output of Evaluate before committing to unified evertrace.sqlite.
type Plan struct {
	ProposalExpirations []ProposalExpiration
	VitalityUpdates     []store.MemoryVitality
	VitalityPrune       []Key
	ProposalAuditPrune  []string
	LiveNegativePairIDs map[string]struct{}
}

// Evaluate runs the pure 4-class deterministic mechanical forgetting evaluation
// across proposals, closed ephemeral atoms, descriptive repo atoms, and probationary procedures,
// preserving all 7 hard exemptions verbatim.
func Evaluate(in SnapshotInput, cfg config.DreamingConfig, nowUS int64) Plan {
	plan := Plan{
		LiveNegativePairIDs: make(map[string]struct{}),
	}
	if !cfg.ForgettingEnabled {
		return plan
	}

	maxDefers := int64(cfg.ForgettingProposalMaxDefers)
	proposalExpireUS := durationToUS(cfg.ForgettingProposalExpireAfter)

	// 1. Class 1 — Agent Pending/Deferred proposal expiry (cap 64/sweep; User & explicit MCP add exempt).
	openProposalIDs := make(map[string]struct{})
	expiredProposalIDs := make(map[string]struct{})
	for _, prop := range in.Proposals {
		if prop.RepositoryID != nil {
			if _, purged := in.PurgedRepositories[*prop.RepositoryID]; purged {
				continue
			}
		}
		isOpenOrDeferred := isProposalOpenOrDeferred(prop.Status)
		if isOpenOrDeferred {
			openProposalIDs[prop.ProposalID] = struct{}{}
		}
		if len(plan.ProposalExpirations) >= MaxProposalExpirationsPerSweep {
			continue
		}
		if prop.CreatedBy != string(model.ProposalCreatedByAgent) {
			continue // Exemption #6: ProposalCreatedBy::User (and system) exempt.
		}
		if prop.Status != string(model.ProposalStatusPending) && prop.Status != string(model.ProposalStatusDeferred) {
			continue
		}
		if isExplicitAgentAdd(prop) {
			continue // Exemption #7: Explicit MCP add (AgentClaimed) exempt.
		}

		audit := auditInfoFromMap(in.ExistingAudits, prop.ProposalID, prop.ProposalRevisionID)
		var deferredTimes int64
		if revs, ok := in.DeferredTimestamps[prop.ProposalID]; ok {
			for _, createdAtUS := range revs {
				if createdAtUS > audit.LastRecurredAtUS {
					deferredTimes++
				}
			}
		}
		effectiveCreatedAt := max(prop.CreatedAtUS, audit.LastRecurredAtUS)
		ageUS := satSubNonNegInt64(nowUS, effectiveCreatedAt)

		var reason string
		if deferredTimes >= maxDefers || audit.IgnoreCount >= maxDefers {
			reason = model.MechanicalForgettingDeferredLimitReason
		} else if ageUS >= proposalExpireUS {
			reason = model.MechanicalForgettingExpiredReason
		}
		if reason == "" {
			continue
		}

		closed, ok := buildMechanicalRejectSuccessor(prop, reason, nowUS)
		if !ok {
			continue
		}
		plan.ProposalExpirations = append(plan.ProposalExpirations, ProposalExpiration{
			Original: prop,
			Rejected: closed,
			Reason:   reason,
		})
		expiredProposalIDs[prop.ProposalID] = struct{}{}
		plan.ProposalAuditPrune = append(plan.ProposalAuditPrune, prop.ProposalID)
	}

	ephemeralDormantUS := durationToUS(cfg.ForgettingEphemeralDormantAfter)
	fadeAfterUS := durationToUS(cfg.ForgettingAtomFadeAfter)
	atomDormantUS := durationToUS(cfg.ForgettingAtomDormantAfter)
	extendedDormantUS := durationToUS(cfg.ForgettingAtomExtendedDormantAfter)
	weakBonusUS := durationToUS(cfg.ForgettingWeakRefreshBonus)
	maxStreak := int64(cfg.ForgettingWeakRefreshMaxStreak)
	maxPenaltyPct := cfg.ForgettingFadeMaxPenaltyPct
	minPenaltyBps := minPenaltyBpsForPct(maxPenaltyPct)

	governedKeys := make(map[Key]struct{})

	// 2 & 3. Class 2 (Closed Ephemeral Atoms) & Class 3 (Descriptive Repo/Open-Scope Atoms).
	for _, atom := range in.Atoms {
		if !isGovernedAtom(atom, in.ActiveCoreAtoms, in.DeletedAtoms, in.PurgedRepositories) {
			continue
		}
		key := Key{ObjectKind: ObjectKindAtom, ObjectID: atom.AtomID}
		governedKeys[key] = struct{}{}

		prevPtr, hasPrev := lookupVitality(in.ExistingVitality, key)
		var base store.MemoryVitality
		if hasPrev {
			base = cloneVitality(*prevPtr)
		} else {
			base = freshActiveVitality(ObjectKindAtom, atom.AtomID, nowUS)
		}

		closedAt, hasClosedScope := closedScopeTimestamp(atom, in.TerminalTasks, in.ClosedWorktrees)
		var next store.MemoryVitality
		if hasClosedScope {
			// Class 2: Closed ephemeral Task/Worktree atom — no weak-hit credit, no fading stage.
			anchor := max(atom.CreatedAtUS, closedAt, base.LastStrongUseAtUS, base.LastCorroboratedAtUS, base.ManualWakeAtUS)
			idle := satSubNonNegInt64(nowUS, anchor)
			if idle >= ephemeralDormantUS {
				next = transitionEntry(base, StateDormant, minPenaltyBps, ReasonScopeClosed, nowUS)
			} else {
				next = transitionEntry(base, StateActive, FullFadeBps, "", nowUS)
			}
		} else {
			// Class 3: Descriptive repo / open-scope atom — 7d -> 30d/60d linear fade + 3x3d weak-hit cap.
			anchor := max(atom.CreatedAtUS, base.LastStrongUseAtUS, base.LastCorroboratedAtUS, base.ManualWakeAtUS)
			var weakCredit int64
			if base.State != StateDormant && maxStreak > 0 && base.WeakStreak > 0 {
				streak := min(base.WeakStreak, maxStreak)
				weakCredit = satMulInt64(streak, weakBonusUS)
			}
			effectiveIdle := satSubNonNegInt64(satSubNonNegInt64(nowUS, anchor), weakCredit)
			dormantThreshold := atomDormantUS
			if base.StrongUseCount >= int64(cfg.ForgettingAtomExtensionMinStrongUses) {
				dormantThreshold = extendedDormantUS
			}
			if effectiveIdle >= dormantThreshold {
				next = transitionEntry(base, StateDormant, minPenaltyBps, ReasonIdleExpired, nowUS)
			} else if effectiveIdle >= fadeAfterUS {
				bps := ComputeFadeBps(effectiveIdle, fadeAfterUS, dormantThreshold, maxPenaltyPct)
				next = transitionEntry(base, StateFading, bps, "", nowUS)
			} else {
				next = transitionEntry(base, StateActive, FullFadeBps, "", nowUS)
			}
		}

		if shouldPersistVitality(prevPtr, next) {
			plan.VitalityUpdates = append(plan.VitalityUpdates, next)
		}
	}

	// 4. Class 4 — Governed Probationary Procedures (ActiveStable is Exemption #5).
	probDormantUS := durationToUS(cfg.ForgettingProbationaryDormantAfter)
	minNoPos := uint32(cfg.ForgettingProbationaryMinUsagesNoPos)
	for _, item := range in.ProbationaryProcs {
		proc := item.Procedure
		if _, deleted := in.DeletedProcedures[proc.ProcedureID]; deleted {
			continue
		}
		if proc.RepositoryID != nil {
			if _, purged := in.PurgedRepositories[*proc.RepositoryID]; purged {
				continue
			}
		}
		key := Key{ObjectKind: ObjectKindProcedure, ObjectID: proc.ProcedureID}
		governedKeys[key] = struct{}{}

		prevPtr, hasPrev := lookupVitality(in.ExistingVitality, key)
		var base store.MemoryVitality
		if hasPrev {
			base = cloneVitality(*prevPtr)
		} else {
			base = freshActiveVitality(ObjectKindProcedure, proc.ProcedureID, nowUS)
		}

		// Sync usage telemetry from procedure_usages.
		if item.LastExecUS > base.LastStrongUseAtUS {
			base.LastStrongUseAtUS = item.LastExecUS
			base.WeakStreak = 0
		}
		if int64(item.PositiveCount) > base.StrongUseCount {
			base.StrongUseCount = int64(item.PositiveCount)
		}

		anchor := max(proc.CreatedAtUS, base.LastStrongUseAtUS, base.LastCorroboratedAtUS, base.ManualWakeAtUS)
		var weakCredit int64
		if base.State != StateDormant && maxStreak > 0 && base.WeakStreak > 0 {
			streak := min(base.WeakStreak, maxStreak)
			weakCredit = satMulInt64(streak, weakBonusUS)
		}
		effectiveIdle := satSubNonNegInt64(satSubNonNegInt64(nowUS, anchor), weakCredit)

		var next store.MemoryVitality
		if item.ExecutedCount >= minNoPos && item.PositiveCount == 0 {
			next = transitionEntry(base, StateDormant, minPenaltyBps, ReasonProbationaryNoPositive, nowUS)
		} else if effectiveIdle >= probDormantUS {
			next = transitionEntry(base, StateDormant, minPenaltyBps, ReasonProbationaryIdle, nowUS)
		} else if effectiveIdle >= fadeAfterUS || (item.ExecutedCount > 0 && item.PositiveCount == 0) {
			idleBps := ComputeFadeBps(effectiveIdle, fadeAfterUS, probDormantUS, maxPenaltyPct)
			var extraPenaltyBps uint16
			if item.PositiveCount == 0 {
				raw := uint64(item.ExecutedCount) * uint64(ProbationaryExtraPenaltyStepBps)
				if raw > uint64(ProbationaryExtraPenaltyCapBps) {
					extraPenaltyBps = ProbationaryExtraPenaltyCapBps
				} else {
					extraPenaltyBps = uint16(raw)
				}
			}
			bps := satSubU16(idleBps, extraPenaltyBps)
			if bps < minPenaltyBps {
				bps = minPenaltyBps
			}
			next = transitionEntry(base, StateFading, bps, "", nowUS)
		} else {
			next = transitionEntry(base, StateActive, FullFadeBps, "", nowUS)
		}

		if shouldPersistVitality(prevPtr, next) {
			plan.VitalityUpdates = append(plan.VitalityUpdates, next)
		}
	}

	// Prune vitality entries for objects that became exempt, terminal, deleted, or purged.
	for key := range in.ExistingVitality {
		if _, ok := governedKeys[key]; !ok {
			plan.VitalityPrune = append(plan.VitalityPrune, key)
		}
	}
	sort.Slice(plan.VitalityPrune, func(i, j int) bool {
		if plan.VitalityPrune[i].ObjectKind != plan.VitalityPrune[j].ObjectKind {
			return plan.VitalityPrune[i].ObjectKind < plan.VitalityPrune[j].ObjectKind
		}
		return plan.VitalityPrune[i].ObjectID < plan.VitalityPrune[j].ObjectID
	})

	// Prune proposal_audits for closed/missing proposals while PRESERVING Deferred proposals!
	prunedAuditSet := make(map[string]struct{}, len(plan.ProposalAuditPrune))
	for _, id := range plan.ProposalAuditPrune {
		prunedAuditSet[id] = struct{}{}
	}
	for proposalID := range in.ExistingAudits {
		if _, keep := openProposalIDs[proposalID]; !keep {
			if _, already := prunedAuditSet[proposalID]; !already {
				prunedAuditSet[proposalID] = struct{}{}
				plan.ProposalAuditPrune = append(plan.ProposalAuditPrune, proposalID)
			}
		}
	}
	sort.Strings(plan.ProposalAuditPrune)

	// Build live_negative_pair_ids for deep_dream_negative_pairs pruning.
	for id := range openProposalIDs {
		if _, expired := expiredProposalIDs[id]; !expired {
			plan.LiveNegativePairIDs[id] = struct{}{}
		}
	}
	for _, atom := range in.Atoms {
		if atom.LifecycleStatus != string(model.AtomLifecycleActive) {
			continue
		}
		if _, deleted := in.DeletedAtoms[atom.AtomID]; deleted {
			continue
		}
		if atom.RepositoryID != nil {
			if _, purged := in.PurgedRepositories[*atom.RepositoryID]; purged {
				continue
			}
		}
		plan.LiveNegativePairIDs[atom.AtomID] = struct{}{}
	}
	for procID := range in.SearchableProcIDs {
		if _, deleted := in.DeletedProcedures[procID]; !deleted {
			plan.LiveNegativePairIDs[procID] = struct{}{}
		}
	}

	return plan
}

// isGovernedAtom enforces hard exemptions #1-#4 (UserExplicit, Normative, Global, Active CoreMembership)
// plus active lifecycle, deletion tombstone, and purged repository exclusions.
func isGovernedAtom(
	atom store.Atom,
	activeCoreAtoms map[string]struct{},
	deletedAtoms map[string]struct{},
	purgedRepos map[string]struct{},
) bool {
	if atom.LifecycleStatus != string(model.AtomLifecycleActive) {
		return false
	}
	// Exemption #1: UserExplicit (plus non-AgentInferred authorities such as project_policy / objective_evidence).
	if atom.Authority != string(model.AuthorityAgentInferred) {
		return false
	}
	// Exemption #2: Normative atoms (Constraint, Decision, etc.).
	if !model.AtomKind(atom.Kind).IsDescriptive() {
		return false
	}
	// Exemption #3: AtomScope::Global.
	if atom.ScopeKind == string(model.ScopeGlobal) {
		return false
	}
	// Exemption #4: Active CoreMembership.
	if _, isCore := activeCoreAtoms[atom.AtomID]; isCore {
		return false
	}
	if _, deleted := deletedAtoms[atom.AtomID]; deleted {
		return false
	}
	if atom.RepositoryID != nil {
		if _, purged := purgedRepos[*atom.RepositoryID]; purged {
			return false
		}
	}
	return true
}

// isExplicitAgentAdd detects Exemption #7: AtomProposalPayload::Create containing AtomProvenance::AgentClaimed.
func isExplicitAgentAdd(prop store.Proposal) bool {
	if prop.TargetKind != string(model.ProposalTargetAtom) || prop.Operation != string(model.ProposalOpCreate) {
		return false
	}
	raw := strings.TrimSpace(prop.PayloadJSON)
	if raw == "" || raw == "{}" {
		return false
	}
	// Case 1: Full model.RevisionProposal JSON.
	var full model.RevisionProposal
	if json.Unmarshal([]byte(raw), &full) == nil &&
		full.Payload.Kind == model.ProposalTargetAtom &&
		full.Payload.Atom != nil &&
		full.Payload.Atom.Operation == model.ProposalOpCreate &&
		full.Payload.Atom.Draft != nil {
		return slices.Contains(full.Payload.Atom.Draft.Provenance, model.ProvenanceAgentClaimed)
	}
	// Case 2: Bare model.ProposalPayload JSON.
	var payload model.ProposalPayload
	if json.Unmarshal([]byte(raw), &payload) == nil &&
		payload.Kind == model.ProposalTargetAtom &&
		payload.Atom != nil &&
		payload.Atom.Operation == model.ProposalOpCreate &&
		payload.Atom.Draft != nil {
		return slices.Contains(payload.Atom.Draft.Provenance, model.ProvenanceAgentClaimed)
	}
	// Case 3: Direct model.AtomProposalPayload JSON.
	var atomPayload model.AtomProposalPayload
	if json.Unmarshal([]byte(raw), &atomPayload) == nil &&
		atomPayload.Operation == model.ProposalOpCreate &&
		atomPayload.Draft != nil {
		return slices.Contains(atomPayload.Draft.Provenance, model.ProvenanceAgentClaimed)
	}
	return false
}

func buildMechanicalRejectSuccessor(prop store.Proposal, reason string, nowUS int64) (store.Proposal, bool) {
	// Hard belt-and-suspenders guard: User proposals are NEVER mechanically rejected.
	if prop.CreatedBy != string(model.ProposalCreatedByAgent) {
		return store.Proposal{}, false
	}
	newRevID := model.NewRevisionID()
	reviewedAt := max(nowUS, prop.CreatedAtUS)
	reasonCopy := reason

	// Full model.RevisionProposal JSON path: enforce model.ValidateSuccessor verbatim.
	raw := strings.TrimSpace(prop.PayloadJSON)
	if raw != "" && raw != "{}" {
		var orig model.RevisionProposal
		if err := json.Unmarshal([]byte(raw), &orig); err == nil && orig.ProposalID != "" {
			closed := orig
			closed.ProposalRevisionID = newRevID
			parentRev := orig.ProposalRevisionID
			closed.ParentProposalRevisionID = &parentRev
			closed.Status = model.ProposalStatusRejected
			closed.WaitingOn = make(codec.NonNilSlice[model.ProposalWaitingOn], 0)
			closed.Acceptance = nil
			closed.ReviewReason = &reasonCopy
			closed.ReviewedAtUS = &reviewedAt
			if err := orig.ValidateSuccessor(closed); err != nil {
				return store.Proposal{}, false
			}
			encoded, err := codec.MarshalCanonical(closed)
			if err != nil {
				return store.Proposal{}, false
			}
			out := prop
			out.ProposalRevisionID = newRevID.String()
			out.IsCurrent = true
			out.Status = string(model.ProposalStatusRejected)
			out.AcceptanceAuthority = nil
			out.ReviewReason = &reasonCopy
			out.OccurredAtUS = max(nowUS, prop.OccurredAtUS)
			out.IngestedAtUS = nowUS
			out.UpdatedSeq = 0
			out.PayloadJSON = string(encoded)
			return out, true
		}
	}

	// Lightweight row fallback (e.g. minimal store.Proposal row with PayloadJSON="{}").
	out := prop
	out.ProposalRevisionID = newRevID.String()
	out.IsCurrent = true
	out.Status = string(model.ProposalStatusRejected)
	out.AcceptanceAuthority = nil
	out.ReviewReason = &reasonCopy
	out.OccurredAtUS = max(nowUS, prop.OccurredAtUS)
	out.IngestedAtUS = nowUS
	out.UpdatedSeq = 0
	return out, true
}

func closedScopeTimestamp(
	atom store.Atom,
	terminalTasks map[string]int64,
	closedWorktrees map[string]int64,
) (int64, bool) {
	switch atom.ScopeKind {
	case string(model.ScopeTask):
		if atom.TaskID != nil {
			if ts, ok := terminalTasks[*atom.TaskID]; ok {
				return ts, true
			}
		}
	case string(model.ScopeWorktree):
		if atom.WorktreeID != nil {
			if ts, ok := closedWorktrees[*atom.WorktreeID]; ok {
				return ts, true
			}
		}
	}
	return 0, false
}

func isProposalOpenOrDeferred(status string) bool {
	return status == string(model.ProposalStatusPending) ||
		status == string(model.ProposalStatusValidating) ||
		status == string(model.ProposalStatusDeferred)
}

func isTerminalTaskLifecycle(lifecycle string) bool {
	return lifecycle == "completed" || lifecycle == "abandoned" || lifecycle == "superseded"
}

func isClosedWorktreeLifecycle(lifecycle string) bool {
	return lifecycle == "archived" || lifecycle == "removed" || lifecycle == "pruned"
}

func freshActiveVitality(kind, objectID string, nowUS int64) store.MemoryVitality {
	return store.MemoryVitality{
		ObjectKind:        kind,
		ObjectID:          objectID,
		State:             StateActive,
		FadeMultiplierBPS: int64(FullFadeBps),
		UpdatedAtUS:       nowUS,
	}
}

func transitionEntry(
	entry store.MemoryVitality,
	state string,
	fadeBps uint16,
	dormantReason string,
	nowUS int64,
) store.MemoryVitality {
	out := cloneVitality(entry)
	switch state {
	case StateDormant:
		if out.State != StateDormant {
			ts := nowUS
			out.DormantAtUS = &ts
		}
		if dormantReason != "" {
			r := dormantReason
			out.DormantReason = &r
		}
	default:
		out.DormantAtUS = nil
		out.DormantReason = nil
	}
	out.State = state
	out.FadeMultiplierBPS = int64(fadeBps)
	out.UpdatedAtUS = nowUS
	return out
}

func shouldPersistVitality(prev *store.MemoryVitality, next store.MemoryVitality) bool {
	if prev == nil {
		return next.State != StateActive ||
			next.FadeMultiplierBPS != int64(FullFadeBps) ||
			next.StrongUseCount > 0 ||
			next.LastStrongUseAtUS > 0
	}
	return prev.State != next.State ||
		prev.FadeMultiplierBPS != next.FadeMultiplierBPS ||
		!equalStringPtr(prev.DormantReason, next.DormantReason) ||
		prev.LastStrongUseAtUS != next.LastStrongUseAtUS ||
		prev.StrongUseCount != next.StrongUseCount ||
		prev.WeakStreak != next.WeakStreak
}

func equalStringPtr(a, b *string) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

func lookupVitality(m map[Key]store.MemoryVitality, key Key) (*store.MemoryVitality, bool) {
	if len(m) == 0 {
		return nil, false
	}
	v, ok := m[key]
	if !ok {
		return nil, false
	}
	return &v, true
}

func auditInfoFromMap(audits map[string]store.ProposalAudit, proposalID, proposalRevisionID string) ProposalAuditInfo {
	if len(audits) == 0 {
		return ProposalAuditInfo{}
	}
	rec, ok := audits[proposalID]
	if !ok {
		return ProposalAuditInfo{}
	}
	info := ProposalAuditInfo{
		RecurrenceCount:  rec.RecurrenceCount,
		LastRecurredAtUS: rec.LastRecurredAtUS,
	}
	if rec.ProposalRevisionID == proposalRevisionID {
		info.IgnoreCount = rec.DeepDreamIgnoreCount
	}
	return info
}
