package repo

import (
	"slices"
	"strings"

	"evertrace/internal/model"
)

// ResolutionKind classifies the outcome of resolving GitProbeEvidence against current state.
type ResolutionKind string

const (
	ResolutionCreate      ResolutionKind = "create"
	ResolutionSuccessor   ResolutionKind = "successor"
	ResolutionCorrection  ResolutionKind = "correction"
	ResolutionAmbiguous   ResolutionKind = "ambiguous"
	ResolutionNoDelta     ResolutionKind = "no_delta"
	ResolutionUnavailable ResolutionKind = "unavailable"
)

// PathHint is a non-persisted hint returned when a candidate path could not be probed.
type PathHint struct {
	Path         string
	Reason       ProbeUnavailableReason
	EvidenceRefs []string
	OccurredAtUs int64
}

// RepositoryResolution carries the resulting entities and transitions from resolution.
type RepositoryResolution struct {
	Kind         ResolutionKind
	Detail       string
	PathHint     *PathHint
	Repositories []RepositoryInstance
	Worktrees    []WorktreeInstance
	Snapshots    []WorktreeSnapshot
	Transitions  []WorktreeTransition
	Integrations []IntegrationEvent
}

func emptyResolution(kind ResolutionKind, detail string) RepositoryResolution {
	return RepositoryResolution{Kind: kind, Detail: detail}
}

func unavailableResolution(reason ProbeUnavailableReason, evidence *GitProbeEvidence) RepositoryResolution {
	return RepositoryResolution{
		Kind: ResolutionUnavailable,
		PathHint: &PathHint{
			Path:         evidence.CandidatePath,
			Reason:       reason,
			EvidenceRefs: slices.Clone(evidence.EvidenceRefs),
			OccurredAtUs: evidence.OccurredAtUs,
		},
	}
}

// RepositoryResolveInput supplies the current view and probe evidence to ResolveRepository.
type RepositoryResolveInput struct {
	View            *RepositoryCurrentView
	Evidence        *GitProbeEvidence
	DerivedFromHint *model.RepositoryID
}

// ResolveRepository resolves probe evidence against the current repository/worktree view.
func ResolveRepository(input RepositoryResolveInput) (RepositoryResolution, error) {
	return ResolveRepositoryWithIncompleteHistory(input, nil)
}

// ResolveRepositoryWithIncompleteHistory resolves probe evidence while accounting
// for repositories whose historical HEAD list is known to be incomplete.
func ResolveRepositoryWithIncompleteHistory(
	input RepositoryResolveInput,
	incompleteHistory map[model.RepositoryID]struct{},
) (RepositoryResolution, error) {
	if input.View == nil || input.Evidence == nil {
		return RepositoryResolution{}, ErrInvalidInput
	}
	ev := input.Evidence
	if ev.ProbeSchemaVersion != GitProbeSchemaVersion || len(ev.EvidenceRefs) == 0 || ev.OccurredAtUs < 0 {
		return RepositoryResolution{}, ErrInvalidEvidence
	}
	if ev.UnavailableReason != nil {
		return resolveUnavailable(input, *ev.UnavailableReason), nil
	}
	return resolveEstablished(input, incompleteHistory)
}

// ResolveRepositorySourceStart records a source's start-time path/snapshot boundary proof.
func ResolveRepositorySourceStart(input RepositoryResolveInput, sourceRef string) (RepositoryResolution, error) {
	res, err := ResolveRepository(input)
	if err != nil {
		return RepositoryResolution{}, err
	}
	return completeRepositorySourceStart(input, sourceRef, res)
}

func completeRepositorySourceStart(
	input RepositoryResolveInput,
	sourceRef string,
	res RepositoryResolution,
) (RepositoryResolution, error) {
	ev := input.Evidence
	if sourceRef == "" || !slices.Contains(ev.EvidenceRefs, sourceRef) {
		return RepositoryResolution{}, ErrInvalidEvidence
	}
	if ev.UnavailableReason != nil {
		return RepositoryResolution{}, ErrInsufficientEvidence
	}
	if res.Kind != ResolutionCreate && res.Kind != ResolutionSuccessor && res.Kind != ResolutionNoDelta {
		return RepositoryResolution{}, ErrInsufficientEvidence
	}
	var repository *RepositoryInstance
	if len(res.Repositories) > 0 {
		repository = &res.Repositories[0]
	} else {
		repository = establishedIdentityRepository(input)
	}
	if repository == nil {
		return RepositoryResolution{}, ErrInsufficientEvidence
	}
	if !equalOptFS(repository.CommonDirFilesystem, ev.CommonDirFilesystem) ||
		repository.ObjectFormat != ev.ObjectFormat ||
		!equalStrOpt(repository.GitCommonDirPath, ev.CommonDir) {
		return RepositoryResolution{}, ErrInsufficientEvidence
	}
	repoID := repository.RepositoryID
	if ev.WorktreeRoot == nil {
		return RepositoryResolution{}, ErrInvalidEvidence
	}
	root := *ev.WorktreeRoot
	ce, err := candidateEntry(ev, root)
	if err != nil || ce.GitDir == nil {
		return RepositoryResolution{}, ErrInvalidEvidence
	}
	admin := *ce.GitDir

	var candidates []WorktreeInstance
	resWTIDs := make(map[model.WorktreeID]struct{}, len(res.Worktrees))
	for _, wt := range res.Worktrees {
		resWTIDs[wt.WorktreeInstanceID] = struct{}{}
		if wt.RepositoryInstanceID == repoID &&
			wt.Lifecycle == LifecycleActive &&
			wt.CurrentPath != nil && *wt.CurrentPath == root &&
			adminMatches(wt, admin, input.View, repoID, ev) {
			candidates = append(candidates, wt)
		}
	}
	for _, wt := range input.View.Worktrees {
		if _, overridden := resWTIDs[wt.WorktreeInstanceID]; overridden {
			continue
		}
		if wt.RepositoryInstanceID == repoID &&
			wt.Lifecycle == LifecycleActive &&
			wt.CurrentPath != nil && *wt.CurrentPath == root &&
			adminMatches(wt, admin, input.View, repoID, ev) {
			candidates = append(candidates, wt)
		}
	}
	if len(candidates) != 1 {
		return RepositoryResolution{}, ErrInsufficientEvidence
	}
	candidate := candidates[0]
	candID := candidate.WorktreeInstanceID
	at := ev.OccurredAtUs

	pathClosed := func(wt WorktreeInstance) bool {
		for _, obs := range wt.PathHistory {
			if obs.Path == root &&
				obs.FirstObservedAtUs <= at &&
				at <= obs.LastObservedAtUs &&
				slices.Contains(obs.EvidenceRefs, sourceRef) {
				return true
			}
		}
		return false
	}
	atBoundary := func(snap WorktreeSnapshot) bool {
		return snap.WorktreeInstanceID == candID &&
			snap.CapturedAtUs == at &&
			slices.Contains(snap.EvidenceRefs, sourceRef)
	}

	var recorded []WorktreeSnapshot
	for _, snap := range input.View.Snapshots {
		if atBoundary(snap) {
			recorded = append(recorded, snap)
		}
	}
	if len(recorded) > 0 {
		if len(recorded) > 1 || !snapshotMatchesEvidence(recorded[0], ev) {
			return RepositoryResolution{}, ErrInvalidEvidence
		}
		curWT, ok := input.View.Worktrees[candID]
		if !ok || !pathClosed(curWT) {
			return RepositoryResolution{}, ErrInsufficientEvidence
		}
		return emptyResolution(ResolutionNoDelta, ""), nil
	}
	if curWT, ok := input.View.Worktrees[candID]; ok && at < curWT.RecordedAtUs {
		return RepositoryResolution{}, ErrInsufficientEvidence
	}

	var snapshotID model.WorktreeSnapshotID
	foundSnap := false
	for _, snap := range res.Snapshots {
		if atBoundary(snap) {
			if !snapshotMatchesEvidence(snap, ev) {
				return RepositoryResolution{}, ErrInvalidEvidence
			}
			snapshotID = snap.WorktreeSnapshotID
			foundSnap = true
			break
		}
	}
	if !foundSnap {
		snap, err := snapshotFromEvidence(candID, ev)
		if err != nil {
			return RepositoryResolution{}, err
		}
		snapshotID = snap.WorktreeSnapshotID
		res.Snapshots = append(res.Snapshots, snap)
	}

	wtIdx := -1
	for i := range res.Worktrees {
		if res.Worktrees[i].WorktreeInstanceID == candID {
			wtIdx = i
			break
		}
	}
	if wtIdx < 0 {
		succ := cloneWorktree(candidate)
		prev := candidate.WorktreeRevision
		succ.WorktreeRevision = candidate.WorktreeRevision + 1
		succ.PredecessorRevision = &prev
		succ.RecordedAtUs = at
		res.Worktrees = append(res.Worktrees, succ)
		wtIdx = len(res.Worktrees) - 1
	}
	sid := snapshotID
	res.Worktrees[wtIdx].CurrentSnapshotID = &sid
	if !pathClosed(res.Worktrees[wtIdx]) {
		res.Worktrees[wtIdx].PathHistory = append(res.Worktrees[wtIdx].PathHistory, pathObservation(root, ev))
	}
	if err := res.Worktrees[wtIdx].Validate(); err != nil {
		return RepositoryResolution{}, err
	}
	finalizeResolutionKind(&res)
	return res, nil
}

func establishedIdentityRepository(input RepositoryResolveInput) *RepositoryInstance {
	var found *RepositoryInstance
	for _, r := range input.View.Repositories {
		if equalOptFS(r.CommonDirFilesystem, input.Evidence.CommonDirFilesystem) &&
			candidateContinuityPositive(input, r) {
			if found != nil {
				return nil
			}
			cp := r
			found = &cp
		}
	}
	return found
}

func resolveUnavailable(input RepositoryResolveInput, reason ProbeUnavailableReason) RepositoryResolution {
	ev := input.Evidence
	var knownWT *WorktreeInstance
	for _, wt := range input.View.Worktrees {
		if !wt.Lifecycle.IsTerminal() && wt.CurrentPath != nil && *wt.CurrentPath == ev.CandidatePath {
			cp := wt
			knownWT = &cp
			break
		}
	}
	switch reason {
	case ReasonTrustDenied:
		if knownWT != nil {
			return emptyResolution(ResolutionNoDelta, "trust_denied")
		}
		return unavailableResolution(reason, ev)
	case ReasonPathMissing:
		if knownWT == nil {
			return unavailableResolution(reason, ev)
		}
		if knownWT.Lifecycle == LifecycleMissing {
			return emptyResolution(ResolutionNoDelta, "path_missing")
		}
		res := emptyResolution(ResolutionSuccessor, "")
		succ := worktreeSuccessor(
			*knownWT,
			LifecycleMissing,
			knownWT.CurrentPath,
			knownWT.GitAdminPathHistory,
			registrationForMissing(*knownWT),
			knownWT.CurrentSnapshotID,
			nil,
			ev,
		)
		tr := mustTransitionFor(
			succ,
			TransitionWorktreeMissing,
			knownWT.CurrentSnapshotID,
			nil,
			assessmentOf(ev),
			nil,
			input.View.Frontier,
			ev,
		)
		res.Worktrees = append(res.Worktrees, succ)
		res.Transitions = append(res.Transitions, tr)
		return res
	default:
		if knownWT != nil {
			return emptyResolution(ResolutionAmbiguous, "identity_unavailable")
		}
		return unavailableResolution(reason, ev)
	}
}

func resolveEstablished(
	input RepositoryResolveInput,
	incompleteHistory map[model.RepositoryID]struct{},
) (RepositoryResolution, error) {
	ev := input.Evidence
	view := input.View
	if ev.WorktreeRoot == nil {
		return RepositoryResolution{}, ErrInvalidEvidence
	}
	root := *ev.WorktreeRoot
	if ev.CommonDirFilesystem == nil || !ev.ObjectFormat.Valid() {
		return emptyResolution(ResolutionAmbiguous, "identity_evidence_incomplete"), nil
	}
	fs := *ev.CommonDirFilesystem

	var identityMatches []RepositoryInstance
	for _, r := range view.Repositories {
		if r.CommonDirFilesystem != nil && *r.CommonDirFilesystem == fs {
			identityMatches = append(identityMatches, r)
		}
	}
	slices.SortFunc(identityMatches, func(a, b RepositoryInstance) int {
		return strings.Compare(a.RepositoryID.String(), b.RepositoryID.String())
	})
	for _, r := range identityMatches {
		if r.ObjectFormat != ev.ObjectFormat {
			return emptyResolution(ResolutionAmbiguous, "object_format_contradiction"), nil
		}
	}

	if len(identityMatches) == 0 {
		repoRoot, ok := resolveMainRepositoryRoot(ev, root)
		if !ok {
			repoRoot = root
		}
		var pathMatches []RepositoryInstance
		for _, r := range view.Repositories {
			if r.CurrentPath == repoRoot {
				pathMatches = append(pathMatches, r)
			}
		}
		if len(pathMatches) > 1 {
			return emptyResolution(ResolutionAmbiguous, "multiple_identity_claimants"), nil
		}
		if len(pathMatches) == 1 {
			id := pathMatches[0].RepositoryID
			return createRepository(input, root, &id)
		}
		var hint *model.RepositoryID
		if input.DerivedFromHint != nil {
			if _, ok := view.Repositories[*input.DerivedFromHint]; ok {
				h := *input.DerivedFromHint
				hint = &h
			}
		}
		return createRepository(input, root, hint)
	}

	complete := continuityProbeComplete(ev)
	var positive []RepositoryInstance
	if complete {
		for _, r := range identityMatches {
			_, isIncomplete := incompleteHistory[r.RepositoryID]
			if isIncomplete && len(knownRepositoryHeads(view, r.RepositoryID)) == 0 {
				continue
			}
			if (ev.HeadOid != nil || !isIncomplete) && candidateContinuityPositive(input, r) {
				positive = append(positive, r)
			}
		}
	}

	switch len(positive) {
	case 1:
		chosen := positive[0]
		for _, other := range identityMatches {
			if other.RepositoryID != chosen.RepositoryID {
				if _, inc := incompleteHistory[other.RepositoryID]; inc {
					return emptyResolution(ResolutionAmbiguous, "continuity_history_incomplete"), nil
				}
			}
		}
		return resolveExistingRepository(input, chosen, root)
	case 0:
		if !complete {
			return emptyResolution(ResolutionAmbiguous, "continuity_evidence_incomplete"), nil
		}
		for _, r := range identityMatches {
			if _, inc := incompleteHistory[r.RepositoryID]; inc {
				return emptyResolution(ResolutionAmbiguous, "continuity_history_incomplete"), nil
			}
		}
		var derivedFrom *model.RepositoryID
		if len(identityMatches) == 1 {
			id := identityMatches[0].RepositoryID
			derivedFrom = &id
		} else if input.DerivedFromHint != nil {
			if _, ok := view.Repositories[*input.DerivedFromHint]; ok {
				h := *input.DerivedFromHint
				derivedFrom = &h
			}
		}
		return createRepository(input, root, derivedFrom)
	default:
		return emptyResolution(ResolutionAmbiguous, "multiple_identity_claimants"), nil
	}
}

func continuityProbeComplete(ev *GitProbeEvidence) bool {
	for _, om := range ev.Omissions {
		if om.Field == ProbeFieldRefTips || om.Field == ProbeFieldContinuityAncestry {
			return false
		}
	}
	return true
}

func candidateContinuityPositive(input RepositoryResolveInput, repository RepositoryInstance) bool {
	ev := input.Evidence
	knownHeads := knownRepositoryHeads(input.View, repository.RepositoryID)
	if ev.HeadOid != nil {
		if _, ok := knownHeads[ev.HeadOid.String()]; ok {
			return true
		}
		for _, oid := range ev.HeadAncestors {
			if _, ok := knownHeads[oid.String()]; ok {
				return true
			}
		}
		for _, oid := range ev.HeadDescendants {
			if _, ok := knownHeads[oid.String()]; ok {
				return true
			}
		}
		for _, tip := range ev.RefTips {
			if _, ok := knownHeads[tip.Oid.String()]; ok {
				return true
			}
		}
		// Existing unborn repo (zero known heads) advances on its very first commit.
		return len(knownHeads) == 0 && hasUnbornWorktreeSnapshot(input.View, repository.RepositoryID)
	}
	// Unborn repo matches ONLY an existing unborn repo with zero known heads.
	if len(ev.RefTips) > 0 || len(knownHeads) > 0 {
		return false
	}
	return hasUnbornWorktreeSnapshot(input.View, repository.RepositoryID)
}

func hasUnbornWorktreeSnapshot(view *RepositoryCurrentView, repoID model.RepositoryID) bool {
	for _, wt := range view.Worktrees {
		if wt.RepositoryInstanceID != repoID || wt.CurrentSnapshotID == nil {
			continue
		}
		if snap, ok := view.Snapshots[*wt.CurrentSnapshotID]; ok && snap.HeadOid == nil {
			return true
		}
	}
	return false
}

func knownRepositoryHeads(view *RepositoryCurrentView, repoID model.RepositoryID) map[string]struct{} {
	heads := make(map[string]struct{})
	for _, snap := range view.Snapshots {
		if snap.HeadOid == nil {
			continue
		}
		wt, ok := view.Worktrees[snap.WorktreeInstanceID]
		if ok && wt.RepositoryInstanceID == repoID {
			heads[*snap.HeadOid] = struct{}{}
		}
	}
	return heads
}

func resolveExistingRepository(
	input RepositoryResolveInput,
	repository RepositoryInstance,
	root string,
) (RepositoryResolution, error) {
	ev := input.Evidence
	view := input.View
	res := emptyResolution(ResolutionNoDelta, "")

	// Probing a linked worktree MUST NOT trigger RepositoryMoved on the main repo:
	// locate the main root via the worktree entry whose gitdir == common_dir.
	repoRoot, ok := resolveMainRepositoryRoot(ev, root)
	if !ok {
		if ev.CommonDir != nil && repository.GitCommonDirPath == *ev.CommonDir {
			repoRoot = repository.CurrentPath
		} else {
			return RepositoryResolution{}, ErrInvalidEvidence
		}
	}

	if !continuityProbeComplete(ev) {
		return emptyResolution(ResolutionAmbiguous, "continuity_evidence_incomplete"), nil
	}
	if !candidateContinuityPositive(input, repository) {
		id := repository.RepositoryID
		return createRepository(input, root, &id)
	}

	moved := repository.CurrentPath != repoRoot
	remotesChanged := !slices.Equal(repository.RemoteFingerprints, ev.RemoteFingerprints)

	if moved {
		assessment := LineageProven
		history := append(slices.Clone(repository.PathHistory), pathObservation(repoRoot, ev))
		prev := repository.RepositoryRevision
		commonDir := repository.GitCommonDirPath
		if ev.CommonDir != nil {
			commonDir = *ev.CommonDir
		}
		succ := repository
		succ.RepositoryRevision = repository.RepositoryRevision + 1
		succ.PredecessorRevision = &prev
		succ.CurrentPath = repoRoot
		succ.PathHistory = history
		succ.GitCommonDirPath = commonDir
		succ.IdentityEvidenceRefs = unionRefs(repository.IdentityEvidenceRefs, ev.EvidenceRefs)
		succ.RemoteFingerprints = slices.Clone(ev.RemoteFingerprints)
		succ.RecordedAtUs = ev.OccurredAtUs
		if err := succ.Validate(); err != nil {
			return RepositoryResolution{}, err
		}
		res.Repositories = append(res.Repositories, succ)
		res.Kind = ResolutionSuccessor
		res.Detail = "repository_moved"

		anchor := findMainOrAnyWorktree(view, repository.RepositoryID)
		if anchor != nil {
			tr, err := transitionForIDs(
				anchor.WorktreeInstanceID,
				anchor.CurrentSnapshotID,
				anchor.WorktreeInstanceID,
				nil,
				TransitionRepositoryMoved,
				assessment,
				nil,
				view.Frontier,
				ev,
			)
			if err != nil {
				return RepositoryResolution{}, err
			}
			res.Transitions = append(res.Transitions, tr)
		}
		if err := reconcileWorktrees(input, repository.RepositoryID, assessment, true, &res); err != nil {
			return RepositoryResolution{}, err
		}
	} else if remotesChanged {
		prev := repository.RepositoryRevision
		succ := repository
		succ.RepositoryRevision = repository.RepositoryRevision + 1
		succ.PredecessorRevision = &prev
		succ.RemoteFingerprints = slices.Clone(ev.RemoteFingerprints)
		succ.IdentityEvidenceRefs = unionRefs(repository.IdentityEvidenceRefs, ev.EvidenceRefs)
		succ.RecordedAtUs = ev.OccurredAtUs
		if err := succ.Validate(); err != nil {
			return RepositoryResolution{}, err
		}
		res.Repositories = append(res.Repositories, succ)
		res.Kind = ResolutionSuccessor
		if err := reconcileWorktrees(input, repository.RepositoryID, assessmentOf(ev), false, &res); err != nil {
			return RepositoryResolution{}, err
		}
	} else {
		if err := reconcileWorktrees(input, repository.RepositoryID, assessmentOf(ev), false, &res); err != nil {
			return RepositoryResolution{}, err
		}
	}
	finalizeResolutionKind(&res)
	return res, nil
}

func createRepository(
	input RepositoryResolveInput,
	root string,
	derivedFrom *model.RepositoryID,
) (RepositoryResolution, error) {
	ev := input.Evidence
	if ev.CommonDirFilesystem == nil || !ev.ObjectFormat.Valid() || ev.CommonDir == nil {
		return RepositoryResolution{}, ErrInvalidEvidence
	}
	repoRoot, ok := resolveMainRepositoryRoot(ev, root)
	if !ok {
		repoRoot = root
	}
	repoID := model.NewRepositoryID()
	fsCopy := *ev.CommonDirFilesystem
	repository := RepositoryInstance{
		RepositoryID:         repoID,
		RepositoryRevision:   1,
		CurrentPath:          repoRoot,
		PathHistory:          []PathObservation{pathObservation(repoRoot, ev)},
		GitCommonDirPath:     *ev.CommonDir,
		CommonDirFilesystem:  &fsCopy,
		ObjectFormat:         ev.ObjectFormat,
		RemoteFingerprints:   slices.Clone(ev.RemoteFingerprints),
		DerivedFrom:          derivedFrom,
		IdentityEvidenceRefs: slices.Clone(ev.EvidenceRefs),
		RecordedAtUs:         ev.OccurredAtUs,
	}
	if err := repository.Validate(); err != nil {
		return RepositoryResolution{}, err
	}
	res := emptyResolution(ResolutionCreate, "")
	res.Repositories = append(res.Repositories, repository)
	assessment := assessmentOf(ev)
	ce, err := candidateEntry(ev, root)
	if err != nil {
		return RepositoryResolution{}, err
	}
	mainWT, err := createWorktree(&res, input, repoID, *ce, nil, assessment)
	if err != nil {
		return RepositoryResolution{}, err
	}
	if derivedFrom != nil && mainWT != nil {
		if srcWT := findMainOrAnyWorktree(input.View, *derivedFrom); srcWT != nil {
			tr, err := transitionForIDs(
				srcWT.WorktreeInstanceID,
				srcWT.CurrentSnapshotID,
				mainWT.WorktreeInstanceID,
				nil,
				TransitionRepositoryCopied,
				LineagePartial,
				nil,
				input.View.Frontier,
				ev,
			)
			if err != nil {
				return RepositoryResolution{}, err
			}
			res.Transitions = append(res.Transitions, tr)
		}
	}
	for _, entry := range ev.WorktreeEntries {
		if entry.Path == ce.Path || entry.GitDir == nil {
			continue
		}
		if _, err := createWorktree(&res, input, repoID, entry, recreatedFrom(input.View, entry), assessment); err != nil {
			return RepositoryResolution{}, err
		}
	}
	finalizeResolutionKind(&res)
	return res, nil
}

func reconcileWorktrees(
	input RepositoryResolveInput,
	repoID model.RepositoryID,
	repoAssessment LineageAssessment,
	repoMoved bool,
	res *RepositoryResolution,
) error {
	ev := input.Evidence
	view := input.View
	if ev.WorktreeRoot == nil {
		return ErrInvalidEvidence
	}
	root := *ev.WorktreeRoot
	ce, err := candidateEntry(ev, root)
	if err != nil || ce.GitDir == nil {
		return ErrInvalidEvidence
	}

	var known []WorktreeInstance
	for _, wt := range view.Worktrees {
		if wt.RepositoryInstanceID == repoID {
			known = append(known, wt)
		}
	}
	slices.SortFunc(known, func(a, b WorktreeInstance) int {
		return strings.Compare(a.WorktreeInstanceID.String(), b.WorktreeInstanceID.String())
	})

	matchedAdminPaths := make(map[string]struct{})
	candAdmin := *ce.GitDir

	var candMatch *WorktreeInstance
	for i := range known {
		if !known[i].Lifecycle.IsTerminal() && adminMatches(known[i], candAdmin, view, repoID, ev) {
			candMatch = &known[i]
			break
		}
	}
	var candID model.WorktreeID
	if candMatch != nil {
		candID = candMatch.WorktreeInstanceID
		matchedAdminPaths[candAdmin] = struct{}{}
		if err := reconcileExistingWorktree(input, *candMatch, *ce, repoAssessment, res); err != nil {
			return err
		}
	} else {
		if _, err := createWorktree(res, input, repoID, *ce, recreatedFrom(view, *ce), repoAssessment); err != nil {
			return err
		}
	}

	for _, wt := range known {
		if wt.Lifecycle.IsTerminal() || wt.WorktreeInstanceID == candID || len(wt.GitAdminPathHistory) == 0 {
			continue
		}
		admin := wt.GitAdminPathHistory[len(wt.GitAdminPathHistory)-1].Path
		var expectedAdmin *string
		if repoMoved {
			if ev.CommonDir != nil {
				rebased := rebaseAdminPath(admin, view, repoID, *ev.CommonDir)
				expectedAdmin = &rebased
			}
		} else {
			a := admin
			expectedAdmin = &a
		}

		var entry *WorktreeAdminEntry
		if expectedAdmin != nil {
			for i := range ev.WorktreeEntries {
				if ev.WorktreeEntries[i].GitDir != nil && *ev.WorktreeEntries[i].GitDir == *expectedAdmin {
					entry = &ev.WorktreeEntries[i]
					break
				}
			}
		}
		if entry == nil && !repoMoved && wt.CurrentPath != nil {
			for i := range ev.WorktreeEntries {
				if ev.WorktreeEntries[i].Prunable && ev.WorktreeEntries[i].Path == *wt.CurrentPath {
					entry = &ev.WorktreeEntries[i]
					break
				}
			}
		}

		if entry != nil {
			if entry.GitDir != nil {
				matchedAdminPaths[*entry.GitDir] = struct{}{}
			}
			if entry.Prunable {
				if wt.Lifecycle == LifecycleActive {
					succ := worktreeSuccessor(
						wt,
						LifecycleMissing,
						wt.CurrentPath,
						wt.GitAdminPathHistory,
						RegistrationPrunable,
						wt.CurrentSnapshotID,
						nil,
						ev,
					)
					tr := mustTransitionFor(succ, TransitionWorktreeMissing, wt.CurrentSnapshotID, nil, LineageProven, nil, view.Frontier, ev)
					res.Worktrees = append(res.Worktrees, succ)
					res.Transitions = append(res.Transitions, tr)
				}
			} else if wt.CurrentPath == nil || entry.Path != *wt.CurrentPath {
				adminHist := slices.Clone(wt.GitAdminPathHistory)
				if expectedAdmin != nil && *expectedAdmin != admin {
					adminHist = append(adminHist, pathObservation(*expectedAdmin, ev))
				}
				pathHist := append(slices.Clone(wt.PathHistory), pathObservation(entry.Path, ev))
				prev := wt.WorktreeRevision
				p := entry.Path
				succ := cloneWorktree(wt)
				succ.WorktreeRevision = wt.WorktreeRevision + 1
				succ.PredecessorRevision = &prev
				succ.Lifecycle = LifecycleActive
				succ.CurrentPath = &p
				succ.PathHistory = pathHist
				succ.GitAdminPathHistory = adminHist
				succ.GitRegistrationState = registrationOf(*entry)
				succ.RecordedAtUs = ev.OccurredAtUs
				if err := succ.Validate(); err != nil {
					return err
				}
				tr := mustTransitionFor(succ, TransitionPathMoved, wt.CurrentSnapshotID, nil, LineageProven, nil, view.Frontier, ev)
				res.Worktrees = append(res.Worktrees, succ)
				res.Transitions = append(res.Transitions, tr)
			}
		} else {
			// Terminal Removed/Pruned requires BOTH complete worktree list AND
			// confirmed absent admin directory on disk.
			if !ev.WorktreeListComplete || expectedAdmin == nil {
				continue
			}
			var adminProbe *AdminPathProbe
			for i := range ev.AdminPathProbes {
				if ev.AdminPathProbes[i].Path == *expectedAdmin {
					adminProbe = &ev.AdminPathProbes[i]
					break
				}
			}
			if adminProbe != nil && !adminProbe.Present {
				terminal := LifecycleRemoved
				kind := TransitionWorktreeRemoved
				if wt.GitRegistrationState == RegistrationPrunable {
					terminal = LifecyclePruned
					kind = TransitionWorktreePruned
				}
				termRef := ev.EvidenceRefs[0]
				succ := worktreeSuccessor(
					wt,
					terminal,
					nil,
					wt.GitAdminPathHistory,
					RegistrationAbsent,
					wt.CurrentSnapshotID,
					&termRef,
					ev,
				)
				tr := mustTransitionFor(succ, kind, wt.CurrentSnapshotID, nil, LineageProven, nil, view.Frontier, ev)
				res.Worktrees = append(res.Worktrees, succ)
				res.Transitions = append(res.Transitions, tr)
			}
		}
	}

	for _, entry := range ev.WorktreeEntries {
		if entry.GitDir == nil || entry.Path == root {
			continue
		}
		if _, matched := matchedAdminPaths[*entry.GitDir]; matched {
			continue
		}
		alreadyKnown := false
		for _, wt := range known {
			if !wt.Lifecycle.IsTerminal() && len(wt.GitAdminPathHistory) > 0 &&
				wt.GitAdminPathHistory[len(wt.GitAdminPathHistory)-1].Path == *entry.GitDir {
				alreadyKnown = true
				break
			}
		}
		if alreadyKnown {
			continue
		}
		if prevTerminal := recreatedFrom(view, entry); prevTerminal != nil {
			if _, err := createWorktree(res, input, repoID, entry, prevTerminal, repoAssessment); err != nil {
				return err
			}
		}
	}
	return nil
}

func reconcileExistingWorktree(
	input RepositoryResolveInput,
	current WorktreeInstance,
	entry WorktreeAdminEntry,
	repoAssessment LineageAssessment,
	res *RepositoryResolution,
) error {
	ev := input.Evidence
	view := input.View
	currentAdmin := ""
	if len(current.GitAdminPathHistory) > 0 {
		currentAdmin = current.GitAdminPathHistory[len(current.GitAdminPathHistory)-1].Path
	}
	entryAdmin := ""
	if entry.GitDir != nil {
		entryAdmin = *entry.GitDir
	}
	pathChanged := current.CurrentPath == nil || *current.CurrentPath != entry.Path
	adminChanged := currentAdmin != entryAdmin
	reg := registrationOf(entry)
	repaired := current.Lifecycle == LifecycleMissing || adminChanged

	var successor *WorktreeInstance
	if current.Lifecycle == LifecycleMissing || pathChanged || adminChanged || current.GitRegistrationState != reg {
		pathHist := slices.Clone(current.PathHistory)
		if pathChanged {
			pathHist = append(pathHist, pathObservation(entry.Path, ev))
		}
		adminHist := slices.Clone(current.GitAdminPathHistory)
		if adminChanged {
			adminHist = append(adminHist, pathObservation(entryAdmin, ev))
		}
		prev := current.WorktreeRevision
		p := entry.Path
		val := cloneWorktree(current)
		val.WorktreeRevision = current.WorktreeRevision + 1
		val.PredecessorRevision = &prev
		val.Lifecycle = LifecycleActive
		val.CurrentPath = &p
		val.PathHistory = pathHist
		val.GitAdminPathHistory = adminHist
		val.GitRegistrationState = reg
		val.RecordedAtUs = ev.OccurredAtUs
		if err := val.Validate(); err != nil {
			return err
		}
		successor = &val
	}

	var curSnap *WorktreeSnapshot
	if current.CurrentSnapshotID != nil {
		if s, ok := view.Snapshots[*current.CurrentSnapshotID]; ok {
			curSnap = &s
		}
	}
	stateChanged := curSnap == nil ||
		!equalOptStrOid(curSnap.HeadOid, ev.HeadOid) ||
		!equalOptStrOid(curSnap.TreeOid, ev.TreeOid) ||
		!equalOptString(curSnap.BranchRef, ev.BranchRef) ||
		ev.DetachedHead == nil || curSnap.DetachedHead != *ev.DetachedHead ||
		!equalOptString(curSnap.TrackedDiffDigest, ev.TrackedDiffDigest) ||
		!equalOptString(curSnap.IndexDigest, ev.IndexDigest) ||
		!equalOptString(curSnap.UntrackedManifestDigest, ev.UntrackedManifestDigest) ||
		curSnap.GitOperation != ev.GitOperation

	var snap *WorktreeSnapshot
	if stateChanged {
		s, err := snapshotFromEvidence(current.WorktreeInstanceID, ev)
		if err != nil {
			return err
		}
		snap = &s
	}

	if snap != nil {
		updated := cloneWorktree(current)
		if successor != nil {
			updated = cloneWorktree(*successor)
		} else {
			prev := current.WorktreeRevision
			updated.WorktreeRevision = current.WorktreeRevision + 1
			updated.PredecessorRevision = &prev
			updated.RecordedAtUs = ev.OccurredAtUs
		}
		sid := snap.WorktreeSnapshotID
		updated.CurrentSnapshotID = &sid
		if err := updated.Validate(); err != nil {
			return err
		}
		if kind, assessment, ok := stateTransition(curSnap, *snap, ev, repoAssessment); ok {
			tr := mustTransitionFor(updated, kind, current.CurrentSnapshotID, &sid, assessment, nil, view.Frontier, ev)
			res.Transitions = append(res.Transitions, tr)
		}
		res.Snapshots = append(res.Snapshots, *snap)
		res.Worktrees = append(res.Worktrees, updated)
	} else if successor != nil {
		kind := TransitionPathMoved
		if repaired {
			kind = TransitionWorktreeRepaired
		}
		if repaired || pathChanged {
			tr := mustTransitionFor(*successor, kind, current.CurrentSnapshotID, nil, LineageProven, nil, view.Frontier, ev)
			res.Transitions = append(res.Transitions, tr)
		}
		res.Worktrees = append(res.Worktrees, *successor)
	}
	return nil
}

func createWorktree(
	res *RepositoryResolution,
	input RepositoryResolveInput,
	repoID model.RepositoryID,
	entry WorktreeAdminEntry,
	recreatedFromID *model.WorktreeID,
	assessment LineageAssessment,
) (*WorktreeInstance, error) {
	ev := input.Evidence
	if entry.GitDir == nil {
		return nil, nil
	}
	gitDir := *entry.GitDir
	kind := WorktreeLinked
	if ev.CommonDir != nil && *ev.CommonDir == gitDir {
		kind = WorktreeMain
	}
	wtID := model.NewWorktreeID()
	var snap *WorktreeSnapshot
	if ev.WorktreeRoot != nil && *ev.WorktreeRoot == entry.Path {
		s, err := snapshotFromEvidence(wtID, ev)
		if err != nil {
			return nil, err
		}
		snap = &s
	}
	p := entry.Path
	var snapID *model.WorktreeSnapshotID
	if snap != nil {
		id := snap.WorktreeSnapshotID
		snapID = &id
	}
	wt := WorktreeInstance{
		WorktreeInstanceID:              wtID,
		WorktreeRevision:                1,
		RepositoryInstanceID:            repoID,
		Kind:                            kind,
		Lifecycle:                       LifecycleActive,
		CurrentPath:                     &p,
		PathHistory:                     []PathObservation{pathObservation(entry.Path, ev)},
		GitAdminPathHistory:             []PathObservation{pathObservation(gitDir, ev)},
		GitRegistrationState:            registrationOf(entry),
		CurrentSnapshotID:               snapID,
		CreatedEventRef:                 ev.EvidenceRefs[0],
		RecreatedFromWorktreeInstanceID: recreatedFromID,
		RecordedAtUs:                    ev.OccurredAtUs,
	}
	if err := wt.Validate(); err != nil {
		return nil, err
	}
	if snap != nil {
		res.Snapshots = append(res.Snapshots, *snap)
	}
	if recreatedFromID != nil {
		var prevSnap *model.WorktreeSnapshotID
		if prevWT, ok := input.View.Worktrees[*recreatedFromID]; ok {
			prevSnap = prevWT.CurrentSnapshotID
		}
		tr, err := transitionForIDs(
			*recreatedFromID,
			prevSnap,
			wt.WorktreeInstanceID,
			nil,
			TransitionWorktreeRecreated,
			assessment,
			nil,
			input.View.Frontier,
			ev,
		)
		if err != nil {
			return nil, err
		}
		res.Transitions = append(res.Transitions, tr)
	}
	res.Worktrees = append(res.Worktrees, wt)
	return &wt, nil
}

// IntegrationEvidence holds typed evidence for resolving cross-worktree integration.
type IntegrationEvidence struct {
	SourceWorktreeInstanceID      model.WorktreeID
	DestinationWorktreeInstanceID model.WorktreeID
	SourceSnapshotID              model.WorktreeSnapshotID
	DestinationSnapshotID         model.WorktreeSnapshotID
	Kind                          IntegrationKind
	Ancestry                      *bool
	AncestryEvidenceRef           string
	HostEventRef                  string
	PatchEquivalenceRefs          []string
	ConflictResolutionDetected    bool
	RevalidatedAnchorRefs         []string
	EvidenceRefs                  []string
	OccurredAtUs                  int64
}

// ResolveIntegration resolves cross-worktree merge or patch integration lineage.
func ResolveIntegration(view *RepositoryCurrentView, ev IntegrationEvidence) (RepositoryResolution, error) {
	if view == nil || len(ev.EvidenceRefs) == 0 || ev.OccurredAtUs < 0 {
		return RepositoryResolution{}, ErrInvalidEvidence
	}
	srcWT, ok := view.Worktrees[ev.SourceWorktreeInstanceID]
	if !ok {
		return RepositoryResolution{}, ErrInvalidInput
	}
	dstWT, ok := view.Worktrees[ev.DestinationWorktreeInstanceID]
	if !ok {
		return RepositoryResolution{}, ErrInvalidInput
	}
	srcSnap, ok := view.Snapshots[ev.SourceSnapshotID]
	if !ok {
		return RepositoryResolution{}, ErrInvalidInput
	}
	dstSnap, ok := view.Snapshots[ev.DestinationSnapshotID]
	if !ok {
		return RepositoryResolution{}, ErrInvalidInput
	}
	if srcSnap.WorktreeInstanceID != srcWT.WorktreeInstanceID ||
		dstSnap.WorktreeInstanceID != dstWT.WorktreeInstanceID ||
		dstWT.CurrentSnapshotID == nil || *dstWT.CurrentSnapshotID != dstSnap.WorktreeSnapshotID {
		return RepositoryResolution{}, ErrInvalidEvidence
	}

	crossRepo := srcWT.RepositoryInstanceID != dstWT.RepositoryInstanceID
	var assessment LineageAssessment
	if ev.Kind.AncestryBased() {
		if ev.Ancestry != nil && !*ev.Ancestry {
			assessment = LineageContradicted
		} else if ev.Ancestry != nil && *ev.Ancestry && ev.HostEventRef != "" {
			if srcSnap.HeadOid != nil && dstSnap.HeadOid != nil {
				if ev.Kind == IntegrationFastForward && *srcSnap.HeadOid != *dstSnap.HeadOid {
					assessment = LineageContradicted
				} else {
					assessment = LineageProven
				}
			} else {
				assessment = LineagePartial
			}
		} else if ev.Ancestry != nil && *ev.Ancestry {
			assessment = LineagePartial
		} else {
			assessment = LineageUnknown
		}
	} else {
		if len(ev.PatchEquivalenceRefs) == 0 {
			return RepositoryResolution{}, ErrInsufficientEvidence
		}
		assessment = LineageProven
	}

	unresolvedConflict := ev.ConflictResolutionDetected && len(ev.RevalidatedAnchorRefs) == 0
	if assessment == LineageProven && (crossRepo || unresolvedConflict) {
		assessment = LineagePartial
	}

	var commitRefs []string
	if ev.Kind.AncestryBased() {
		if srcSnap.HeadOid != nil {
			commitRefs = append(commitRefs, *srcSnap.HeadOid)
		}
		if dstSnap.HeadOid != nil && (len(commitRefs) == 0 || commitRefs[0] != *dstSnap.HeadOid) {
			commitRefs = append(commitRefs, *dstSnap.HeadOid)
		}
		slices.Sort(commitRefs)
		if len(commitRefs) == 0 {
			return RepositoryResolution{}, ErrInsufficientEvidence
		}
	}

	refSet := make(map[string]struct{}, len(ev.EvidenceRefs)+2)
	for _, r := range ev.EvidenceRefs {
		refSet[r] = struct{}{}
	}
	if ev.AncestryEvidenceRef != "" {
		refSet[ev.AncestryEvidenceRef] = struct{}{}
	}
	if ev.HostEventRef != "" {
		refSet[ev.HostEventRef] = struct{}{}
	}
	refs := make([]string, 0, len(refSet))
	for r := range refSet {
		refs = append(refs, r)
	}
	slices.Sort(refs)

	event := IntegrationEvent{
		IntegrationEventID:            model.NewIntegrationEventID(),
		RepositoryInstanceID:          dstWT.RepositoryInstanceID,
		SourceWorktreeInstanceID:      srcWT.WorktreeInstanceID,
		SourceSnapshotID:              srcSnap.WorktreeSnapshotID,
		DestinationWorktreeInstanceID: dstWT.WorktreeInstanceID,
		DestinationSnapshotID:         dstSnap.WorktreeSnapshotID,
		Kind:                          ev.Kind,
		CommitRefs:                    commitRefs,
		PatchEquivalenceRefs:          slices.Clone(ev.PatchEquivalenceRefs),
		ConflictResolutionDetected:    ev.ConflictResolutionDetected,
		RevalidatedAnchorRefs:         slices.Clone(ev.RevalidatedAnchorRefs),
		EvidenceRefs:                  refs,
		Assessment:                    assessment,
	}
	if err := event.Validate(); err != nil {
		return RepositoryResolution{}, err
	}

	trKind := TransitionPatchTransferred
	if ev.Kind.AncestryBased() {
		trKind = TransitionMergeIntegrated
	}
	fromSnap := srcSnap.WorktreeSnapshotID
	toSnap := dstSnap.WorktreeSnapshotID
	tr := WorktreeTransition{
		WorktreeTransitionID:   model.NewWorktreeTransitionID(),
		TransitionRevision:     1,
		FromWorktreeInstanceID: srcWT.WorktreeInstanceID,
		FromSnapshotID:         &fromSnap,
		ToWorktreeInstanceID:   dstWT.WorktreeInstanceID,
		ToSnapshotID:           &toSnap,
		Kind:                   trKind,
		LineageAssessment:      assessment,
		SourceWatermark:        view.Frontier,
		EvidenceRefs:           slices.Clone(refs),
	}
	if err := tr.Validate(); err != nil {
		return RepositoryResolution{}, err
	}

	res := emptyResolution(ResolutionCreate, "")
	res.Integrations = []IntegrationEvent{event}
	res.Transitions = []WorktreeTransition{tr}
	return res, nil
}

// --- resolver helpers ---

func recreatedFrom(view *RepositoryCurrentView, entry WorktreeAdminEntry) *model.WorktreeID {
	for _, wt := range view.Worktrees {
		if wt.Lifecycle.IsTerminal() && len(wt.PathHistory) > 0 &&
			wt.PathHistory[len(wt.PathHistory)-1].Path == entry.Path {
			id := wt.WorktreeInstanceID
			return &id
		}
	}
	return nil
}

func adminMatches(wt WorktreeInstance, candidateAdmin string, view *RepositoryCurrentView, repoID model.RepositoryID, ev *GitProbeEvidence) bool {
	if len(wt.GitAdminPathHistory) == 0 {
		return false
	}
	last := wt.GitAdminPathHistory[len(wt.GitAdminPathHistory)-1].Path
	if last == candidateAdmin {
		return true
	}
	if ev.CommonDir == nil {
		return false
	}
	return rebaseAdminPath(last, view, repoID, *ev.CommonDir) == candidateAdmin
}

func rebaseAdminPath(admin string, view *RepositoryCurrentView, repoID model.RepositoryID, newCommon string) string {
	r, ok := view.Repositories[repoID]
	if !ok || r.GitCommonDirPath == "" {
		return admin
	}
	if rest, has := strings.CutPrefix(admin, r.GitCommonDirPath); has {
		return newCommon + rest
	}
	return admin
}

// resolveMainRepositoryRoot resolves the repository's main checkout path from
// probe evidence. When probing the main checkout (GitDir == CommonDir), that
// path is worktreeRoot. When probing a linked worktree (GitDir != CommonDir),
// it locates the non-prunable worktree entry whose GitDir equals CommonDir.
// Returns ("", false) when probing a linked worktree without a resolvable main
// checkout entry (e.g., bare repo or unavailable main worktree metadata).
func resolveMainRepositoryRoot(ev *GitProbeEvidence, worktreeRoot string) (string, bool) {
	if equalOptString(ev.GitDir, ev.CommonDir) {
		return worktreeRoot, true
	}
	if ev.CommonDir != nil {
		for _, entry := range ev.WorktreeEntries {
			if !entry.Prunable && entry.GitDir != nil && *entry.GitDir == *ev.CommonDir && entry.Path != "" {
				return entry.Path, true
			}
		}
	}
	return "", false
}

func candidateEntry(ev *GitProbeEvidence, root string) (*WorktreeAdminEntry, error) {
	for i := range ev.WorktreeEntries {
		if ev.WorktreeEntries[i].Path == root {
			return &ev.WorktreeEntries[i], nil
		}
	}
	return nil, ErrInvalidEvidence
}

func registrationOf(entry WorktreeAdminEntry) GitRegistrationState {
	if entry.Prunable {
		return RegistrationPrunable
	}
	if entry.Locked {
		return RegistrationLocked
	}
	return RegistrationRegistered
}

func registrationForMissing(wt WorktreeInstance) GitRegistrationState {
	if wt.GitRegistrationState == RegistrationLocked {
		return RegistrationLocked
	}
	return RegistrationUnknown
}

func stateTransition(
	current *WorktreeSnapshot,
	next WorktreeSnapshot,
	ev *GitProbeEvidence,
	assessment LineageAssessment,
) (TransitionKind, LineageAssessment, bool) {
	if current == nil {
		return "", "", false
	}
	if !equalOptString(current.BranchRef, next.BranchRef) && current.BranchRef != nil && next.BranchRef != nil {
		return TransitionBranchSwitched, assessment, true
	}
	if current.DetachedHead != next.DetachedHead || (current.BranchRef != nil) != (next.BranchRef != nil) {
		return TransitionDetachedOrAttached, assessment, true
	}
	if equalOptString(current.HeadOid, next.HeadOid) {
		return "", "", false
	}
	proved := func(oids []GitOid) bool {
		if current.HeadOid == nil {
			return false
		}
		for _, oid := range oids {
			if oid.String() == *current.HeadOid {
				return true
			}
		}
		return false
	}
	if proved(ev.HeadDescendants) {
		return TransitionHistoryRewritten, assessment, true
	}
	if current.HeadOid == nil || proved(ev.HeadAncestors) {
		return TransitionHeadAdvanced, assessment, true
	}
	return TransitionHeadAdvanced, LineageUnknown, true
}

func snapshotFromEvidence(wtID model.WorktreeID, ev *GitProbeEvidence) (WorktreeSnapshot, error) {
	omMap := make(map[SnapshotField]ProbeUnavailableReason)
	var omOrder []SnapshotField
	for _, om := range ev.Omissions {
		sf, ok := om.Field.SnapshotField()
		if !ok {
			continue
		}
		if _, exists := omMap[sf]; !exists {
			omOrder = append(omOrder, sf)
		}
		omMap[sf] = om.Reason
	}
	omissions := make([]SnapshotOmission, 0, len(omOrder))
	for _, sf := range omOrder {
		omissions = append(omissions, SnapshotOmission{Field: sf, Reason: omMap[sf]})
	}
	status := SnapshotComplete
	if ev.UnavailableReason != nil {
		status = SnapshotUnavailable
	} else if len(omissions) > 0 {
		status = SnapshotPartial
	}
	var headStr, treeStr *string
	if ev.HeadOid != nil {
		s := ev.HeadOid.String()
		headStr = &s
	}
	if ev.TreeOid != nil {
		s := ev.TreeOid.String()
		treeStr = &s
	}
	detached := ev.DetachedHead != nil && *ev.DetachedHead
	snap := WorktreeSnapshot{
		WorktreeSnapshotID:      model.NewWorktreeSnapshotID(),
		WorktreeInstanceID:      wtID,
		HeadOid:                 headStr,
		TreeOid:                 treeStr,
		BranchRef:               cloneOptStr(ev.BranchRef),
		DetachedHead:            detached,
		TrackedDiffDigest:       cloneOptStr(ev.TrackedDiffDigest),
		IndexDigest:             cloneOptStr(ev.IndexDigest),
		UntrackedManifestDigest: cloneOptStr(ev.UntrackedManifestDigest),
		GitOperation:            ev.GitOperation,
		CapturedAtUs:            ev.OccurredAtUs,
		EvidenceRefs:            slices.Clone(ev.EvidenceRefs),
		CaptureStatus:           status,
		OmissionReasons:         omissions,
	}
	if err := snap.Validate(); err != nil {
		return WorktreeSnapshot{}, err
	}
	return snap, nil
}

func snapshotMatchesEvidence(snap WorktreeSnapshot, ev *GitProbeEvidence) bool {
	detached := ev.DetachedHead != nil && *ev.DetachedHead
	if !equalOptStrOid(snap.HeadOid, ev.HeadOid) ||
		!equalOptStrOid(snap.TreeOid, ev.TreeOid) ||
		!equalOptString(snap.BranchRef, ev.BranchRef) ||
		snap.DetachedHead != detached ||
		!equalOptString(snap.TrackedDiffDigest, ev.TrackedDiffDigest) ||
		!equalOptString(snap.IndexDigest, ev.IndexDigest) ||
		!equalOptString(snap.UntrackedManifestDigest, ev.UntrackedManifestDigest) ||
		snap.GitOperation != ev.GitOperation {
		return false
	}
	var expectedOms []SnapshotOmission
	for _, om := range ev.Omissions {
		if sf, ok := om.Field.SnapshotField(); ok {
			expectedOms = append(expectedOms, SnapshotOmission{Field: sf, Reason: om.Reason})
		}
	}
	if !slices.Equal(snap.OmissionReasons, expectedOms) {
		return false
	}
	wantStatus := SnapshotComplete
	if len(snap.OmissionReasons) > 0 {
		wantStatus = SnapshotPartial
	}
	return snap.CaptureStatus == wantStatus
}

func worktreeSuccessor(
	current WorktreeInstance,
	lifecycle WorktreeLifecycle,
	currentPath *string,
	adminHistory []PathObservation,
	registration GitRegistrationState,
	currentSnapshotID *model.WorktreeSnapshotID,
	terminalEventRef *string,
	ev *GitProbeEvidence,
) WorktreeInstance {
	prev := current.WorktreeRevision
	succ := cloneWorktree(current)
	succ.WorktreeRevision = current.WorktreeRevision + 1
	succ.PredecessorRevision = &prev
	succ.Lifecycle = lifecycle
	succ.CurrentPath = cloneOptStr(currentPath)
	succ.GitAdminPathHistory = slices.Clone(adminHistory)
	succ.GitRegistrationState = registration
	succ.CurrentSnapshotID = cloneOptSnapID(currentSnapshotID)
	succ.TerminalEventRef = cloneOptStr(terminalEventRef)
	succ.RecordedAtUs = ev.OccurredAtUs
	return succ
}

func mustTransitionFor(
	wt WorktreeInstance,
	kind TransitionKind,
	fromSnap *model.WorktreeSnapshotID,
	toSnap *model.WorktreeSnapshotID,
	assessment LineageAssessment,
	correctionReason *string,
	watermark uint64,
	ev *GitProbeEvidence,
) WorktreeTransition {
	tr, err := transitionForIDs(
		wt.WorktreeInstanceID,
		fromSnap,
		wt.WorktreeInstanceID,
		toSnap,
		kind,
		assessment,
		correctionReason,
		watermark,
		ev,
	)
	if err != nil {
		panic("repo: resolver produced invalid transition: " + err.Error())
	}
	return tr
}

func transitionForIDs(
	fromWT model.WorktreeID,
	fromSnap *model.WorktreeSnapshotID,
	toWT model.WorktreeID,
	toSnap *model.WorktreeSnapshotID,
	kind TransitionKind,
	assessment LineageAssessment,
	correctionReason *string,
	watermark uint64,
	ev *GitProbeEvidence,
) (WorktreeTransition, error) {
	tr := WorktreeTransition{
		WorktreeTransitionID:   model.NewWorktreeTransitionID(),
		TransitionRevision:     1,
		FromWorktreeInstanceID: fromWT,
		FromSnapshotID:         cloneOptSnapID(fromSnap),
		ToWorktreeInstanceID:   toWT,
		ToSnapshotID:           cloneOptSnapID(toSnap),
		Kind:                   kind,
		LineageAssessment:      assessment,
		CorrectionReason:       cloneOptStr(correctionReason),
		SourceWatermark:        watermark,
		EvidenceRefs:           slices.Clone(ev.EvidenceRefs),
	}
	if err := tr.Validate(); err != nil {
		return WorktreeTransition{}, err
	}
	return tr, nil
}

func pathObservation(p string, ev *GitProbeEvidence) PathObservation {
	return PathObservation{
		Path:              p,
		FirstObservedAtUs: ev.OccurredAtUs,
		LastObservedAtUs:  ev.OccurredAtUs,
		EvidenceRefs:      slices.Clone(ev.EvidenceRefs),
	}
}

func assessmentOf(ev *GitProbeEvidence) LineageAssessment {
	if len(ev.Omissions) == 0 {
		return LineageProven
	}
	return LineagePartial
}

func unionRefs(a, b []string) []string {
	set := make(map[string]struct{}, len(a)+len(b))
	for _, r := range a {
		set[r] = struct{}{}
	}
	for _, r := range b {
		set[r] = struct{}{}
	}
	out := make([]string, 0, len(set))
	for r := range set {
		out = append(out, r)
	}
	slices.Sort(out)
	return out
}

func findMainOrAnyWorktree(view *RepositoryCurrentView, repoID model.RepositoryID) *WorktreeInstance {
	var fallback *WorktreeInstance
	for _, wt := range view.Worktrees {
		if wt.RepositoryInstanceID != repoID {
			continue
		}
		if wt.Kind == WorktreeMain {
			cp := wt
			return &cp
		}
		if fallback == nil {
			cp := wt
			fallback = &cp
		}
	}
	return fallback
}

func finalizeResolutionKind(res *RepositoryResolution) {
	hasPayloads := len(res.Repositories) > 0 ||
		len(res.Worktrees) > 0 ||
		len(res.Snapshots) > 0 ||
		len(res.Transitions) > 0 ||
		len(res.Integrations) > 0
	if hasPayloads && res.Kind == ResolutionNoDelta {
		res.Kind = ResolutionSuccessor
	}
}

func cloneWorktree(w WorktreeInstance) WorktreeInstance {
	cp := w
	cp.CurrentPath = cloneOptStr(w.CurrentPath)
	cp.PathHistory = slices.Clone(w.PathHistory)
	cp.GitAdminPathHistory = slices.Clone(w.GitAdminPathHistory)
	cp.CurrentSnapshotID = cloneOptSnapID(w.CurrentSnapshotID)
	cp.TerminalEventRef = cloneOptStr(w.TerminalEventRef)
	return cp
}

func cloneOptStr(s *string) *string {
	if s == nil {
		return nil
	}
	v := *s
	return &v
}

func cloneOptSnapID(id *model.WorktreeSnapshotID) *model.WorktreeSnapshotID {
	if id == nil {
		return nil
	}
	v := *id
	return &v
}

func equalOptString(a, b *string) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

func equalStrOpt(a string, b *string) bool {
	if b == nil {
		return a == ""
	}
	return a == *b
}

func equalOptStrOid(a *string, b *GitOid) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == b.String()
}

func equalOptFS(a, b *FilesystemIdentity) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}
