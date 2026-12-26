package repo

import (
	"slices"
	"strings"

	"evertrace/core/model"
)

type ResolutionKind string

const (
	ResolutionCreate      ResolutionKind = "create"
	ResolutionSuccessor   ResolutionKind = "successor"
	ResolutionAmbiguous   ResolutionKind = "ambiguous"
	ResolutionNoDelta     ResolutionKind = "no_delta"
	ResolutionUnavailable ResolutionKind = "unavailable"
)

type PathHint struct {
	Path         string
	Reason       ProbeUnavailableReason
	EvidenceRefs []string
	OccurredAtUs int64
}

type RepositoryResolution struct {
	Kind         ResolutionKind
	Detail       string
	PathHint     *PathHint
	Repositories []RepositoryInstance
	Worktrees    []WorktreeInstance
	Snapshots    []WorktreeSnapshot
}

type RepositoryResolveInput struct {
	View            *RepositoryCurrentView
	Evidence        *GitProbeEvidence
	DerivedFromHint *model.RepositoryID
}

// ResolveMainRepositoryRoot returns the main checkout root for ev when present,
// otherwise the fallback path (existingPath if commonDir matches, else WorktreeRoot).
func ResolveMainRepositoryRoot(ev *GitProbeEvidence, existingCommonDir, existingPath string) string {
	if ev == nil || ev.WorktreeRoot == nil {
		return existingPath
	}
	if equalPtr(ev.GitDir, ev.CommonDir) {
		return *ev.WorktreeRoot
	}
	if ev.CommonDir != nil {
		for _, entry := range ev.WorktreeEntries {
			if !entry.Prunable && entry.GitDir != nil && *entry.GitDir == *ev.CommonDir && entry.Path != "" {
				return entry.Path
			}
		}
		if existingCommonDir != "" && existingCommonDir == *ev.CommonDir && existingPath != "" {
			return existingPath
		}
	}
	return *ev.WorktreeRoot
}

func ResolveRepository(input RepositoryResolveInput) (RepositoryResolution, error) {
	if input.View == nil || input.Evidence == nil {
		return RepositoryResolution{}, ErrInvalidInput
	}
	ev := input.Evidence
	if ev.ProbeSchemaVersion != GitProbeSchemaVersion || len(ev.EvidenceRefs) == 0 || ev.OccurredAtUs < 0 {
		return RepositoryResolution{}, ErrInvalidEvidence
	}
	if ev.UnavailableReason != nil {
		return resolveUnavailable(input.View, ev, *ev.UnavailableReason), nil
	}
	if ev.WorktreeRoot == nil || ev.CommonDir == nil || ev.GitDir == nil {
		return RepositoryResolution{}, ErrInvalidEvidence
	}
	if ev.CommonDirFilesystem == nil || !ev.ObjectFormat.Valid() {
		return RepositoryResolution{Kind: ResolutionAmbiguous, Detail: "identity_evidence_incomplete"}, nil
	}

	fs := *ev.CommonDirFilesystem
	var matches []RepositoryInstance
	for _, r := range input.View.Repositories {
		if r.CommonDirFilesystem != nil && *r.CommonDirFilesystem == fs {
			matches = append(matches, r)
		}
	}
	slices.SortFunc(matches, func(a, b RepositoryInstance) int {
		return strings.Compare(a.RepositoryID.String(), b.RepositoryID.String())
	})
	for _, r := range matches {
		if r.ObjectFormat != ev.ObjectFormat {
			return RepositoryResolution{Kind: ResolutionAmbiguous, Detail: "object_format_contradiction"}, nil
		}
	}

	switch len(matches) {
	case 0:
		return createRepository(input, *ev.WorktreeRoot), nil
	case 1:
		return resolveExistingRepository(input.View, matches[0], ev), nil
	default:
		return RepositoryResolution{Kind: ResolutionAmbiguous, Detail: "multiple_identity_claimants"}, nil
	}
}

func resolveUnavailable(view *RepositoryCurrentView, ev *GitProbeEvidence, reason ProbeUnavailableReason) RepositoryResolution {
	var knownWT *WorktreeInstance
	for _, wt := range view.Worktrees {
		if !wt.Lifecycle.IsTerminal() && wt.CurrentPath != nil && *wt.CurrentPath == ev.CandidatePath {
			cp := wt
			knownWT = &cp
			break
		}
	}
	unavail := RepositoryResolution{
		Kind: ResolutionUnavailable,
		PathHint: &PathHint{
			Path:         ev.CandidatePath,
			Reason:       reason,
			EvidenceRefs: slices.Clone(ev.EvidenceRefs),
			OccurredAtUs: ev.OccurredAtUs,
		},
	}
	switch reason {
	case ReasonTrustDenied:
		if knownWT != nil {
			return RepositoryResolution{Kind: ResolutionNoDelta, Detail: "trust_denied"}
		}
		return unavail
	case ReasonPathMissing:
		if knownWT == nil {
			return unavail
		}
		if knownWT.Lifecycle == LifecycleMissing {
			return RepositoryResolution{Kind: ResolutionNoDelta, Detail: "path_missing"}
		}
		prev := knownWT.WorktreeRevision
		succ := *knownWT
		succ.WorktreeRevision = prev + 1
		succ.PredecessorRevision = &prev
		succ.Lifecycle = LifecycleMissing
		succ.RecordedAtUs = ev.OccurredAtUs
		return RepositoryResolution{Kind: ResolutionSuccessor, Worktrees: []WorktreeInstance{succ}}
	default:
		if knownWT != nil {
			return RepositoryResolution{Kind: ResolutionAmbiguous, Detail: "identity_unavailable"}
		}
		return unavail
	}
}

func createRepository(input RepositoryResolveInput, root string) RepositoryResolution {
	ev := input.Evidence
	mainRoot := ResolveMainRepositoryRoot(ev, "", "")
	var derivedFrom *model.RepositoryID
	for _, r := range input.View.Repositories {
		if r.CurrentPath == mainRoot {
			id := r.RepositoryID
			derivedFrom = &id
			break
		}
	}
	if derivedFrom == nil && input.DerivedFromHint != nil {
		if _, ok := input.View.Repositories[*input.DerivedFromHint]; ok {
			h := *input.DerivedFromHint
			derivedFrom = &h
		}
	}

	repoID := model.NewRepositoryID()
	fsCopy := *ev.CommonDirFilesystem
	repository := RepositoryInstance{
		RepositoryID:         repoID,
		RepositoryRevision:   1,
		CurrentPath:          mainRoot,
		PathHistory:          []PathObservation{newPathObs(mainRoot, ev)},
		GitCommonDirPath:     *ev.CommonDir,
		CommonDirFilesystem:  &fsCopy,
		ObjectFormat:         ev.ObjectFormat,
		DerivedFrom:          derivedFrom,
		IdentityEvidenceRefs: slices.Clone(ev.EvidenceRefs),
		RecordedAtUs:         ev.OccurredAtUs,
	}

	res := RepositoryResolution{
		Kind:         ResolutionCreate,
		Repositories: []RepositoryInstance{repository},
	}
	seenGitDirs := make(map[string]struct{}, len(ev.WorktreeEntries)+1)
	for _, entry := range ev.WorktreeEntries {
		if entry.GitDir == nil || entry.Path == "" {
			continue
		}
		if _, dup := seenGitDirs[*entry.GitDir]; dup {
			continue
		}
		seenGitDirs[*entry.GitDir] = struct{}{}
		res.Worktrees = append(res.Worktrees, newWorktreeInstance(repoID, entry, ev))
	}
	if _, seen := seenGitDirs[*ev.GitDir]; !seen {
		g := *ev.GitDir
		res.Worktrees = append(res.Worktrees, newWorktreeInstance(repoID, WorktreeAdminEntry{
			Path:   root,
			GitDir: &g,
			Head:   ev.HeadOid,
		}, ev))
	}
	return res
}

func resolveExistingRepository(view *RepositoryCurrentView, existing RepositoryInstance, ev *GitProbeEvidence) RepositoryResolution {
	res := RepositoryResolution{Kind: ResolutionNoDelta}
	mainRoot := ResolveMainRepositoryRoot(ev, existing.GitCommonDirPath, existing.CurrentPath)
	oldCommon := existing.GitCommonDirPath
	newCommon := *ev.CommonDir

	if existing.CurrentPath != mainRoot {
		prev := existing.RepositoryRevision
		succ := existing
		succ.RepositoryRevision = prev + 1
		succ.PredecessorRevision = &prev
		succ.CurrentPath = mainRoot
		succ.PathHistory = append(slices.Clone(existing.PathHistory), newPathObs(mainRoot, ev))
		succ.GitCommonDirPath = newCommon
		succ.RecordedAtUs = ev.OccurredAtUs
		res.Repositories = append(res.Repositories, succ)
		res.Kind = ResolutionSuccessor
		res.Detail = "repository_moved"
	}

	byGitDir := make(map[string]WorktreeInstance)
	for _, wt := range view.Worktrees {
		if wt.RepositoryInstanceID != existing.RepositoryID || wt.Lifecycle.IsTerminal() {
			continue
		}
		if gd := wt.ActiveGitDir(); gd != "" {
			byGitDir[gd] = wt
			if oldCommon != "" && oldCommon != newCommon {
				if rest, ok := strings.CutPrefix(gd, oldCommon); ok {
					byGitDir[newCommon+rest] = wt
				}
			}
		}
	}

	matchedIDs := make(map[model.WorktreeID]struct{})
	for _, entry := range ev.WorktreeEntries {
		if entry.GitDir == nil || entry.Path == "" {
			continue
		}
		gd := *entry.GitDir
		wt, ok := byGitDir[gd]
		if !ok {
			if !entry.Prunable {
				res.Worktrees = append(res.Worktrees, newWorktreeInstance(existing.RepositoryID, entry, ev))
			}
			continue
		}
		matchedIDs[wt.WorktreeInstanceID] = struct{}{}
		wantLife := LifecycleActive
		if entry.Prunable {
			wantLife = LifecycleMissing
		}
		var wantHead *string
		if entry.Head != nil {
			h := entry.Head.String()
			wantHead = &h
		}
		pathChanged := wt.CurrentPath == nil || *wt.CurrentPath != entry.Path
		gitDirChanged := wt.ActiveGitDir() != gd
		headChanged := !equalPtr(wt.HeadOid, wantHead)
		if wt.Lifecycle != wantLife || pathChanged || gitDirChanged || headChanged {
			prev := wt.WorktreeRevision
			p := entry.Path
			succ := wt
			succ.WorktreeRevision = prev + 1
			succ.PredecessorRevision = &prev
			succ.Lifecycle = wantLife
			succ.CurrentPath = &p
			succ.GitDir = gd
			succ.HeadOid = wantHead
			if pathChanged {
				succ.PathHistory = append(slices.Clone(wt.PathHistory), newPathObs(entry.Path, ev))
			}
			if gitDirChanged {
				succ.GitAdminPathHistory = append(slices.Clone(wt.GitAdminPathHistory), newPathObs(gd, ev))
			}
			succ.RecordedAtUs = ev.OccurredAtUs
			res.Worktrees = append(res.Worktrees, succ)
		}
	}

	if ev.WorktreeListComplete {
		for _, wt := range view.Worktrees {
			if wt.RepositoryInstanceID != existing.RepositoryID || wt.Lifecycle.IsTerminal() {
				continue
			}
			if _, matched := matchedIDs[wt.WorktreeInstanceID]; matched {
				continue
			}
			prev := wt.WorktreeRevision
			termRef := ev.EvidenceRefs[0]
			succ := wt
			succ.WorktreeRevision = prev + 1
			succ.PredecessorRevision = &prev
			succ.Lifecycle = LifecycleRemoved
			succ.CurrentPath = nil
			succ.TerminalEventRef = &termRef
			succ.RecordedAtUs = ev.OccurredAtUs
			res.Worktrees = append(res.Worktrees, succ)
		}
	}

	if (len(res.Repositories) > 0 || len(res.Worktrees) > 0) && res.Kind == ResolutionNoDelta {
		res.Kind = ResolutionSuccessor
	}
	return res
}

func newWorktreeInstance(repoID model.RepositoryID, entry WorktreeAdminEntry, ev *GitProbeEvidence) WorktreeInstance {
	gd := *entry.GitDir
	kind := WorktreeLinked
	if ev.CommonDir != nil && *ev.CommonDir == gd {
		kind = WorktreeMain
	}
	life := LifecycleActive
	if entry.Prunable {
		life = LifecycleMissing
	}
	p := entry.Path
	var headStr *string
	if entry.Head != nil {
		h := entry.Head.String()
		headStr = &h
	}
	return WorktreeInstance{
		WorktreeInstanceID:   model.NewWorktreeID(),
		WorktreeRevision:     1,
		RepositoryInstanceID: repoID,
		Kind:                 kind,
		Lifecycle:            life,
		CurrentPath:          &p,
		GitDir:               gd,
		HeadOid:              headStr,
		PathHistory:          []PathObservation{newPathObs(entry.Path, ev)},
		GitAdminPathHistory:  []PathObservation{newPathObs(gd, ev)},
		CreatedEventRef:      ev.EvidenceRefs[0],
		RecordedAtUs:         ev.OccurredAtUs,
	}
}

func newPathObs(p string, ev *GitProbeEvidence) PathObservation {
	return PathObservation{
		Path:              p,
		FirstObservedAtUs: ev.OccurredAtUs,
		LastObservedAtUs:  ev.OccurredAtUs,
		EvidenceRefs:      slices.Clone(ev.EvidenceRefs),
	}
}
