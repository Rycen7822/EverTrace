package repo

import (
	"context"
	"os"
	"path/filepath"
	"slices"

	"evertrace/internal/model"
)

// AuthoritySourceKind identifies the backing host-config source for ReadAuthority.
type AuthoritySourceKind uint8

const (
	AuthorityUnavailable AuthoritySourceKind = iota
	AuthorityCurrentConfig
	AuthorityObserved
)

// ObservedTrustRoots configures host trust roots discovered from an active host
// observation. When VerifiedAgyConfigRoots is non-empty, default brain-derived
// AGY roots MUST NOT be merged in (session_catalog.rs:285-290).
type ObservedTrustRoots struct {
	CodexConfigRoots       []string
	PiConfigRoots          []string
	VerifiedAgyConfigRoots []string
	BrainAgyConfigRoots    []string
}

// RepositoryGateState holds the persisted repository gate state needed by
// RepositoryReadGate and sticky trust_revoked recording.
type RepositoryGateState struct {
	Repository RepositoryInstance
	Purged     bool
}

// RepositoryGateStore is a narrow store-decoupled seam used by ReadAuthority to
// query read-gate status and durably persist sticky trust_revoked = true.
type RepositoryGateStore interface {
	LoadRepositoryGateState(ctx context.Context, ids []model.RepositoryID) (map[model.RepositoryID]RepositoryGateState, error)
	MarkTrustRevoked(ctx context.Context, repoID model.RepositoryID, recordedAtUs int64) error
}

// ReadAuthority implements EverTrace's exact 3-stage RepositoryReadAuthority:
//
//	Stage 1: SessionImportPolicy.AllowsWorkspacePath(path) -> false => TrustUnknown (stop)
//	Stage 2: Unavailable => TrustUnknown (fail-closed); else host trust readers
//	         merged with Untrusted > Trusted > Unknown
//	Stage 3: Only if Stage 1 passed && Stage 2 != Unavailable && state == Unknown && path != ""
//	         => promote Unknown -> Trusted (default-trust unlisted repositories)
type ReadAuthority struct {
	sourceKind AuthoritySourceKind
	codexDir   string
	piDir      string
	agyDir     string
	observed   ObservedTrustRoots
	policy     *SessionImportPolicy
	gateStore  RepositoryGateStore
}

// NewUnavailableAuthority constructs a fail-closed authority with no host config.
func NewUnavailableAuthority() *ReadAuthority {
	return &ReadAuthority{sourceKind: AuthorityUnavailable}
}

// NewCurrentConfigAuthority constructs an authority reading Codex/Pi/AGY config roots.
// Passing all empty strings produces an Unavailable (fail-closed) authority.
func NewCurrentConfigAuthority(codexDir, piDir, agyDir string) *ReadAuthority {
	if codexDir == "" && piDir == "" && agyDir == "" {
		return NewUnavailableAuthority()
	}
	return &ReadAuthority{
		sourceKind: AuthorityCurrentConfig,
		codexDir:   codexDir,
		piDir:      piDir,
		agyDir:     agyDir,
	}
}

// NewObservedAuthority constructs an authority from observed host trust roots.
// When VerifiedAgyConfigRoots is populated, BrainAgyConfigRoots is ignored.
func NewObservedAuthority(obs ObservedTrustRoots) *ReadAuthority {
	return &ReadAuthority{
		sourceKind: AuthorityObserved,
		observed:   obs,
	}
}

// NewRetainedAuthorityFromEnv resolves default host config roots from environment
// variables (`CODEX_HOME`, `PI_CODING_AGENT_DIR`, `EVERTRACE_AGY_HOME`, `HOME`).
// Fails closed to AuthorityUnavailable when none yield a valid lexical absolute path.
func NewRetainedAuthorityFromEnv() *ReadAuthority {
	home := os.Getenv("HOME")

	codex := os.Getenv("CODEX_HOME")
	if codex == "" && home != "" {
		codex = filepath.Join(home, ".codex")
	}
	if _, ok := normalizeLexicalAbsolute(codex); !ok {
		codex = ""
	}

	pi := os.Getenv("PI_CODING_AGENT_DIR")
	if pi == "" && home != "" {
		pi = filepath.Join(home, ".pi", "agent")
	}
	if _, ok := normalizeLexicalAbsolute(pi); !ok {
		pi = ""
	}

	agyBase := os.Getenv("EVERTRACE_AGY_HOME")
	if agyBase == "" && home != "" {
		agyBase = filepath.Join(home, ".gemini")
	}
	agy := ""
	if agyBase != "" {
		candidate := filepath.Join(agyBase, "config")
		if _, ok := normalizeLexicalAbsolute(candidate); ok {
			agy = candidate
		}
	}
	return NewCurrentConfigAuthority(codex, pi, agy)
}

// WithPolicy attaches a SessionImportPolicy evaluated in Stage 1.
func (a *ReadAuthority) WithPolicy(policy *SessionImportPolicy) *ReadAuthority {
	cp := *a
	cp.policy = policy
	return &cp
}

// WithGateStore attaches a RepositoryGateStore for CheckReadGate and sticky revocation.
func (a *ReadAuthority) WithGateStore(store RepositoryGateStore) *ReadAuthority {
	cp := *a
	cp.gateStore = store
	return &cp
}

// Available reports whether host trust authority is present (not Unavailable).
func (a *ReadAuthority) Available() bool {
	return a != nil && a.sourceKind != AuthorityUnavailable
}

// AllowsWorkspacePath checks Stage 1 policy admission.
func (a *ReadAuthority) AllowsWorkspacePath(canonicalPath string) bool {
	if a == nil || a.policy == nil {
		return true
	}
	return a.policy.AllowsWorkspacePath(canonicalPath)
}

// EvaluateTrust implements RepositoryReadAuthority.EvaluateTrust.
func (a *ReadAuthority) EvaluateTrust(ctx context.Context, canonicalPath string) model.TrustState {
	return a.EvaluateTrustEvidence(ctx, canonicalPath).State
}

// EvaluateTrustEvidence runs the exact 3-stage trust evaluation and returns
// full Layer 0 model.TrustEvidence.
func (a *ReadAuthority) EvaluateTrustEvidence(ctx context.Context, canonicalPath string) model.TrustEvidence {
	if a == nil {
		return unknownTrustEvidence()
	}

	// Stage 1: SessionImportPolicy gate (BEFORE host trust & default-trust!).
	if !a.AllowsWorkspacePath(canonicalPath) {
		return unknownTrustEvidence()
	}

	// Stage 2: Host trust authority evaluation (Unavailable => fail-closed!).
	var result model.TrustEvidence
	switch a.sourceKind {
	case AuthorityUnavailable:
		return unknownTrustEvidence()
	case AuthorityCurrentConfig:
		var evidences []model.TrustEvidence
		if a.codexDir != "" {
			evidences = append(evidences, ReadCodexRepositoryTrustAt(ctx, a.codexDir, canonicalPath))
		}
		if a.piDir != "" {
			evidences = append(evidences, ReadPiRepositoryTrustAt(ctx, a.piDir, canonicalPath))
		}
		if a.agyDir != "" {
			evidences = append(evidences, ReadAgyRepositoryTrustAt(ctx, a.agyDir, canonicalPath))
		}
		result = mergeTrustEvidenceList(evidences)
	case AuthorityObserved:
		var evidences []model.TrustEvidence
		if len(a.observed.CodexConfigRoots) > 0 {
			var hostEvs []model.TrustEvidence
			for _, root := range a.observed.CodexConfigRoots {
				hostEvs = append(hostEvs, ReadCodexRepositoryTrustAt(ctx, root, canonicalPath))
			}
			evidences = append(evidences, mergeTrustEvidenceList(hostEvs))
		}
		if len(a.observed.PiConfigRoots) > 0 {
			var hostEvs []model.TrustEvidence
			for _, root := range a.observed.PiConfigRoots {
				hostEvs = append(hostEvs, ReadPiRepositoryTrustAt(ctx, root, canonicalPath))
			}
			evidences = append(evidences, mergeTrustEvidenceList(hostEvs))
		}
		// AGY explicit override rule: when VerifiedAgyConfigRoots is present,
		// NEVER mix in default ~/.gemini brain-derived roots.
		agyRoots := a.observed.VerifiedAgyConfigRoots
		if len(agyRoots) == 0 {
			agyRoots = a.observed.BrainAgyConfigRoots
		}
		if len(agyRoots) > 0 {
			var hostEvs []model.TrustEvidence
			for _, root := range agyRoots {
				hostEvs = append(hostEvs, ReadAgyRepositoryTrustAt(ctx, root, canonicalPath))
			}
			evidences = append(evidences, mergeTrustEvidenceList(hostEvs))
		}
		result = mergeTrustEvidenceList(evidences)
	default:
		return unknownTrustEvidence()
	}

	// Stage 3: Default-trust promotion for unlisted repositories ONLY when
	// Stage 1 passed, Stage 2 was available, combined state is Unknown, and path != "".
	if result.State == model.TrustUnknown && canonicalPath != "" {
		result.State = model.TrustTrusted
		if result.CanonicalRepositoryPath == "" {
			result.CanonicalRepositoryPath = canonicalPath
		}
	}
	return result
}

// CheckReadGate implements RepositoryReadAuthority.CheckReadGate, evaluating
// sticky repository gates (!purged && !user_disabled && !trust_revoked) AND
// live 3-stage trust, persisting sticky trust_revoked when Untrusted is observed.
func (a *ReadAuthority) CheckReadGate(ctx context.Context, repoID string) (bool, error) {
	if a == nil || a.gateStore == nil {
		return false, nil
	}
	parsedID, err := model.ParseRepositoryID(repoID)
	if err != nil {
		return false, ErrInvalidInput
	}
	blocked, toRevoke, err := AssessRepositoryReads(ctx, a.gateStore, []model.RepositoryID{parsedID}, a, nil)
	if err != nil {
		return false, err
	}
	for _, repo := range toRevoke {
		if err := a.gateStore.MarkTrustRevoked(ctx, repo.RepositoryID, repo.RecordedAtUs); err != nil {
			return false, err
		}
	}
	_, isBlocked := blocked[parsedID]
	return !isBlocked, nil
}

// RepositoryReadGate enforces durable repository read gates:
// a repository is readable iff !purged && !user_disabled && !trust_revoked.
func RepositoryReadGate(repository RepositoryInstance, purged bool) bool {
	if purged || repository.UserDisabled {
		return false
	}
	if repository.CapabilityState != nil && repository.CapabilityState.TrustRevoked {
		return false
	}
	return true
}

// AssessRepositoryReads evaluates both durable gates and live 3-stage trust
// across ids, returning the blocked repository IDs and any repositories that
// newly observed TrustUntrusted and must be durably marked trust_revoked=true.
func AssessRepositoryReads(
	ctx context.Context,
	store RepositoryGateStore,
	ids []model.RepositoryID,
	authority *ReadAuthority,
	observedLocation *WorkspaceGitLocation,
) (map[model.RepositoryID]struct{}, []RepositoryInstance, error) {
	blocked := make(map[model.RepositoryID]struct{})
	if len(ids) == 0 {
		return blocked, nil, nil
	}
	states, err := store.LoadRepositoryGateState(ctx, ids)
	if err != nil {
		return nil, nil, err
	}
	var toRevoke []RepositoryInstance
	for _, id := range ids {
		st, ok := states[id]
		if !ok {
			blocked[id] = struct{}{}
			continue
		}
		repo := st.Repository
		locator := repo.CurrentPath
		if observedLocation != nil &&
			repo.CommonDirFilesystem != nil &&
			*repo.CommonDirFilesystem == observedLocation.CommonDirFilesystem &&
			observedLocation.WorktreePath != "" {
			locator = observedLocation.WorktreePath
		}
		trust := authority.EvaluateTrust(ctx, locator)
		if !RepositoryReadGate(repo, st.Purged) || trust != model.TrustTrusted {
			blocked[id] = struct{}{}
		}
		alreadyRevoked := repo.CapabilityState != nil && repo.CapabilityState.TrustRevoked
		if !st.Purged && trust == model.TrustUntrusted && !alreadyRevoked {
			toRevoke = append(toRevoke, repo)
		}
	}
	return blocked, toRevoke, nil
}

// RecordTrustRevocations persists sticky trust_revoked=true on every newly
// untrusted repository in observed.
func RecordTrustRevocations(ctx context.Context, store RepositoryGateStore, observed []RepositoryInstance, nowUs int64) (bool, error) {
	if len(observed) == 0 {
		return false, nil
	}
	ids := make([]model.RepositoryID, len(observed))
	for i, r := range observed {
		ids[i] = r.RepositoryID
	}
	states, err := store.LoadRepositoryGateState(ctx, ids)
	if err != nil {
		return false, err
	}
	changed := false
	for _, r := range observed {
		st, ok := states[r.RepositoryID]
		if !ok {
			return false, ErrInvalidInput
		}
		if st.Purged || (st.Repository.CapabilityState != nil && st.Repository.CapabilityState.TrustRevoked) {
			continue
		}
		if err := store.MarkTrustRevoked(ctx, r.RepositoryID, nowUs); err != nil {
			return false, err
		}
		changed = true
	}
	return changed, nil
}

// ScopeRow describes a task or worktree row's repository bindings for scope resolution.
type ScopeRow struct {
	ObjectKind    string // "task" | "worktree"
	ObjectID      string
	RepositoryIDs []model.RepositoryID
}

// TargetScopeRow describes a persisted row whose controlling repository IDs must be resolved.
type TargetScopeRow struct {
	RowID        string
	ObjectKind   string // e.g. "source_receipt", "evidence_surface", "atom", ...
	RepositoryID string
	WorktreeID   string
	TaskID       string
}

// ResolveRowRepositoryContexts derives controlling repository IDs for each row
// while enforcing physical source scope isolation (access.rs:169-230):
// `source_receipt`/`evidence_surface` rows carrying a direct repository_id or
// worktree_id NEVER inherit unrelated task_id scopes. Missing or duplicate scope
// rows fail closed with ErrStoreCorrupt.
func ResolveRowRepositoryContexts(
	scopeRows []ScopeRow,
	targetRows []TargetScopeRow,
) (map[string][]model.RepositoryID, error) {
	scopeRefs := func(row TargetScopeRow) (taskRef, wtRef string) {
		physicalSource := (row.ObjectKind == "source_receipt" || row.ObjectKind == "evidence_surface") &&
			(row.RepositoryID != "" || row.WorktreeID != "")
		if !physicalSource {
			taskRef = row.TaskID
		}
		wtRef = row.WorktreeID
		return taskRef, wtRef
	}

	requested := make(map[string]struct{})
	for _, row := range targetRows {
		tRef, wRef := scopeRefs(row)
		if tRef != "" {
			requested[tRef] = struct{}{}
		}
		if wRef != "" {
			requested[wRef] = struct{}{}
		}
	}

	scopes := make(map[string][]model.RepositoryID, len(requested))
	for _, sr := range scopeRows {
		if sr.ObjectKind != "task" && sr.ObjectKind != "worktree" {
			continue
		}
		if _, needed := requested[sr.ObjectID]; !needed {
			continue
		}
		if sr.ObjectKind == "worktree" && len(sr.RepositoryIDs) != 1 {
			return nil, ErrStoreCorrupt
		}
		for _, rid := range sr.RepositoryIDs {
			if err := rid.Validate(); err != nil {
				return nil, ErrStoreCorrupt
			}
		}
		if _, dup := scopes[sr.ObjectID]; dup {
			return nil, ErrStoreCorrupt
		}
		scopes[sr.ObjectID] = slices.Clone(sr.RepositoryIDs)
	}

	out := make(map[string][]model.RepositoryID, len(targetRows))
	for _, row := range targetRows {
		set := make(map[model.RepositoryID]struct{})
		if row.RepositoryID != "" {
			rid, err := model.ParseRepositoryID(row.RepositoryID)
			if err != nil {
				return nil, ErrStoreCorrupt
			}
			set[rid] = struct{}{}
		}
		tRef, wRef := scopeRefs(row)
		for _, ref := range []string{tRef, wRef} {
			if ref == "" {
				continue
			}
			rids, ok := scopes[ref]
			if !ok {
				return nil, ErrStoreCorrupt
			}
			for _, rid := range rids {
				set[rid] = struct{}{}
			}
		}
		list := make([]model.RepositoryID, 0, len(set))
		for rid := range set {
			list = append(list, rid)
		}
		slices.Sort(list)
		out[row.RowID] = list
	}
	return out, nil
}

func mergeTrustEvidenceList(items []model.TrustEvidence) model.TrustEvidence {
	if len(items) == 0 {
		return unknownTrustEvidence()
	}
	acc := items[0]
	for _, item := range items[1:] {
		acc = CombineTrust(acc, item)
	}
	return acc
}
