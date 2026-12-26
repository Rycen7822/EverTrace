package mcp

import (
	"errors"
	"slices"
	"sync"
	"time"

	"evertrace/core/model"
	"evertrace/core/security"
	"evertrace/edge/wire"
	"evertrace/hosts/repo"
)

const (
	ClaimTTL = 5 * time.Second

	ClientCwdTTL = 30 * time.Second

	BindingCapacity = 256
)

var (
	ErrScopeUnresolved = errors.New("mcpsvc: MCP scope is unresolved")
	ErrInvalidInput    = errors.New("mcpsvc: invalid MCP input")
	ErrUntrusted       = errors.New("mcpsvc: untrusted MCP caller or scope")
)

type ScopeMechanism uint8

const (
	ScopeExactClaim ScopeMechanism = iota + 1
	ScopeConnectionScoped
	ScopeCwdOnly
	ScopeExplicit
)

func (m ScopeMechanism) String() string {
	switch m {
	case ScopeExactClaim:
		return "exact_claim"
	case ScopeConnectionScoped:
		return "connection_scoped"
	case ScopeCwdOnly:
		return "cwd_only"
	case ScopeExplicit:
		return "explicit"
	default:
		return "unknown"
	}
}

type BindingIssue struct {
	SessionID                string
	TurnID                   string
	ToolUseID                string
	AgentID                  *string
	BoundCwd                 *string
	Action                   string
	Workspace                string
	Input                    string
	Refs                     []string
	LauncherProtocolRevision uint32
}

type BindingGrant struct {
	BoundWorkspace string
	ExpiresAtUS    int64
}

type ObservedHostReport struct {
	HostKind           string
	ObservedRoots      repo.ObservedTrustRoots
	Home               string
	ConfigRoot         string
	Cwd                string
	Profile            string
	SelectionsObserved bool
}

func (r *ObservedHostReport) HasTrustRoots() bool {
	if r == nil {
		return false
	}
	return len(r.ObservedRoots.CodexConfigRoots) > 0 ||
		len(r.ObservedRoots.PiConfigRoots) > 0 ||
		len(r.ObservedRoots.VerifiedAgyConfigRoots) > 0 ||
		len(r.ObservedRoots.BrainAgyConfigRoots) > 0
}

func (r *ObservedHostReport) Authority() *repo.ReadAuthority {
	if !r.HasTrustRoots() {
		return nil
	}
	return repo.NewObservedAuthority(r.ObservedRoots)
}

func cloneHostReport(r *ObservedHostReport) *ObservedHostReport {
	if r == nil {
		return nil
	}
	cp := *r
	cp.ObservedRoots = repo.ObservedTrustRoots{
		CodexConfigRoots:       slices.Clone(r.ObservedRoots.CodexConfigRoots),
		PiConfigRoots:          slices.Clone(r.ObservedRoots.PiConfigRoots),
		VerifiedAgyConfigRoots: slices.Clone(r.ObservedRoots.VerifiedAgyConfigRoots),
		BrainAgyConfigRoots:    slices.Clone(r.ObservedRoots.BrainAgyConfigRoots),
	}
	return &cp
}

type ResolvedScope struct {
	Workspace  wire.PublicWorkspace
	Anchor     *wire.BindingAnchor
	BoundCwd   *string
	Mechanism  ScopeMechanism
	HostReport *ObservedHostReport
}

// EffectiveCwd returns BoundCwd only for ScopeExactClaim and clientCwd otherwise,
// preventing cross-workspace leakage on shared AGY MCP connections.
func (s ResolvedScope) EffectiveCwd(clientCwd string) string {
	if s.Mechanism == ScopeExactClaim && s.BoundCwd != nil && *s.BoundCwd != "" {
		return *s.BoundCwd
	}
	return clientCwd
}

type BindingOption func(*BindingAuthority)

func WithBindingClock(fn func() time.Time) BindingOption {
	return func(a *BindingAuthority) {
		if fn != nil {
			a.clock = fn
		}
	}
}

type mcpClaim struct {
	anchor     wire.BindingAnchor
	boundCwd   *string
	workspace  wire.PublicWorkspace
	authTag    [32]byte
	expiresAt  time.Time
	hostReport *ObservedHostReport
}

type mcpPinnedCwd struct {
	path      string
	expiresAt time.Time
}

type BindingAuthority struct {
	deviceKey *security.DeviceKey
	clock     func() time.Time

	mu         sync.Mutex
	claims     map[string]mcpClaim
	clientCwds map[string]*mcpPinnedCwd
}

func NewBindingAuthority(deviceKey *security.DeviceKey, opts ...BindingOption) (*BindingAuthority, error) {
	if deviceKey == nil {
		return nil, ErrScopeUnresolved
	}
	a := &BindingAuthority{
		deviceKey:  deviceKey,
		clock:      time.Now,
		claims:     make(map[string]mcpClaim),
		clientCwds: make(map[string]*mcpPinnedCwd),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(a)
		}
	}
	return a, nil
}

func LoadBindingAuthorityFromKeyDir(keyDir string, opts ...BindingOption) (*BindingAuthority, error) {
	key, err := security.NewDeviceKeyStore(keyDir).Load()
	if err != nil {
		return nil, ErrScopeUnresolved
	}
	return NewBindingAuthority(key, opts...)
}

func (a *BindingAuthority) Issue(issue BindingIssue) (BindingGrant, error) {
	return a.IssueWithReport(issue, nil)
}

func (a *BindingAuthority) IssueWithReport(issue BindingIssue, report *ObservedHostReport) (BindingGrant, error) {
	if a == nil || a.deviceKey == nil {
		return BindingGrant{}, ErrScopeUnresolved
	}
	anchor := wire.BindingAnchor{
		SessionID: issue.SessionID,
		TurnID:    issue.TurnID,
		ToolUseID: issue.ToolUseID,
		AgentID:   clonePtr(issue.AgentID),
	}
	if err := anchor.Validate(); err != nil {
		return BindingGrant{}, ErrScopeUnresolved
	}
	if issue.BoundCwd != nil && !wire.ValidLexicalAbsolutePath(*issue.BoundCwd) {
		return BindingGrant{}, ErrScopeUnresolved
	}
	if issue.LauncherProtocolRevision != wire.BindingProtocolRevision {
		return BindingGrant{}, ErrScopeUnresolved
	}

	ws := issue.Workspace
	if ws == "" {
		ws = wire.DefaultWorkspace
	}
	orig := wire.CanonicalBindingCall{
		Action:    issue.Action,
		Workspace: ws,
		Input:     issue.Input,
		Refs:      slices.Clone(issue.Refs),
	}
	pubWS, err := wire.ParsePublicWorkspace(orig.Workspace)
	if err != nil {
		return BindingGrant{}, ErrScopeUnresolved
	}
	canonicalBytes, err := orig.CanonicalBytes()
	if err != nil {
		return BindingGrant{}, ErrScopeUnresolved
	}
	authTag := security.MCPCallAuthTag(canonicalBytes, a.deviceKey)

	a.mu.Lock()
	defer a.mu.Unlock()

	now := a.clock()
	a.cleanLocked(now)
	if len(a.claims) >= BindingCapacity {
		return BindingGrant{}, ErrScopeUnresolved
	}

	token := model.NewRevisionID().String()
	expiresAt := now.Add(ClaimTTL)
	a.claims[token] = mcpClaim{
		anchor:     anchor,
		boundCwd:   clonePtr(issue.BoundCwd),
		workspace:  pubWS,
		authTag:    authTag,
		expiresAt:  expiresAt,
		hostReport: cloneHostReport(report),
	}
	return BindingGrant{
		BoundWorkspace: wire.BoundWorkspacePrefix + token,
		ExpiresAtUS:    expiresAt.UnixMicro(),
	}, nil
}

// Resolve consumes a @bound:v1 claim or parses a public workspace selector.
// Any claim verification attempt deletes the token atomically, even on failure.
func (a *BindingAuthority) Resolve(call wire.CanonicalBindingCall) (ResolvedScope, error) {
	if a == nil || a.deviceKey == nil {
		return ResolvedScope{}, ErrScopeUnresolved
	}
	ws := call.Workspace
	if ws == "" {
		ws = wire.DefaultWorkspace
	}
	tw, err := wire.ParseTransportWorkspace(ws)
	if err != nil {
		return ResolvedScope{}, ErrScopeUnresolved
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	now := a.clock()
	a.cleanLocked(now)

	switch tw.Kind {
	case wire.TransportBoundClaim:
		claim, ok := a.claims[tw.BoundToken]
		delete(a.claims, tw.BoundToken)
		if !ok || !claim.expiresAt.After(now) {
			return ResolvedScope{}, ErrScopeUnresolved
		}
		orig := wire.CanonicalBindingCall{
			Action:    call.Action,
			Workspace: claim.workspace.Canonical(),
			Input:     call.Input,
			Refs:      call.Refs,
		}
		canonicalBytes, err := orig.CanonicalBytes()
		if err != nil {
			return ResolvedScope{}, ErrScopeUnresolved
		}
		if !security.VerifyMCPCallAuthTag(canonicalBytes, a.deviceKey, claim.authTag) {
			return ResolvedScope{}, ErrScopeUnresolved
		}
		anchorCopy := wire.BindingAnchor{
			SessionID: claim.anchor.SessionID,
			TurnID:    claim.anchor.TurnID,
			ToolUseID: claim.anchor.ToolUseID,
			AgentID:   clonePtr(claim.anchor.AgentID),
		}
		return ResolvedScope{
			Workspace:  claim.workspace,
			Anchor:     &anchorCopy,
			BoundCwd:   clonePtr(claim.boundCwd),
			Mechanism:  ScopeExactClaim,
			HostReport: cloneHostReport(claim.hostReport),
		}, nil

	case wire.TransportPublic:
		mech := ScopeExplicit
		if tw.Public.Kind == wire.WorkspaceActive {
			mech = ScopeCwdOnly
		}
		return ResolvedScope{
			Workspace: tw.Public,
			Mechanism: mech,
		}, nil

	default:
		return ResolvedScope{}, ErrScopeUnresolved
	}
}

// PinClientCwd pins clientCwd to connectionID for ClientCwdTTL; a mismatched clientCwd on the same connection fails closed.
func (a *BindingAuthority) PinClientCwd(connectionID, clientCwd string) error {
	if a == nil || connectionID == "" || !wire.ValidLexicalAbsolutePath(clientCwd) {
		return ErrScopeUnresolved
	}
	a.mu.Lock()
	defer a.mu.Unlock()

	now := a.clock()
	a.cleanLocked(now)

	if pinned, ok := a.clientCwds[connectionID]; ok {
		if pinned.path != clientCwd {
			return ErrScopeUnresolved
		}
		pinned.expiresAt = now.Add(ClientCwdTTL)
		return nil
	}
	if len(a.clientCwds) >= BindingCapacity {
		return ErrScopeUnresolved
	}
	a.clientCwds[connectionID] = &mcpPinnedCwd{
		path:      clientCwd,
		expiresAt: now.Add(ClientCwdTTL),
	}
	return nil
}

func (a *BindingAuthority) ActiveClaimCount() int {
	if a == nil {
		return 0
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.cleanLocked(a.clock())
	return len(a.claims)
}

func (a *BindingAuthority) cleanLocked(now time.Time) {
	for token, claim := range a.claims {
		if !claim.expiresAt.After(now) {
			delete(a.claims, token)
		}
	}
	for connID, pinned := range a.clientCwds {
		if !pinned.expiresAt.After(now) {
			delete(a.clientCwds, connID)
		}
	}
}
