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
	ClaimTTL        = 5 * time.Second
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
	ScopeCwdOnly
	ScopeExplicit
)

func (m ScopeMechanism) String() string {
	switch m {
	case ScopeExactClaim:
		return "exact_claim"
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
	Workspace                string
	LauncherProtocolRevision uint32
}

type BindingGrant struct {
	BoundWorkspace string
	ExpiresAtUS    int64
}

type ObservedHostReport struct {
	HostKind      string
	ObservedRoots repo.ObservedTrustRoots
}

func (r *ObservedHostReport) HasTrustRoots() bool {
	if r == nil {
		return false
	}
	o := r.ObservedRoots
	return len(o.CodexConfigRoots)+len(o.PiConfigRoots)+len(o.VerifiedAgyConfigRoots)+len(o.BrainAgyConfigRoots) > 0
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
	return &ObservedHostReport{
		HostKind: r.HostKind,
		ObservedRoots: repo.ObservedTrustRoots{
			CodexConfigRoots:       slices.Clone(r.ObservedRoots.CodexConfigRoots),
			PiConfigRoots:          slices.Clone(r.ObservedRoots.PiConfigRoots),
			VerifiedAgyConfigRoots: slices.Clone(r.ObservedRoots.VerifiedAgyConfigRoots),
			BrainAgyConfigRoots:    slices.Clone(r.ObservedRoots.BrainAgyConfigRoots),
		},
	}
}

type ResolvedScope struct {
	Workspace  wire.PublicWorkspace
	Anchor     *wire.BindingAnchor
	BoundCwd   *string
	Mechanism  ScopeMechanism
	HostReport *ObservedHostReport
}

// EffectiveCwd returns BoundCwd only for ScopeExactClaim and clientCwd otherwise.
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
	expiresAt  time.Time
	hostReport *ObservedHostReport
}

// BindingAuthority is a lightweight in-memory TTL map carrying hook session/cwd
// context over the local 0600 UDS without HMAC signing or connection cwd pinning.
type BindingAuthority struct {
	clock  func() time.Time
	mu     sync.Mutex
	claims map[string]mcpClaim
}

func NewBindingAuthority(_ *security.DeviceKey, opts ...BindingOption) (*BindingAuthority, error) {
	a := &BindingAuthority{clock: time.Now, claims: make(map[string]mcpClaim)}
	for _, opt := range opts {
		if opt != nil {
			opt(a)
		}
	}
	return a, nil
}

func (a *BindingAuthority) Issue(issue BindingIssue) (BindingGrant, error) {
	return a.IssueWithReport(issue, nil)
}

func (a *BindingAuthority) IssueWithReport(issue BindingIssue, report *ObservedHostReport) (BindingGrant, error) {
	if a == nil {
		return BindingGrant{}, ErrScopeUnresolved
	}
	anchor := wire.BindingAnchor{
		SessionID: issue.SessionID, TurnID: issue.TurnID, ToolUseID: issue.ToolUseID, AgentID: clonePtr(issue.AgentID),
	}
	if err := anchor.Validate(); err != nil || issue.LauncherProtocolRevision != wire.BindingProtocolRevision {
		return BindingGrant{}, ErrScopeUnresolved
	}
	if issue.BoundCwd != nil && !wire.ValidLexicalAbsolutePath(*issue.BoundCwd) {
		return BindingGrant{}, ErrScopeUnresolved
	}
	ws := defaultStr(issue.Workspace, wire.DefaultWorkspace)
	pubWS, err := wire.ParsePublicWorkspace(ws)
	if err != nil {
		return BindingGrant{}, ErrScopeUnresolved
	}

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
		anchor: anchor, boundCwd: clonePtr(issue.BoundCwd), workspace: pubWS,
		expiresAt: expiresAt, hostReport: cloneHostReport(report),
	}
	return BindingGrant{BoundWorkspace: wire.BoundWorkspacePrefix + token, ExpiresAtUS: expiresAt.UnixMicro()}, nil
}

// Resolve consumes a single-use @bound:v1 session token or parses a public workspace selector directly.
func (a *BindingAuthority) Resolve(call wire.CanonicalBindingCall) (ResolvedScope, error) {
	if a == nil {
		return ResolvedScope{}, ErrScopeUnresolved
	}
	tw, err := wire.ParseTransportWorkspace(defaultStr(call.Workspace, wire.DefaultWorkspace))
	if err != nil {
		return ResolvedScope{}, ErrScopeUnresolved
	}
	if tw.Kind == wire.TransportPublic {
		mech := ScopeExplicit
		if tw.Public.Kind == wire.WorkspaceActive {
			mech = ScopeCwdOnly
		}
		return ResolvedScope{Workspace: tw.Public, Mechanism: mech}, nil
	}
	if tw.Kind != wire.TransportBoundClaim {
		return ResolvedScope{}, ErrScopeUnresolved
	}

	a.mu.Lock()
	now := a.clock()
	a.cleanLocked(now)
	claim, ok := a.claims[tw.BoundToken]
	delete(a.claims, tw.BoundToken)
	a.mu.Unlock()
	if !ok || !claim.expiresAt.After(now) {
		return ResolvedScope{}, ErrScopeUnresolved
	}
	anchorCopy := wire.BindingAnchor{
		SessionID: claim.anchor.SessionID, TurnID: claim.anchor.TurnID,
		ToolUseID: claim.anchor.ToolUseID, AgentID: clonePtr(claim.anchor.AgentID),
	}
	return ResolvedScope{
		Workspace: claim.workspace, Anchor: &anchorCopy, BoundCwd: clonePtr(claim.boundCwd),
		Mechanism: ScopeExactClaim, HostReport: cloneHostReport(claim.hostReport),
	}, nil
}

func (a *BindingAuthority) cleanLocked(now time.Time) {
	for token, claim := range a.claims {
		if !claim.expiresAt.After(now) {
			delete(a.claims, token)
		}
	}
}
