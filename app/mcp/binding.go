package mcp

import (
	"errors"
	"slices"
	"sort"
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

	MaxInventoryCwdsPerConnection = 16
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

func (r *ObservedHostReport) HasInventoryHost() bool {
	return r != nil && r.HostKind != "" && r.Home != "" && r.ConfigRoot != "" && r.Cwd != ""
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

func hostReportsEqual(a, b *ObservedHostReport) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.HostKind == b.HostKind &&
		a.Home == b.Home &&
		a.ConfigRoot == b.ConfigRoot &&
		a.Cwd == b.Cwd &&
		a.Profile == b.Profile &&
		a.SelectionsObserved == b.SelectionsObserved &&
		slices.Equal(a.ObservedRoots.CodexConfigRoots, b.ObservedRoots.CodexConfigRoots) &&
		slices.Equal(a.ObservedRoots.PiConfigRoots, b.ObservedRoots.PiConfigRoots) &&
		slices.Equal(a.ObservedRoots.VerifiedAgyConfigRoots, b.ObservedRoots.VerifiedAgyConfigRoots) &&
		slices.Equal(a.ObservedRoots.BrainAgyConfigRoots, b.ObservedRoots.BrainAgyConfigRoots)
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

type InventorySlot struct {
	Cwd          string
	SessionID    string
	HostReport   *ObservedHostReport
	Pending      bool
	PendingToken uint64
	LastSeen     time.Time
}

type PendingInventoryContext struct {
	ConnectionID string
	Cwd          string
	Token        uint64
	SessionID    string
	HostReport   *ObservedHostReport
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

type mcpInventorySlot struct {
	sessionID    string
	hostReport   *ObservedHostReport
	pending      bool
	pendingToken uint64
	lastSeen     time.Time
}

type mcpPinnedCwd struct {
	path           string
	expiresAt      time.Time
	inventorySlots map[string]*mcpInventorySlot
}

func (p *mcpPinnedCwd) slotFor(cwd string, now time.Time) *mcpInventorySlot {
	if slot, ok := p.inventorySlots[cwd]; ok {
		slot.lastSeen = now
		return slot
	}
	if len(p.inventorySlots) >= MaxInventoryCwdsPerConnection {
		var oldestKey string
		var oldestTime time.Time
		first := true
		for k, s := range p.inventorySlots {
			if first || s.lastSeen.Before(oldestTime) || (s.lastSeen.Equal(oldestTime) && k < oldestKey) {
				oldestKey = k
				oldestTime = s.lastSeen
				first = false
			}
		}
		if !first {
			delete(p.inventorySlots, oldestKey)
		}
	}
	slot := &mcpInventorySlot{lastSeen: now}
	p.inventorySlots[cwd] = slot
	return slot
}

type BindingAuthority struct {
	deviceKey *security.DeviceKey
	clock     func() time.Time

	mu                 sync.Mutex
	claims             map[string]mcpClaim
	clientCwds         map[string]*mcpPinnedCwd
	nextInventoryToken uint64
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
		path:           clientCwd,
		expiresAt:      now.Add(ClientCwdTTL),
		inventorySlots: make(map[string]*mcpInventorySlot),
	}
	return nil
}

// RetainInventoryReport stores an ExactClaim host report in an isolated per-cwd slot without altering pinned client_cwd.
func (a *BindingAuthority) RetainInventoryReport(connectionID, effectiveCwd string, scope ResolvedScope) {
	if a == nil || scope.Mechanism != ScopeExactClaim || !wire.ValidLexicalAbsolutePath(effectiveCwd) {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()

	now := a.clock()
	entry, ok := a.clientCwds[connectionID]
	if !ok {
		return
	}
	slot := entry.slotFor(effectiveCwd, now)
	var sessionID string
	if scope.Anchor != nil {
		sessionID = scope.Anchor.SessionID
	}
	var report *ObservedHostReport
	if scope.HostReport != nil && scope.HostReport.HasInventoryHost() {
		report = cloneHostReport(scope.HostReport)
	}
	if slot.sessionID != sessionID || !hostReportsEqual(slot.hostReport, report) {
		slot.pending = report != nil
		if slot.pending {
			slot.pendingToken = a.nextTokenLocked()
		}
	}
	slot.sessionID = sessionID
	slot.hostReport = report
}

func (a *BindingAuthority) PendingInventoryContexts(limit int) []PendingInventoryContext {
	if a == nil || limit <= 0 {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()

	connIDs := make([]string, 0, len(a.clientCwds))
	for id := range a.clientCwds {
		connIDs = append(connIDs, id)
	}
	sort.Strings(connIDs)

	var out []PendingInventoryContext
	for _, connID := range connIDs {
		entry := a.clientCwds[connID]
		cwds := make([]string, 0, len(entry.inventorySlots))
		for cwd := range entry.inventorySlots {
			cwds = append(cwds, cwd)
		}
		sort.Strings(cwds)
		for _, cwd := range cwds {
			slot := entry.inventorySlots[cwd]
			if !slot.pending || slot.hostReport == nil {
				continue
			}
			out = append(out, PendingInventoryContext{
				ConnectionID: connID,
				Cwd:          cwd,
				Token:        slot.pendingToken,
				SessionID:    slot.sessionID,
				HostReport:   cloneHostReport(slot.hostReport),
			})
			if len(out) >= limit {
				return out
			}
		}
	}
	return out
}

// AdmitInventoryContext marks a pending per-cwd inventory observation as admitted
// ONLY if token matches the slot's current pendingToken (stale tokens are ignored).
func (a *BindingAuthority) AdmitInventoryContext(connectionID, cwd string, token uint64) {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()

	entry, ok := a.clientCwds[connectionID]
	if !ok {
		return
	}
	slot, ok := entry.inventorySlots[cwd]
	if !ok {
		return
	}
	if slot.pending && slot.pendingToken == token {
		slot.pending = false
	}
}

func (a *BindingAuthority) ActiveInventorySlots(connectionID string) []InventorySlot {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()

	entry, ok := a.clientCwds[connectionID]
	if !ok {
		return nil
	}
	cwds := make([]string, 0, len(entry.inventorySlots))
	for cwd := range entry.inventorySlots {
		cwds = append(cwds, cwd)
	}
	sort.Strings(cwds)
	out := make([]InventorySlot, 0, len(cwds))
	for _, cwd := range cwds {
		slot := entry.inventorySlots[cwd]
		out = append(out, InventorySlot{
			Cwd:          cwd,
			SessionID:    slot.sessionID,
			HostReport:   cloneHostReport(slot.hostReport),
			Pending:      slot.pending,
			PendingToken: slot.pendingToken,
			LastSeen:     slot.lastSeen,
		})
	}
	return out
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

func (a *BindingAuthority) nextTokenLocked() uint64 {
	a.nextInventoryToken++
	if a.nextInventoryToken == 0 {
		a.nextInventoryToken = 1
	}
	return a.nextInventoryToken
}
