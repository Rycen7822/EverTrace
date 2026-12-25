// Package mcpsvc implements the EverTrace daemon-side MCP service layer:
// single-use HMAC workspace binding authority, SQLite execution-anchor scope
// resolution, live host trust enforcement, Search/@due/Get/Add/Organize action
// dispatch, post-stdout procedure delivery confirmation, and hard-bounded MCP
// response envelope presentation.
package mcpsvc

import (
	"errors"
	"slices"
	"sort"
	"sync"
	"time"

	"evertrace/internal/hostwire/codex"
	"evertrace/internal/model"
	"evertrace/internal/repo"
	"evertrace/internal/security"
)

const (
	// ClaimTTL is the lifetime of a single-use `@bound:v1:<uuid7>` claim.
	ClaimTTL = 5 * time.Second

	// ClientCwdTTL is the sliding TTL of a connection-pinned `client_cwd`.
	ClientCwdTTL = 30 * time.Second

	// BindingCapacity caps both active claims and pinned connections in memory.
	BindingCapacity = 256

	// MaxInventoryCwdsPerConnection caps per-cwd inventory slots on shared MCP connections (AGY).
	MaxInventoryCwdsPerConnection = 16
)

var (
	// ErrScopeUnresolved signals an invalid, expired, replayed, tampered, or unresolved MCP scope.
	ErrScopeUnresolved = errors.New("mcpsvc: MCP scope is unresolved")
	// ErrInvalidInput signals malformed caller arguments or invalid request IDs.
	ErrInvalidInput = errors.New("mcpsvc: invalid MCP input")
	// ErrUntrusted signals an unauthorized caller or untrusted repository scope.
	ErrUntrusted = errors.New("mcpsvc: untrusted MCP caller or scope")
)

// ScopeMechanism identifies how an MCP call's scope was authorized.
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

// BindingIssue carries the hook-observed session anchor and original MCP tool call
// parameters to be sealed into a single-use `@bound:v1:<uuid7>` token.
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

// BindingGrant is returned by McpBindingAuthority.Issue for hook workspace rewriting.
type BindingGrant struct {
	BoundWorkspace string
	ExpiresAtUS    int64
}

// ObservedHostReport holds host-observed trust roots and inventory context
// captured when a hook issues a binding.
type ObservedHostReport struct {
	HostKind           string
	ObservedRoots      repo.ObservedTrustRoots
	Home               string
	ConfigRoot         string
	Cwd                string
	Profile            string
	SelectionsObserved bool
}

// HasTrustRoots reports whether the report contains any observed host trust roots.
func (r *ObservedHostReport) HasTrustRoots() bool {
	if r == nil {
		return false
	}
	return len(r.ObservedRoots.CodexConfigRoots) > 0 ||
		len(r.ObservedRoots.PiConfigRoots) > 0 ||
		len(r.ObservedRoots.VerifiedAgyConfigRoots) > 0 ||
		len(r.ObservedRoots.BrainAgyConfigRoots) > 0
}

// HasInventoryHost reports whether the report carries a complete inventory host identity.
func (r *ObservedHostReport) HasInventoryHost() bool {
	return r != nil && r.HostKind != "" && r.Home != "" && r.ConfigRoot != "" && r.Cwd != ""
}

// Authority constructs a live *repo.ReadAuthority from the report's observed trust roots.
// Returns nil when no observed trust roots are present.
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

// ResolvedScope is the verified output of McpBindingAuthority.Resolve.
type ResolvedScope struct {
	Workspace  codex.PublicWorkspace
	Anchor     *codex.BindingAnchor
	BoundCwd   *string
	Mechanism  ScopeMechanism
	HostReport *ObservedHostReport
}

// EffectiveCwd returns the working directory for this call.
// Critical AGY isolation invariant: BoundCwd applies ONLY when Mechanism == ScopeExactClaim
// and NEVER leaks into ConnectionScoped, CwdOnly, or Explicit calls.
func (s ResolvedScope) EffectiveCwd(clientCwd string) string {
	if s.Mechanism == ScopeExactClaim && s.BoundCwd != nil && *s.BoundCwd != "" {
		return *s.BoundCwd
	}
	return clientCwd
}

// InventorySlot exposes per-cwd isolated inventory state tracked on a shared MCP connection.
type InventorySlot struct {
	Cwd          string
	SessionID    string
	HostReport   *ObservedHostReport
	Pending      bool
	PendingToken uint64
	LastSeen     time.Time
}

// PendingInventoryContext describes an unadmitted per-cwd inventory observation.
type PendingInventoryContext struct {
	ConnectionID string
	Cwd          string
	Token        uint64
	SessionID    string
	HostReport   *ObservedHostReport
}

// BindingOption configures McpBindingAuthority.
type BindingOption func(*McpBindingAuthority)

// WithBindingClock overrides the wall clock used for TTL expiry and grant timestamps.
func WithBindingClock(fn func() time.Time) BindingOption {
	return func(a *McpBindingAuthority) {
		if fn != nil {
			a.clock = fn
		}
	}
}

type mcpClaim struct {
	anchor     codex.BindingAnchor
	boundCwd   *string
	workspace  codex.PublicWorkspace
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

// McpBindingAuthority issues and atomically consumes single-use HMAC-authenticated
// `@bound:v1:<uuid7>` claims, pins per-connection `client_cwd`, and isolates per-cwd
// inventory slots on shared MCP connections (e.g. Antigravity / AGY).
type McpBindingAuthority struct {
	deviceKey *security.DeviceKey
	clock     func() time.Time

	mu                 sync.Mutex
	claims             map[string]mcpClaim
	clientCwds         map[string]*mcpPinnedCwd
	nextInventoryToken uint64
}

// NewBindingAuthority constructs an McpBindingAuthority authenticated by deviceKey.
func NewBindingAuthority(deviceKey *security.DeviceKey, opts ...BindingOption) (*McpBindingAuthority, error) {
	if deviceKey == nil {
		return nil, ErrScopeUnresolved
	}
	a := &McpBindingAuthority{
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

// LoadBindingAuthorityFromKeyDir loads active.key from keyDir and builds an McpBindingAuthority.
func LoadBindingAuthorityFromKeyDir(keyDir string, opts ...BindingOption) (*McpBindingAuthority, error) {
	key, err := security.NewDeviceKeyStore(keyDir).Load()
	if err != nil {
		return nil, ErrScopeUnresolved
	}
	return NewBindingAuthority(key, opts...)
}

// Issue seals issue into an atomic single-use `@bound:v1:<uuid7>` grant (5s TTL, cap 256).
func (a *McpBindingAuthority) Issue(issue BindingIssue) (BindingGrant, error) {
	return a.IssueWithReport(issue, nil)
}

// IssueWithReport seals issue along with an optional host-observed trust/inventory report.
// Canonical workspace normalization (bare `/abs/path` -> `path_hint:/abs/path`) and exact
// ordered `refs` serialization are authenticated via ETC1 HMAC-SHA256 using DeviceKey.
func (a *McpBindingAuthority) IssueWithReport(issue BindingIssue, report *ObservedHostReport) (BindingGrant, error) {
	if a == nil || a.deviceKey == nil {
		return BindingGrant{}, ErrScopeUnresolved
	}
	anchor := codex.BindingAnchor{
		SessionID: issue.SessionID,
		TurnID:    issue.TurnID,
		ToolUseID: issue.ToolUseID,
		AgentID:   cloneStrPtr(issue.AgentID),
	}
	if err := anchor.Validate(); err != nil {
		return BindingGrant{}, ErrScopeUnresolved
	}
	if issue.BoundCwd != nil && !codex.ValidLexicalAbsolutePath(*issue.BoundCwd) {
		return BindingGrant{}, ErrScopeUnresolved
	}
	if issue.LauncherProtocolRevision != codex.BindingProtocolRevision {
		return BindingGrant{}, ErrScopeUnresolved
	}

	ws := issue.Workspace
	if ws == "" {
		ws = codex.DefaultWorkspace
	}
	orig := codex.CanonicalBindingCall{
		Action:    issue.Action,
		Workspace: ws,
		Input:     issue.Input,
		Refs:      slices.Clone(issue.Refs),
	}
	pubWS, err := codex.ParsePublicWorkspace(orig.Workspace)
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
		boundCwd:   cloneStrPtr(issue.BoundCwd),
		workspace:  pubWS,
		authTag:    authTag,
		expiresAt:  expiresAt,
		hostReport: cloneHostReport(report),
	}
	return BindingGrant{
		BoundWorkspace: codex.BoundWorkspacePrefix + token,
		ExpiresAtUS:    expiresAt.UnixMicro(),
	}, nil
}

// Resolve atomically consumes a `@bound:v1:<uuid7>` claim (verifying expiry and
// HMAC over canonical workspace + ordered refs) or parses a public workspace selector.
// Any failed claim verification still consumes the claim atomically to prevent replay.
func (a *McpBindingAuthority) Resolve(call codex.CanonicalBindingCall) (ResolvedScope, error) {
	if a == nil || a.deviceKey == nil {
		return ResolvedScope{}, ErrScopeUnresolved
	}
	ws := call.Workspace
	if ws == "" {
		ws = codex.DefaultWorkspace
	}
	tw, err := codex.ParseTransportWorkspace(ws)
	if err != nil {
		return ResolvedScope{}, ErrScopeUnresolved
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	now := a.clock()
	a.cleanLocked(now)

	switch tw.Kind {
	case codex.TransportBoundClaim:
		claim, ok := a.claims[tw.BoundToken]
		// Always delete atomically BEFORE verifying expiry or HMAC so any tampered
		// or replayed attempt consumes the single-use claim immediately.
		delete(a.claims, tw.BoundToken)
		if !ok || !claim.expiresAt.After(now) {
			return ResolvedScope{}, ErrScopeUnresolved
		}
		orig := codex.CanonicalBindingCall{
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
		anchorCopy := codex.BindingAnchor{
			SessionID: claim.anchor.SessionID,
			TurnID:    claim.anchor.TurnID,
			ToolUseID: claim.anchor.ToolUseID,
			AgentID:   cloneStrPtr(claim.anchor.AgentID),
		}
		return ResolvedScope{
			Workspace:  claim.workspace,
			Anchor:     &anchorCopy,
			BoundCwd:   cloneStrPtr(claim.boundCwd),
			Mechanism:  ScopeExactClaim,
			HostReport: cloneHostReport(claim.hostReport),
		}, nil

	case codex.TransportPublic:
		mech := ScopeExplicit
		if tw.Public.Kind == codex.WorkspaceActive {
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

// PinClientCwd pins clientCwd to connectionID for ClientCwdTTL (30s).
// A subsequent call on the same connection with a different clientCwd fails closed.
func (a *McpBindingAuthority) PinClientCwd(connectionID, clientCwd string) error {
	if a == nil || connectionID == "" || !codex.ValidLexicalAbsolutePath(clientCwd) {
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

// RetainInventoryReport stores an ExactClaim's host observation inside an isolated
// per-cwd slot for connectionID without altering the connection's pinned client_cwd.
func (a *McpBindingAuthority) RetainInventoryReport(connectionID, effectiveCwd string, scope ResolvedScope) {
	if a == nil || scope.Mechanism != ScopeExactClaim || !codex.ValidLexicalAbsolutePath(effectiveCwd) {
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

// PendingInventoryContexts returns up to limit unadmitted per-cwd inventory observations
// sorted deterministically by (connectionID, cwd).
func (a *McpBindingAuthority) PendingInventoryContexts(limit int) []PendingInventoryContext {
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
func (a *McpBindingAuthority) AdmitInventoryContext(connectionID, cwd string, token uint64) {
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

// ActiveInventorySlots returns a deterministic snapshot of all per-cwd slots on connectionID.
func (a *McpBindingAuthority) ActiveInventorySlots(connectionID string) []InventorySlot {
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

// ActiveClaimCount returns the number of unexpired in-memory claims (for diagnostics/tests).
func (a *McpBindingAuthority) ActiveClaimCount() int {
	if a == nil {
		return 0
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.cleanLocked(a.clock())
	return len(a.claims)
}

func (a *McpBindingAuthority) cleanLocked(now time.Time) {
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

func (a *McpBindingAuthority) nextTokenLocked() uint64 {
	a.nextInventoryToken++
	if a.nextInventoryToken == 0 {
		a.nextInventoryToken = 1
	}
	return a.nextInventoryToken
}

func cloneStrPtr(p *string) *string {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
