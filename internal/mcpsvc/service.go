package mcpsvc

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/forgetting"
	"evertrace/internal/governance"
	"evertrace/internal/hostwire/codex"
	"evertrace/internal/ipc"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/procedure"
	"evertrace/internal/recall"
	"evertrace/internal/repo"
	"evertrace/internal/search"
	"evertrace/internal/security"
	"evertrace/internal/store"
	"github.com/ncruces/go-sqlite3"
)

// McpRequest carries a single authenticated MCP tool invocation arriving from
// evertrace-mcp over evertraced-v1.sock.
type McpRequest struct {
	ConnectionID string
	RequestID    model.RequestID
	Action       model.McpAction
	Workspace    string
	Input        string
	Refs         []string
	ClientCwd    string
	PeerCred     *ipc.PeerCredentials
}

// McpCallOutcome bundles the bounded wire envelope together with an optional
// ProcedureDeliveryAck token (populated ONLY on Search when 1..=2 tracked
// procedure cards survive output bounding).
type McpCallOutcome struct {
	Envelope    *ipc.McpResultEnvelope
	DeliveryAck *ProcedureDeliveryAck
}

// ServiceConfig wires McpActionService directly to EverTrace's storage,
// security, trust, retrieval, procedure, recall, and governance subsystems.
type ServiceConfig struct {
	Store           *store.Store
	Bindings        *McpBindingAuthority
	Config          *config.Config
	ConfigHash      [32]byte
	DeviceKey       *security.DeviceKey
	ReadAuthority   *repo.ReadAuthority
	Procedure       *procedure.Service
	CueService      recall.CueService
	Vitality        *forgetting.Engine
	SemanticClient  llm.SemanticClient
	EmbeddingClient llm.EmbeddingClient
	RerankClient    llm.RerankClient
	QuotaLedger     llm.QuotaLedger
	SourceReadable  recall.SourceReadabilityChecker
	Clock           func() time.Time
}

// McpActionService orchestrates MCP workspace binding verification, execution
// anchor resolution, live host trust re-checking, Search/@due/Get/Add/Organize
// execution, hard-bounded envelope presentation, and post-stdout McpReturned
// procedure delivery confirmation.
type McpActionService struct {
	store           *store.Store
	bindings        *McpBindingAuthority
	deviceKey       *security.DeviceKey
	readAuthority   *repo.ReadAuthority
	procSvc         *procedure.Service
	cueSvc          recall.CueService
	vitality        *forgetting.Engine
	semanticClient  llm.SemanticClient
	embeddingClient llm.EmbeddingClient
	rerankClient    llm.RerankClient
	quotaLedger     llm.QuotaLedger
	sourceReadable  recall.SourceReadabilityChecker
	clock           func() time.Time

	cfgMu      sync.RWMutex
	cfg        config.Config
	configHash [32]byte
}

// NewActionService constructs an McpActionService with all subsystems wired.
func NewActionService(sc ServiceConfig) (*McpActionService, error) {
	if sc.Store == nil || sc.Bindings == nil {
		return nil, ErrInvalidInput
	}
	cfg := config.DefaultConfig()
	if sc.Config != nil {
		cfg = *sc.Config
	}
	clk := sc.Clock
	if clk == nil {
		clk = time.Now
	}
	procSvc := sc.Procedure
	if procSvc == nil {
		procSvc = procedure.NewService(
			sc.Store,
			procedure.WithClock(func() int64 { return clk().UnixMicro() }),
			procedure.WithIncludeProbationary(cfg.Procedure.IncludeProbationary),
			procedure.WithStableMinOutcomeSupported(cfg.Procedure.StableMinOutcomeSupported),
		)
	}
	return &McpActionService{
		store:           sc.Store,
		bindings:        sc.Bindings,
		deviceKey:       sc.DeviceKey,
		readAuthority:   sc.ReadAuthority,
		procSvc:         procSvc,
		cueSvc:          sc.CueService,
		vitality:        sc.Vitality,
		semanticClient:  sc.SemanticClient,
		embeddingClient: sc.EmbeddingClient,
		rerankClient:    sc.RerankClient,
		quotaLedger:     sc.QuotaLedger,
		sourceReadable:  sc.SourceReadable,
		clock:           clk,
		cfg:             cfg,
		configHash:      sc.ConfigHash,
	}, nil
}

// Bindings returns the underlying McpBindingAuthority.
func (s *McpActionService) Bindings() *McpBindingAuthority { return s.bindings }

// CueService returns the wired recall.CueService (may be nil if not configured).
func (s *McpActionService) CueService() recall.CueService { return s.cueSvc }

// UpdateConfig hot-swaps the active configuration snapshot used for subsequent calls.
func (s *McpActionService) UpdateConfig(cfg config.Config, configHash [32]byte) {
	s.cfgMu.Lock()
	s.cfg = cfg
	s.configHash = configHash
	s.cfgMu.Unlock()
}

func (s *McpActionService) configSnapshot() (config.Config, [32]byte) {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	return s.cfg, s.configHash
}

// HandleIssueMcpBinding serves IPC Command::IssueMcpBinding by issuing a
// single-use `@bound:v1:<uuid7>` workspace binding grant.
func (s *McpActionService) HandleIssueMcpBinding(
	cmd ipc.McpBindingIssueCommand,
	report *ObservedHostReport,
) (ipc.McpBindingIssuedResponse, error) {
	if err := cmd.OriginalInput.Validate(); err != nil {
		return ipc.McpBindingIssuedResponse{}, ErrUntrusted
	}
	grant, err := s.bindings.IssueWithReport(BindingIssue{
		SessionID:                cmd.SessionID,
		TurnID:                   cmd.TurnID,
		ToolUseID:                cmd.ToolUseID,
		AgentID:                  cmd.AgentID,
		BoundCwd:                 cmd.BoundCwd,
		Action:                   string(cmd.OriginalInput.Action),
		Workspace:                cmd.OriginalInput.Workspace,
		Input:                    cmd.OriginalInput.Input,
		Refs:                     cmd.OriginalInput.Refs,
		LauncherProtocolRevision: cmd.LauncherProtocolRevision,
	}, report)
	if err != nil {
		return ipc.McpBindingIssuedResponse{}, ErrUntrusted
	}
	return ipc.McpBindingIssuedResponse{
		BoundWorkspace: grant.BoundWorkspace,
		ExpiresAtUS:    grant.ExpiresAtUS,
	}, nil
}

// HandleRecallCue delegates IPC Command::RecallCue (`authorize` / `outcome`)
// directly to the wired internal/recall.CueService.
func (s *McpActionService) HandleRecallCue(ctx context.Context, cmd ipc.RecallCueCommand) (ipc.RecallCueResponse, error) {
	if s.cueSvc == nil || !cmd.Validate() {
		return ipc.RecallCueResponse{}, ErrUntrusted
	}
	switch cmd.Action {
	case ipc.RecallCueAuthorize:
		res, err := s.cueSvc.Authorize(ctx, recall.CueAuthorizeRequest{Snapshot: cmd.Snapshot})
		if err != nil {
			return ipc.RecallCueResponse{}, ErrUntrusted
		}
		return ipc.RecallCueResponse{Status: res.Status}, nil
	case ipc.RecallCueOutcome:
		res, err := s.cueSvc.RecordOutcome(ctx, recall.CueOutcomeRequest{
			Snapshot: cmd.Snapshot,
			Outcome:  cmd.Outcome,
		})
		if err != nil {
			return ipc.RecallCueResponse{}, ErrUntrusted
		}
		return ipc.RecallCueResponse{Status: res.Status}, nil
	default:
		return ipc.RecallCueResponse{}, ErrUntrusted
	}
}

// HandleMcpReturned confirms real post-stdout delivery of tracked procedure
// cards for originalReqID, advancing ONLY originalReqID's still-current Routed
// usages whose procedure_revision_id is in returnedRevs from Routed -> Returned.
func (s *McpActionService) HandleMcpReturned(
	ctx context.Context,
	originalReqID model.RequestID,
	ackReqID model.RequestID,
	returnedRevs []model.RevisionID,
) error {
	if s.procSvc == nil {
		return ErrInvalidInput
	}
	if err := originalReqID.Validate(); err != nil {
		return ErrInvalidInput
	}
	if err := ackReqID.Validate(); err != nil {
		return ErrInvalidInput
	}
	if len(returnedRevs) == 0 || len(returnedRevs) > 2 {
		return ErrInvalidInput
	}
	revStrs := make([]string, len(returnedRevs))
	for i, rev := range returnedRevs {
		if err := rev.Validate(); err != nil {
			return ErrInvalidInput
		}
		revStrs[i] = rev.String()
	}
	return s.procSvc.ConfirmReturn(ctx, originalReqID.String(), ackReqID.String(), revStrs)
}

// HandleMcpCall adapts an IPC McpCallCommand directly into Handle.
func (s *McpActionService) HandleMcpCall(
	ctx context.Context,
	connectionID string,
	reqID model.RequestID,
	cmd ipc.McpCallCommand,
	peer *ipc.PeerCredentials,
) (*McpCallOutcome, error) {
	return s.Handle(ctx, McpRequest{
		ConnectionID: connectionID,
		RequestID:    reqID,
		Action:       cmd.Input.Action,
		Workspace:    cmd.Input.Workspace,
		Input:        cmd.Input.Input,
		Refs:         cmd.Input.Refs,
		ClientCwd:    cmd.ClientCwd,
		PeerCred:     peer,
	})
}

// Handle executes one MCP action (`search`, `get`, `add`, `organize`) end-to-end.
func (s *McpActionService) Handle(ctx context.Context, req McpRequest) (*McpCallOutcome, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	reqID := req.RequestID
	if reqID == "" {
		reqID = model.NewRequestID()
	} else if err := reqID.Validate(); err != nil {
		return nil, ErrInvalidInput
	}

	ws := req.Workspace
	if ws == "" {
		ws = codex.DefaultWorkspace
	}
	call := codex.CanonicalBindingCall{
		Action:    string(req.Action),
		Workspace: ws,
		Input:     req.Input,
		Refs:      slices.Clone(req.Refs),
	}
	if err := call.ValidateTransport(); err != nil {
		return s.finalizeOutcome(req.Action, emptyEnvelope(reqID, ipc.McpStatusInvalidInput, "unresolved", "unknown", "invalid_call"), AddOrganizeTargetBytes), nil
	}

	// 1. Connection-scoped fixed client_cwd pinning.
	if err := s.bindings.PinClientCwd(req.ConnectionID, req.ClientCwd); err != nil {
		return s.finalizeOutcome(req.Action, scopeUnresolvedEnvelope(reqID), AddOrganizeTargetBytes), nil
	}

	// 2. Atomic single-use `@bound:v1:` consumption + HMAC verification OR public workspace parse.
	binding, err := s.bindings.Resolve(call)
	if err != nil {
		return s.finalizeOutcome(req.Action, scopeUnresolvedEnvelope(reqID), AddOrganizeTargetBytes), nil
	}
	effectiveCwd := binding.EffectiveCwd(req.ClientCwd)
	if binding.Mechanism == ScopeExactClaim && binding.HostReport != nil {
		s.bindings.RetainInventoryReport(req.ConnectionID, effectiveCwd, binding)
	}

	cfg, cfgHash := s.configSnapshot()
	liveAuth := s.buildLiveAuthorizer(binding, cfg)

	// 3. Work annotation JSON `add` path (actions.rs:502-505 / actions/work.rs).
	if req.Action == model.McpActionAdd && governance.IsWorkAnnotation(req.Input) {
		return s.handleWorkAnnotation(ctx, reqID, binding, req, cfg, cfgHash, liveAuth)
	}

	// 4. Resolve McpQueryAnchor from unified SQLite state.
	standaloneSearch := req.Action == model.McpActionSearch && !search.IsDueQuery(req.Input)
	var anchor *McpQueryAnchor
	if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var rErr error
		anchor, rErr = ResolveQueryAnchor(rx, binding, req.ClientCwd, standaloneSearch)
		return rErr
	}); err != nil {
		return nil, err
	}
	if anchor == nil {
		return s.finalizeOutcome(req.Action, scopeUnresolvedEnvelope(reqID), targetBytesForAction(req.Action, cfg)), nil
	}

	scopeLabel := ScopeLabel(binding.Workspace, anchor)

	// 5. Live host trust re-check at execution time via repo.ReadAuthority!
	if anchor.RepositoryID != nil {
		trusted, err := liveAuth.CheckRepositoryTrusted(ctx, *anchor.RepositoryID)
		if err != nil {
			if errors.Is(err, search.ErrDeadlineExhausted) {
				return s.finalizeOutcome(req.Action, emptyEnvelope(reqID, ipc.McpStatusPartial, scopeLabel, "partial", "search_deadline_exhausted"), targetBytesForAction(req.Action, cfg)), nil
			}
			return nil, err
		}
		if !trusted {
			return s.finalizeOutcome(req.Action, untrustedEnvelopeForAction(reqID, req.Action, req.Input, scopeLabel), targetBytesForAction(req.Action, cfg)), nil
		}
	}

	// 6. Dispatch to the concrete subsystem handler.
	switch req.Action {
	case model.McpActionSearch:
		return s.handleSearch(ctx, reqID, binding, *anchor, scopeLabel, req, cfg, liveAuth)
	case model.McpActionGet:
		return s.handleGet(ctx, reqID, binding, *anchor, scopeLabel, req, cfg, liveAuth)
	case model.McpActionAdd:
		return s.handleAdd(ctx, reqID, binding, *anchor, scopeLabel, req, cfg, cfgHash, liveAuth)
	case model.McpActionOrganize:
		return s.handleOrganize(ctx, reqID, *anchor, scopeLabel, req, cfg, cfgHash, liveAuth)
	default:
		return s.finalizeOutcome(req.Action, emptyEnvelope(reqID, ipc.McpStatusInvalidInput, scopeLabel, "unknown", "invalid_action"), AddOrganizeTargetBytes), nil
	}
}

func (s *McpActionService) buildLiveAuthorizer(binding ResolvedScope, cfg config.Config) *liveReadAuthorizer {
	var auth *repo.ReadAuthority
	if binding.HostReport != nil {
		auth = binding.HostReport.Authority()
	}
	if auth == nil {
		auth = s.readAuthority
	}
	if auth == nil {
		auth = repo.NewUnavailableAuthority()
	}
	if len(cfg.SessionImport.IncludePaths) > 0 || len(cfg.SessionImport.ExcludePaths) > 0 {
		auth = auth.WithPolicy(&repo.SessionImportPolicy{
			IncludePaths: slices.Clone(cfg.SessionImport.IncludePaths),
			ExcludePaths: slices.Clone(cfg.SessionImport.ExcludePaths),
		})
	}
	return newLiveReadAuthorizer(s.store, auth, s.clock)
}

func (s *McpActionService) buildSearchService(cfg config.Config, liveAuth *liveReadAuthorizer, fallbackWtID *model.WorktreeID) *search.Service {
	var vitOverlay search.VitalityOverlay
	var vitRecorder search.VitalityRecorder
	if s.vitality != nil {
		va := &vitalityAdapter{engine: s.vitality}
		vitOverlay = va
		vitRecorder = va
	}
	procSvc := s.procSvc
	if procSvc == nil {
		procSvc = procedure.NewService(
			s.store,
			procedure.WithClock(func() int64 { return s.clock().UnixMicro() }),
			procedure.WithIncludeProbationary(cfg.Procedure.IncludeProbationary),
			procedure.WithStableMinOutcomeSupported(cfg.Procedure.StableMinOutcomeSupported),
		)
	}
	return &search.Service{
		Store:            s.store,
		Config:           &cfg,
		DeviceKey:        s.deviceKey,
		SemanticClient:   s.semanticClient,
		EmbeddingClient:  s.embeddingClient,
		RerankClient:     s.rerankClient,
		QuotaLedger:      s.quotaLedger,
		Vitality:         vitOverlay,
		VitalityRecorder: vitRecorder,
		ProcedureRouter: &procedureRouterAdapter{
			store:               s.store,
			procSvc:             procSvc,
			auth:                liveAuth,
			includeProbationary: cfg.Procedure.IncludeProbationary,
			fallbackWorktreeID:  cloneWorktreeIDPtr(fallbackWtID),
			clock:               s.clock,
		},
		RecallValidator: &recallValidatorAdapter{
			sourceReadable: s.sourceReadable,
		},
		Authorizer: liveAuth,
		Clock:      serviceClock{fn: s.clock},
	}
}

func (s *McpActionService) buildReviewService(cfg config.Config, cfgHash [32]byte, liveAuth *liveReadAuthorizer) *governance.ReviewService {
	return governance.NewReviewService(
		s.store,
		governance.WithReviewClock(s.clock),
		governance.WithReviewDeviceKey(s.deviceKey),
		governance.WithReviewConfigHash(cfgHash),
		governance.WithReviewGlobalPromotion(cfg.GlobalPromotion),
		governance.WithReviewAccessChecker(liveAuth),
	)
}

func (s *McpActionService) handleSearch(
	ctx context.Context,
	reqID model.RequestID,
	binding ResolvedScope,
	anchor McpQueryAnchor,
	scopeLabel string,
	req McpRequest,
	cfg config.Config,
	liveAuth *liveReadAuthorizer,
) (*McpCallOutcome, error) {
	searchSvc := s.buildSearchService(cfg, liveAuth, anchor.WorktreeID)
	searchWS := workspaceForSearchService(binding.Workspace)
	searchAnchor := anchor.ToSearchAnchor()
	// When no active task exists and the caller did not explicitly narrow to `wt:<id>`,
	// clear WorktreeID on searchAnchor so search.Service applies ScopeBoundaryRepository
	// rather than narrowing out repository-scoped atoms and procedures (while keeping
	// fallbackWorktreeID on procedureRouterAdapter for worktree-scoped skill matching).
	if searchAnchor.TaskID == nil && searchAnchor.RepositoryID != nil && binding.Workspace.Kind != codex.WorkspaceWorktree {
		searchAnchor.WorktreeID = nil
	}
	res, err := searchSvc.Search(ctx, search.SearchRequest{
		RequestID: reqID.String(),
		Workspace: searchWS,
		Input:     req.Input,
		Refs:      req.Refs,
		Anchor:    searchAnchor,
		Config:    &cfg,
	})
	_ = liveAuth.FlushPendingRevocations(ctx)
	if err != nil {
		if ctx.Err() == nil && (errors.Is(err, context.DeadlineExceeded) || errors.Is(err, search.ErrDeadlineExhausted) || errors.Is(err, sqlite3.INTERRUPT)) {
			return s.finalizeOutcome(model.McpActionSearch, emptyEnvelope(reqID, ipc.McpStatusPartial, scopeLabel, "partial", "search_deadline_exhausted"), targetBytesForAction(model.McpActionSearch, cfg)), nil
		}
		return nil, err
	}

	env := mapSearchResultToEnvelope(reqID, scopeLabel, res)
	return s.finalizeOutcome(model.McpActionSearch, env, targetBytesForAction(model.McpActionSearch, cfg)), nil
}

func (s *McpActionService) handleGet(
	ctx context.Context,
	reqID model.RequestID,
	binding ResolvedScope,
	anchor McpQueryAnchor,
	scopeLabel string,
	req McpRequest,
	cfg config.Config,
	liveAuth *liveReadAuthorizer,
) (*McpCallOutcome, error) {
	searchSvc := s.buildSearchService(cfg, liveAuth, anchor.WorktreeID)
	searchWS := workspaceForSearchService(binding.Workspace)
	res, err := searchSvc.Get(ctx, search.GetRequest{
		RequestID: reqID.String(),
		Workspace: searchWS,
		Input:     req.Input,
		Anchor:    anchor.ToSearchAnchor(),
	})
	_ = liveAuth.FlushPendingRevocations(ctx)
	if err != nil {
		return nil, err
	}

	env := mapGetResultToEnvelope(reqID, scopeLabel, res)
	return s.finalizeOutcome(model.McpActionGet, env, targetBytesForAction(model.McpActionGet, cfg)), nil
}

func (s *McpActionService) handleAdd(
	ctx context.Context,
	reqID model.RequestID,
	binding ResolvedScope,
	anchor McpQueryAnchor,
	scopeLabel string,
	req McpRequest,
	cfg config.Config,
	cfgHash [32]byte,
	liveAuth *liveReadAuthorizer,
) (*McpCallOutcome, error) {
	// Commit a2f9b523: allow repo-scoped add without an active task (TaskID==nil && RepositoryID!=nil).
	reviewSvc := s.buildReviewService(cfg, cfgHash, liveAuth)
	var sessionID, turnID, toolUseID string
	if binding.Anchor != nil {
		sessionID = binding.Anchor.SessionID
		turnID = binding.Anchor.TurnID
		toolUseID = binding.Anchor.ToolUseID
	}
	outcome, err := reviewSvc.MCPAdd(ctx, governance.MCPAddRequest{
		RequestID:    reqID,
		TaskID:       anchor.TaskID,
		RepositoryID: anchor.RepositoryID,
		WorktreeID:   anchor.WorktreeID,
		ScopeLabel:   scopeLabel,
		SessionID:    sessionID,
		TurnID:       turnID,
		ToolUseID:    toolUseID,
		ExactClaim:   binding.Mechanism == ScopeExactClaim,
		Input:        req.Input,
		Refs:         req.Refs,
	})
	_ = liveAuth.FlushPendingRevocations(ctx)
	if err != nil {
		return nil, err
	}
	env := mapGovernanceOutcomeToEnvelope(reqID, outcome)
	return s.finalizeOutcome(model.McpActionAdd, env, AddOrganizeTargetBytes), nil
}

func (s *McpActionService) handleWorkAnnotation(
	ctx context.Context,
	reqID model.RequestID,
	binding ResolvedScope,
	req McpRequest,
	cfg config.Config,
	cfgHash [32]byte,
	liveAuth *liveReadAuthorizer,
) (*McpCallOutcome, error) {
	var anchor *McpQueryAnchor
	if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var rErr error
		anchor, rErr = ResolveQueryAnchor(rx, binding, req.ClientCwd, false)
		return rErr
	}); err != nil {
		return nil, err
	}
	if anchor != nil && anchor.RepositoryID != nil {
		trusted, err := liveAuth.CheckRepositoryTrusted(ctx, *anchor.RepositoryID)
		if err != nil {
			return nil, err
		}
		if !trusted {
			return s.finalizeOutcome(model.McpActionAdd, untrustedEnvelopeForAction(reqID, model.McpActionAdd, req.Input, ScopeLabel(binding.Workspace, anchor)), AddOrganizeTargetBytes), nil
		}
	}

	var (
		taskID     *model.TaskID
		repoID     *model.RepositoryID
		wtID       *model.WorktreeID
		scopeLabel = "explicit_work_evidence"
		sessionID  string
		turnID     string
		toolUseID  string
	)
	if anchor != nil {
		taskID = anchor.TaskID
		repoID = anchor.RepositoryID
		wtID = anchor.WorktreeID
	}
	if binding.Anchor != nil {
		sessionID = binding.Anchor.SessionID
		turnID = binding.Anchor.TurnID
		toolUseID = binding.Anchor.ToolUseID
	}

	reviewSvc := s.buildReviewService(cfg, cfgHash, liveAuth)
	outcome, err := reviewSvc.MCPAdd(ctx, governance.MCPAddRequest{
		RequestID:    reqID,
		TaskID:       taskID,
		RepositoryID: repoID,
		WorktreeID:   wtID,
		ScopeLabel:   scopeLabel,
		SessionID:    sessionID,
		TurnID:       turnID,
		ToolUseID:    toolUseID,
		ExactClaim:   binding.Mechanism == ScopeExactClaim,
		Input:        req.Input,
		Refs:         req.Refs,
	})
	_ = liveAuth.FlushPendingRevocations(ctx)
	if err != nil {
		return nil, err
	}
	env := mapGovernanceOutcomeToEnvelope(reqID, outcome)
	return s.finalizeOutcome(model.McpActionAdd, env, AddOrganizeTargetBytes), nil
}

func (s *McpActionService) handleOrganize(
	ctx context.Context,
	reqID model.RequestID,
	anchor McpQueryAnchor,
	scopeLabel string,
	req McpRequest,
	cfg config.Config,
	cfgHash [32]byte,
	liveAuth *liveReadAuthorizer,
) (*McpCallOutcome, error) {
	reviewSvc := s.buildReviewService(cfg, cfgHash, liveAuth)
	outcome, err := reviewSvc.MCPOrganize(ctx, governance.MCPOrganizeRequest{
		RequestID:    reqID,
		TaskID:       anchor.TaskID,
		RepositoryID: anchor.RepositoryID,
		WorktreeID:   anchor.WorktreeID,
		ScopeLabel:   scopeLabel,
		CwdOnly:      anchor.CwdOnly,
		Input:        req.Input,
		Refs:         req.Refs,
	})
	_ = liveAuth.FlushPendingRevocations(ctx)
	if err != nil {
		return nil, err
	}
	env := mapGovernanceOutcomeToEnvelope(reqID, outcome)
	return s.finalizeOutcome(model.McpActionOrganize, env, AddOrganizeTargetBytes), nil
}

func (s *McpActionService) finalizeOutcome(action model.McpAction, env *ipc.McpResultEnvelope, targetBytes int) *McpCallOutcome {
	PresentResult(env, action, targetBytes)
	ack := ExtractProcedureDeliveryAck(action, env)
	return &McpCallOutcome{
		Envelope:    env,
		DeliveryAck: ack,
	}
}

func targetBytesForAction(action model.McpAction, cfg config.Config) int {
	switch action {
	case model.McpActionSearch:
		return int(cfg.Search.SearchTokenBudget) * 4
	case model.McpActionGet:
		return int(cfg.Search.GetTokenBudget) * 4
	default:
		return AddOrganizeTargetBytes
	}
}

func workspaceForSearchService(ws codex.PublicWorkspace) string {
	switch ws.Kind {
	case codex.WorkspaceRepository, codex.WorkspaceWorktree:
		return ws.Value
	default:
		// PathHint has already been resolved into anchor.(RepositoryID, WorktreeID).
		return codex.DefaultWorkspace
	}
}

// --- Envelope Mapping Helpers ---

func mapSearchResultToEnvelope(reqID model.RequestID, scopeLabel string, res *search.SearchResult) *ipc.McpResultEnvelope {
	env := &ipc.McpResultEnvelope{
		SchemaVersion: EnvelopeSchemaVersion,
		RequestID:     reqID,
		Status:        mapSearchStatus(res.Status),
		Scope:         scopeLabel,
		Freshness:     defaultStr(res.Freshness, "current"),
		Completeness:  defaultStr(string(res.Completeness), "unknown"),
		Items:         mapServiceItems(res.Items),
		Warnings:      codec.NonNilSlice[string](slices.Clone(res.Warnings)),
		Truncated:     res.Truncated,
		NextRefs:      codec.NonNilSlice[string](slices.Clone(res.NextRefs)),
		AuditRef:      nil,
	}
	normalizeEnvelopeSlices(env)
	return env
}

func mapGetResultToEnvelope(reqID model.RequestID, scopeLabel string, res *search.GetResult) *ipc.McpResultEnvelope {
	env := &ipc.McpResultEnvelope{
		SchemaVersion: EnvelopeSchemaVersion,
		RequestID:     reqID,
		Status:        mapSearchStatus(res.Status),
		Scope:         scopeLabel,
		Freshness:     defaultStr(res.Freshness, "current"),
		Completeness:  defaultStr(string(res.Completeness), "unknown"),
		Items:         mapServiceItems(res.Items),
		Warnings:      codec.NonNilSlice[string](slices.Clone(res.Warnings)),
		Truncated:     res.Truncated,
		NextRefs:      codec.NonNilSlice[string](slices.Clone(res.NextRefs)),
		AuditRef:      nil,
	}
	normalizeEnvelopeSlices(env)
	return env
}

func mapGovernanceOutcomeToEnvelope(reqID model.RequestID, out *governance.MCPActionOutcome) *ipc.McpResultEnvelope {
	if out == nil {
		return scopeUnresolvedEnvelope(reqID)
	}
	items := ipc.McpItems{
		NormativeConstraints: codec.NonNilSlice[ipc.McpItem]{},
		Procedures:           codec.NonNilSlice[ipc.McpItem]{},
		Evidence:             codec.NonNilSlice[ipc.McpItem]{},
		Warnings:             codec.NonNilSlice[ipc.McpItem]{},
	}
	for _, it := range out.Items {
		trust := it.ContentTrust
		if trust == "" {
			trust = model.ContentTrustAgentClaim
		}
		items.Evidence = append(items.Evidence, ipc.McpItem{
			Kind:                 it.Kind,
			ObjectRef:            optStrPtr(it.ObjectRef),
			ObjectRevisionRef:    optStrPtr(it.ObjectRevisionRef),
			SourceRevisionRef:    optStrPtr(it.SourceRevisionRef),
			Scope:                optStrPtr(it.Scope),
			Authority:            optStrPtr(it.Authority),
			Text:                 optStrPtr(it.Text),
			ContentTrust:         trust,
			CaptureCompleteness:  optStrPtr(it.Completeness),
			InstructionAuthority: model.InstructionAuthorityNone,
		})
	}
	env := &ipc.McpResultEnvelope{
		SchemaVersion: EnvelopeSchemaVersion,
		RequestID:     reqID,
		Status:        mapGovernanceStatus(out.Status),
		Scope:         defaultStr(out.Scope, "unresolved"),
		Freshness:     defaultStr(out.Freshness, "unknown"),
		Completeness:  defaultStr(out.Completeness, "unknown"),
		Items:         items,
		Warnings:      codec.NonNilSlice[string](slices.Clone(out.Warnings)),
		Truncated:     false,
		NextRefs:      codec.NonNilSlice[string](slices.Clone(out.NextRefs)),
		AuditRef:      optStrPtr(out.AuditRef),
	}
	normalizeEnvelopeSlices(env)
	return env
}

func mapServiceItems(items []search.ServiceItem) ipc.McpItems {
	out := ipc.McpItems{
		NormativeConstraints: codec.NonNilSlice[ipc.McpItem]{},
		Procedures:           codec.NonNilSlice[ipc.McpItem]{},
		Evidence:             codec.NonNilSlice[ipc.McpItem]{},
		Warnings:             codec.NonNilSlice[ipc.McpItem]{},
	}
	for _, it := range items {
		trust := it.ContentTrust
		if trust == "" {
			trust = model.ContentTrustObserved
		}
		mcpItem := ipc.McpItem{
			Kind:                 it.Kind,
			ObjectRef:            optStrPtr(it.ObjectRef),
			ObjectRevisionRef:    optStrPtr(it.ObjectRevisionRef),
			SourceRevisionRef:    optStrPtr(it.SourceRevisionRef),
			Scope:                optStrPtr(it.Scope),
			Applicability:        optStrPtr(it.Applicability),
			Authority:            optStrPtr(it.Authority),
			Text:                 optStrPtr(it.Text),
			ContentTrust:         trust,
			CaptureCompleteness:  optStrPtr(it.CaptureCompleteness),
			InstructionAuthority: model.InstructionAuthorityNone,
		}
		switch {
		case it.Partition == search.PartitionProcedure:
			out.Procedures = append(out.Procedures, mcpItem)
		case it.Kind == "atom_revision" && it.Applicability == string(search.NormativeActive) &&
			(it.Authority == string(model.AuthorityUserExplicit) || it.Authority == string(model.AuthorityProjectPolicy)):
			out.NormativeConstraints = append(out.NormativeConstraints, mcpItem)
		default:
			out.Evidence = append(out.Evidence, mcpItem)
		}
	}
	return out
}

func mapSearchStatus(st search.ServiceStatus) ipc.McpStatus {
	switch st {
	case search.StatusOk:
		return ipc.McpStatusOk
	case search.StatusNoMatch:
		return ipc.McpStatusNoMatch
	case search.StatusNoRecallNeeded:
		return ipc.McpStatusNoRecallNeeded
	case search.StatusPartial:
		return ipc.McpStatusPartial
	case search.StatusDegradedIndex:
		return ipc.McpStatusDegradedIndex
	case search.StatusScopeUnresolved:
		return ipc.McpStatusScopeUnresolved
	case search.StatusUntrusted:
		return ipc.McpStatusUntrusted
	case search.StatusConflict:
		return ipc.McpStatusConflict
	case search.StatusInvalidInput:
		return ipc.McpStatusInvalidInput
	case search.StatusNotFound:
		return ipc.McpStatusNotFound
	default:
		return ipc.McpStatusPartial
	}
}

func mapGovernanceStatus(st string) ipc.McpStatus {
	switch st {
	case "ok":
		return ipc.McpStatusOk
	case "partial":
		return ipc.McpStatusPartial
	case "conflict":
		return ipc.McpStatusConflict
	case "invalid_input":
		return ipc.McpStatusInvalidInput
	case "scope_unresolved":
		return ipc.McpStatusScopeUnresolved
	case "untrusted":
		return ipc.McpStatusUntrusted
	case "not_found":
		return ipc.McpStatusNotFound
	default:
		return ipc.McpStatusPartial
	}
}

func emptyEnvelope(reqID model.RequestID, status ipc.McpStatus, scope, completeness string, warnings ...string) *ipc.McpResultEnvelope {
	w := codec.NonNilSlice[string]{}
	if len(warnings) > 0 {
		w = append(w, warnings...)
	}
	return &ipc.McpResultEnvelope{
		SchemaVersion: EnvelopeSchemaVersion,
		RequestID:     reqID,
		Status:        status,
		Scope:         scope,
		Freshness:     "unknown",
		Completeness:  completeness,
		Items: ipc.McpItems{
			NormativeConstraints: codec.NonNilSlice[ipc.McpItem]{},
			Procedures:           codec.NonNilSlice[ipc.McpItem]{},
			Evidence:             codec.NonNilSlice[ipc.McpItem]{},
			Warnings:             codec.NonNilSlice[ipc.McpItem]{},
		},
		Warnings:  w,
		Truncated: false,
		NextRefs:  codec.NonNilSlice[string]{},
		AuditRef:  nil,
	}
}

func scopeUnresolvedEnvelope(reqID model.RequestID) *ipc.McpResultEnvelope {
	return emptyEnvelope(reqID, ipc.McpStatusScopeUnresolved, "unresolved", "unknown", "scope_unresolved")
}

func untrustedEnvelopeForAction(reqID model.RequestID, action model.McpAction, input, scopeLabel string) *ipc.McpResultEnvelope {
	switch {
	case action == model.McpActionSearch && search.IsDueQuery(input):
		env := emptyEnvelope(reqID, ipc.McpStatusNoMatch, scopeLabel, "complete", "repository_read_restricted")
		env.Freshness = "current"
		return env
	case action == model.McpActionGet:
		env := emptyEnvelope(reqID, ipc.McpStatusNotFound, scopeLabel, "complete", "source_read_restricted")
		env.Freshness = "current"
		return env
	default:
		return emptyEnvelope(reqID, ipc.McpStatusUntrusted, scopeLabel, "unknown", "repository_read_restricted")
	}
}

func optStrPtr(s string) *string {
	if s == "" {
		return nil
	}
	v := s
	return &v
}

func defaultStr(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}
