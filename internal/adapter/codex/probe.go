package codex

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"evertrace/internal/adapter"
	hwcodex "evertrace/internal/hostwire/codex"
)

const (
	probeCommandTimeout  = 3 * time.Second
	probeMaxOutputBytes  = 16 * 1024
	maxProbeScalarLength = 256
)

var (
	ErrProbeInvalidEvidence = errors.New("codex: probe evidence JSON is invalid")
	ErrProbeInvalidManifest = errors.New("codex: manifest capability or relationship is invalid")
	ErrProbeManifestDigest  = errors.New("codex: manifest revision does not match its content")
)

// ValidCLIVersion checks Codex CLI `--version` output (`"codex-cli <ver>"`,
// <= 128 bytes, no control characters).
func ValidCLIVersion(value string) bool {
	if !strings.HasPrefix(value, "codex-cli ") || len(value) > 128 || !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// InstallHostProbeResult summarizes a live Codex binary probe.
type InstallHostProbeResult struct {
	ObservedVersion string
	HooksEnabled    bool
}

// ProbeInstallHost executes `<exe> --version` and `<exe> features list` with
// `CODEX_HOME=<hostHome>` under a 3s deadline and 16 KiB stdout cap, matching
// evertrace-codex/src/capabilities.rs:344-379.
func ProbeInstallHost(ctx context.Context, executable, hostHome string) (InstallHostProbeResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, err := ValidateHostExecutable(executable); err != nil {
		return InstallHostProbeResult{}, err
	}
	if hostHome != "" && !hwcodex.ValidLexicalAbsolutePath(hostHome) {
		return InstallHostProbeResult{}, adapter.ErrInstallInvalidType
	}
	status, versionOut, err := boundedProbeCommand(ctx, executable, []string{"--version"}, hostHome)
	if err != nil {
		return InstallHostProbeResult{}, err
	}
	version := strings.TrimSpace(versionOut)
	if status != 0 || !ValidCLIVersion(version) {
		return InstallHostProbeResult{}, adapter.ErrInstallInvalidType
	}

	status, featuresOut, err := boundedProbeCommand(ctx, executable, []string{"features", "list"}, hostHome)
	if err != nil {
		return InstallHostProbeResult{}, err
	}
	if status != 0 {
		return InstallHostProbeResult{}, adapter.ErrInstallInvalidType
	}

	var matched []bool
	for _, line := range strings.Split(featuresOut, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if fields[0] != "hooks" && fields[0] != "codex_hooks" {
			continue
		}
		switch fields[len(fields)-1] {
		case "true":
			matched = append(matched, true)
		case "false":
			matched = append(matched, false)
		}
	}
	if len(matched) != 1 {
		return InstallHostProbeResult{}, adapter.ErrInstallInvalidType
	}
	return InstallHostProbeResult{
		ObservedVersion: version,
		HooksEnabled:    matched[0],
	}, nil
}

// ProbeHost implements adapter.InstallAdapter.
func (*Adapter) ProbeHost(ctx context.Context, exe, configDir string) (adapter.HostProbe, error) {
	res, err := ProbeInstallHost(ctx, exe, configDir)
	if err != nil {
		return adapter.HostProbe{HostKind: adapter.HostCodex}, err
	}
	return adapter.HostProbe{
		HostKind:       adapter.HostCodex,
		ExecutablePath: exe,
		Version:        res.ObservedVersion,
		ConfigDir:      configDir,
		HooksSupported: true,
		HooksEnabled:   res.HooksEnabled,
		Capabilities: map[string]string{
			"hooks_enabled": strconv.FormatBool(res.HooksEnabled),
		},
	}, nil
}

func boundedProbeCommand(ctx context.Context, executable string, args []string, codexHome string) (int, string, error) {
	runCtx, cancel := context.WithTimeout(ctx, probeCommandTimeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, executable, args...)
	cmd.Stdin = nil
	if codexHome != "" {
		cmd.Env = append(os.Environ(), "CODEX_HOME="+codexHome)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return -1, "", adapter.ErrInstallIO
	}
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		return -1, "", adapter.ErrInstallIO
	}

	var buf bytes.Buffer
	limited := io.LimitReader(stdout, probeMaxOutputBytes+1)
	n, readErr := buf.ReadFrom(limited)
	if n > probeMaxOutputBytes {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return -1, "", adapter.ErrInstallResourceExhausted
	}
	waitErr := cmd.Wait()
	if runCtx.Err() != nil {
		return -1, "", adapter.ErrInstallResourceExhausted
	}
	if readErr != nil {
		return -1, "", adapter.ErrInstallIO
	}
	if !utf8.Valid(buf.Bytes()) {
		return -1, "", adapter.ErrInstallInvalidType
	}
	exitCode := 0
	if waitErr != nil {
		var ee *exec.ExitError
		if errors.As(waitErr, &ee) {
			exitCode = ee.ExitCode()
		} else {
			return -1, "", adapter.ErrInstallIO
		}
	}
	return exitCode, buf.String(), nil
}

// ---- Host Probe Fixture & Capability Manifest Evaluator ----
// Mirrors fixtures/codex/host_probe/{complete,empty}.json and the closed
// 5-gate evaluation model from evertrace-codex/src/{probe,capability,adapter_manifest}.rs.

type ProbeAdapterKind string

const (
	ProbeAdapterCodexHook        ProbeAdapterKind = "codex_hook"
	ProbeAdapterCodexExecJSONL   ProbeAdapterKind = "codex_exec_jsonl"
	ProbeAdapterCodexSessionJSON ProbeAdapterKind = "codex_session_jsonl"
	ProbeAdapterHermesSession    ProbeAdapterKind = "hermes_session"
	ProbeAdapterOther            ProbeAdapterKind = "other"
)

func (k ProbeAdapterKind) valid() bool {
	switch k {
	case ProbeAdapterCodexHook, ProbeAdapterCodexExecJSONL, ProbeAdapterCodexSessionJSON, ProbeAdapterHermesSession, ProbeAdapterOther:
		return true
	default:
		return false
	}
}

type ProbeEvidenceSource string

const (
	ProbeEvidenceNoHost        ProbeEvidenceSource = "no_host_evidence"
	ProbeEvidenceOfficialHook  ProbeEvidenceSource = "official_codex_hook_contract"
	ProbeEvidenceObservedCanar ProbeEvidenceSource = "observed_host_canary"
	ProbeEvidenceSynthetic     ProbeEvidenceSource = "synthetic_fixture"
)

func (s ProbeEvidenceSource) valid() bool {
	switch s {
	case ProbeEvidenceNoHost, ProbeEvidenceOfficialHook, ProbeEvidenceObservedCanar, ProbeEvidenceSynthetic:
		return true
	default:
		return false
	}
}

type CanaryStatus string

const (
	CanaryNotRun CanaryStatus = "not_run"
	CanaryPassed CanaryStatus = "passed"
	CanaryFailed CanaryStatus = "failed"
)

func (c CanaryStatus) valid() bool {
	return c == CanaryNotRun || c == CanaryPassed || c == CanaryFailed
}

type HookActivation string

const (
	HookActivationMissing      HookActivation = "missing"
	HookActivationPendingTrust HookActivation = "pending_trust"
	HookActivationActive       HookActivation = "active"
	HookActivationDisabled     HookActivation = "disabled"
	HookActivationHashChanged  HookActivation = "hash_changed"
	HookActivationCanaryFailed HookActivation = "canary_failed"
)

type HookDiagnostic string

const HookDiagnosticWiredUnobserved HookDiagnostic = "wired_unobserved"

type McpSessionBinding string

const (
	McpBindingExact            McpSessionBinding = "exact"
	McpBindingConnectionScoped McpSessionBinding = "connection_scoped"
	McpBindingCwdOnly          McpSessionBinding = "cwd_only"
	McpBindingUnavailable      McpSessionBinding = "unavailable"
)

type McpBindingMechanism string

const (
	McpMechanismDirectProtocol  McpBindingMechanism = "direct_protocol"
	McpMechanismHookStamped     McpBindingMechanism = "hook_stamped"
	McpMechanismConnectionLease McpBindingMechanism = "connection_lease"
	McpMechanismCwd             McpBindingMechanism = "cwd"
	McpMechanismNone            McpBindingMechanism = "none"
)

type McpIdentityStrength string

const (
	McpStrengthDirectIdentity  McpIdentityStrength = "direct_identity"
	McpStrengthHookStamped     McpIdentityStrength = "verified_hook_stamped_claim"
	McpStrengthConnectionLease McpIdentityStrength = "proven_connection_scoped_lease"
	McpStrengthCwdOnly         McpIdentityStrength = "cwd_only"
	McpStrengthUnavailable     McpIdentityStrength = "unavailable"
)

type ObservableCapability string

const (
	CapDelegationStart       ObservableCapability = "delegation_start"
	CapChildSessionID        ObservableCapability = "child_session_id"
	CapChildToolCall         ObservableCapability = "child_tool_call"
	CapChildToolResult       ObservableCapability = "child_tool_result"
	CapChildFileChange       ObservableCapability = "child_file_change"
	CapChildPlan             ObservableCapability = "child_plan"
	CapChildReasoningSummary ObservableCapability = "child_reasoning_summary"
	CapChildFinalResult      ObservableCapability = "child_final_result"
	CapDelegationEnd         ObservableCapability = "delegation_end"
	CapRawHiddenReasoning    ObservableCapability = "raw_hidden_reasoning"
)

var (
	requiredCapabilitiesForFull = []ObservableCapability{
		CapChildSessionID,
		CapChildToolCall,
		CapChildToolResult,
		CapChildFinalResult,
	}
	eligibleCapabilityRank = map[ObservableCapability]int{
		CapDelegationStart:       0,
		CapChildSessionID:        1,
		CapChildToolCall:         2,
		CapChildToolResult:       3,
		CapChildFileChange:       4,
		CapChildPlan:             5,
		CapChildReasoningSummary: 6,
		CapChildFinalResult:      7,
		CapDelegationEnd:         8,
		CapRawHiddenReasoning:    9,
	}
)

type GateKind string

const (
	GateCaptureComplete                   GateKind = "capture_complete"
	GateRecoveryComplete                  GateKind = "recovery_complete"
	GateActiveSearchDue                   GateKind = "active_search_due"
	GateStrongHostOccurrenceNormalization GateKind = "strong_host_occurrence_normalization"
	GateProjectPolicyAuthority            GateKind = "project_policy_authority"
)

type GateResult string

const (
	GateEnabled  GateResult = "enabled"
	GateDisabled GateResult = "disabled"
)

type GateReason string

const (
	ReasonRequirementsSatisfied   GateReason = "requirements_satisfied"
	ReasonMissingEvidence         GateReason = "missing_evidence"
	ReasonEvidenceIntegrityFailed GateReason = "evidence_integrity_failed"
	ReasonManifestInsufficient    GateReason = "manifest_insufficient"
	ReasonSourceNotClosed         GateReason = "source_not_closed"
	ReasonGapOrOutage             GateReason = "gap_or_outage"
	ReasonPairingIncomplete       GateReason = "pairing_incomplete"
	ReasonSubagentTraceIncomplete GateReason = "subagent_trace_incomplete"
	ReasonRecoveryNotFenced       GateReason = "recovery_not_fenced"
	ReasonRecoveryCanaryFailed    GateReason = "recovery_canary_failed"
	ReasonHookInactive            GateReason = "hook_inactive"
	ReasonCueBoundaryUnavailable  GateReason = "cue_boundary_unavailable"
	ReasonSessionBindingUnproven  GateReason = "session_binding_unproven"
	ReasonIdentityUnstable        GateReason = "identity_unstable"
	ReasonCorrelationUnproven     GateReason = "correlation_unproven"
	ReasonPolicySurfaceUndeclared GateReason = "policy_surface_undeclared"
	ReasonPolicyNotLoaded         GateReason = "policy_not_loaded"
	ReasonPolicyReadbackMismatch  GateReason = "policy_readback_mismatch"
	ReasonPolicyRevoked           GateReason = "policy_revoked"
	ReasonPolicyScopeUnresolved   GateReason = "policy_scope_unresolved"
	ReasonTrustUnavailable        GateReason = "trust_unavailable"
)

type HostProbeFixture struct {
	Context  ProbeContext  `json:"context"`
	Evidence ProbeEvidence `json:"evidence"`
}

type ProbeContext struct {
	AdapterKind              ProbeAdapterKind    `json:"adapter_kind"`
	AdapterRevision          string              `json:"adapter_revision"`
	ObservedHostVersionRange string              `json:"observed_host_version_range"`
	EligibleEventManifestRef string              `json:"eligible_event_manifest_ref"`
	EvidenceSource           ProbeEvidenceSource `json:"evidence_source"`
}

func UnobservedProbeContext() ProbeContext {
	return ProbeContext{
		AdapterKind:              ProbeAdapterCodexHook,
		AdapterRevision:          "codex-hook-probe-v1",
		ObservedHostVersionRange: "unobserved",
		EligibleEventManifestRef: EligibleEventManifest,
		EvidenceSource:           ProbeEvidenceNoHost,
	}
}

type HookActivationEvidence struct {
	WiringDetected  bool         `json:"wiring_detected"`
	Trusted         bool         `json:"trusted"`
	Enabled         bool         `json:"enabled"`
	ExpectedHash    *string      `json:"expected_hash"`
	ObservedHash    *string      `json:"observed_hash"`
	Canary          CanaryStatus `json:"canary"`
	EvidenceRefs    []string     `json:"evidence_refs"`
	ProtectedDigest *string      `json:"protected_digest"`
}

type CaptureEvidence struct {
	EvidenceRefs              []string               `json:"evidence_refs"`
	SourceIdentity            string                 `json:"source_identity"`
	SourceRevisionRefs        []string               `json:"source_revision_refs"`
	EligibleEventManifestRefs []string               `json:"eligible_event_manifest_refs"`
	CloseWatermark            uint64                 `json:"close_watermark"`
	CloseReconciled           bool                   `json:"close_reconciled"`
	GapCount                  uint32                 `json:"gap_count"`
	OutageCount               uint32                 `json:"outage_count"`
	Observed                  []ObservableCapability `json:"observed"`
	ToolCalls                 uint32                 `json:"tool_calls"`
	ToolResults               uint32                 `json:"tool_results"`
	SubagentStarts            uint32                 `json:"subagent_starts"`
	SubagentTerminals         uint32                 `json:"subagent_terminals"`
	UnresolvedLiveness        uint32                 `json:"unresolved_liveness"`
	FirstSequence             uint64                 `json:"first_sequence"`
	LastSequence              uint64                 `json:"last_sequence"`
	EventCount                uint32                 `json:"event_count"`
	ProtectedDigest           string                 `json:"protected_digest"`
}

type MutationPairEvidence struct {
	NativeRequestID          string  `json:"native_request_id"`
	PreSequence              uint64  `json:"pre_sequence"`
	PostSequence             *uint64 `json:"post_sequence"`
	PhysicalExecutionOrdinal uint32  `json:"physical_execution_ordinal"`
	FenceCompleted           bool    `json:"fence_completed"`
	Replayed                 bool    `json:"replayed"`
}

type RecoveryEvidence struct {
	EvidenceRefs           []string               `json:"evidence_refs"`
	SourceIdentity         string                 `json:"source_identity"`
	MutationDomainComplete bool                   `json:"mutation_domain_complete"`
	RaceCanary             CanaryStatus           `json:"race_canary"`
	Pairs                  []MutationPairEvidence `json:"pairs"`
	FirstSequence          uint64                 `json:"first_sequence"`
	LastSequence           uint64                 `json:"last_sequence"`
	ProtectedDigest        string                 `json:"protected_digest"`
}

type CueEvidence struct {
	EvidenceRefs      []string     `json:"evidence_refs"`
	CompactBoundary   CanaryStatus `json:"compact_boundary"`
	ModelVisible      bool         `json:"model_visible"`
	SameCwdSessionIDs []string     `json:"same_cwd_session_ids"`
	SessionsIsolated  bool         `json:"sessions_isolated"`
	ProtectedDigest   string       `json:"protected_digest"`
}

type McpBindingEvidence struct {
	Kind string `json:"kind"`

	// DirectIdentity
	Verified bool `json:"verified,omitempty"`

	// HookStampedClaim
	ClaimID                 string `json:"claim_id,omitempty"`
	IssuedAt                uint64 `json:"issued_at,omitempty"`
	CallHashMatches         bool   `json:"call_hash_matches,omitempty"`
	ParameterMatches        bool   `json:"parameter_matches,omitempty"`
	AtomicallyConsumed      bool   `json:"atomically_consumed,omitempty"`
	RewriteConflict         bool   `json:"rewrite_conflict,omitempty"`
	DaemonGenerationMatches bool   `json:"daemon_generation_matches,omitempty"`

	// ConnectionLease
	LeaseID           string `json:"lease_id,omitempty"`
	ConnectionID      string `json:"connection_id,omitempty"`
	ConcurrentUnique  bool   `json:"concurrent_unique,omitempty"`
	ReconnectVerified bool   `json:"reconnect_verified,omitempty"`
	GenerationMatches bool   `json:"generation_matches,omitempty"`

	// CwdOnly
	CwdIdentity string `json:"cwd_identity,omitempty"`

	// Shared across variants
	SessionID       string   `json:"session_id,omitempty"`
	ExpiresAt       uint64   `json:"expires_at,omitempty"`
	ObservedAt      uint64   `json:"observed_at,omitempty"`
	Replayed        bool     `json:"replayed,omitempty"`
	Tampered        bool     `json:"tampered,omitempty"`
	EvidenceRefs    []string `json:"evidence_refs,omitempty"`
	ProtectedDigest string   `json:"protected_digest,omitempty"`
}

type OccurrenceEvidence struct {
	SourceRef                string  `json:"source_ref"`
	OccurrenceSchemaVersion  uint32  `json:"occurrence_schema_version"`
	HostInstanceID           string  `json:"host_instance_id"`
	HostTraceLineageID       string  `json:"host_trace_lineage_id"`
	HostLaneKey              string  `json:"host_lane_key"`
	CanonicalEventFamily     string  `json:"canonical_event_family"`
	NativeRequestID          string  `json:"native_request_id"`
	PhysicalExecutionOrdinal uint32  `json:"physical_execution_ordinal"`
	SimilarityLabel          *string `json:"similarity_label"`
	Replayed                 bool    `json:"replayed"`
}

type NormalizationCanaryEvidence struct {
	ForkIsolated                   bool `json:"fork_isolated"`
	ResumeIsolated                 bool `json:"resume_isolated"`
	RetryOrdinalIsolated           bool `json:"retry_ordinal_isolated"`
	ReplayDeduplicated             bool `json:"replay_deduplicated"`
	NonidentitySimilarityNotMerged bool `json:"nonidentity_similarity_not_merged"`
	MissingFieldRejected           bool `json:"missing_field_rejected"`
	FieldConflictRejected          bool `json:"field_conflict_rejected"`
}

type NormalizationEvidence struct {
	EvidenceRefs          []string                    `json:"evidence_refs"`
	Observations          []OccurrenceEvidence        `json:"observations"`
	ForkResumeRetryUnique bool                        `json:"fork_resume_retry_unique"`
	ReplayRejected        bool                        `json:"replay_rejected"`
	Canaries              NormalizationCanaryEvidence `json:"canaries"`
	ProtectedDigest       string                      `json:"protected_digest"`
}

type PolicyEvidence struct {
	PolicySourceKind  string   `json:"policy_source_kind"`
	Origin            string   `json:"origin"`
	HostLoaded        bool     `json:"host_loaded"`
	ReadbackSupported bool     `json:"readback_supported"`
	ReadbackMatches   bool     `json:"readback_matches"`
	SourceRevision    string   `json:"source_revision"`
	ContentDigest     string   `json:"content_digest"`
	ResolvedScope     *string  `json:"resolved_scope"`
	CurrentTrust      bool     `json:"current_trust"`
	Current           bool     `json:"current"`
	Revoked           bool     `json:"revoked"`
	EvidenceRefs      []string `json:"evidence_refs"`
}

type ProbeEvidence struct {
	Hook          *HookActivationEvidence `json:"hook,omitempty"`
	Capture       *CaptureEvidence        `json:"capture,omitempty"`
	Recovery      *RecoveryEvidence       `json:"recovery,omitempty"`
	Cue           *CueEvidence            `json:"cue,omitempty"`
	MCP           *McpBindingEvidence     `json:"mcp,omitempty"`
	Normalization *NormalizationEvidence  `json:"normalization,omitempty"`
	Policy        *PolicyEvidence         `json:"policy,omitempty"`
}

type ProjectPolicySurface struct {
	PolicySourceKind     string `json:"policy_source_kind"`
	MaxHostResolvedScope string `json:"max_host_resolved_scope"`
}

type AdapterCapabilityManifest struct {
	AdapterManifestID             string                 `json:"adapter_manifest_id"`
	AdapterKind                   ProbeAdapterKind       `json:"adapter_kind"`
	AdapterVersion                string                 `json:"adapter_version"`
	HostVersionRange              string                 `json:"host_version_range"`
	EligibleEventManifestRefs     []string               `json:"eligible_event_manifest_refs"`
	EventIdentity                 string                 `json:"event_identity"`
	CaptureGuarantee              string                 `json:"capture_guarantee"`
	RecoveryOrdering              string                 `json:"recovery_ordering"`
	CueBoundary                   string                 `json:"cue_boundary"`
	SubagentTrace                 string                 `json:"subagent_trace"`
	TrustReadback                 string                 `json:"trust_readback"`
	ProjectPolicySurfaces         []ProjectPolicySurface `json:"project_policy_surfaces"`
	AdmissionFailureObservability string                 `json:"admission_failure_observability"`
	McpSessionBinding             McpSessionBinding      `json:"mcp_session_binding"`
	McpBindingMechanism           McpBindingMechanism    `json:"mcp_binding_mechanism"`
	Observable                    []ObservableCapability `json:"observable"`
	UnavailableByDesign           []ObservableCapability `json:"unavailable_by_design"`
	RequiredForFull               []ObservableCapability `json:"required_for_full"`
}

type HookProbeResult struct {
	Activation HookActivation  `json:"activation"`
	Diagnostic *HookDiagnostic `json:"diagnostic"`
}

type McpProbeResult struct {
	Binding   McpSessionBinding   `json:"binding"`
	Mechanism McpBindingMechanism `json:"mechanism"`
	Strength  McpIdentityStrength `json:"strength"`
}

type EvidenceSummary struct {
	EvidenceRefs             []string `json:"evidence_refs"`
	Identity                 *string  `json:"identity"`
	FirstSequence            *uint64  `json:"first_sequence"`
	LastSequence             *uint64  `json:"last_sequence"`
	EventCount               uint32   `json:"event_count"`
	EvidenceProtectedDigests []string `json:"evidence_protected_digests"`
}

type GateReceipt struct {
	GateKind                GateKind        `json:"gate_kind"`
	Result                  GateResult      `json:"result"`
	Reason                  GateReason      `json:"reason"`
	AdapterManifestRevision string          `json:"adapter_manifest_revision"`
	AdapterVersion          string          `json:"adapter_version"`
	Evidence                EvidenceSummary `json:"evidence"`
	ProtectedDigest         string          `json:"protected_digest"`
}

type HostProbeReport struct {
	Manifest            AdapterCapabilityManifest `json:"manifest"`
	Hook                HookProbeResult           `json:"hook"`
	MCP                 McpProbeResult            `json:"mcp"`
	Capture             GateReceipt               `json:"capture"`
	Recovery            GateReceipt               `json:"recovery"`
	ActiveSearchDue     GateReceipt               `json:"active_search_due"`
	StrongNormalization GateReceipt               `json:"strong_normalization"`
	ProjectPolicy       GateReceipt               `json:"project_policy"`
}

// ParseHostProbeFixture strictly decodes a JSON host probe fixture such as
// fixtures/codex/host_probe/{complete,empty}.json (rejecting unknown fields).
func ParseHostProbeFixture(data []byte) (*HostProbeFixture, error) {
	var fx HostProbeFixture
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&fx); err != nil {
		return nil, ErrProbeInvalidEvidence
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, ErrProbeInvalidEvidence
	}
	if !fx.Context.AdapterKind.valid() || !fx.Context.EvidenceSource.valid() {
		return nil, ErrProbeInvalidEvidence
	}
	if fx.Evidence.Hook != nil && !fx.Evidence.Hook.Canary.valid() {
		return nil, ErrProbeInvalidEvidence
	}
	if fx.Evidence.Recovery != nil && !fx.Evidence.Recovery.RaceCanary.valid() {
		return nil, ErrProbeInvalidEvidence
	}
	if fx.Evidence.Cue != nil && !fx.Evidence.Cue.CompactBoundary.valid() {
		return nil, ErrProbeInvalidEvidence
	}
	return &fx, nil
}

// EvaluateHostProbeFixture parses and evaluates a JSON host probe fixture.
func EvaluateHostProbeFixture(data []byte) (*HostProbeReport, error) {
	fx, err := ParseHostProbeFixture(data)
	if err != nil {
		return nil, err
	}
	return EvaluateHostProbe(&fx.Context, &fx.Evidence)
}

// EvaluateHostProbe compiles a content-bound AdapterCapabilityManifest and
// evaluates all five independent host capability gates.
func EvaluateHostProbe(ctx *ProbeContext, ev *ProbeEvidence) (*HostProbeReport, error) {
	if ctx == nil || ev == nil {
		return nil, ErrProbeInvalidEvidence
	}
	manifest, err := compileProbeManifest(ctx, ev)
	if err != nil {
		return nil, err
	}
	hook := evaluateHookEvidence(ev.Hook)
	mcp := evaluateMCPEvidence(ev.MCP)

	return &HostProbeReport{
		Manifest:            manifest,
		Hook:                hook,
		MCP:                 mcp,
		Capture:             evaluateCaptureReceipt(&manifest, ev.Capture),
		Recovery:            evaluateRecoveryReceipt(&manifest, ev.Recovery),
		ActiveSearchDue:     evaluateDueReceipt(&manifest, ev.Hook, ev.Cue, ev.MCP, hook, mcp),
		StrongNormalization: evaluateNormalizationReceipt(ctx.EvidenceSource, &manifest, ev.Normalization),
		ProjectPolicy:       evaluatePolicyReceipt(&manifest, ev.Policy),
	}, nil
}

// ValidBindingPair validates MCP session binding and mechanism consistency.
func ValidBindingPair(binding McpSessionBinding, mechanism McpBindingMechanism) bool {
	switch binding {
	case McpBindingExact:
		return mechanism == McpMechanismDirectProtocol || mechanism == McpMechanismHookStamped
	case McpBindingConnectionScoped:
		return mechanism == McpMechanismConnectionLease
	case McpBindingCwdOnly:
		return mechanism == McpMechanismCwd
	case McpBindingUnavailable:
		return mechanism == McpMechanismNone
	default:
		return false
	}
}

// Validate checks manifest scalars, capability relationships, MCP pairing, and
// content-bound manifest revision digest.
func (m *AdapterCapabilityManifest) Validate() error {
	for _, s := range []string{m.AdapterManifestID, m.AdapterVersion, m.HostVersionRange} {
		if s == "" || len(s) > maxProbeScalarLength {
			return ErrProbeInvalidManifest
		}
	}
	if !m.AdapterKind.valid() || !validUniqueNonEmptyScalars(m.EligibleEventManifestRefs) {
		return ErrProbeInvalidManifest
	}
	seenPolicy := make(map[string]struct{}, len(m.ProjectPolicySurfaces))
	for _, ps := range m.ProjectPolicySurfaces {
		if ps.PolicySourceKind == "" || len(ps.PolicySourceKind) > maxProbeScalarLength ||
			(ps.MaxHostResolvedScope != "worktree" && ps.MaxHostResolvedScope != "repository") {
			return ErrProbeInvalidManifest
		}
		if _, dup := seenPolicy[ps.PolicySourceKind]; dup {
			return ErrProbeInvalidManifest
		}
		seenPolicy[ps.PolicySourceKind] = struct{}{}
	}
	obsSet, ok1 := uniqueCapabilitySet(m.Observable)
	unavailSet, ok2 := uniqueCapabilitySet(m.UnavailableByDesign)
	_, ok3 := uniqueCapabilitySet(m.RequiredForFull)
	if !ok1 || !ok2 || !ok3 {
		return ErrProbeInvalidManifest
	}
	if len(m.RequiredForFull) != len(requiredCapabilitiesForFull) {
		return ErrProbeInvalidManifest
	}
	for i, req := range requiredCapabilitiesForFull {
		if m.RequiredForFull[i] != req {
			return ErrProbeInvalidManifest
		}
	}
	for c := range obsSet {
		if _, eligible := eligibleCapabilityRank[c]; !eligible || unavailSet[c] {
			return ErrProbeInvalidManifest
		}
	}
	for c := range unavailSet {
		if _, eligible := eligibleCapabilityRank[c]; !eligible {
			return ErrProbeInvalidManifest
		}
	}
	if !unavailSet[CapRawHiddenReasoning] || obsSet[CapRawHiddenReasoning] {
		return ErrProbeInvalidManifest
	}
	if m.CaptureGuarantee == "full" {
		for _, req := range m.RequiredForFull {
			if !obsSet[req] {
				return ErrProbeInvalidManifest
			}
		}
		if m.SubagentTrace != "full" ||
			m.EventIdentity == "synthesized_best_effort" ||
			(m.AdmissionFailureObservability != "complete" && m.AdmissionFailureObservability != "reconcilable") {
			return ErrProbeInvalidManifest
		}
	}
	if m.CaptureGuarantee == "partial" &&
		!obsSet[CapChildToolCall] && !obsSet[CapChildToolResult] && !obsSet[CapChildFileChange] {
		return ErrProbeInvalidManifest
	}
	if !ValidBindingPair(m.McpSessionBinding, m.McpBindingMechanism) {
		return ErrProbeInvalidManifest
	}
	expectedID, err := m.ContentRevision()
	if err != nil || m.AdapterManifestID != expectedID {
		return ErrProbeManifestDigest
	}
	return nil
}

// ContentRevision computes the deterministic SHA-256 hex digest of the manifest content.
func (m *AdapterCapabilityManifest) ContentRevision() (string, error) {
	type content struct {
		AdapterKind                   ProbeAdapterKind       `json:"adapter_kind"`
		AdapterVersion                string                 `json:"adapter_version"`
		HostVersionRange              string                 `json:"host_version_range"`
		EligibleEventManifestRefs     []string               `json:"eligible_event_manifest_refs"`
		EventIdentity                 string                 `json:"event_identity"`
		CaptureGuarantee              string                 `json:"capture_guarantee"`
		RecoveryOrdering              string                 `json:"recovery_ordering"`
		CueBoundary                   string                 `json:"cue_boundary"`
		SubagentTrace                 string                 `json:"subagent_trace"`
		TrustReadback                 string                 `json:"trust_readback"`
		ProjectPolicySurfaces         []ProjectPolicySurface `json:"project_policy_surfaces"`
		AdmissionFailureObservability string                 `json:"admission_failure_observability"`
		McpSessionBinding             McpSessionBinding      `json:"mcp_session_binding"`
		McpBindingMechanism           McpBindingMechanism    `json:"mcp_binding_mechanism"`
		Observable                    []ObservableCapability `json:"observable"`
		UnavailableByDesign           []ObservableCapability `json:"unavailable_by_design"`
		RequiredForFull               []ObservableCapability `json:"required_for_full"`
	}
	c := content{
		AdapterKind:                   m.AdapterKind,
		AdapterVersion:                m.AdapterVersion,
		HostVersionRange:              m.HostVersionRange,
		EligibleEventManifestRefs:     nonNilSlice(m.EligibleEventManifestRefs),
		EventIdentity:                 m.EventIdentity,
		CaptureGuarantee:              m.CaptureGuarantee,
		RecoveryOrdering:              m.RecoveryOrdering,
		CueBoundary:                   m.CueBoundary,
		SubagentTrace:                 m.SubagentTrace,
		TrustReadback:                 m.TrustReadback,
		ProjectPolicySurfaces:         nonNilSlice(m.ProjectPolicySurfaces),
		AdmissionFailureObservability: m.AdmissionFailureObservability,
		McpSessionBinding:             m.McpSessionBinding,
		McpBindingMechanism:           m.McpBindingMechanism,
		Observable:                    nonNilSlice(m.Observable),
		UnavailableByDesign:           nonNilSlice(m.UnavailableByDesign),
		RequiredForFull:               nonNilSlice(m.RequiredForFull),
	}
	b, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

func compileProbeManifest(ctx *ProbeContext, ev *ProbeEvidence) (AdapterCapabilityManifest, error) {
	obsSet := make(map[ObservableCapability]bool)
	if ev.Capture != nil {
		for _, c := range ev.Capture.Observed {
			if _, ok := eligibleCapabilityRank[c]; ok && c != CapRawHiddenReasoning {
				obsSet[c] = true
			}
		}
	}
	observable := make([]ObservableCapability, 0, len(obsSet))
	for c := range obsSet {
		observable = append(observable, c)
	}
	sort.Slice(observable, func(i, j int) bool {
		return eligibleCapabilityRank[observable[i]] < eligibleCapabilityRank[observable[j]]
	})

	hasRequired := true
	for _, req := range requiredCapabilitiesForFull {
		if !obsSet[req] {
			hasRequired = false
			break
		}
	}
	sourceCanProveFull := ctx.EvidenceSource == ProbeEvidenceObservedCanar || ctx.EvidenceSource == ProbeEvidenceSynthetic
	fullTrace := sourceCanProveFull && hasRequired && ev.Capture != nil &&
		ev.Capture.SubagentStarts == ev.Capture.SubagentTerminals &&
		ev.Capture.UnresolvedLiveness == 0

	subagentTrace := "unavailable"
	if fullTrace {
		subagentTrace = "full"
	} else if obsSet[CapChildFinalResult] || obsSet[CapDelegationEnd] {
		subagentTrace = "parent_summary_only"
	}

	admissionObs := "unavailable"
	if ev.Capture != nil {
		if ev.Capture.CloseReconciled && len(ev.Capture.SourceRevisionRefs) > 0 {
			admissionObs = "reconcilable"
		} else {
			admissionObs = "best_effort"
		}
	}

	eventIdentity := "synthesized_best_effort"
	if ev.Normalization != nil && ev.Normalization.ForkResumeRetryUnique && ev.Normalization.ReplayRejected {
		eventIdentity = "stable_native"
	} else if ev.Capture != nil && ev.Capture.SourceIdentity != "" && len(ev.Capture.SourceRevisionRefs) > 0 {
		eventIdentity = "stable_source_sequence"
	}

	captureGuarantee := "opaque"
	if sourceCanProveFull && hasRequired && fullTrace &&
		eventIdentity != "synthesized_best_effort" &&
		(admissionObs == "complete" || admissionObs == "reconcilable") {
		captureGuarantee = "full"
	} else if obsSet[CapChildToolCall] || obsSet[CapChildToolResult] || obsSet[CapChildFileChange] {
		captureGuarantee = "partial"
	}

	recoveryOrdering := "unavailable"
	if ev.Recovery != nil {
		allPairsFenced := len(ev.Recovery.Pairs) > 0
		for _, pair := range ev.Recovery.Pairs {
			if !pair.FenceCompleted || pair.Replayed || pair.PostSequence == nil || *pair.PostSequence <= pair.PreSequence {
				allPairsFenced = false
				break
			}
		}
		if ev.Recovery.MutationDomainComplete && ev.Recovery.RaceCanary == CanaryPassed && allPairsFenced {
			recoveryOrdering = "fenced_host"
		} else {
			recoveryOrdering = "best_effort"
		}
	}

	cueBoundary := "unavailable"
	if ev.Cue != nil && ev.Cue.CompactBoundary == CanaryPassed && ev.Cue.ModelVisible {
		cueBoundary = "next_model_request"
	}

	var policySurfaces []ProjectPolicySurface
	trustReadback := "unavailable"
	if p := ev.Policy; p != nil &&
		p.Origin == "host_policy_surface" &&
		p.HostLoaded && p.ReadbackSupported && p.ReadbackMatches &&
		p.CurrentTrust && p.Current && !p.Revoked &&
		p.PolicySourceKind != "" && p.ResolvedScope != nil {
		policySurfaces = []ProjectPolicySurface{{
			PolicySourceKind:     p.PolicySourceKind,
			MaxHostResolvedScope: *p.ResolvedScope,
		}}
		trustReadback = "supported"
	}

	mcp := evaluateMCPEvidence(ev.MCP)
	manifest := AdapterCapabilityManifest{
		AdapterKind:                   ctx.AdapterKind,
		AdapterVersion:                ctx.AdapterRevision,
		HostVersionRange:              ctx.ObservedHostVersionRange,
		EligibleEventManifestRefs:     []string{ctx.EligibleEventManifestRef},
		EventIdentity:                 eventIdentity,
		CaptureGuarantee:              captureGuarantee,
		RecoveryOrdering:              recoveryOrdering,
		CueBoundary:                   cueBoundary,
		SubagentTrace:                 subagentTrace,
		TrustReadback:                 trustReadback,
		ProjectPolicySurfaces:         nonNilSlice(policySurfaces),
		AdmissionFailureObservability: admissionObs,
		McpSessionBinding:             mcp.Binding,
		McpBindingMechanism:           mcp.Mechanism,
		Observable:                    observable,
		UnavailableByDesign:           []ObservableCapability{CapRawHiddenReasoning},
		RequiredForFull:               append([]ObservableCapability(nil), requiredCapabilitiesForFull...),
	}
	rev, err := manifest.ContentRevision()
	if err != nil {
		return AdapterCapabilityManifest{}, ErrProbeInvalidManifest
	}
	manifest.AdapterManifestID = rev
	if err := manifest.Validate(); err != nil {
		return AdapterCapabilityManifest{}, err
	}
	return manifest, nil
}

func evaluateHookEvidence(ev *HookActivationEvidence) HookProbeResult {
	if ev == nil || !ev.WiringDetected {
		return HookProbeResult{Activation: HookActivationMissing}
	}
	if !ev.Enabled {
		return HookProbeResult{Activation: HookActivationDisabled}
	}
	if !ev.Trusted {
		return HookProbeResult{Activation: HookActivationPendingTrust}
	}
	if !equalOptString(ev.ExpectedHash, ev.ObservedHash) {
		return HookProbeResult{Activation: HookActivationHashChanged}
	}
	if !validProbeRefs(ev.EvidenceRefs) ||
		ev.ProtectedDigest == nil || !validHex64(*ev.ProtectedDigest) ||
		ev.ExpectedHash == nil || !validHex64(*ev.ExpectedHash) {
		return HookProbeResult{Activation: HookActivationCanaryFailed}
	}
	switch ev.Canary {
	case CanaryPassed:
		return HookProbeResult{Activation: HookActivationActive}
	case CanaryFailed:
		return HookProbeResult{Activation: HookActivationCanaryFailed}
	default:
		diag := HookDiagnosticWiredUnobserved
		return HookProbeResult{Activation: HookActivationMissing, Diagnostic: &diag}
	}
}

func evaluateMCPEvidence(ev *McpBindingEvidence) McpProbeResult {
	unavail := McpProbeResult{
		Binding:   McpBindingUnavailable,
		Mechanism: McpMechanismNone,
		Strength:  McpStrengthUnavailable,
	}
	if ev == nil {
		return unavail
	}
	hasEvidence := validProbeRefs(ev.EvidenceRefs) && validHex64(ev.ProtectedDigest)
	if !hasEvidence {
		return unavail
	}
	switch ev.Kind {
	case "direct_identity":
		if ev.Verified && ev.SessionID != "" {
			return McpProbeResult{
				Binding:   McpBindingExact,
				Mechanism: McpMechanismDirectProtocol,
				Strength:  McpStrengthDirectIdentity,
			}
		}
	case "hook_stamped_claim":
		if ev.ClaimID != "" && ev.SessionID != "" &&
			ev.IssuedAt <= ev.ObservedAt && ev.ObservedAt < ev.ExpiresAt &&
			ev.CallHashMatches && ev.ParameterMatches && ev.AtomicallyConsumed &&
			!ev.Replayed && !ev.Tampered && !ev.RewriteConflict && ev.DaemonGenerationMatches {
			return McpProbeResult{
				Binding:   McpBindingExact,
				Mechanism: McpMechanismHookStamped,
				Strength:  McpStrengthHookStamped,
			}
		}
	case "connection_lease":
		if ev.LeaseID != "" && ev.SessionID != "" && ev.ConnectionID != "" &&
			ev.ObservedAt < ev.ExpiresAt &&
			ev.ConcurrentUnique && ev.ReconnectVerified && ev.GenerationMatches &&
			!ev.Replayed && !ev.Tampered {
			return McpProbeResult{
				Binding:   McpBindingConnectionScoped,
				Mechanism: McpMechanismConnectionLease,
				Strength:  McpStrengthConnectionLease,
			}
		}
	case "cwd_only":
		if ev.CwdIdentity != "" {
			return McpProbeResult{
				Binding:   McpBindingCwdOnly,
				Mechanism: McpMechanismCwd,
				Strength:  McpStrengthCwdOnly,
			}
		}
	}
	return unavail
}

func (ev *McpBindingEvidence) sessionIdentity() *string {
	if ev == nil {
		return nil
	}
	switch ev.Kind {
	case "direct_identity", "hook_stamped_claim", "connection_lease":
		s := ev.SessionID
		return &s
	case "cwd_only":
		s := ev.CwdIdentity
		return &s
	default:
		return nil
	}
}

func evaluateCaptureReceipt(m *AdapterCapabilityManifest, ev *CaptureEvidence) GateReceipt {
	if ev == nil {
		return buildGateReceipt(GateCaptureComplete, ReasonMissingEvidence, m, emptyEvidenceSummary())
	}
	id := ev.SourceIdentity
	first, last := ev.FirstSequence, ev.LastSequence
	summary := EvidenceSummary{
		EvidenceRefs:             append([]string(nil), ev.EvidenceRefs...),
		Identity:                 &id,
		FirstSequence:            &first,
		LastSequence:             &last,
		EventCount:               ev.EventCount,
		EvidenceProtectedDigests: []string{ev.ProtectedDigest},
	}
	_, obsUnique := uniqueCapabilitySet(ev.Observed)
	contiguousOK := ev.FirstSequence <= ev.LastSequence &&
		(ev.LastSequence-ev.FirstSequence+1) == uint64(ev.EventCount)

	var reason GateReason
	switch {
	case !validEvidenceSummary(&summary) || ev.SourceIdentity == "" ||
		!validProbeRefs(ev.SourceRevisionRefs) || !obsUnique ||
		ev.FirstSequence > ev.LastSequence || ev.CloseWatermark < ev.LastSequence || !contiguousOK:
		reason = ReasonEvidenceIntegrityFailed
	case !slices.Equal(ev.EligibleEventManifestRefs, m.EligibleEventManifestRefs) ||
		ev.CloseWatermark == 0 || !ev.CloseReconciled:
		reason = ReasonSourceNotClosed
	case ev.GapCount != 0 || ev.OutageCount != 0:
		reason = ReasonGapOrOutage
	case ev.ToolCalls != ev.ToolResults || !containsAllCapabilities(ev.Observed, m.RequiredForFull):
		reason = ReasonPairingIncomplete
	case ev.SubagentStarts != ev.SubagentTerminals || ev.UnresolvedLiveness != 0:
		reason = ReasonSubagentTraceIncomplete
	case m.CaptureGuarantee != "full" ||
		(m.AdmissionFailureObservability != "complete" && m.AdmissionFailureObservability != "reconcilable") ||
		m.SubagentTrace != "full" || m.EventIdentity == "synthesized_best_effort":
		reason = ReasonManifestInsufficient
	default:
		reason = ReasonRequirementsSatisfied
	}
	return buildGateReceipt(GateCaptureComplete, reason, m, summary)
}

func evaluateRecoveryReceipt(m *AdapterCapabilityManifest, ev *RecoveryEvidence) GateReceipt {
	if ev == nil {
		return buildGateReceipt(GateRecoveryComplete, ReasonMissingEvidence, m, emptyEvidenceSummary())
	}
	id := ev.SourceIdentity
	first, last := ev.FirstSequence, ev.LastSequence
	summary := EvidenceSummary{
		EvidenceRefs:             append([]string(nil), ev.EvidenceRefs...),
		Identity:                 &id,
		FirstSequence:            &first,
		LastSequence:             &last,
		EventCount:               uint32(len(ev.Pairs) * 2),
		EvidenceProtectedDigests: []string{ev.ProtectedDigest},
	}
	type pairKey struct {
		req string
		ord uint32
	}
	seen := make(map[pairKey]struct{}, len(ev.Pairs))
	pairsValid := len(ev.Pairs) > 0
	for _, p := range ev.Pairs {
		k := pairKey{req: p.NativeRequestID, ord: p.PhysicalExecutionOrdinal}
		if p.NativeRequestID == "" || p.PostSequence == nil || *p.PostSequence <= p.PreSequence ||
			!p.FenceCompleted || p.Replayed {
			pairsValid = false
			break
		}
		if _, dup := seen[k]; dup {
			pairsValid = false
			break
		}
		seen[k] = struct{}{}
	}
	var reason GateReason
	switch {
	case !validEvidenceSummary(&summary) || ev.SourceIdentity == "" || ev.FirstSequence > ev.LastSequence:
		reason = ReasonEvidenceIntegrityFailed
	case !ev.MutationDomainComplete || !pairsValid:
		reason = ReasonRecoveryNotFenced
	case ev.RaceCanary != CanaryPassed:
		reason = ReasonRecoveryCanaryFailed
	case m.RecoveryOrdering != "fenced_host":
		reason = ReasonManifestInsufficient
	default:
		reason = ReasonRequirementsSatisfied
	}
	return buildGateReceipt(GateRecoveryComplete, reason, m, summary)
}

func evaluateDueReceipt(
	m *AdapterCapabilityManifest,
	hookEv *HookActivationEvidence,
	ev *CueEvidence,
	mcpEv *McpBindingEvidence,
	hook HookProbeResult,
	mcp McpProbeResult,
) GateReceipt {
	if ev == nil {
		return buildGateReceipt(GateActiveSearchDue, ReasonMissingEvidence, m, emptyEvidenceSummary())
	}
	refs := append([]string(nil), ev.EvidenceRefs...)
	digests := []string{ev.ProtectedDigest}
	if hookEv != nil {
		refs = append(refs, hookEv.EvidenceRefs...)
		if hookEv.ProtectedDigest != nil {
			digests = append(digests, *hookEv.ProtectedDigest)
		}
	}
	if mcpEv != nil && mcpEv.Kind != "" && mcpEv.Kind != "unavailable" {
		refs = append(refs, mcpEv.EvidenceRefs...)
		if mcpEv.ProtectedDigest != "" {
			digests = append(digests, mcpEv.ProtectedDigest)
		}
	}
	summary := EvidenceSummary{
		EvidenceRefs:             refs,
		Identity:                 mcpEv.sessionIdentity(),
		EventCount:               uint32(len(ev.SameCwdSessionIDs)),
		EvidenceProtectedDigests: digests,
	}
	var reason GateReason
	switch {
	case !validEvidenceSummary(&summary) || len(ev.SameCwdSessionIDs) < 2 || !validProbeRefs(ev.SameCwdSessionIDs):
		reason = ReasonEvidenceIntegrityFailed
	case hook.Activation != HookActivationActive:
		reason = ReasonHookInactive
	case ev.CompactBoundary != CanaryPassed || !ev.ModelVisible:
		reason = ReasonCueBoundaryUnavailable
	case !ev.SessionsIsolated || (mcp.Binding != McpBindingExact && mcp.Binding != McpBindingConnectionScoped):
		reason = ReasonSessionBindingUnproven
	case m.CueBoundary == "unavailable" || (m.McpSessionBinding != McpBindingExact && m.McpSessionBinding != McpBindingConnectionScoped):
		reason = ReasonManifestInsufficient
	default:
		reason = ReasonRequirementsSatisfied
	}
	return buildGateReceipt(GateActiveSearchDue, reason, m, summary)
}

func evaluateNormalizationReceipt(
	source ProbeEvidenceSource,
	m *AdapterCapabilityManifest,
	ev *NormalizationEvidence,
) GateReceipt {
	if ev == nil {
		return buildGateReceipt(GateStrongHostOccurrenceNormalization, ReasonMissingEvidence, m, emptyEvidenceSummary())
	}
	var firstID *string
	if len(ev.Observations) > 0 {
		s := exactOccurrenceIdentity(&ev.Observations[0])
		firstID = &s
	}
	summary := EvidenceSummary{
		EvidenceRefs:             append([]string(nil), ev.EvidenceRefs...),
		Identity:                 firstID,
		EventCount:               uint32(len(ev.Observations)),
		EvidenceProtectedDigests: []string{ev.ProtectedDigest},
	}

	type occKey struct {
		schemaVer uint32
		hostInst  string
		lineage   string
		lane      string
		family    string
		reqID     string
		ordinal   uint32
	}
	groups := make(map[occKey]map[string]struct{})
	seenObs := make(map[string]struct{}, len(ev.Observations))
	obsValid := true
	for i := range ev.Observations {
		o := &ev.Observations[i]
		if o.SourceRef == "" || o.OccurrenceSchemaVersion == 0 || o.HostInstanceID == "" ||
			o.HostTraceLineageID == "" || o.HostLaneKey == "" ||
			o.CanonicalEventFamily == "" || o.NativeRequestID == "" {
			obsValid = false
		}
		rawObs, _ := json.Marshal(o)
		if _, dup := seenObs[string(rawObs)]; dup {
			obsValid = false
		}
		seenObs[string(rawObs)] = struct{}{}
		if !o.Replayed {
			k := occKey{
				schemaVer: o.OccurrenceSchemaVersion,
				hostInst:  o.HostInstanceID,
				lineage:   o.HostTraceLineageID,
				lane:      o.HostLaneKey,
				family:    o.CanonicalEventFamily,
				reqID:     o.NativeRequestID,
				ordinal:   o.PhysicalExecutionOrdinal,
			}
			if groups[k] == nil {
				groups[k] = make(map[string]struct{})
			}
			groups[k][o.SourceRef] = struct{}{}
		}
	}
	exactCrossSource := false
	for _, srcs := range groups {
		if len(srcs) >= 2 {
			exactCrossSource = true
			break
		}
	}

	var reason GateReason
	switch {
	case !validEvidenceSummary(&summary) || !obsValid:
		reason = ReasonEvidenceIntegrityFailed
	case m.EventIdentity != "stable_native" && m.EventIdentity != "stable_source_sequence":
		reason = ReasonManifestInsufficient
	case source != ProbeEvidenceObservedCanar && source != ProbeEvidenceOfficialHook:
		reason = ReasonCorrelationUnproven
	case !ev.ForkResumeRetryUnique || !ev.ReplayRejected ||
		!ev.Canaries.ForkIsolated || !ev.Canaries.ResumeIsolated ||
		!ev.Canaries.RetryOrdinalIsolated || !ev.Canaries.ReplayDeduplicated ||
		!ev.Canaries.NonidentitySimilarityNotMerged || !ev.Canaries.MissingFieldRejected ||
		!ev.Canaries.FieldConflictRejected:
		reason = ReasonIdentityUnstable
	case !exactCrossSource:
		reason = ReasonCorrelationUnproven
	default:
		reason = ReasonRequirementsSatisfied
	}
	return buildGateReceipt(GateStrongHostOccurrenceNormalization, reason, m, summary)
}

func evaluatePolicyReceipt(m *AdapterCapabilityManifest, ev *PolicyEvidence) GateReceipt {
	if ev == nil {
		return buildGateReceipt(GateProjectPolicyAuthority, ReasonMissingEvidence, m, emptyEvidenceSummary())
	}
	rev := ev.SourceRevision
	summary := EvidenceSummary{
		EvidenceRefs:             append([]string(nil), ev.EvidenceRefs...),
		Identity:                 &rev,
		EventCount:               1,
		EvidenceProtectedDigests: []string{ev.ContentDigest},
	}
	var surface *ProjectPolicySurface
	for i := range m.ProjectPolicySurfaces {
		if m.ProjectPolicySurfaces[i].PolicySourceKind == ev.PolicySourceKind {
			surface = &m.ProjectPolicySurfaces[i]
			break
		}
	}
	var reason GateReason
	switch {
	case !validEvidenceSummary(&summary) || ev.PolicySourceKind == "" || ev.SourceRevision == "":
		reason = ReasonEvidenceIntegrityFailed
	case ev.Origin != "host_policy_surface":
		reason = ReasonPolicySurfaceUndeclared
	case !ev.CurrentTrust:
		reason = ReasonTrustUnavailable
	case !ev.HostLoaded:
		reason = ReasonPolicyNotLoaded
	case !ev.ReadbackSupported || !ev.ReadbackMatches:
		reason = ReasonPolicyReadbackMismatch
	case ev.Revoked || !ev.Current:
		reason = ReasonPolicyRevoked
	case ev.ResolvedScope == nil || surface == nil || !scopeWithin(*ev.ResolvedScope, surface.MaxHostResolvedScope):
		reason = ReasonPolicyScopeUnresolved
	case m.TrustReadback != "supported":
		reason = ReasonPolicySurfaceUndeclared
	default:
		reason = ReasonRequirementsSatisfied
	}
	return buildGateReceipt(GateProjectPolicyAuthority, reason, m, summary)
}

func scopeWithin(actual, maximum string) bool {
	if actual == "worktree" {
		return maximum == "worktree" || maximum == "repository"
	}
	return actual == "repository" && maximum == "repository"
}

func exactOccurrenceIdentity(o *OccurrenceEvidence) string {
	var b strings.Builder
	b.WriteString(strconv.FormatUint(uint64(o.OccurrenceSchemaVersion), 10))
	for _, comp := range []string{
		o.HostInstanceID, o.HostTraceLineageID, o.HostLaneKey, o.CanonicalEventFamily, o.NativeRequestID,
	} {
		fmt.Fprintf(&b, "%d:%s", len(comp), comp)
	}
	fmt.Fprintf(&b, ":%d", o.PhysicalExecutionOrdinal)
	return b.String()
}

func emptyEvidenceSummary() EvidenceSummary {
	return EvidenceSummary{
		EvidenceRefs:             []string{},
		EvidenceProtectedDigests: []string{},
	}
}

func buildGateReceipt(kind GateKind, reason GateReason, m *AdapterCapabilityManifest, summary EvidenceSummary) GateReceipt {
	result := GateDisabled
	if reason == ReasonRequirementsSatisfied {
		result = GateEnabled
	}
	type digestInput struct {
		GateKind                GateKind        `json:"gate_kind"`
		Result                  GateResult      `json:"result"`
		Reason                  GateReason      `json:"reason"`
		AdapterManifestRevision string          `json:"adapter_manifest_revision"`
		AdapterVersion          string          `json:"adapter_version"`
		Evidence                EvidenceSummary `json:"evidence"`
	}
	b, _ := json.Marshal(digestInput{
		GateKind:                kind,
		Result:                  result,
		Reason:                  reason,
		AdapterManifestRevision: m.AdapterManifestID,
		AdapterVersion:          m.AdapterVersion,
		Evidence:                summary,
	})
	sum := sha256.Sum256(b)
	return GateReceipt{
		GateKind:                kind,
		Result:                  result,
		Reason:                  reason,
		AdapterManifestRevision: m.AdapterManifestID,
		AdapterVersion:          m.AdapterVersion,
		Evidence:                summary,
		ProtectedDigest:         hex.EncodeToString(sum[:]),
	}
}

func validEvidenceSummary(s *EvidenceSummary) bool {
	if !validProbeRefs(s.EvidenceRefs) || len(s.EvidenceProtectedDigests) == 0 {
		return false
	}
	for _, d := range s.EvidenceProtectedDigests {
		if !validHex64(d) {
			return false
		}
	}
	return true
}

func validProbeRefs(refs []string) bool {
	if len(refs) == 0 {
		return false
	}
	seen := make(map[string]struct{}, len(refs))
	for _, r := range refs {
		if r == "" {
			return false
		}
		if _, dup := seen[r]; dup {
			return false
		}
		seen[r] = struct{}{}
	}
	return true
}

func validUniqueNonEmptyScalars(vals []string) bool {
	if len(vals) == 0 {
		return false
	}
	seen := make(map[string]struct{}, len(vals))
	for _, v := range vals {
		if v == "" || len(v) > maxProbeScalarLength {
			return false
		}
		if _, dup := seen[v]; dup {
			return false
		}
		seen[v] = struct{}{}
	}
	return true
}

func uniqueCapabilitySet(vals []ObservableCapability) (map[ObservableCapability]bool, bool) {
	set := make(map[ObservableCapability]bool, len(vals))
	for _, v := range vals {
		if set[v] {
			return nil, false
		}
		set[v] = true
	}
	return set, true
}

func containsAllCapabilities(haystack, needles []ObservableCapability) bool {
	set := make(map[ObservableCapability]bool, len(haystack))
	for _, h := range haystack {
		set[h] = true
	}
	for _, n := range needles {
		if !set[n] {
			return false
		}
	}
	return true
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

func validHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < 64; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func nonNilSlice[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}
