package web

// Exact Go ViewModel structs matching internal/web/templates/*.html (29/29 verified).

// --- 4.1 Shared Primitives ---

type KeyLabel struct {
	Key   string
	Label string
}

type LabeledBadge struct {
	Label string
	Value string
}

type MemoryLayerView struct {
	Code  string // "L0", "L1", "L2", "L3"
	Label string // e.g. "L2 长期记忆"
	Tone  string // "l0", "l1", "l2", "l3"
	Desc  string // tooltip description
}

type SourceTimeView struct {
	EventTimeUS   *int64
	RecordedAtUS  *int64
	DisplayTimeUS *int64 // EventTimeUS if non-nil else RecordedAtUS
}

type JSONLTurnView struct {
	Role      string // "user", "assistant", "tool", "system", "raw"
	Label     string
	Text      string
	Timestamp string
	IsRaw     bool
	IsMeta    bool
}

type EpisodeTimeRangeView struct {
	Short string
	Full  string
}

type JobStatusView struct {
	LeaseExpired     bool
	StateLabel       string
	DetailStateLabel string
	StateTone        string // "ok", "warn", "active", "danger", "muted"
}

// --- 4.2 Shell & Search Form (index.html, search_form.html) ---

type IndexPageData struct {
	SearchForm SearchFormData
}

type SearchFormData struct {
	Options           map[string]SearchOptionGroup
	ContextFieldHints []KeyLabel
}

type SearchOptionGroup struct {
	Key          string
	Title        string
	HasDefault   bool
	DefaultValue string
	BlankLabel   string
	Values       []KeyLabel
}

// --- 4.3 Overview, Memory List & Review Reasons ---

// OverviewData intentionally omits observed_at_us so overview.html is
// byte-identical at the same frontier (anti-flicker invariant).
type OverviewData struct {
	Frontier       string
	ScopeAvailable bool
	Complete       bool
	Sections       []OverviewSectionView
	Generation     OverviewGenerationView
}

type OverviewSectionView struct {
	Key            string // "summaries" | "changes" | "unresolved" | "reviews"
	LayerCode      string // "L1" | "L2/L3"
	LayerTone      string // "l1" | "l2"
	Title          string
	CountText      string
	Hint           string
	List           ListData
	ShowGeneration bool
}

type OverviewGenerationView struct {
	ObservationTexts []string
	LastRun          *OverviewLastRunView
}

type OverviewLastRunView struct {
	RunID       string
	Status      string
	CreatedAtUS *int64
}

type ListData struct {
	Items        []ListItemView
	Surface      string
	EmptyMessage string
}

type ListItemView struct {
	StableKey        string
	RevisionRef      string
	ObjectKind       string
	ObjectRef        string
	Muted            bool
	Layer            *MemoryLayerView
	PillLabel        string
	PillTone         string // "atom" | "procedure" | "rule" | "digest" | "episode"
	ExplicitAdd      bool
	SubtypeBadge     string
	Proposal         *ListProposalSummary
	PublicationState string
	Epistemic        string
	VitalityState    string // "" | "active" | "fading" | "dormant"
	VitalityTitle    string
	PreviewState     string // "" | "ready" | "access_denied" | "unsupported" | "missing" | other
	PreviewTitle     string
	PreviewExcerpt   string
	FallbackHeading  string
	ReviewReason     *ReviewReasonView
	ScopeRef         string
	MetaLine         string
}

type ListProposalSummary struct {
	Status      string
	Operation   string
	Eligibility string
	TargetKind  string
}

type ReviewReasonView struct {
	Kind        string
	Status      string
	Eligibility string
	State       string
	Liveness    string
	Coverage    string
	Source      string
	Pairing     string
	Payload     string
	Ordering    string
	Admission   string
	Assessment  string
}

// --- 4.4 Record Detail, Content Chunks, Revisions, Sources & Scopes ---

type DetailData struct {
	Item                     *DetailItemView
	IsProposalDetail         bool
	Detail                   *DetailMetaView
	ProposalHistory          *ProposalHistoryData
	Semantic                 *SemanticContentView
	AtomCorrection           *AtomCorrectionView
	ProcedureUsage           *ProcedureUsagePageView
	Evidence                 *EvidenceDetailView
	SourceContext            *SourceContextView
	SourceState              string
	ShowDetailContentButtons bool
	ShowRevisionsButton      bool
	SuspendAction            *SuspendActionView
	WakeAction               *ObjectActionView
	ForgetAction             *ObjectActionView
}

type DetailItemView struct {
	StableKey       string
	ObjectRef       string
	RevisionRef     string
	DisplayRef      string
	ExportRef       string
	ObjectKind      string
	IsSourceRecord  bool
	Layer           *MemoryLayerView
	Badges          []LabeledBadge
	VitalityState   string
	VitalityFadePct int
	VitalityReason  string
}

type DetailMetaView struct {
	State         string
	OriginalBytes int64
}

type AtomCorrectionView struct {
	AtomID     string
	RevisionID string
	Frontier   string
	RequestID  string
	Text       string
	Subject    string
	Predicate  string
	Object     string
}

type EvidenceDetailView struct {
	Parsed                     *JSONLTurnView
	DefaultRetrievalSuppressed bool
	PresentationKind           string // "" | "inline" | "preview" | "unavailable"
	OpenRawDetails             bool
	ProtectedLength            int64
	SourceKind                 string
	SourceRole                 string
	ContentTrust               string
	ObservationRole            string
	CaptureCompleteness        string
	ArchiveMode                string
}

type SourceContextView struct {
	Time          SourceTimeView
	Session       string
	DirectoryPath string
}

type SuspendActionView struct {
	RevisionRef string
	Frontier    string
	RequestID   string
}

type ObjectActionView struct {
	Kind string // "atom" | "procedure" | "core_membership"
	ID   string
}

type ContentData struct {
	State                      string
	Representation             string // "source_text" | "text" | "semantic_json"
	RangeStart                 uint64
	RangeEnd                   uint64
	TotalBytes                 uint64
	DefaultRetrievalSuppressed bool
	PreviousCursor             string
	NextCursor                 string
}

type RevisionsData struct {
	Status         string
	MatchingCount  int64
	SourceRevision string
	Items          []RevisionItemView
}

type RevisionItemView struct {
	StableKey        string
	RevisionRef      string
	ObjectKind       string
	PublicationState string
	Lifecycle        string
	SourceEventSeq   uint64
	Epistemic        string
	Authority        string
	SupportState     string
}

type SourcesData struct {
	Status        string
	MatchingCount *int64
	Items         []SourceLinkItemView
	Unavailable   []UnavailableSourceGroupView
}

type SourceLinkItemView struct {
	StableKey             string
	RevisionRef           string
	ObjectRef             string
	PrimaryRef            string
	ObjectKind            string
	Openable              bool
	Layer                 *MemoryLayerView
	UsageAtNegative       bool
	InitialNegativeReview bool
	Lifecycle             string
	Authority             string
}

type UnavailableSourceGroupView struct {
	State      string
	References []string
}

type ScopesData struct {
	Items []ScopeItemView
}

type ScopeItemView struct {
	Selection         any
	Label             string
	KindLabel         string
	Lifecycle         string
	PathHint          string
	BranchHint        string
	TitleState        string
	RestrictionLabels []string
	HasChildren       bool
}

// --- 4.5 Semantic Content ---

type SemanticContentView struct {
	Kind                    string
	HideProposalHeading     bool
	OpenTechDetails         bool
	SourceDigests           []SourceDigestPillView
	Atom                    *AtomContentView
	Procedure               *ProcedureContentView
	WorkEpisode             *WorkEpisodeContentView
	Digest                  *DigestContentView
	CoreMembership          *CoreMembershipContentView
	ProcedureNegative       *NegativeEvidenceDetailView
	ProcedureNegativeReview *NegativeReviewDetailView
}

type SourceDigestPillView struct {
	DigestID     string
	EpisodeLabel string
	CreatedAtUS  *int64
}

type QualifierView struct {
	Name  string
	Value string
}

type AtomContentView struct {
	Subject                        string
	AtomKind                       string
	ScopeDisplay                   string
	ValidityLabel                  string
	ApplicabilityHint              string
	Text                           string
	Qualifiers                     []QualifierView
	EvidenceRefs                   []string
	Predicate                      string
	HasObject                      bool
	Object                         string
	CriticalRevisionRefs           []string
	Scope                          any
	ConditionIRVersion             int
	ApplicabilityExpr              any
	HasFutureCueLifecycleExprs     bool
	FutureCueLifecycleExprs        any
	SourceObservationRefs          []string
	SupersedesRevisionRefs         []string
	SupportsRevisionRefs           []string
	ContradictsRevisionRefs        []string
	Provenance                     any
	HasUserAuthorizationProvenance bool
	UserAuthorizationProvenance    any
	HasPolicyAuthorityProvenance   bool
	PolicyAuthorityProvenance      any
}

type ProcedureBranchView struct {
	Label     string
	Stages    []string
	Condition any
}

type ProcedureContentView struct {
	Title               string
	ProcedureKind       string
	ScopeDisplay        string
	Summary             string
	WhenStage           string
	WhenGoals           []string
	WhenSignals         []string
	WhenTargets         []string
	WhenRequires        []string
	WhenExcludes        []string
	Stages              []string
	Branches            []ProcedureBranchView
	Avoid               []string
	DoneSuccess         []string
	DoneVerify          []string
	DoneAbort           []string
	Pitfalls            []string
	EvidenceRefs        []string
	ScopeKind           string
	Scope               any
	ConditionIRVersion  int
	ApplicabilityExpr   any
	AvoidExpr           any
	CompletionExpr      any
	HasStageAlignment   bool
	StageAlignment      any
	SupportRevisionRefs []string
}

type WorkEpisodeContentView struct {
	PhaseLabel            string
	PhaseKind             string
	BoundaryStatus        string
	LocalGoal             string
	OpenLoops             []string
	PrimaryTargets        []string
	SourceObservationRefs []string
	SemanticDigestRefs    []string
	Digests               []EpisodeDigestCardView
	ShownTurnCount        int
	TurnBlocks            []EpisodeTurnBlockView
}

type EpisodeTurnBlockView struct {
	IsToolRun bool
	Turns     []EpisodeTurnView
	Turn      *EpisodeTurnView
}

type EpisodeTurnView struct {
	ObsRef    string
	Parsed    JSONLTurnView
	Truncated bool
}

type DigestContentView struct {
	Heading            string
	StatusLabel        string
	OutcomeScore       *int
	CreatedAtUS        *int64
	EpisodeLocalGoal   string
	EpisodeID          string
	EpisodeRevisionID  string
	KeyInsight         string
	Approach           string
	HasNarrative       bool
	DeltaTotal         int
	DeltaSummaryParts  []string
	DeltaGroups        []DigestDeltaGroupView
	Omissions          []DigestOmissionView
	Candidates         []any
	ModelID            string
	Completeness       string
	FromWatermark      uint64
	ToWatermark        uint64
	Trigger            string
	SelectedDirectRefs []string
}

type DigestDeltaGroupView struct {
	Title  string
	Deltas []DigestDeltaView
}

type DigestDeltaView struct {
	Label      string
	Value      string
	DirectRefs []string
}

type DigestOmissionView struct {
	CategoryLabel string
	ReasonLabel   string
	DirectRefs    []string
}

type CoreMembershipContentView struct {
	Active                         bool
	AtomRevisionID                 string
	ScopeIdentity                  any
	SupportContractRef             string
	AuthorizationRevisionRefs      []string
	CreatedByAcceptanceRef         string
	SupersedesMembershipRevisionID string
}

// --- 4.6 Sources Catalog, Session Episodes & Archive ---

type SourceCatalogData struct {
	State  string
	Groups []SourceCatalogGroupView
}

type SourceCatalogGroupView struct {
	SessionID string
	Entries   []SourceCatalogEntryView
}

type SourceCatalogEntryView struct {
	SourceInstanceID        string
	SourceRevision          string
	SessionID               string
	ShortSessionID          string
	Title                   string
	ProjectName             string
	RowTitle                string
	RowTitleTooltip         string
	Heading                 string
	HostLabel               string
	SourceFormat            string
	IsSubagent              bool
	BodyState               string
	BodyLabel               string
	BodyTone                string
	StartedShort            string
	UpdatedShort            string
	TimeRangeLabel          string
	SizeLabel               string
	FileSize                int64
	WorkspaceHint           string
	WorkspaceResolutionKind string
	SelectionNote           string
	ProgressLabel           string
	HasArchive              bool
	CanQueueImport          bool
	CanRevokeAccess         bool
	HasUnimportedTail       bool
	JobID                   string
	JobState                string
}

type SourceCatalogDetailData struct {
	Item          *SourceCatalogEntryView
	ShowTimeline  bool
	Timeline      *SessionTimelineMetaView
	EpisodesItems SessionEpisodesItemsData
	PageLimit     int
	TotalItems    int
	InitialCount  int
	TotalPages    int
	BadgeCount    int
	ShowPager     bool
	Descending    bool
}

type SessionTimelineMetaView struct {
	State             string
	Frontier          string
	NextCursor        string
	PendingUncutCount int
	Episodes          bool
	LegacyDigests     bool
}

type SessionEpisodesItemsData struct {
	State         string
	Episodes      []EpisodeCardView
	LegacyDigests []EpisodeDigestCardView
}

type EpisodeCardView struct {
	EpisodeID         string
	EpisodeRevisionID string
	PrimaryDigestID   string
	EpNum             int
	PhaseKind         string
	PhaseLabel        string
	TimeRange         *EpisodeTimeRangeView
	LifecycleStatus   string
	BoundaryStatus    string
	ObservationCount  int
	LocalGoal         string
	Digests           []EpisodeDigestCardView
}

type EpisodeDigestCardView struct {
	Legacy           bool
	SemanticDigestID string
	Status           string
	OutcomeScore     *int
	CreatedAtUS      *int64
	Counts           []string
	PreviewText      string
}

type SourceArchiveData struct {
	State            string
	QueryKind        string // "revisions" | "records"
	SourceInstanceID string
	TotalPages       int
	NextCursor       string
	MatchingCount    *int64
	Revisions        []string
	Progress         *ArchiveProgressView
	FromSequence     string
	UntilSequence    string
	MetaCount        int
	Rows             []ArchiveRecordRowView
}

type ArchiveProgressView struct {
	Status      string
	Label       string
	Notes       []string
	CaptureGaps string
}

type ArchiveRecordRowView struct {
	StableKey                  string
	ObservationID              string
	Sequence                   uint64
	SourceRole                 string
	DisplayTimeUS              *int64
	DefaultRetrievalSuppressed bool
	Presentation               string
	PreviewTruncated           bool
	Parsed                     *JSONLTurnView
}

// --- 4.7 Review Inbox, Proposal Review, Edit, History, Creation & Procedure Usage ---

type ObservationsData struct {
	Surface   string
	Automatic bool
	Continued bool
	Items     []ObservationListItemView
}

type ObservationListItemView struct {
	RowID             string
	CurrentRevisionID string
	ObjectKind        string
	ObjectID          string
	Proposal          *ListProposalSummary
	PillTone          string
	PillLabel         string
	CategoryLabel     string
	ExplicitAdd       bool
	SubtypeBadge      string
	Lifecycle         string
	Title             string
	Excerpt           string
	ReviewReason      *ReviewReasonView
	ScopeTooltip      string
	CreatedLabel      string
	DisplayRef        string
}

type ObservationDetailData struct {
	Item           *ObservationDetailItemView
	Surface        string
	ProposalReview *ProposalReviewData
	ExtraSections  []LabeledJSONSection
}

type ObservationDetailItemView struct {
	Category   string
	ObjectKind string
	Headline   string
	TitleRef   string
	DisplayRef string
}

type LabeledJSONSection struct {
	Label string
	Value any
}

type ProposalReviewData struct {
	Summary               ProposalSummaryView
	Layer                 *MemoryLayerView
	Frontier              string
	IsExplicitAdd         bool
	HeaderDeepDream       bool
	DeepDreamBadgeLabel   string
	ReviewReasonLabel     string
	BaseKind              string
	CanLinkBaseRevision   bool
	Review                *ProposalReviewBodyView
	ProposalState         string
	BaseComparison        *ProposalBaseComparisonView
	GlobalCreation        bool
	SupportRepair         bool
	ProcedureRepair       bool
	CoreAnchor            *SemanticContentView
	CoreAnchorAuthority   string
	CoreReviewPair        []CoreReviewPairSideView
	ConfirmationDigest    string
	AcceptanceRequestID   string
	DispositionRequestID  string
	IsCoreResolveConflict bool
	AcceptAction          string
	AcceptButtonLabel     string
	AtomEdit              *AtomEditFormView
	ProcedureEdit         *ProcedureEditFormView
	BaseContent           *SemanticContentView
	OpenBaseDetails       bool
}

type ProposalSummaryView struct {
	ProposalID        string
	CurrentRevisionID string
	Fingerprint       string
	Operation         string
	TargetKind        string
	TargetID          string
	BaseRevisionID    string
	Status            string
	Eligibility       string
	SourceCohortRefs  []string
}

type ProposalReviewBodyView struct {
	PayloadKind            string
	PrimaryEvidenceRef     string
	SupportRepairRefs      []string
	Reason                 string
	MergedRevisionRefs     []string
	AtomSplitDrafts        []SemanticContentView
	AtomDraft              *SemanticContentView
	ProcedureDraft         *SemanticContentView
	Coverage               ProcedureCoverageView
	BaseUsage              ProcedureUsagePageView
	CoreChange             *CoreMembershipProposalChangeView
	FallbackSummary        string
	SourceRefTotal         int
	ProposalEvidenceRefs   []string
	ExtraCohortRefs        []string
	ReviewReason           string
	WaitingOn              []string
	PlainAcceptEligible    bool
	MergeAndAcceptEligible bool
	Reauthorization        *ReauthorizationView
}

type CoreMembershipProposalChangeView struct {
	ScopeKind                 string
	ScopeID                   string
	Action                    string
	AtomRevisionID            string
	Reason                    string
	CurrentAtomRevisionID     string
	ReplacementAtomRevisionID string
	LeftAtomRevisionID        string
	RightAtomRevisionID       string
}

type CoreReviewPairSideView struct {
	Label                      string
	SideLabel                  string
	RevisionID                 string
	Authority                  string
	AcceptedProposalRevisionID string
	Content                    SemanticContentView
}

type ReauthorizationView struct {
	DeletedObjectID    string
	DeletionGeneration uint64
	PurgeJobAuditRef   string
}

type ProposalBaseComparisonView struct {
	State   string
	Changes []ProposalChangeRow
}

type AtomEditFormView struct {
	Text      string
	Subject   string
	Predicate string
	Object    string
}

type ProcedureEditFormView struct {
	Title       string
	Summary     string
	Aligned     bool
	Stages      []string
	DoneSuccess []string
	DoneAbort   []string
	DoneVerify  []string
}

type ProposalChangeRow struct {
	Label  string
	Before DiffFieldValueView
	After  DiffFieldValueView
}

type DiffFieldValueView struct {
	Kind    string // "none" | "string" | "json" | "list" | "scalar"
	Text    string
	JSONVal any
	Items   []DiffListItemView
}

type DiffListItemView struct {
	IsJSON  bool
	Text    string
	JSONVal any
}

type ProcedureCoverageView struct {
	Edited                  bool
	Available               bool
	PresentAssets           int
	UnobservedSources       int
	UnknownContracts        int
	InventoryCount          int
	LikelyRedundant         bool
	IncrementalBaseRevision string
	OmissionLabels          []string
	HasEquivalentLevels     bool
	EquivalentLevelCounts   []CoverageLevelCountView
}

type CoverageLevelCountView struct {
	Level string
	Label string
	Count int
}

type ProposalHistoryData struct {
	Layer                    *MemoryLayerView
	ProposalID               string
	ProposalRevisionID       string
	ParentProposalRevisionID string
	BaseRevisionID           string
	TargetBaseKind           string
	Status                   string
	Operation                string
	TargetKind               string
	PayloadKind              string
	PayloadValue             any
	DraftContent             *SemanticContentView
	DeprecateReason          string
	MergedRevisionRefs       []string
	ReviewReasonLabel        string
	SourceRefTotal           int
	SourceCohortRefs         []string
	EvidenceRefs             []string
	WaitingOn                []string
	Acceptance               *ProposalAcceptanceAuditView
}

type ProposalAcceptanceAuditView struct {
	BasisKind                    string
	AcceptedAtUS                 int64
	ReviewedProposalRevisionID   string
	Ceiling                      string
	ValidatorRevision            string
	ValidatorJobID               string
	AtomAcceptanceRevisionID     string
	SupportValidationRevisionID  string
	AcceptedCoreMembershipID     string
	AcceptedMembershipRevisionID string
	GateResults                  *CoreGateResultsView
	DeepDreamJobID               string
	AcceptedTargetKind           string
	AcceptedAtomID               string
	AcceptedAtomRevisionID       string
	CorroboratingRefs            []string
	RawAudit                     any
}

type CoreGateResultsView struct {
	ValidationFrontier            uint64
	Rows                          []CoreGateRowView
	ProtectedObservationsVerified int
}

type CoreGateRowView struct {
	Label  string
	Passed bool
}

type ProposalCreationData struct {
	Scope        any
	ScopeKind    string
	ScopeDisplay string
	Reference    string
	Frontier     string
	RequestID    string
}

type ProposalEditData struct {
	Target           string // "atom" | "procedure"
	KindLabel        string // "Atom" | "Procedure"
	ProposalID       string
	Revision         string
	Base             string
	Frontier         string
	Digest           string
	RequestID        string
	Edit             any
	Changes          []ProposalChangeRow
	CandidateContent SemanticContentView
	Coverage         ProcedureCoverageView
}

type ProcedureUsagePageView struct {
	Title               string
	Review              bool
	Loaded              bool
	Continuing          bool
	Frontier            string
	ShowProbationBanner bool
	PublicationState    string
	SupportState        string
	PublicationNote     string
	Usage               *ProcedureUsageLedgerView
	Negatives           []NegativeCardView
}

type ProcedureUsageLedgerView struct {
	ContentState string
	Partial      bool
	NextCursor   string
	Records      []ProcedureUsageRecordView
}

type ProcedureUsageRecordView struct {
	Stage            string
	RevisionID       string
	UsageID          string
	Eligible         bool
	RoutedLabel      string
	ExposedLabel     string
	ActionAligned    string
	VerifierAligned  string
	OutcomeSupported string
}

type NegativeCardView struct {
	EvidenceID            string
	LevelLabel            string
	ReviewStatus          string
	HasReview             bool
	NativeReviewStatus    string
	ReviewRevisionID      string
	ObservedEffect        string
	ExpectedEffect        string
	AttributionBasis      string
	Confounders           []string
	LocalPhase            string
	LocalFailureSignature string
	Frontier              string
	Choices               []NegativeChoiceView
}

type NegativeChoiceView struct {
	Decision  string
	Label     string
	RequestID string
}

type NegativeEvidenceDetailView struct {
	Card                NegativeCardView
	ProcedureRevisionID string
	EvidenceRefs        []string
}

type NegativeReviewDetailView struct {
	ReviewEventID      string
	Status             string
	Reason             string
	NegativeEvidenceID string
	CreatedAtUS        *int64
}

// --- 4.8 Search Results ---

type SearchResultsData struct {
	Messages   []KeyLabel
	Status     string
	Hits       []SearchHitView
	View       *SearchGroundedView
	Projection string
	Authority  string
}

type SearchHitView struct {
	CandidateID   string
	SourceRef     string
	Layer         *MemoryLayerView
	PillLabel     string
	CleanedBadge  string
	SourceTime    *SourceTimeView
	HasCandidate  bool
	SnippetText   string
	CitationLabel string
	Citation      *SearchCitationLink
}

type SearchCitationLink struct {
	Object     string
	Revision   string
	Kind       string
	Projection string
}

type SearchGroundedView struct {
	CandidateCount      *SearchCountView
	EntityList          *SearchEntityListView
	CandidateLatest     *SearchLatestView
	CandidateComparison *SearchComparisonView
	TraceSteps          []SearchTraceStepView
	UnresolvedGaps      []string
	Conflicts           []string
	FollowUpGap         string
}

type SearchCountView struct {
	Value     *int64
	UnitLabel string
}

type SearchEntityListView struct {
	Entities  []SearchEntityItemView
	Truncated bool
}

type SearchEntityItemView struct {
	KindLabel string
	EntityRef string
}

type SearchLatestView struct {
	HasStatements bool
	Statements    []string
	OrderingLabel string
}

type SearchComparisonView struct {
	RelationLabel    string
	OrderingLabel    string
	RightMinusLeftUS *SearchDurationRangeView
}

type SearchDurationRangeView struct {
	Minimum int64
	Maximum int64
}

type SearchTraceStepView struct {
	RoleLabel     string
	Relation      string
	OrderingLabel string
	Statement     string
	SupportRefs   []SearchSupportRefView
}

type SearchSupportRefView struct {
	Ref  string
	Link *SearchCitationLink
}

// --- 4.9 System Overview & Jobs ---

type SystemOverviewData struct {
	Frontier        string
	Diagnostics     SystemDiagnosticsMeta
	Metrics         SystemMetricsView
	Tables          []SystemTableView
	Checks          []SystemCheckView
	RegisteredHosts []RegisteredHostView
	Repositories    []SystemRepositoryView
	ConfigDoc       *SystemConfigDocView
}

type SystemDiagnosticsMeta struct {
	ConfigVersion     int
	AlgorithmRevision int
	ConfigHash        string
}

type SystemMetricsView struct {
	ObjectsCountLabel  string
	SchedulerPaused    bool
	ConnectedHostCount int
	TotalHostCount     int
	ConnectedHostNames []string
	LLMState           string
	LLMStateLabel      string
	HasLLMCallsCount   bool
	LLMCallsCount      string
	LLMCallsLimit      string
	LLMCallsUnlimited  bool
	LLMCallsPct        *int
	LLMWallCount       string
	LLMWallLimit       string
	LLMTokensSummary   string
	JobsLeased         int64
	JobsLeasedLabel    string
	JobsPrimary        int64
	JobsPrimaryLabel   string
	JobsNorm           int64
	JobsNormLabel      string
	JobsFailed         int64
	JobsFailedLabel    string
	ActiveTabJobs      int64
	BackupCount        int64
	BackupSizeLabel    string
	RepoCount          int
	HostDiagnostic     *HostDiagnosticView
}

type HostDiagnosticView struct {
	StatusLabel         string
	IsOK                bool
	NativeOK            bool
	McpOK               bool
	HasCaptureOK        bool
	CaptureOK           bool
	SimulatedLocalSmoke bool
}

type SystemTableView struct {
	Name        string
	DisplayName string
	Version     *int
	Checkpoint  *int64
}

type SystemCheckView struct {
	Name              string
	DisplayName       string
	StateTone         string
	StateLabel        string
	HasCountLabel     bool
	CountLabel        string
	HasLimitLabel     bool
	LimitLabel        string
	HasRemainingLabel bool
	RemainingLabel    string
}

type RegisteredHostView struct {
	HostID         string
	DisplayLabel   string
	WiringVerified bool
}

type SystemRepositoryView struct {
	RepositoryID        string
	RepositoryRevision  uint64
	DisplayName         string
	Purged              bool
	ReadAllowed         bool
	Worktrees           []SystemWorktreeView
	LatestInventoryRefs []SystemInventoryRefView
}

type SystemWorktreeView struct {
	WorktreeID   string
	DisplayLabel string
	HasPath      bool
}

type SystemInventoryRefView struct {
	JobID              string
	RepositoryRevision uint64
}

type SystemConfigDocView struct {
	ActiveHash  string
	PendingHash string
	FileHash    string
	Source      string
}

type JobsData struct {
	MainJobs []JobListItemView
	NormJobs []JobListItemView
}

type JobListItemView struct {
	JobID          string
	Kind           string
	State          string
	Status         JobStatusView
	TargetRevision string
	Attempt        int
	TerminalReason string
	BackoffUntilUS *int64
	CreatedLabel   string
}

type JobDetailData struct {
	Job          *JobDetailView
	Status       JobStatusView
	CreatedLabel string
	Result       *JobResultView
}

type JobDetailView struct {
	JobID             string
	Kind              string
	Attempt           int
	ModelID           string
	TerminalReason    string
	TerminalResultRef string
	TargetRevision    string
	TargetWatermark   uint64
	TargetGeneration  uint64
	BackoffUntilUS    *int64
	LeaseUntilUS      *int64
	AlgorithmRevision int
}

type JobResultView struct {
	Kind       string // "backup" | "gc" | "history_cleanup_unverified" | "unavailable"
	VerifyJob  bool
	Backup     *BackupResultSummary
	GC         *GCResultSummary
	RawSummary any
}

type BackupResultSummary struct {
	Frontier                       uint64
	FileCount                      int64
	TotalBytes                     int64
	RequiredSpaceBytes             int64
	AvailableSpaceBytesAtPreflight int64
}

type GCResultSummary struct {
	ExaminedFiles    int64
	MarkedCandidates int64
	DeletedCount     int64
	DeletedBytes     int64
	UnknownCount     int64
}
