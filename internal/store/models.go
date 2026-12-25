package store

// ============================================================================
// 1. Store Metadata
// ============================================================================

type StoreMeta struct {
	SchemaVersion            int64
	StoreUUID                string
	SeqCounter               int64
	ObjectDeletionGeneration int64
	ScopePurgeGeneration     int64
	LastVitalitySweepAtUS    int64
	ConfigVersion            int64
	EffectiveConfigHash      [32]byte
	VectorModel              string
	VectorDimension          int64
	ConfigCurrentJSON        *string
	ConfigAttemptJSON        *string
}

// ============================================================================
// 2. Repositories, Worktrees, Snapshots, Transitions & Inventory
// ============================================================================

type Repository struct {
	RepositoryID           string
	RepositoryRevision     int64
	PredecessorRevision    *int64
	DerivedFrom            *string
	ObjectFormat           string
	CommonDirDev           int64
	CommonDirIno           int64
	CurrentPath            string
	UserDisabled           bool
	TrustRevoked           bool
	RevalidatedInventoryID *string
	RecordedAtUS           int64
	UpdatedSeq             int64
	PayloadJSON            string
}

type Worktree struct {
	WorktreeID              string
	WorktreeRevision        int64
	IsCurrent               bool
	RepositoryID            string
	Kind                    string
	Lifecycle               string // active | missing | archived | removed | pruned
	CurrentPath             *string
	CurrentSnapshotID       *string
	RecreatedFromWorktreeID *string
	RecordedAtUS            int64
	UpdatedSeq              int64
	PayloadJSON             string
}

type WorktreeSnapshot struct {
	WorktreeSnapshotID string
	WorktreeID         string
	RepositoryID       string
	BranchRef          *string
	HeadOID            *string
	CaptureStatus      string
	RecordedAtUS       int64
	UpdatedSeq         int64
	PayloadJSON        string
}

type WorktreeTransition struct {
	WorktreeTransitionID string
	TransitionRevision   int64
	IsCurrent            bool
	FromWorktreeID       string
	ToWorktreeID         string
	FromSnapshotID       *string
	ToSnapshotID         *string
	Kind                 string
	LineageAssessment    string
	SourceWatermark      int64
	Actionable           bool
	UpdatedSeq           int64
	PayloadJSON          string
}

type CapabilityInventory struct {
	JobID              string
	RepositoryID       string
	WorktreeID         string
	Cwd                string
	RepositoryRevision int64
	SnapshotCasRef     string
	RecordedAtUS       int64
	UpdatedSeq         int64
	PayloadJSON        string
}

// ============================================================================
// 3. Sessions, Watermarks, Source Records & Capture Diagnostics
// ============================================================================

type Session struct {
	SourceKey               string
	SessionID               string
	SourceInstanceID        *string
	Revision                int64
	SourcePath              string
	SourceFormat            string
	SourceRevision          string
	SourceFingerprint       string
	Host                    *string
	ModelProfile            *string
	Title                   *string
	IsSubagent              bool
	SourceMissing           bool
	MetadataState           string
	BodyState               string
	AccessDecision          *string
	WorkspaceResolutionKind string
	WorkspaceHint           *string
	ResolvedRepositoryID    *string
	ResolvedWorktreeID      *string
	ProspectiveRepositoryID *string
	ProspectiveWorktreeID   *string
	ProspectiveOriginClosed *bool
	FileSize                int64
	FileMtimeUS             int64
	StartedAtUS             *int64
	EndedAtUS               *int64
	UpdatedAtUS             int64
	UpdatedSeq              int64
	MetadataJSON            string
}

type SourceWatermark struct {
	SourceInstanceID      string
	SourceRevision        string
	PreviousRevision      *string
	RevisionMode          string
	AdmissionSeq          int64
	SourceSequence        int64
	ConfirmedPrefixDigest *string
	EarlierFenceByte      *int64
	EarlierThroughByte    *int64
	EarlierPrefixDigest   *string
	UpdatedSeq            int64
}

type SourceRecord struct {
	SourceObservationID  string
	SourceReceiptID      string
	SourceInstanceID     string
	SourceRevision       string
	SourceRecordIdentity string
	SourceSessionRef     string
	SourceKind           string
	ObservationRole      string
	ArchiveMode          string // external_indexed | exact | redacted
	SourceSequence       int64
	SourceSequenceOrigin *int64
	CloseWatermark       *int64
	ByteStart            *int64
	ByteEnd              *int64
	CasRef               string
	ProtectedLength      int64
	OriginalLength       int64
	EventTimeUS          int64
	RecordedAtUS         int64
	RepositoryID         *string
	WorktreeID           *string
	TaskID               *string
	HasUnsupportedClass  bool
	HasLifecycle         bool
	IsWeakSessionImport  bool
	SurfaceText          *string
	SurfaceSpanHash      *string
	SuppressionRefHash   *string
	SurfaceSeq           *int64
	UpdatedSeq           int64
	ReceiptJSON          string
	ObservationJSON      string
	SurfaceJSON          *string
}

type CaptureLane struct {
	ExecutionLaneID    string
	LaneRevision       int64
	Status             string
	Actionable         bool
	LatestReceiptRevID *string
	ReceiptActionable  bool
	UpdatedSeq         int64
	LaneJSON           string
	ReceiptJSON        *string
}

type CaptureGap struct {
	MarkerID               string
	SourceInstanceID       *string
	SourceRevision         *string
	SessionRef             string
	Reconciled             bool
	ReconciliationRevision int64
	UpdatedSeq             int64
	PayloadJSON            string
}

// ============================================================================
// 4. Work Identity, Episodes, Attempts, Checkpoints, Artifacts, Bindings & Recovery
// ============================================================================

type Task struct {
	RevisionID    string
	TaskID        string
	IsCurrent     bool
	Lifecycle     string
	CanonicalGoal string
	CreatedAtUS   int64
	OccurredAtUS  int64
	IngestedAtUS  int64
	UpdatedSeq    int64
	PayloadJSON   string
}

type Workstream struct {
	RevisionID   string
	WorkstreamID string
	IsCurrent    bool
	TaskID       string
	RepositoryID *string
	WorktreeID   *string
	Status       string
	UpdatedSeq   int64
	PayloadJSON  string
}

type WorkEpisode struct {
	RevisionID        string
	EpisodeID         string
	IsCurrent         bool
	TaskID            string
	WorkstreamID      string
	RepositoryID      *string
	WorktreeID        *string
	LifecycleStatus   string // open | closed | superseded
	BoundaryStatus    string
	SourceWatermark   int64
	SemanticWatermark int64
	HasOpenLoops      bool
	OpenLoopCount     int64
	Actionable        bool
	StartedAtUS       *int64
	EndedAtUS         *int64
	OccurredAtUS      int64
	IngestedAtUS      int64
	UpdatedSeq        int64
	PayloadJSON       string
}

type EpisodeSession struct {
	EpisodeID       string
	SessionID       string
	SourceWatermark int64
}

type WorkAttempt struct {
	RevisionID           string
	AttemptID            string
	IsCurrent            bool
	TaskID               string
	WorkstreamID         string
	EpisodeID            *string
	RepositoryID         *string
	WorktreeID           *string
	ResumesFromAttemptID *string
	LifecycleStatus      string
	Actionable           bool
	UpdatedSeq           int64
	PayloadJSON          string
}

type WorkCheckpoint struct {
	CheckpointKey     string
	EpisodeRevisionID string
	UpdatedSeq        int64
	PayloadJSON       string
}

type WorkArtifact struct {
	RevisionID     string
	WorkArtifactID string
	IsCurrent      bool
	PayloadStatus  string
	ContentBlobRef *string
	RepositoryID   *string
	WorktreeID     *string
	TaskID         *string
	CreatedAtUS    int64
	UpdatedSeq     int64
	PayloadJSON    string
}

type ResultEvidence struct {
	RevisionID       string
	ResultEvidenceID string
	IsCurrent        bool
	AttemptID        string
	Completeness     string
	CreatedAtUS      int64
	UpdatedSeq       int64
	PayloadJSON      string
}

type WorkBinding struct {
	RecordID            string
	RecordKind          string // work_binding | operation | scope_effect
	ObjectID            string
	RevisionID          string
	Generation          int64
	PredecessorRecordID *string
	IsCurrent           bool
	PrimaryTaskID       *string
	PrimaryWorkstreamID *string
	EpisodeID           *string
	RepositoryID        *string
	WorktreeID          *string
	ResolutionState     string // resolved | provisional | conflicted | paired | unpaired
	RecordedAtUS        int64
	UpdatedSeq          int64
	PayloadJSON         string
}

type RecoveryBundle struct {
	BundleID         string
	RequestID        string
	RepositoryID     string
	WorktreeID       string
	Status           string // pending | complete | partial | raced | timed_out | skipped | failed
	FenceFingerprint *string
	CreatedAtUS      int64
	UpdatedSeq       int64
	MetadataJSON     string
	PayloadZstd      []byte
}

// ============================================================================
// 5. L2/L3 Semantic Memories, Digests, Procedures, Proposals, Core & Audit
// ============================================================================

type SemanticDigest struct {
	SemanticDigestID string
	EpisodeID        *string
	SourceInstanceID *string
	Status           string
	TriggerKind      string
	FromWatermark    int64
	ToWatermark      int64
	RepositoryID     *string
	WorktreeID       *string
	TaskID           *string
	CreatedAtUS      int64
	OccurredAtUS     int64
	IngestedAtUS     int64
	UpdatedSeq       int64
	PayloadJSON      string
}

type DerivationRun struct {
	DerivationRunID   string
	EpisodeID         *string
	EpisodeRevisionID *string
	ToWatermark       int64
	Status            string
	Fingerprint       []byte
	CreatedAtUS       int64
	UpdatedSeq        int64
	UsageJSON         string
	PayloadJSON       string
}

type Atom struct {
	RevisionID       string
	AtomID           string
	IsCurrent        bool
	ParentRevisionID *string
	Kind             string
	ScopeKind        string
	RepositoryID     *string
	WorktreeID       *string
	TaskID           *string
	LifecycleStatus  string
	EpistemicStatus  string
	Authority        string
	SupportState     *string
	Subject          string
	Predicate        string
	Text             string
	CreatedAtUS      int64
	OccurredAtUS     int64
	IngestedAtUS     int64
	UpdatedSeq       int64
	PayloadJSON      string
}

type Procedure struct {
	RevisionID       string
	ProcedureID      string
	IsCurrent        bool
	ScopeKind        string
	RepositoryID     *string
	WorktreeID       *string
	PublicationState string
	SupportState     *string
	Title            string
	Summary          string
	CreatedAtUS      int64
	OccurredAtUS     int64
	IngestedAtUS     int64
	UpdatedSeq       int64
	PayloadJSON      string
}

type ProcedureStateEvent struct {
	StateEventID        string
	ProcedureRevisionID string
	FromState           *string
	ToState             string
	Reason              string
	ResumeState         *string
	IsCurrent           bool
	CreatedAtUS         int64
	UpdatedSeq          int64
	PayloadJSON         string
}

type ProcedureUsage struct {
	UsageRevisionID     string
	ProcedureUsageID    string
	ProcedureRevisionID string
	IsCurrent           bool
	TaskID              string
	WorkstreamID        string
	RepositoryID        *string
	WorktreeID          *string
	OutcomeSupported    string
	UpdatedSeq          int64
	PayloadJSON         string
}

type ProcedureNegativeEvidence struct {
	NegativeEvidenceID  string
	ProcedureRevisionID string
	TaskID              string
	RepositoryID        *string
	WorktreeID          *string
	Level               string
	ReviewStatus        string // pending | upheld | dismissed | superseded
	LatestReviewID      *string
	UpdatedSeq          int64
	PayloadJSON         string
	LatestReviewJSON    *string
}

type Proposal struct {
	ProposalRevisionID  string
	ProposalID          string
	IsCurrent           bool
	TargetKind          string // atom | procedure | core_membership
	TargetID            *string
	BaseRevisionID      *string
	Operation           string
	Status              string
	CreatedBy           string
	AcceptanceAuthority *string
	ReviewReason        *string
	ScopeKind           *string
	RepositoryID        *string
	WorktreeID          *string
	TaskID              *string
	CreatedAtUS         int64
	OccurredAtUS        int64
	IngestedAtUS        int64
	UpdatedSeq          int64
	PayloadJSON         string
}

type CoreMembership struct {
	MembershipRevisionID string
	CoreMembershipID     string
	IsCurrent            bool
	ScopeKind            string // global | repository
	RepositoryID         *string
	AtomRevisionID       string
	SupportContractRef   string
	Active               bool
	OccurredAtUS         int64
	IngestedAtUS         int64
	UpdatedSeq           int64
	PayloadJSON          string
}

type SupportContract struct {
	SupportContractRevisionID string
	SuccessorRef              string
	CurrentValidationID       *string
	DependencyGeneration      int64
	ValidationState           *string // valid | revalidation_pending | insufficient | invalidated
	UpdatedSeq                int64
	ContractJSON              string
	ValidationJSON            *string
}

type GovernanceAuditEvent struct {
	AuditID      string
	RequestID    string
	Actor        string
	Action       string
	TargetKind   string
	TargetID     string
	ReviewDigest *string
	OccurredAtUS int64
	UpdatedSeq   int64
	PayloadJSON  string
}

// ============================================================================
// 6. Relations & Recall
// ============================================================================

type Relation struct {
	RelationKind string
	SourceID     string
	TargetID     string
	UpdatedSeq   int64
}

type RecallTrigger struct {
	ContractID       string
	SourceRevisionID string
	RepositoryID     *string
	WorktreeID       *string
	TaskID           *string
	SupportState     *string
	SourceWatermark  int64
	PayloadJSON      string
}

type RecallNeed struct {
	RecallNeedID                string
	RevisionID                  string
	SessionID                   string
	ExecutionLaneID             string
	TaskID                      string
	WorkstreamID                string
	EpisodeRevisionID           string
	RepositoryID                *string
	WorktreeID                  *string
	ObligationState             string
	DeliveryState               string
	AgentResponse               string
	ActivePresentationAttemptID *string
	ActiveRetrievalRequestID    *string
	UpdatedSeq                  int64
	PayloadJSON                 string
}

type RecallLedgerEvent struct {
	EventSeq         int64
	RecallNeedID     string
	EventKind        string
	RetirementReason *string
	OccurredAtUS     int64
	SourceSeq        int64
	PayloadJSON      string
}

// ============================================================================
// 7. Search Docs
// ============================================================================

type SearchDoc struct {
	DocID                 string
	RowVariant            string // object | evidence_surface
	CandidateID           *string
	SourceRef             *string
	SourceKind            *string
	ObjectKind            *string
	Currentness           *string // current | historical
	Lifecycle             *string // active | terminal | unknown
	Epistemic             *string
	Authority             *string
	InstructionAuthority  string
	SourceRole            *string
	ContentTrust          *string
	CaptureCompleteness   *string
	TaskID                *string
	RepositoryID          *string
	WorktreeID            *string
	EventTimeUS           int64
	RecordedAtUS          int64
	SourceSequence        int64
	TimeDomain            string
	RetrievalCompleteness string
	SuppressionRefHash    *string
	Text                  string
	UpdatedSeq            int64
}

// ============================================================================
// 8. Unified Vitality, Proposal Audit & Deep-Dream Negative Pairs
// ============================================================================

type MemoryVitality struct {
	ObjectKind           string // atom | procedure
	ObjectID             string
	State                string // active | fading | dormant
	LastStrongUseAtUS    int64
	StrongUseCount       int64
	LastWeakHitAtUS      int64
	WeakStreak           int64
	LastCorroboratedAtUS int64
	ManualWakeAtUS       int64
	DormantAtUS          *int64
	DormantReason        *string
	FadeMultiplierBPS    int64
	UpdatedAtUS          int64
}

type ProposalAudit struct {
	ProposalID           string
	ProposalRevisionID   string
	DeepDreamIgnoreCount int64
	RecurrenceCount      int64
	LastRecurredAtUS     int64
	UpdatedAtUS          int64
}

type DeepDreamNegativePair struct {
	PairKey     string
	LeftID      string
	LeftRev     string
	RightID     string
	RightRev    string
	UpdatedAtUS int64
}

// ============================================================================
// 9. Durable Jobs Queue
// ============================================================================

type Job struct {
	JobID             string
	IdempotencyKey    string
	Kind              string
	TargetRevision    string
	TargetWatermark   int64
	TargetGeneration  int64
	AlgorithmRevision string
	ModelID           *string
	Priority          int64
	State             string // queued | leased | succeeded | failed
	Attempt           int64
	LeaseUntilUS      *int64
	BackoffUntilUS    *int64
	ConfigHash        [32]byte
	BudgetJSON        string
	TerminalJSON      *string
	OccurredAtUS      int64
	UpdatedSeq        int64
}

// ============================================================================
// 10. Irreversible Hard-Purge Tombstones
// ============================================================================

type ObjectDeletion struct {
	TargetKind                string // atom | procedure | core_membership
	TargetID                  string
	Phase                     string // pending | purged
	DeletionGeneration        int64
	PurgeJobID                string
	PurgeJobAuditRef          *string
	SemanticKindHash          string
	CanonicalPayloadHash      string
	ScopeIdentityHash         string
	SourceDerivationGuardHash string
	ExactRevisionIDsJSON      string
	RecordedAtUS              int64
	UpdatedSeq                int64
	PayloadJSON               string
}

type SuppressionHash struct {
	RefHash    string
	TargetKind string
	TargetID   string
}

type ScopePurge struct {
	RepositoryID         string
	RepositoryRevision   int64
	Stage                string // pending | projection_closed | physical_deleting | purged
	ConfirmationFrontier int64
	DeletionGeneration   int64
	NextOrdinal          int64
	PurgeJobID           string
	TerminalAuditRef     *string
	RecordedAtUS         int64
	UpdatedSeq           int64
	PayloadJSON          string
}
