package dream

import (
	"evertrace/core/model"
	"evertrace/storage/store"
)

type activeRepoProcedure struct {
	Revision         model.ProcedureRevision
	PublicationState model.ProcedurePublicationState
	Seq              int64
	Usage            *ProcedureUsageSummary
}

type sourceRecordInfo struct {
	ObservationID      string
	ReceiptID          string
	SourceInstanceID   string
	SourceSessionRef   string
	EventTimeUS        int64
	RepositoryID       *model.RepositoryID
	RawRepositoryID    string
	WorktreeID         string
	TaskID             string
	SurfaceText        *string
	SurfaceSpanHash    *string
	SuppressionRefHash *string
	SurfaceJSON        *string
	ObservationJSON    string
}

type objectDeletionRow struct {
	TargetKind                string
	TargetID                  string
	ExactRevisionIDs          []model.RevisionID
	SemanticKindHash          string
	CanonicalPayloadHash      string
	ScopeIdentityHash         string
	SourceDerivationGuardHash string
	RecordedAtUS              int64
	DeletionGeneration        int64
}

type negativePairRev struct {
	LeftRev  string
	RightRev string
}

type repoSnapshot struct {
	RepoID               model.RepositoryID
	RepoKnown            bool
	RepoBlocked          bool
	RepoDisplayName      *string
	BlockedRepos         map[model.RepositoryID]struct{}
	BlockedWorktrees     map[string]struct{}
	BlockedTasks         map[string]struct{}
	BlockedSessionInsts  map[string]struct{}
	BlockedSessionIDs    map[string]struct{}
	BlockedDigests       map[model.SemanticDigestID]struct{}
	LastRunSeq           int64
	LastSucceededAtUS    *int64
	Proposals            map[model.RevisionProposalID]model.RevisionProposal
	ProposalSeqs         map[model.RevisionID]int64
	ProposalRevisions    map[model.RevisionID]model.RevisionProposal
	Atoms                map[model.AtomID]model.Atom
	AtomSeqs             map[model.RevisionID]int64
	AtomRevisions        map[model.RevisionID]model.Atom
	ActiveProcs          map[model.ProcedureID]activeRepoProcedure
	AllProcRevisions     map[model.RevisionID]model.ProcedureRevision
	Digests              map[model.SemanticDigestID]digestWithSeq
	SourceByObs          map[string]sourceRecordInfo
	SourceByReceipt      map[string]string
	Deletions            []objectDeletionRow
	DeletedExactRevs     map[model.RevisionID]struct{}
	DeletedTargets       map[string]struct{}
	SuppressionHashes    map[string]struct{}
	SuppressedTargets    map[string]struct{}
	ArtifactStatusByID   map[string]string
	ResultEvidenceByID   map[string]resultEvidenceInfo
	DormantIDs           map[string]struct{}
	ProposalAudits       map[string]store.ProposalAudit
	NegativePairs        map[string]negativePairRev
	OpenProposalFPs      map[[32]byte]struct{}
	RejectedProposalKeys map[model.ProposalSuppressionKey]struct{}
	AcceptedProposalFPs  map[[32]byte]struct{}
}

type digestWithSeq struct {
	Digest model.SemanticDigest
	Seq    int64
}

type resultEvidenceInfo struct {
	Completeness string
	VerifierPass bool
}

func (s *repoSnapshot) IsNegativePair(scopeKind, idA, revA, idB, revB string) bool {
	if s == nil || len(s.NegativePairs) == 0 || idA == idB {
		return false
	}
	key, _, _, swapped := store.CanonicalNegativePairKey(scopeKind, idA, idB)
	entry, ok := s.NegativePairs[key]
	if !ok {
		return false
	}
	wantLeft, wantRight := revA, revB
	if swapped {
		wantLeft, wantRight = revB, revA
	}
	return entry.LeftRev == wantLeft && entry.RightRev == wantRight
}

func (s *repoSnapshot) ProposalRecurrenceCount(proposalID string) uint16 {
	if s == nil {
		return 0
	}
	audit, ok := s.ProposalAudits[proposalID]
	if !ok || audit.RecurrenceCount <= 0 {
		return 0
	}
	if audit.RecurrenceCount > 0xFFFF {
		return 0xFFFF
	}
	return uint16(audit.RecurrenceCount)
}

func (s *repoSnapshot) IsDormant(objectID string) bool {
	if s == nil {
		return false
	}
	_, ok := s.DormantIDs[objectID]
	return ok
}

func (s *repoSnapshot) HasDeletions() bool {
	return len(s.Deletions) > 0 || len(s.SuppressionHashes) > 0
}

func (s *repoSnapshot) IsRepoBlocked(repoID model.RepositoryID) bool {
	if s == nil {
		return true
	}
	_, blocked := s.BlockedRepos[repoID]
	return blocked
}

func (s *repoSnapshot) IsRepoIDStringBlocked(raw string) bool {
	if s == nil {
		return true
	}
	if raw == "" {
		return false
	}
	rid, err := model.ParseRepositoryID(raw)
	if err != nil {
		return true
	}
	_, blocked := s.BlockedRepos[rid]
	return blocked
}

func (s *repoSnapshot) IsWorktreeBlocked(wtID string) bool {
	if s == nil || wtID == "" {
		return false
	}
	_, blocked := s.BlockedWorktrees[wtID]
	return blocked
}

func (s *repoSnapshot) IsTaskBlocked(taskID string) bool {
	if s == nil || taskID == "" {
		return false
	}
	_, blocked := s.BlockedTasks[taskID]
	return blocked
}

func (s *repoSnapshot) IsScopeBlocked(sc model.Scope) bool {
	if s == nil {
		return true
	}
	if sc.RepositoryID != "" && s.IsRepoBlocked(sc.RepositoryID) {
		return true
	}
	if sc.WorktreeID != "" && s.IsWorktreeBlocked(sc.WorktreeID.String()) {
		return true
	}
	if sc.TaskID != "" && s.IsTaskBlocked(sc.TaskID.String()) {
		return true
	}
	return false
}

func (s *repoSnapshot) IsSourceRecordBlocked(rec sourceRecordInfo) bool {
	if s == nil {
		return true
	}
	if rec.SuppressionRefHash != nil && *rec.SuppressionRefHash != "" {
		if _, suppressed := s.SuppressionHashes[*rec.SuppressionRefHash]; suppressed {
			return true
		}
	}
	if rec.RawRepositoryID != "" {
		if rec.RepositoryID == nil {
			return true
		}
		if _, blocked := s.BlockedRepos[*rec.RepositoryID]; blocked {
			return true
		}
	}
	if rec.WorktreeID != "" && s.IsWorktreeBlocked(rec.WorktreeID) {
		return true
	}
	if rec.TaskID != "" && s.IsTaskBlocked(rec.TaskID) {
		return true
	}
	if rec.SourceInstanceID != "" {
		if _, blocked := s.BlockedSessionInsts[rec.SourceInstanceID]; blocked {
			return true
		}
	}
	if rec.SourceSessionRef != "" {
		if _, blocked := s.BlockedSessionIDs[rec.SourceSessionRef]; blocked {
			return true
		}
	}
	return false
}

func (s *repoSnapshot) IsObsSuppressed(obsID string) bool {
	if s == nil {
		return false
	}
	rec, ok := s.SourceByObs[obsID]
	if !ok {
		return false
	}
	if rec.SuppressionRefHash != nil && *rec.SuppressionRefHash != "" {
		if _, suppressed := s.SuppressionHashes[*rec.SuppressionRefHash]; suppressed {
			return true
		}
	}
	return false
}

func (s *repoSnapshot) ResolveDirectObsRef(ref string) (string, bool) {
	if _, err := model.ParseSourceObservationID(ref); err == nil {
		return ref, true
	}
	if ev, err := model.ParseEvidenceCandidateRef(ref); err == nil {
		return ev.ObservationID.String(), true
	}
	if _, err := model.ParseSourceReceiptID(ref); err == nil {
		if s != nil {
			if obsID, ok := s.SourceByReceipt[ref]; ok {
				return obsID, true
			}
		}
	}
	return "", false
}

func (s *repoSnapshot) IsDirectRefExfilBlocked(ref string) bool {
	if s == nil {
		return true
	}
	if ref == "" {
		return false
	}
	if _, err := model.ParseSourceObservationID(ref); err == nil {
		rec, ok := s.SourceByObs[ref]
		if !ok {
			return true
		}
		return s.IsSourceRecordBlocked(rec)
	}
	if ev, err := model.ParseEvidenceCandidateRef(ref); err == nil {
		rec, ok := s.SourceByObs[ev.ObservationID.String()]
		if !ok {
			return true
		}
		return s.IsSourceRecordBlocked(rec)
	}
	if _, err := model.ParseSourceReceiptID(ref); err == nil {
		obsID, ok := s.SourceByReceipt[ref]
		if !ok {
			return true
		}
		rec, ok := s.SourceByObs[obsID]
		if !ok {
			return true
		}
		return s.IsSourceRecordBlocked(rec)
	}
	if rev, err := model.ParseRevisionID(ref); err == nil {
		if _, del := s.DeletedExactRevs[rev]; del {
			return true
		}
	}
	return false
}

func (s *repoSnapshot) IsDigestSecondaryBlocked(digID model.SemanticDigestID) bool {
	if s == nil {
		return true
	}
	_, blocked := s.BlockedDigests[digID]
	return blocked
}
