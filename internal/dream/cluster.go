package dream

import (
	"slices"
	"sort"
	"strings"

	"evertrace/internal/model"
	"evertrace/internal/textguard"
)

type scopedTarget struct {
	RepoID     model.RepositoryID
	WorktreeID *model.WorktreeID
}

func (s scopedTarget) compatibleWith(other scopedTarget) bool {
	if s.RepoID != other.RepoID {
		return false
	}
	if s.WorktreeID == nil || other.WorktreeID == nil {
		return true
	}
	return *s.WorktreeID == *other.WorktreeID
}

func (s scopedTarget) contains(other scopedTarget) bool {
	if s.RepoID != other.RepoID {
		return false
	}
	if s.WorktreeID == nil {
		return true
	}
	return other.WorktreeID != nil && *s.WorktreeID == *other.WorktreeID
}

func (s scopedTarget) label() string {
	if s.WorktreeID != nil {
		return "worktree:" + s.WorktreeID.String()
	}
	return "repository"
}

type pendingMember struct {
	Proposal           model.RevisionProposal
	Scope              scopedTarget
	KindLabel          string
	Seq                int64
	Features           map[string]struct{}
	Refs               map[string]struct{}
	AuditedUnchanged   bool
	RecurredDigestRefs []string
}

type pendingCluster struct {
	TargetKind model.ProposalTargetKind
	Members    []pendingMember
}

func proposalScopedTarget(snap *repoSnapshot, p model.RevisionProposal) (scopedTarget, bool) {
	sc, ok := proposalResolvedScope(snap, p)
	if !ok {
		return scopedTarget{}, false
	}
	repoID, wtID, ok := scopeRepoAndWorktree(sc)
	if !ok {
		return scopedTarget{}, false
	}
	return scopedTarget{RepoID: repoID, WorktreeID: wtID}, true
}

func proposalFeaturesAndKind(snap *repoSnapshot, p model.RevisionProposal) (string, map[string]struct{}) {
	switch p.Payload.Kind {
	case model.ProposalTargetAtom:
		if p.Payload.Atom == nil {
			return "", nil
		}
		pl := p.Payload.Atom
		switch pl.Operation {
		case model.ProposalOpCreate, model.ProposalOpReplace, model.ProposalOpMerge, model.ProposalOpReclassify:
			if pl.Draft != nil {
				return strings.ToLower(string(pl.Draft.Kind)), textguard.FeatureSet(textguard.AtomSearchText(pl.Draft.Value))
			}
		case model.ProposalOpDeprecate:
			text := pl.Reason
			if p.BaseRevisionID != nil {
				if atom, ok := snap.AtomRevisions[*p.BaseRevisionID]; ok {
					text = textguard.AtomSearchText(atom.Value) + " " + pl.Reason
				}
			}
			return "deprecate", textguard.FeatureSet(text)
		case model.ProposalOpSplit:
			return "split", nil
		}
	case model.ProposalTargetProcedure:
		if p.Payload.Procedure == nil {
			return "", nil
		}
		pl := p.Payload.Procedure
		if pl.Draft != nil {
			return strings.ToLower(string(pl.Draft.Kind)), textguard.FeatureSet(textguard.ProcedureSearchText(*pl.Draft))
		}
		text := pl.Reason
		if p.BaseRevisionID != nil {
			if proc, ok := snap.AllProcRevisions[*p.BaseRevisionID]; ok {
				text = textguard.ProcedureSearchText(proc.Draft) + " " + pl.Reason
			}
		}
		return "deprecate", textguard.FeatureSet(text)
	}
	return "", nil
}

func wasAlreadyAuditedUnchanged(snap *repoSnapshot, p model.RevisionProposal, seq, lastRunSeq int64) bool {
	if lastRunSeq > 0 && seq <= lastRunSeq {
		return true
	}
	if p.ReviewReason != nil && *p.ReviewReason == Kind {
		return true
	}
	cursor := p.ParentProposalRevisionID
	for depth := 0; cursor != nil && depth < 64; depth++ {
		parent, ok := snap.ProposalRevisions[*cursor]
		if !ok {
			break
		}
		if parent.ReviewReason != nil && *parent.ReviewReason == Kind {
			return slices.Equal(p.EvidenceRefs, parent.EvidenceRefs) &&
				slices.Equal(p.SourceCohortRefs, parent.SourceCohortRefs)
		}
		cursor = parent.ParentProposalRevisionID
	}
	return false
}

func setsIntersect(a, b map[string]struct{}) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	small, big := a, b
	if len(small) > len(big) {
		small, big = big, small
	}
	for k := range small {
		if _, ok := big[k]; ok {
			return true
		}
	}
	return false
}

func buildPendingClusters(snap *repoSnapshot, maxClusters int) []pendingCluster {
	if maxClusters <= 0 || snap == nil {
		return nil
	}

	type digestEntry struct {
		id    string
		seq   int64
		feats map[string]struct{}
	}
	newDigests := make([]digestEntry, 0)
	for _, entry := range snap.Digests {
		if entry.Seq <= snap.LastRunSeq {
			continue
		}
		if DigestHasSuppressedDirectRef(snap, entry.Digest) {
			continue
		}
		newDigests = append(newDigests, digestEntry{
			id:    entry.Digest.SemanticDigestID.String(),
			seq:   entry.Seq,
			feats: digestFeatureSet(entry.Digest),
		})
	}

	members := make([]pendingMember, 0)
	for _, p := range snap.Proposals {
		// ABSOLUTE IMMUNITY: NEVER include ProposalCreatedByUser (or System) in Stage 1 clusters!
		if p.CreatedBy != model.ProposalCreatedByAgent {
			continue
		}
		isDeferred := p.Status == model.ProposalStatusDeferred
		if !p.Status.IsOpen() && !isDeferred {
			continue
		}
		if p.TargetKind != model.ProposalTargetAtom && p.TargetKind != model.ProposalTargetProcedure {
			continue
		}
		sc, ok := proposalScopedTarget(snap, p)
		if !ok || sc.RepoID != snap.RepoID {
			continue
		}
		if isProposalExfilBlocked(snap, p) {
			continue
		}
		seq := snap.ProposalSeqs[p.ProposalRevisionID]
		kindLabel, features := proposalFeaturesAndKind(snap, p)
		refs := make(map[string]struct{}, len(p.EvidenceRefs)+len(p.SourceCohortRefs))
		for _, r := range p.EvidenceRefs {
			refs[r] = struct{}{}
		}
		for _, r := range p.SourceCohortRefs {
			refs[r] = struct{}{}
		}

		var recurredDigestRefs []string
		if isDeferred {
			type matchedDigest struct {
				sim float64
				id  string
			}
			var matched []matchedDigest
			for _, d := range newDigests {
				if d.seq <= seq || slices.Contains(p.EvidenceRefs, d.id) {
					continue
				}
				sim := textguard.LexicalSimilarity(features, d.feats)
				if sim >= DeferredRecurrenceDigestSimilarity {
					matched = append(matched, matchedDigest{sim: sim, id: d.id})
				}
			}
			sort.Slice(matched, func(i, j int) bool {
				if matched[i].sim != matched[j].sim {
					return matched[i].sim > matched[j].sim
				}
				return matched[i].id < matched[j].id
			})
			if len(matched) > MaxRecurrenceDigestsPerProposal {
				matched = matched[:MaxRecurrenceDigestsPerProposal]
			}
			if len(matched) == 0 {
				continue
			}
			recurredDigestRefs = make([]string, len(matched))
			for i, m := range matched {
				recurredDigestRefs[i] = m.id
			}
		}

		auditedUnchanged := len(recurredDigestRefs) == 0 &&
			wasAlreadyAuditedUnchanged(snap, p, seq, snap.LastRunSeq)

		members = append(members, pendingMember{
			Proposal:           p,
			Scope:              sc,
			KindLabel:          kindLabel,
			Seq:                seq,
			Features:           features,
			Refs:               refs,
			AuditedUnchanged:   auditedUnchanged,
			RecurredDigestRefs: recurredDigestRefs,
		})
	}

	if len(members) == 0 {
		return nil
	}

	sort.Slice(members, func(i, j int) bool {
		return members[i].Proposal.ProposalID < members[j].Proposal.ProposalID
	})

	indexGroups := groupIndices(members, func(a, b pendingMember) bool {
		if a.Proposal.TargetKind != b.Proposal.TargetKind || !a.Scope.compatibleWith(b.Scope) {
			return false
		}
		if len(a.RecurredDigestRefs) == 0 && len(b.RecurredDigestRefs) == 0 &&
			snap.IsNegativePair(
				"proposal",
				a.Proposal.ProposalID.String(),
				a.Proposal.ProposalRevisionID.String(),
				b.Proposal.ProposalID.String(),
				b.Proposal.ProposalRevisionID.String(),
			) {
			return false
		}
		sim := textguard.LexicalSimilarity(a.Features, b.Features)
		sharedRef := setsIntersect(a.Refs, b.Refs)
		sameKind := a.KindLabel == b.KindLabel
		return sim >= ClusterLexicalThreshold ||
			(sharedRef && (sim >= SharedRefLexicalThreshold || sameKind))
	})

	clusters := make([]pendingCluster, 0, len(indexGroups))
	for _, idxs := range indexGroups {
		group := make([]pendingMember, len(idxs))
		allAudited := true
		for i, idx := range idxs {
			group[i] = members[idx]
			if !group[i].AuditedUnchanged {
				allAudited = false
			}
		}
		// Anti-thrashing: skip unchanged clusters (even on manual trigger!).
		if allAudited {
			continue
		}
		sort.Slice(group, func(i, j int) bool {
			if group[i].Seq != group[j].Seq {
				return group[i].Seq > group[j].Seq
			}
			return group[i].Proposal.ProposalID < group[j].Proposal.ProposalID
		})
		targetKind := group[0].Proposal.TargetKind
		for start := 0; start < len(group); start += MaxClusterMembers {
			end := min(start+MaxClusterMembers, len(group))
			chunk := group[start:end]
			chunkAudited := true
			for _, m := range chunk {
				if !m.AuditedUnchanged {
					chunkAudited = false
					break
				}
			}
			if chunkAudited {
				continue
			}
			clusters = append(clusters, pendingCluster{
				TargetKind: targetKind,
				Members:    slices.Clone(chunk),
			})
		}
	}

	sort.Slice(clusters, func(i, j int) bool {
		if len(clusters[i].Members) != len(clusters[j].Members) {
			return len(clusters[i].Members) > len(clusters[j].Members)
		}
		maxA := maxMemberSeq(clusters[i].Members)
		maxB := maxMemberSeq(clusters[j].Members)
		if maxA != maxB {
			return maxA > maxB
		}
		return clusters[i].Members[0].Proposal.ProposalID < clusters[j].Members[0].Proposal.ProposalID
	})
	if len(clusters) > maxClusters {
		clusters = clusters[:maxClusters]
	}
	return clusters
}

func maxMemberSeq(members []pendingMember) int64 {
	var best int64
	for _, m := range members {
		if m.Seq > best {
			best = m.Seq
		}
	}
	return best
}
