package migrate

import (
	"fmt"

	"evertrace/core/model"
	"evertrace/storage/store"
)

func (m *migrator) migrateProposals() error {
	propRows, err := m.queryPrefixRows("object:revision_proposal:revision_proposal_revision:")
	if err != nil {
		return err
	}

	var parsed []convertedProposalRow
	purgedPropCandidates := make(map[string]bool)
	for _, r := range propRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		conv, err := convertLegacyProposal(rawVal)
		if err != nil {
			return fmt.Errorf("migrate: convert proposal %q: %w", r.RowID, err)
		}
		p := conv.Proposal

		var targetIDPtr *string
		if p.TargetID != nil {
			s := p.TargetID.String()
			targetIDPtr = &s
			if m.deletedTargets[string(p.TargetKind)+":"+s] || m.deletedObjectIDs[s] {
				m.purgedRevs[p.ProposalRevisionID.String()] = true
				m.report.Counts.FilteredDeletedObjects++
				continue
			}
			if m.purgedObjects[string(p.TargetKind)+":"+s] {
				m.purgedRevs[p.ProposalRevisionID.String()] = true
				purgedPropCandidates[p.ProposalID.String()] = true
				m.report.Counts.FilteredPurgedRepoRows++
				continue
			}
		}
		var baseRevPtr *string
		if p.BaseRevisionID != nil {
			s := p.BaseRevisionID.String()
			baseRevPtr = &s
			if m.deletedRevs[s] {
				m.purgedRevs[p.ProposalRevisionID.String()] = true
				m.report.Counts.FilteredDeletedObjects++
				continue
			}
			if m.purgedRevs[s] {
				m.purgedRevs[p.ProposalRevisionID.String()] = true
				purgedPropCandidates[p.ProposalID.String()] = true
				m.report.Counts.FilteredPurgedRepoRows++
				continue
			}
		}
		repoID := firstNonEmptyPtr(conv.RepositoryID, r.RepositoryID)
		wtID := firstNonEmptyPtr(conv.WorktreeID, r.WorktreeID)
		taskID := firstNonEmptyPtr(conv.TaskID, r.TaskID)
		if m.isRepoPurged(conv.RepositoryID) || m.isRepoPurged(r.RepositoryID) ||
			m.isWorktreePurged(conv.WorktreeID) || m.isWorktreePurged(r.WorktreeID) ||
			m.isTaskPurged(conv.TaskID) || m.isTaskPurged(r.TaskID) ||
			m.proposalPayloadHasPurgedScope(&p) {
			m.purgedRevs[p.ProposalRevisionID.String()] = true
			purgedPropCandidates[p.ProposalID.String()] = true
			m.report.Counts.FilteredPurgedRepoRows++
			continue
		}

		if p.Payload.Kind == model.ProposalTargetAtom && p.Payload.Atom != nil && p.Payload.Atom.Draft != nil {
			for _, obsID := range p.Payload.Atom.Draft.SourceObservationRefs {
				m.referencedObsIDs[obsID.String()] = true
			}
		}

		occ, ing := m.timesForSeq(r.Seq, p.CreatedAtUS)
		row := store.Proposal{
			ProposalRevisionID:  p.ProposalRevisionID.String(),
			ProposalID:          p.ProposalID.String(),
			TargetKind:          string(p.TargetKind),
			TargetID:            targetIDPtr,
			BaseRevisionID:      baseRevPtr,
			Operation:           string(p.Operation),
			Status:              string(p.Status),
			CreatedBy:           string(p.CreatedBy),
			AcceptanceAuthority: conv.AcceptanceAuthority,
			ReviewReason:        p.ReviewReason,
			ScopeKind:           conv.ScopeKind,
			RepositoryID:        repoID,
			WorktreeID:          wtID,
			TaskID:              taskID,
			CreatedAtUS:         p.CreatedAtUS,
			OccurredAtUS:        occ,
			IngestedAtUS:        ing,
			UpdatedSeq:          r.Seq,
			PayloadJSON:         conv.CanonicalJSON,
		}
		parsed = append(parsed, convertedProposalRow{Row: row, Converted: conv})
	}

	sortAndMarkCurrent(parsed, func(p *convertedProposalRow) (string, int64, string) {
		return p.Row.ProposalID, p.Row.UpdatedSeq, p.Row.ProposalRevisionID
	}, func(p *convertedProposalRow, cur bool) { p.Row.IsCurrent = cur })

	for i := range parsed {
		pr := &parsed[i]
		if err := m.tx.UpsertProposal(pr.Row); err != nil {
			return fmt.Errorf("migrate: upsert proposal %s: %w", pr.Row.ProposalRevisionID, err)
		}
		m.searchInputs.proposals = append(m.searchInputs.proposals, *pr)
		m.liveEntityIDs[pr.Row.ProposalRevisionID] = true
		m.report.Counts.ProposalsTotal++

		if pr.Row.IsCurrent {
			m.liveProposals[pr.Row.ProposalID] = true
			m.liveEntityIDs[pr.Row.ProposalID] = true
			m.report.Counts.ProposalsDistinct++
			switch pr.Row.Status {
			case "accepted":
				m.report.Counts.ProposalsAccepted++
			case "pending":
				m.report.Counts.ProposalsPending++
				switch pr.Row.TargetKind {
				case "atom":
					m.report.Counts.ProposalsPendingAtom++
				case "procedure":
					m.report.Counts.ProposalsPendingProcedure++
				}
			case "deferred":
				m.report.Counts.ProposalsDeferred++
			case "rejected":
				m.report.Counts.ProposalsRejected++
				m.report.Counts.RejectedSuppressionKeysComputed++
			case "superseded":
				m.report.Counts.ProposalsSuperseded++
			case "validating":
				m.report.Counts.ProposalsValidating++
			}
		}
	}
	for pid := range purgedPropCandidates {
		if !m.liveProposals[pid] {
			m.purgedObjectIDs[pid] = true
		}
	}
	return nil
}
