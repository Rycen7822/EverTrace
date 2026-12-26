package migrate

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"evertrace/storage/store"
)

func (m *migrator) migrateMemoriesAndProcedures() error {
	atomRows, err := m.queryPrefixRows("object:atom:atom_revision:")
	if err != nil {
		return err
	}
	var parsedAtoms []store.Atom
	purgedAtomCandidates := make(map[string]bool)
	for _, r := range atomRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var a struct {
			AtomID           string  `json:"atom_id"`
			RevisionID       string  `json:"revision_id"`
			ParentRevisionID *string `json:"parent_revision_id"`
			Kind             string  `json:"kind"`
			EpistemicStatus  string  `json:"epistemic_status"`
			LifecycleStatus  string  `json:"lifecycle_status"`
			Authority        string  `json:"authority"`
			Value            struct {
				Text      string `json:"text"`
				Subject   string `json:"subject"`
				Predicate string `json:"predicate"`
			} `json:"value"`
			Scope struct {
				Kind         string  `json:"kind"`
				RepositoryID *string `json:"repository_instance_id"`
				WorktreeID   *string `json:"worktree_instance_id"`
				TaskID       *string `json:"task_id"`
			} `json:"scope"`
			SourceObservationRefs []string `json:"source_observation_refs"`
			CreatedAtUS           int64    `json:"created_at_us"`
		}
		if err := json.Unmarshal(rawVal, &a); err != nil {
			return fmt.Errorf("migrate: parse atom_revision %q: %w", r.RowID, err)
		}
		if m.deletedTargets["atom:"+a.AtomID] || m.deletedRevs[a.RevisionID] {
			m.purgedRevs[a.RevisionID] = true
			m.report.Counts.FilteredDeletedObjects++
			continue
		}
		if m.isRepoPurged(a.Scope.RepositoryID) || m.isRepoPurged(r.RepositoryID) ||
			m.isWorktreePurged(a.Scope.WorktreeID) || m.isWorktreePurged(r.WorktreeID) ||
			m.isTaskPurged(a.Scope.TaskID) || m.isTaskPurged(r.TaskID) {
			m.purgedRevs[a.RevisionID] = true
			if a.AtomID != "" {
				purgedAtomCandidates[a.AtomID] = true
			}
			m.report.Counts.FilteredPurgedRepoRows++
			continue
		}
		for _, obsRef := range a.SourceObservationRefs {
			m.referencedObsIDs[obsRef] = true
		}
		occ, ing := m.timesForSeq(r.Seq, a.CreatedAtUS)
		rec := store.Atom{
			RevisionID:       a.RevisionID,
			AtomID:           a.AtomID,
			ParentRevisionID: a.ParentRevisionID,
			Kind:             a.Kind,
			ScopeKind:        a.Scope.Kind,
			RepositoryID:     a.Scope.RepositoryID,
			WorktreeID:       a.Scope.WorktreeID,
			TaskID:           a.Scope.TaskID,
			LifecycleStatus:  a.LifecycleStatus,
			EpistemicStatus:  a.EpistemicStatus,
			Authority:        a.Authority,
			SupportState:     r.SupportState,
			Subject:          a.Value.Subject,
			Predicate:        a.Value.Predicate,
			Text:             a.Value.Text,
			CreatedAtUS:      a.CreatedAtUS,
			OccurredAtUS:     occ,
			IngestedAtUS:     ing,
			UpdatedSeq:       r.Seq,
			PayloadJSON:      string(rawVal),
		}
		parsedAtoms = append(parsedAtoms, rec)
	}
	sortAndMarkCurrent(parsedAtoms, func(a *store.Atom) (string, int64, string) {
		return a.AtomID, a.UpdatedSeq, a.RevisionID
	}, func(a *store.Atom, cur bool) { a.IsCurrent = cur })
	for _, a := range parsedAtoms {
		if err := m.tx.UpsertAtom(a); err != nil {
			return fmt.Errorf("migrate: upsert atom %s: %w", a.RevisionID, err)
		}
		m.searchInputs.atoms = append(m.searchInputs.atoms, a)
		m.liveEntityIDs[a.RevisionID] = true
		m.report.Counts.AtomsTotal++
		if a.IsCurrent {
			m.liveAtoms[a.AtomID] = true
			m.liveEntityIDs[a.AtomID] = true
			m.report.Counts.AtomsCurrent++
			if a.LifecycleStatus == "active" {
				m.report.Counts.AtomsActive++
				m.report.Counts.AtomKinds[a.Kind]++
				if m.useJournalFallback {
					m.fallbackCurrentAtoms = append(m.fallbackCurrentAtoms, a)
				}
			} else {
				m.nonCurrentAtomRevs[a.RevisionID] = true
			}
		} else {
			m.nonCurrentAtomRevs[a.RevisionID] = true
		}
	}
	for aid := range purgedAtomCandidates {
		if !m.liveAtoms[aid] {
			m.purgedObjects["atom:"+aid] = true
			m.purgedObjectIDs[aid] = true
		}
	}

	procRows, err := m.queryPrefixRows("object:procedure:")
	if err != nil {
		return err
	}
	type procParsed struct {
		row         store.Procedure
		creationSeq int64
		stateSeq    int64
		stateAtUS   int64
	}
	var parsedProcs []procParsed
	liveProcRevs := make(map[string]bool)
	purgedProcCandidates := make(map[string]bool)
	for _, r := range procRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		normVal, err := normalizeLegacyProcedureJSON(rawVal)
		if err != nil {
			return fmt.Errorf("migrate: normalize procedure %q: %w", r.RowID, err)
		}
		var p struct {
			ProcedureID string `json:"procedure_id"`
			RevisionID  string `json:"revision_id"`
			Draft       struct {
				Scope struct {
					Kind         string  `json:"kind"`
					RepositoryID *string `json:"repository_instance_id"`
					WorktreeID   *string `json:"worktree_instance_id"`
					TaskID       *string `json:"task_id"`
				} `json:"scope"`
				Title   string `json:"title"`
				Summary string `json:"summary"`
			} `json:"draft"`
			CreatedAtUS int64 `json:"created_at_us"`
		}
		if err := json.Unmarshal(normVal, &p); err != nil {
			return fmt.Errorf("migrate: parse procedure_revision %q: %w", r.RowID, err)
		}
		if m.deletedTargets["procedure:"+p.ProcedureID] || m.deletedRevs[p.RevisionID] {
			m.purgedRevs[p.RevisionID] = true
			m.report.Counts.FilteredDeletedObjects++
			continue
		}
		if m.isRepoPurged(p.Draft.Scope.RepositoryID) || m.isRepoPurged(r.RepositoryID) ||
			m.isWorktreePurged(p.Draft.Scope.WorktreeID) || m.isWorktreePurged(r.WorktreeID) ||
			m.isTaskPurged(p.Draft.Scope.TaskID) || m.isTaskPurged(r.TaskID) {
			m.purgedRevs[p.RevisionID] = true
			if p.ProcedureID != "" {
				purgedProcCandidates[p.ProcedureID] = true
			}
			m.report.Counts.FilteredPurgedRepoRows++
			continue
		}
		pubState := r.PublicationState
		if m.useJournalFallback {
			if st, ok := m.jData.fallbackProcStates[p.RevisionID]; ok && st != "" {
				pubState = st
			}
		}
		occ, ing := m.timesForSeq(r.Seq, p.CreatedAtUS)
		rec := store.Procedure{
			RevisionID:       p.RevisionID,
			ProcedureID:      p.ProcedureID,
			ScopeKind:        p.Draft.Scope.Kind,
			RepositoryID:     p.Draft.Scope.RepositoryID,
			WorktreeID:       p.Draft.Scope.WorktreeID,
			PublicationState: pubState,
			SupportState:     r.SupportState,
			Title:            p.Draft.Title,
			Summary:          p.Draft.Summary,
			CreatedAtUS:      p.CreatedAtUS,
			OccurredAtUS:     occ,
			IngestedAtUS:     ing,
			UpdatedSeq:       r.Seq,
			PayloadJSON:      string(normVal),
		}
		parsedProcs = append(parsedProcs, procParsed{row: rec, creationSeq: r.Seq})
		liveProcRevs[p.RevisionID] = true
	}

	psRows, err := m.queryPrefixRows("object:procedure_state:")
	if err != nil {
		return err
	}
	var parsedPS []store.ProcedureStateEvent
	for _, r := range psRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var ev struct {
			StateEventID        string  `json:"state_event_id"`
			ProcedureRevisionID string  `json:"procedure_revision_id"`
			FromState           *string `json:"from_state"`
			ToState             string  `json:"to_state"`
			Reason              string  `json:"reason"`
			ResumeState         *string `json:"resume_state"`
			CreatedAtUS         int64   `json:"created_at_us"`
		}
		if err := json.Unmarshal(rawVal, &ev); err != nil {
			return fmt.Errorf("migrate: parse procedure_state %q: %w", r.RowID, err)
		}
		if m.deletedRevs[ev.ProcedureRevisionID] || !liveProcRevs[ev.ProcedureRevisionID] {
			m.report.Counts.FilteredDeletedObjects++
			continue
		}
		parsedPS = append(parsedPS, store.ProcedureStateEvent{
			StateEventID:        ev.StateEventID,
			ProcedureRevisionID: ev.ProcedureRevisionID,
			FromState:           ev.FromState,
			ToState:             ev.ToState,
			Reason:              ev.Reason,
			ResumeState:         ev.ResumeState,
			CreatedAtUS:         ev.CreatedAtUS,
			UpdatedSeq:          r.Seq,
			PayloadJSON:         string(rawVal),
		})
	}
	sort.Slice(parsedPS, func(i, j int) bool {
		if parsedPS[i].ProcedureRevisionID != parsedPS[j].ProcedureRevisionID {
			return parsedPS[i].ProcedureRevisionID < parsedPS[j].ProcedureRevisionID
		}
		if parsedPS[i].UpdatedSeq != parsedPS[j].UpdatedSeq {
			return parsedPS[i].UpdatedSeq < parsedPS[j].UpdatedSeq
		}
		if parsedPS[i].CreatedAtUS != parsedPS[j].CreatedAtUS {
			return parsedPS[i].CreatedAtUS < parsedPS[j].CreatedAtUS
		}
		return parsedPS[i].StateEventID < parsedPS[j].StateEventID
	})
	latestProcState := make(map[string]store.ProcedureStateEvent, len(liveProcRevs))
	for i := range parsedPS {
		isLatest := i == len(parsedPS)-1 || parsedPS[i+1].ProcedureRevisionID != parsedPS[i].ProcedureRevisionID
		parsedPS[i].IsCurrent = isLatest
		if isLatest {
			latestProcState[parsedPS[i].ProcedureRevisionID] = parsedPS[i]
		}
	}

	for i := range parsedProcs {
		pp := &parsedProcs[i]
		if st, ok := latestProcState[pp.row.RevisionID]; ok {
			if st.ToState != "" {
				pp.row.PublicationState = st.ToState
			}
			pp.stateSeq = st.UpdatedSeq
			pp.stateAtUS = st.CreatedAtUS
			if st.UpdatedSeq > pp.row.UpdatedSeq {
				pp.row.UpdatedSeq = st.UpdatedSeq
			}
		}
		if pp.row.PublicationState == "" {
			pp.row.PublicationState = "active_probationary"
		}
	}
	sort.Slice(parsedProcs, func(i, j int) bool {
		a, b := parsedProcs[i], parsedProcs[j]
		if a.row.ProcedureID != b.row.ProcedureID {
			return a.row.ProcedureID < b.row.ProcedureID
		}
		aTerm := isProcedureTerminalState(a.row.PublicationState)
		bTerm := isProcedureTerminalState(b.row.PublicationState)
		if aTerm != bTerm {
			return aTerm
		}
		if a.row.UpdatedSeq != b.row.UpdatedSeq {
			return a.row.UpdatedSeq < b.row.UpdatedSeq
		}
		if a.stateSeq != b.stateSeq {
			return a.stateSeq < b.stateSeq
		}
		if a.creationSeq != b.creationSeq {
			return a.creationSeq < b.creationSeq
		}
		if a.stateAtUS != b.stateAtUS {
			return a.stateAtUS < b.stateAtUS
		}
		return a.row.RevisionID < b.row.RevisionID
	})
	for i := range parsedProcs {
		p := parsedProcs[i].row
		p.IsCurrent = i == len(parsedProcs)-1 || parsedProcs[i+1].row.ProcedureID != p.ProcedureID
		if err := m.tx.UpsertProcedure(p); err != nil {
			return fmt.Errorf("migrate: upsert procedure %s: %w", p.RevisionID, err)
		}
		m.searchInputs.procedures = append(m.searchInputs.procedures, p)
		m.liveEntityIDs[p.RevisionID] = true
		m.report.Counts.ProceduresTotal++
		if p.IsCurrent {
			m.liveProcedures[p.ProcedureID] = true
			m.liveEntityIDs[p.ProcedureID] = true
			m.report.Counts.ProceduresCurrent++
		}
	}
	for pid := range purgedProcCandidates {
		if !m.liveProcedures[pid] {
			m.purgedObjects["procedure:"+pid] = true
			m.purgedObjectIDs[pid] = true
		}
	}
	for _, ev := range parsedPS {
		if err := m.tx.UpsertProcedureStateEvent(ev); err != nil {
			return fmt.Errorf("migrate: upsert procedure_state_event %s: %w", ev.StateEventID, err)
		}
		m.report.Counts.ProcedureStateEvents++
	}

	puRows, err := m.queryPrefixRows("object:procedure_usage:")
	if err != nil {
		return err
	}
	var parsedPU []store.ProcedureUsage
	for _, r := range puRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var u struct {
			UsageRevisionID     string `json:"usage_revision_id"`
			ProcedureUsageID    string `json:"procedure_usage_id"`
			ProcedureRevisionID string `json:"procedure_revision_id"`
			TaskID              string `json:"task_id"`
			WorkstreamID        string `json:"workstream_id"`
			OutcomeSupported    string `json:"outcome_supported"`
			LocalContext        struct {
				RepositoryID *string `json:"repository_id"`
				WorktreeID   *string `json:"worktree_id"`
			} `json:"local_context"`
		}
		if err := json.Unmarshal(rawVal, &u); err != nil {
			return fmt.Errorf("migrate: parse procedure_usage %q: %w", r.RowID, err)
		}
		if m.deletedRevs[u.ProcedureRevisionID] || !liveProcRevs[u.ProcedureRevisionID] {
			m.purgedRevs[u.UsageRevisionID] = true
			m.report.Counts.FilteredDeletedObjects++
			continue
		}
		if m.isRepoPurged(u.LocalContext.RepositoryID) || m.isRepoPurged(r.RepositoryID) ||
			m.isWorktreePurged(u.LocalContext.WorktreeID) || m.isWorktreePurged(r.WorktreeID) ||
			m.purgedTasks[u.TaskID] || m.isTaskPurged(r.TaskID) ||
			m.purgedWorkstreams[u.WorkstreamID] || m.isWorkstreamPurged(r.WorkstreamID) {
			m.purgedRevs[u.UsageRevisionID] = true
			m.report.Counts.FilteredPurgedRepoRows++
			continue
		}
		parsedPU = append(parsedPU, store.ProcedureUsage{
			UsageRevisionID:     u.UsageRevisionID,
			ProcedureUsageID:    u.ProcedureUsageID,
			ProcedureRevisionID: u.ProcedureRevisionID,
			TaskID:              u.TaskID,
			WorkstreamID:        u.WorkstreamID,
			RepositoryID:        u.LocalContext.RepositoryID,
			WorktreeID:          u.LocalContext.WorktreeID,
			OutcomeSupported:    u.OutcomeSupported,
			UpdatedSeq:          r.Seq,
			PayloadJSON:         string(rawVal),
		})
	}
	sortAndMarkCurrent(parsedPU, func(u *store.ProcedureUsage) (string, int64, string) {
		return u.ProcedureUsageID, u.UpdatedSeq, u.UsageRevisionID
	}, func(u *store.ProcedureUsage, cur bool) { u.IsCurrent = cur })
	for _, u := range parsedPU {
		if err := m.tx.UpsertProcedureUsage(u); err != nil {
			return fmt.Errorf("migrate: upsert procedure_usage %s: %w", u.UsageRevisionID, err)
		}
		m.liveEntityIDs[u.UsageRevisionID] = true
		m.liveEntityIDs[u.ProcedureUsageID] = true
		m.report.Counts.ProcedureUsages++
	}

	revRows, err := m.queryPrefixRows("object:procedure_negative_review:")
	if err != nil {
		return err
	}
	type negReviewInfo struct {
		reviewID string
		status   string
		seq      int64
		rawJSON  string
	}
	latestReview := make(map[string]negReviewInfo)
	for _, r := range revRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var rev struct {
			ReviewID           string `json:"review_id"`
			ReviewEventID      string `json:"review_event_id"`
			NegativeEvidenceID string `json:"negative_evidence_id"`
			Status             string `json:"status"`
		}
		if err := json.Unmarshal(rawVal, &rev); err != nil {
			return fmt.Errorf("migrate: parse procedure_negative_review %q: %w", r.RowID, err)
		}
		if rev.ReviewID == "" {
			rev.ReviewID = rev.ReviewEventID
		}
		if prev, exists := latestReview[rev.NegativeEvidenceID]; !exists || r.Seq > prev.seq || (r.Seq == prev.seq && rev.ReviewID > prev.reviewID) {
			latestReview[rev.NegativeEvidenceID] = negReviewInfo{
				reviewID: rev.ReviewID,
				status:   rev.Status,
				seq:      r.Seq,
				rawJSON:  string(rawVal),
			}
		}
	}
	negRows, err := m.queryPrefixRows("object:procedure_negative:")
	if err != nil {
		return err
	}
	for _, r := range negRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var neg struct {
			NegativeEvidenceID  string `json:"negative_evidence_id"`
			ProcedureRevisionID string `json:"procedure_revision_id"`
			TaskID              string `json:"task_id"`
			Level               string `json:"level"`
			LocalContext        *struct {
				RepositoryID *string `json:"repository_id"`
				WorktreeID   *string `json:"worktree_id"`
			} `json:"local_context"`
		}
		if err := json.Unmarshal(rawVal, &neg); err != nil {
			return fmt.Errorf("migrate: parse procedure_negative %q: %w", r.RowID, err)
		}
		var repoID, wtID *string
		if neg.LocalContext != nil {
			repoID = neg.LocalContext.RepositoryID
			wtID = neg.LocalContext.WorktreeID
		}
		if m.deletedRevs[neg.ProcedureRevisionID] || !liveProcRevs[neg.ProcedureRevisionID] {
			m.report.Counts.FilteredDeletedObjects++
			continue
		}
		if m.isRepoPurged(repoID) || m.isRepoPurged(r.RepositoryID) ||
			m.isWorktreePurged(wtID) || m.isWorktreePurged(r.WorktreeID) ||
			m.purgedTasks[neg.TaskID] || m.isTaskPurged(r.TaskID) {
			m.report.Counts.FilteredPurgedRepoRows++
			continue
		}
		reviewStatus := "pending"
		var revID, revJSON *string
		if lr, ok := latestReview[neg.NegativeEvidenceID]; ok {
			if lr.status != "" {
				reviewStatus = lr.status
			}
			revID = strPtr(lr.reviewID)
			revJSON = strPtr(lr.rawJSON)
		} else if r.Lifecycle != "" {
			reviewStatus = r.Lifecycle
		}
		if err := m.tx.UpsertProcedureNegativeEvidence(store.ProcedureNegativeEvidence{
			NegativeEvidenceID:  neg.NegativeEvidenceID,
			ProcedureRevisionID: neg.ProcedureRevisionID,
			TaskID:              neg.TaskID,
			RepositoryID:        repoID,
			WorktreeID:          wtID,
			Level:               neg.Level,
			ReviewStatus:        reviewStatus,
			LatestReviewID:      revID,
			UpdatedSeq:          r.Seq,
			PayloadJSON:         string(rawVal),
			LatestReviewJSON:    revJSON,
		}); err != nil {
			return fmt.Errorf("migrate: upsert procedure_negative %s: %w", neg.NegativeEvidenceID, err)
		}
		m.liveEntityIDs[neg.NegativeEvidenceID] = true
		m.report.Counts.ProcedureNegativeEvidence++
	}

	cmRows, err := m.queryPrefixRows("object:atom:core_membership:")
	if err != nil {
		return err
	}
	var parsedCM []store.CoreMembership
	purgedCMCandidates := make(map[string]bool)
	liveCMs := make(map[string]bool)
	for _, r := range cmRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var cm struct {
			CoreMembershipID     string `json:"core_membership_id"`
			MembershipRevisionID string `json:"membership_revision_id"`
			AtomRevisionID       string `json:"atom_revision_id"`
			ScopeIdentity        struct {
				Kind string  `json:"kind"`
				ID   *string `json:"id"`
			} `json:"scope_identity"`
			SupportContractRef string `json:"support_contract_ref"`
			Active             bool   `json:"active"`
		}
		if err := json.Unmarshal(rawVal, &cm); err != nil {
			return fmt.Errorf("migrate: parse core_membership %q: %w", r.RowID, err)
		}
		if m.deletedTargets["core_membership:"+cm.CoreMembershipID] ||
			m.deletedRevs[cm.MembershipRevisionID] ||
			m.deletedRevs[cm.AtomRevisionID] {
			m.purgedRevs[cm.MembershipRevisionID] = true
			m.report.Counts.FilteredDeletedObjects++
			continue
		}
		if m.isRepoPurged(cm.ScopeIdentity.ID) || m.isRepoPurged(r.RepositoryID) ||
			m.isWorktreePurged(cm.ScopeIdentity.ID) || m.isWorktreePurged(r.WorktreeID) ||
			m.isTaskPurged(cm.ScopeIdentity.ID) || m.isTaskPurged(r.TaskID) ||
			m.purgedRevs[cm.AtomRevisionID] {
			m.purgedRevs[cm.MembershipRevisionID] = true
			if cm.CoreMembershipID != "" {
				purgedCMCandidates[cm.CoreMembershipID] = true
			}
			m.report.Counts.FilteredPurgedRepoRows++
			continue
		}
		liveCMs[cm.CoreMembershipID] = true
		occ, ing := m.timesForSeq(r.Seq, 0)
		parsedCM = append(parsedCM, store.CoreMembership{
			MembershipRevisionID: cm.MembershipRevisionID,
			CoreMembershipID:     cm.CoreMembershipID,
			ScopeKind:            cm.ScopeIdentity.Kind,
			RepositoryID:         cm.ScopeIdentity.ID,
			AtomRevisionID:       cm.AtomRevisionID,
			SupportContractRef:   cm.SupportContractRef,
			Active:               cm.Active,
			OccurredAtUS:         occ,
			IngestedAtUS:         ing,
			UpdatedSeq:           r.Seq,
			PayloadJSON:          string(rawVal),
		})
	}
	sortAndMarkCurrent(parsedCM, func(c *store.CoreMembership) (string, int64, string) {
		return c.CoreMembershipID, c.UpdatedSeq, c.MembershipRevisionID
	}, func(c *store.CoreMembership, cur bool) { c.IsCurrent = cur })
	for _, cm := range parsedCM {
		if err := m.tx.UpsertCoreMembership(cm); err != nil {
			return fmt.Errorf("migrate: upsert core_membership %s: %w", cm.MembershipRevisionID, err)
		}
		m.searchInputs.coreMemberships = append(m.searchInputs.coreMemberships, cm)
		m.liveEntityIDs[cm.MembershipRevisionID] = true
		m.liveEntityIDs[cm.CoreMembershipID] = true
		m.report.Counts.CoreMemberships++
	}
	for cmid := range purgedCMCandidates {
		if !liveCMs[cmid] {
			m.purgedObjects["core_membership:"+cmid] = true
			m.purgedObjectIDs[cmid] = true
		}
	}

	valRows, err := m.queryPrefixRows("object:atom:global_support_validation:")
	if err != nil {
		return err
	}
	type valInfo struct {
		valID   string
		depGen  int64
		state   string
		seq     int64
		rawJSON string
	}
	latestVal := make(map[string]valInfo)
	for _, r := range valRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var v struct {
			ValidationRevisionID string `json:"validation_revision_id"`
			SupportContractRef   string `json:"support_contract_ref"`
			DependencyGeneration int64  `json:"dependency_generation"`
			State                string `json:"state"`
		}
		if err := json.Unmarshal(rawVal, &v); err != nil {
			return fmt.Errorf("migrate: parse global_support_validation %q: %w", r.RowID, err)
		}
		prev, exists := latestVal[v.SupportContractRef]
		if !exists || v.DependencyGeneration > prev.depGen ||
			(v.DependencyGeneration == prev.depGen && (r.Seq > prev.seq || (r.Seq == prev.seq && v.ValidationRevisionID > prev.valID))) {
			latestVal[v.SupportContractRef] = valInfo{
				valID:   v.ValidationRevisionID,
				depGen:  v.DependencyGeneration,
				state:   v.State,
				seq:     r.Seq,
				rawJSON: string(rawVal),
			}
		}
	}
	scRows, err := m.queryPrefixRows("object:atom:global_support_contract:")
	if err != nil {
		return err
	}
	for _, r := range scRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var sc struct {
			SupportContractRevisionID string `json:"support_contract_revision_id"`
			SuccessorRef              string `json:"successor_revision_or_membership_ref"`
		}
		if err := json.Unmarshal(rawVal, &sc); err != nil {
			return fmt.Errorf("migrate: parse global_support_contract %q: %w", r.RowID, err)
		}
		if m.deletedRevs[sc.SuccessorRef] || m.deletedObjectIDs[sc.SuccessorRef] ||
			m.purgedRevs[sc.SuccessorRef] || m.purgedObjectIDs[sc.SuccessorRef] {
			m.purgedRevs[sc.SupportContractRevisionID] = true
			m.report.Counts.FilteredDeletedObjects++
			continue
		}
		rec := store.SupportContract{
			SupportContractRevisionID: sc.SupportContractRevisionID,
			SuccessorRef:              sc.SuccessorRef,
			UpdatedSeq:                r.Seq,
			ContractJSON:              string(rawVal),
		}
		m.supportContractCounts[sc.SuccessorRef]++
		if lv, ok := latestVal[sc.SupportContractRevisionID]; ok {
			rec.CurrentValidationID = strPtr(lv.valID)
			rec.DependencyGeneration = lv.depGen
			rec.ValidationState = strPtr(lv.state)
			rec.ValidationJSON = strPtr(lv.rawJSON)
			if lv.seq > rec.UpdatedSeq {
				rec.UpdatedSeq = lv.seq
			}
			if lv.state == "valid" {
				m.validSupportBySucc[sc.SuccessorRef] = supportValidationInfo{
					depGen: lv.depGen,
					state:  lv.state,
				}
			}
		}
		if err := m.tx.UpsertSupportContract(rec); err != nil {
			return fmt.Errorf("migrate: upsert support_contract %s: %w", rec.SupportContractRevisionID, err)
		}
		m.searchInputs.supportContracts = append(m.searchInputs.supportContracts, rec)
		m.liveEntityIDs[rec.SupportContractRevisionID] = true
		m.report.Counts.SupportContracts++
	}

	return nil
}

func (m *migrator) migrateWorkCheckpoints() error {
	cpRows, err := m.queryPrefixRows("object:work:work_checkpoint:")
	if err != nil {
		return err
	}
	for _, r := range cpRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var cp struct {
			EpisodeID         *string `json:"episode_id"`
			EpisodeRevisionID string  `json:"episode_revision_id"`
			TaskID            *string `json:"task_id"`
			WorkstreamID      *string `json:"workstream_id"`
		}
		if err := json.Unmarshal(rawVal, &cp); err != nil {
			return fmt.Errorf("migrate: parse work_checkpoint %q: %w", r.RowID, err)
		}
		if m.isRepoPurged(r.RepositoryID) || m.isWorktreePurged(r.WorktreeID) ||
			m.isTaskPurged(cp.TaskID) || m.isTaskPurged(r.TaskID) ||
			m.isWorkstreamPurged(cp.WorkstreamID) || m.isWorkstreamPurged(r.WorkstreamID) ||
			m.isEpisodePurged(cp.EpisodeID) || m.purgedRevs[cp.EpisodeRevisionID] {
			m.report.Counts.FilteredPurgedRepoRows++
			continue
		}
		cpKey := strings.TrimPrefix(r.RowID, "object:work:work_checkpoint:")
		if cpKey == "" {
			cpKey = cp.EpisodeRevisionID
		}
		if err := m.tx.UpsertWorkCheckpoint(store.WorkCheckpoint{
			CheckpointKey:     cpKey,
			EpisodeRevisionID: cp.EpisodeRevisionID,
			UpdatedSeq:        r.Seq,
			PayloadJSON:       string(rawVal),
		}); err != nil {
			return fmt.Errorf("migrate: upsert work_checkpoint %s: %w", cpKey, err)
		}
		m.report.Counts.WorkCheckpoints++
	}
	return nil
}

func (m *migrator) migrateWorkAuxTables() error {
	attRows, err := m.queryPrefixRows("object:work:attempt:")
	if err != nil {
		return err
	}
	var parsedAtt []store.WorkAttempt
	purgedAttemptIDs := make(map[string]bool)
	for _, r := range attRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var a struct {
			AttemptID            string   `json:"attempt_id"`
			RevisionID           string   `json:"revision_id"`
			TaskID               string   `json:"task_id"`
			WorkstreamID         string   `json:"workstream_id"`
			EpisodeID            *string  `json:"episode_id"`
			RepositoryID         *string  `json:"repository_instance_id"`
			WorktreeID           *string  `json:"worktree_instance_id"`
			WorktreeInstanceIDs  []string `json:"worktree_instance_ids"`
			ResumesFromAttemptID *string  `json:"resumes_from_attempt_id"`
			LifecycleStatus      string   `json:"lifecycle_status"`
		}
		if err := json.Unmarshal(rawVal, &a); err != nil {
			return fmt.Errorf("migrate: parse attempt %q: %w", r.RowID, err)
		}
		if m.isRepoPurged(a.RepositoryID) || m.isRepoPurged(r.RepositoryID) ||
			m.isWorktreePurged(a.WorktreeID) || m.isWorktreePurged(r.WorktreeID) ||
			m.anyWorktreePurged(a.WorktreeInstanceIDs) ||
			m.purgedTasks[a.TaskID] || m.isTaskPurged(r.TaskID) ||
			m.purgedWorkstreams[a.WorkstreamID] || m.isWorkstreamPurged(r.WorkstreamID) ||
			m.isEpisodePurged(a.EpisodeID) {
			m.purgedRevs[a.RevisionID] = true
			purgedAttemptIDs[a.AttemptID] = true
			m.report.Counts.FilteredPurgedRepoRows++
			continue
		}
		parsedAtt = append(parsedAtt, store.WorkAttempt{
			RevisionID:           a.RevisionID,
			AttemptID:            a.AttemptID,
			TaskID:               a.TaskID,
			WorkstreamID:         a.WorkstreamID,
			EpisodeID:            a.EpisodeID,
			RepositoryID:         a.RepositoryID,
			WorktreeID:           a.WorktreeID,
			ResumesFromAttemptID: a.ResumesFromAttemptID,
			LifecycleStatus:      a.LifecycleStatus,
			Actionable:           a.LifecycleStatus == "active" || a.LifecycleStatus == "interrupted",
			UpdatedSeq:           r.Seq,
			PayloadJSON:          string(rawVal),
		})
	}
	sortAndMarkCurrent(parsedAtt, func(a *store.WorkAttempt) (string, int64, string) {
		return a.AttemptID, a.UpdatedSeq, a.RevisionID
	}, func(a *store.WorkAttempt, cur bool) { a.IsCurrent = cur })
	for _, a := range parsedAtt {
		if err := m.tx.UpsertWorkAttempt(a); err != nil {
			return fmt.Errorf("migrate: upsert work_attempt %s: %w", a.RevisionID, err)
		}
		m.searchInputs.attempts = append(m.searchInputs.attempts, a)
		m.liveEntityIDs[a.RevisionID] = true
		m.liveEntityIDs[a.AttemptID] = true
		m.report.Counts.WorkAttempts++
	}

	artRows, err := m.queryPrefixRows("object:work:work_artifact:")
	if err != nil {
		return err
	}
	var parsedArt []store.WorkArtifact
	for _, r := range artRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var art struct {
			WorkArtifactID string `json:"work_artifact_id"`
			Revision       struct {
				RevisionID     string  `json:"revision_id"`
				PayloadStatus  string  `json:"payload_status"`
				ContentBlobRef *string `json:"content_blob_ref"`
				CreatedAtUS    int64   `json:"created_at_us"`
				Scope          *struct {
					Kind                 string  `json:"kind"`
					RepositoryInstanceID *string `json:"repository_instance_id"`
					RepositoryID         *string `json:"repository_id"`
					WorktreeInstanceID   *string `json:"worktree_instance_id"`
					WorktreeID           *string `json:"worktree_id"`
					TaskID               *string `json:"task_id"`
				} `json:"scope"`
			} `json:"revision"`
		}
		if err := json.Unmarshal(rawVal, &art); err != nil {
			return fmt.Errorf("migrate: parse work_artifact %q: %w", r.RowID, err)
		}
		var scopeRepo, scopeWT, scopeTask *string
		if art.Revision.Scope != nil {
			scopeRepo = firstNonEmptyPtr(art.Revision.Scope.RepositoryInstanceID, art.Revision.Scope.RepositoryID)
			scopeWT = firstNonEmptyPtr(art.Revision.Scope.WorktreeInstanceID, art.Revision.Scope.WorktreeID)
			scopeTask = art.Revision.Scope.TaskID
		}
		repoID := firstNonEmptyPtr(r.RepositoryID, scopeRepo)
		wtID := firstNonEmptyPtr(r.WorktreeID, scopeWT)
		taskID := firstNonEmptyPtr(r.TaskID, scopeTask)
		if m.isRepoPurged(r.RepositoryID) || m.isRepoPurged(scopeRepo) ||
			m.isWorktreePurged(r.WorktreeID) || m.isWorktreePurged(scopeWT) ||
			m.isTaskPurged(r.TaskID) || m.isTaskPurged(scopeTask) {
			m.purgedRevs[art.Revision.RevisionID] = true
			m.report.Counts.FilteredPurgedRepoRows++
			continue
		}
		parsedArt = append(parsedArt, store.WorkArtifact{
			RevisionID:     art.Revision.RevisionID,
			WorkArtifactID: art.WorkArtifactID,
			PayloadStatus:  art.Revision.PayloadStatus,
			ContentBlobRef: art.Revision.ContentBlobRef,
			RepositoryID:   repoID,
			WorktreeID:     wtID,
			TaskID:         taskID,
			CreatedAtUS:    art.Revision.CreatedAtUS,
			UpdatedSeq:     r.Seq,
			PayloadJSON:    string(rawVal),
		})
	}
	sortAndMarkCurrent(parsedArt, func(a *store.WorkArtifact) (string, int64, string) {
		return a.WorkArtifactID, a.UpdatedSeq, a.RevisionID
	}, func(a *store.WorkArtifact, cur bool) { a.IsCurrent = cur })
	for _, art := range parsedArt {
		if err := m.tx.UpsertWorkArtifact(art); err != nil {
			return fmt.Errorf("migrate: upsert work_artifact %s: %w", art.RevisionID, err)
		}
		m.searchInputs.artifacts = append(m.searchInputs.artifacts, art)
		m.liveEntityIDs[art.RevisionID] = true
		m.liveEntityIDs[art.WorkArtifactID] = true
		m.report.Counts.WorkArtifacts++
	}

	resRows, err := m.queryPrefixRows("object:work:result_evidence:")
	if err != nil {
		return err
	}
	var parsedRes []store.ResultEvidence
	for _, r := range resRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var res struct {
			ResultEvidenceID string `json:"result_evidence_id"`
			RevisionID       string `json:"revision_id"`
			AttemptID        string `json:"attempt_id"`
			Completeness     string `json:"completeness"`
			CreatedAtUS      int64  `json:"created_at_us"`
		}
		if err := json.Unmarshal(rawVal, &res); err != nil {
			return fmt.Errorf("migrate: parse result_evidence %q: %w", r.RowID, err)
		}
		if m.isRepoPurged(r.RepositoryID) || m.isWorktreePurged(r.WorktreeID) ||
			m.isTaskPurged(r.TaskID) || m.isWorkstreamPurged(r.WorkstreamID) ||
			(purgedAttemptIDs[res.AttemptID] && !m.liveEntityIDs[res.AttemptID]) {
			m.purgedRevs[res.RevisionID] = true
			m.report.Counts.FilteredPurgedRepoRows++
			continue
		}
		parsedRes = append(parsedRes, store.ResultEvidence{
			RevisionID:       res.RevisionID,
			ResultEvidenceID: res.ResultEvidenceID,
			AttemptID:        res.AttemptID,
			Completeness:     res.Completeness,
			CreatedAtUS:      res.CreatedAtUS,
			UpdatedSeq:       r.Seq,
			PayloadJSON:      string(rawVal),
		})
	}
	sortAndMarkCurrent(parsedRes, func(r *store.ResultEvidence) (string, int64, string) {
		return r.ResultEvidenceID, r.UpdatedSeq, r.RevisionID
	}, func(r *store.ResultEvidence, cur bool) { r.IsCurrent = cur })
	for _, res := range parsedRes {
		if err := m.tx.UpsertResultEvidence(res); err != nil {
			return fmt.Errorf("migrate: upsert result_evidence %s: %w", res.RevisionID, err)
		}
		m.searchInputs.results = append(m.searchInputs.results, res)
		m.liveEntityIDs[res.RevisionID] = true
		m.liveEntityIDs[res.ResultEvidenceID] = true
		m.report.Counts.ResultEvidence++
	}

	wbRows := m.cachedWBRows
	if wbRows == nil {
		wbRows, err = m.queryPrefixRows("object:work:work_binding:")
		if err != nil {
			return err
		}
	}
	var parsedWB []store.WorkBinding
	for _, r := range wbRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var wb struct {
			WorkBindingRevisionID string  `json:"work_binding_revision_id"`
			WorkBindingID         string  `json:"work_binding_id"`
			PredecessorID         *string `json:"predecessor_revision_id"`
			Generation            int64   `json:"revision_generation"`
			AssignmentStatus      string  `json:"assignment_status"`
			RecordedAtUS          int64   `json:"recorded_at_us"`
			PrimaryBinding        *struct {
				TaskID       *string `json:"task_id"`
				WorkstreamID *string `json:"workstream_id"`
				EpisodeID    *string `json:"episode_id"`
				AttemptID    *string `json:"attempt_id"`
			} `json:"primary_binding"`
		}
		if err := json.Unmarshal(rawVal, &wb); err != nil {
			return fmt.Errorf("migrate: parse work_binding %q: %w", r.RowID, err)
		}
		var pbTask, pbWS, pbEp, pbAtt *string
		if wb.PrimaryBinding != nil {
			pbTask = wb.PrimaryBinding.TaskID
			pbWS = wb.PrimaryBinding.WorkstreamID
			pbEp = wb.PrimaryBinding.EpisodeID
			pbAtt = wb.PrimaryBinding.AttemptID
		}
		primaryTaskID := firstNonEmptyPtr(r.TaskID, pbTask)
		primaryWSID := firstNonEmptyPtr(r.WorkstreamID, pbWS)
		if m.isRepoPurged(r.RepositoryID) || m.isWorktreePurged(r.WorktreeID) ||
			m.isTaskPurged(r.TaskID) || m.isTaskPurged(pbTask) ||
			m.isWorkstreamPurged(r.WorkstreamID) || m.isWorkstreamPurged(pbWS) ||
			m.isEpisodePurged(pbEp) ||
			(pbAtt != nil && purgedAttemptIDs[*pbAtt] && !m.liveEntityIDs[*pbAtt]) {
			if wb.WorkBindingRevisionID != "" {
				m.purgedRevs[wb.WorkBindingRevisionID] = true
			}
			m.report.Counts.FilteredPurgedRepoRows++
			continue
		}
		if wb.WorkBindingRevisionID == "" {
			continue
		}
		objID := wb.WorkBindingID
		if objID == "" {
			objID = wb.WorkBindingRevisionID
		}
		gen := wb.Generation
		if gen <= 0 {
			gen = 1
		}
		resState := wb.AssignmentStatus
		if resState == "" {
			resState = "resolved"
		}
		parsedWB = append(parsedWB, store.WorkBinding{
			RecordID:            wb.WorkBindingRevisionID,
			RecordKind:          "work_binding",
			ObjectID:            objID,
			RevisionID:          wb.WorkBindingRevisionID,
			Generation:          gen,
			PredecessorRecordID: wb.PredecessorID,
			PrimaryTaskID:       primaryTaskID,
			PrimaryWorkstreamID: primaryWSID,
			RepositoryID:        r.RepositoryID,
			WorktreeID:          r.WorktreeID,
			ResolutionState:     resState,
			RecordedAtUS:        wb.RecordedAtUS,
			UpdatedSeq:          r.Seq,
			PayloadJSON:         string(rawVal),
		})
	}
	sort.Slice(parsedWB, func(i, j int) bool {
		if parsedWB[i].RecordKind != parsedWB[j].RecordKind {
			return parsedWB[i].RecordKind < parsedWB[j].RecordKind
		}
		if parsedWB[i].ObjectID != parsedWB[j].ObjectID {
			return parsedWB[i].ObjectID < parsedWB[j].ObjectID
		}
		if parsedWB[i].Generation != parsedWB[j].Generation {
			return parsedWB[i].Generation < parsedWB[j].Generation
		}
		if parsedWB[i].UpdatedSeq != parsedWB[j].UpdatedSeq {
			return parsedWB[i].UpdatedSeq < parsedWB[j].UpdatedSeq
		}
		return parsedWB[i].RecordID < parsedWB[j].RecordID
	})
	for i, wb := range parsedWB {
		wb.IsCurrent = i == len(parsedWB)-1 || parsedWB[i+1].RecordKind != wb.RecordKind || parsedWB[i+1].ObjectID != wb.ObjectID
		if err := m.tx.UpsertWorkBinding(wb); err != nil {
			return fmt.Errorf("migrate: upsert work_binding %s: %w", wb.RecordID, err)
		}
		m.liveEntityIDs[wb.RecordID] = true
		m.liveEntityIDs[wb.ObjectID] = true
		m.report.Counts.WorkBindings++
	}
	return nil
}
