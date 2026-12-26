package dream

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strconv"
	"strings"

	"evertrace/core/model"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
	"github.com/ncruces/go-sqlite3"
)

func loadRepoSnapshot(ctx context.Context, r store.Reader, repoID model.RepositoryID, bridge ForgettingBridge) (*repoSnapshot, error) {
	conn := r.Conn()
	snap := &repoSnapshot{
		RepoID:               repoID,
		BlockedRepos:         make(map[model.RepositoryID]struct{}),
		BlockedWorktrees:     make(map[string]struct{}),
		BlockedTasks:         make(map[string]struct{}),
		BlockedSessionInsts:  make(map[string]struct{}),
		BlockedSessionIDs:    make(map[string]struct{}),
		BlockedDigests:       make(map[model.SemanticDigestID]struct{}),
		Proposals:            make(map[model.RevisionProposalID]model.RevisionProposal),
		ProposalSeqs:         make(map[model.RevisionID]int64),
		ProposalRevisions:    make(map[model.RevisionID]model.RevisionProposal),
		Atoms:                make(map[model.AtomID]model.Atom),
		AtomSeqs:             make(map[model.RevisionID]int64),
		AtomRevisions:        make(map[model.RevisionID]model.Atom),
		ActiveProcs:          make(map[model.ProcedureID]activeRepoProcedure),
		AllProcRevisions:     make(map[model.RevisionID]model.ProcedureRevision),
		Digests:              make(map[model.SemanticDigestID]digestWithSeq),
		SourceByObs:          make(map[string]sourceRecordInfo),
		SourceByReceipt:      make(map[string]string),
		DeletedExactRevs:     make(map[model.RevisionID]struct{}),
		DeletedTargets:       make(map[string]struct{}),
		SuppressionHashes:    make(map[string]struct{}),
		SuppressedTargets:    make(map[string]struct{}),
		ArtifactStatusByID:   make(map[string]string),
		ResultEvidenceByID:   make(map[string]resultEvidenceInfo),
		DormantIDs:           make(map[string]struct{}),
		ProposalAudits:       make(map[string]store.ProposalAudit),
		NegativePairs:        make(map[string]negativePairRev),
		OpenProposalFPs:      make(map[[32]byte]struct{}),
		RejectedProposalKeys: make(map[model.ProposalSuppressionKey]struct{}),
		AcceptedProposalFPs:  make(map[[32]byte]struct{}),
	}

	repoKey := repoID.String()

	if err := loadBlockedScopesAndSessionsInto(conn, snap); err != nil {
		return nil, err
	}
	snap.RepoDisplayName = store.RepositoryDisplayName(r, repoKey)

	lastSeq, lastAt, err := repoLastSucceededRun(conn, repoKey)
	if err != nil {
		return nil, err
	}
	snap.LastRunSeq = lastSeq
	snap.LastSucceededAtUS = lastAt

	if err := loadProposalsInto(conn, repoKey, snap); err != nil {
		return nil, err
	}

	if err := loadAtomsInto(conn, repoKey, snap); err != nil {
		return nil, err
	}

	if err := loadProceduresInto(r, repoKey, snap); err != nil {
		return nil, err
	}

	if err := loadDigestsInto(conn, repoKey, snap); err != nil {
		return nil, err
	}

	if err := loadSourceRecordsInto(conn, snap); err != nil {
		return nil, err
	}

	if err := loadDeletionsInto(conn, snap); err != nil {
		return nil, err
	}

	if err := loadArtifactsAndResultsInto(conn, snap); err != nil {
		return nil, err
	}

	if bridge != nil {
		dormant, err := bridge.DormantIDs(ctx)
		if err != nil {
			return nil, err
		}
		for id := range dormant {
			snap.DormantIDs[id] = struct{}{}
		}
	} else {
		if err := loadDormantIDsFromDB(conn, snap.DormantIDs); err != nil {
			return nil, err
		}
	}
	if err := loadProposalAuditsInto(conn, snap.ProposalAudits); err != nil {
		return nil, err
	}
	if err := loadNegativePairsInto(conn, snap.NegativePairs); err != nil {
		return nil, err
	}

	return snap, nil
}

func loadBlockedScopesAndSessionsInto(conn *sqlite3.Conn, snap *repoSnapshot) error {
	if err := sqlite.ForEach(conn, `SELECT repository_id FROM scope_purges`, func(stmt *sqlite3.Stmt) error {
		raw := stmt.ColumnText(0)
		if rid, parseErr := model.ParseRepositoryID(raw); parseErr == nil {
			snap.BlockedRepos[rid] = struct{}{}
			if rid == snap.RepoID {
				snap.RepoBlocked = true
			}
		} else if raw == snap.RepoID.String() {
			snap.RepoBlocked = true
		}
		return nil
	}); err != nil {
		return err
	}

	if err := sqlite.ForEach(conn, `
		SELECT repository_id, user_disabled, trust_revoked
		FROM repositories
		WHERE repository_id = ? OR user_disabled = 1 OR trust_revoked = 1
	`, func(stmt *sqlite3.Stmt) error {
		rid, parseErr := model.ParseRepositoryID(stmt.ColumnText(0))
		if parseErr != nil {
			return nil
		}
		if rid == snap.RepoID {
			snap.RepoKnown = true
		}
		if stmt.ColumnInt64(1) != 0 || stmt.ColumnInt64(2) != 0 {
			snap.BlockedRepos[rid] = struct{}{}
			if rid == snap.RepoID {
				snap.RepoBlocked = true
			}
		}
		return nil
	}, snap.RepoID.String()); err != nil {
		return err
	}

	if len(snap.BlockedRepos) > 0 {
		blockedRepoKeys := make([]string, 0, len(snap.BlockedRepos))
		for rid := range snap.BlockedRepos {
			blockedRepoKeys = append(blockedRepoKeys, rid.String())
		}
		slices.Sort(blockedRepoKeys)
		for start := 0; start < len(blockedRepoKeys); start += 64 {
			chunk := blockedRepoKeys[start:min(start+64, len(blockedRepoKeys))]
			args := stringsToAny(chunk)
			q := `SELECT worktree_id FROM worktrees WHERE repository_id IN (` + sqlite.Placeholders(len(chunk)) + `)`
			if err := sqlite.ForEach(conn, q, func(stmt *sqlite3.Stmt) error {
				if wtID := stmt.ColumnText(0); wtID != "" {
					snap.BlockedWorktrees[wtID] = struct{}{}
				}
				return nil
			}, args...); err != nil {
				return err
			}
		}

		blockedWtKeys := slices.Sorted(maps.Keys(snap.BlockedWorktrees))
		collectBlockedTasks := func(col string, keys []string) error {
			for start := 0; start < len(keys); start += 64 {
				chunk := keys[start:min(start+64, len(keys))]
				ph := sqlite.Placeholders(len(chunk))
				q := `SELECT task_id FROM workstreams WHERE ` + col + ` IN (` + ph + `)
					UNION
					SELECT task_id FROM work_episodes WHERE ` + col + ` IN (` + ph + `)
					UNION
					SELECT task_id FROM work_attempts WHERE ` + col + ` IN (` + ph + `)
					UNION
					SELECT primary_task_id FROM work_bindings WHERE primary_task_id IS NOT NULL AND ` + col + ` IN (` + ph + `)`
				args := make([]any, 0, len(chunk)*4)
				for range 4 {
					for _, k := range chunk {
						args = append(args, k)
					}
				}
				if err := sqlite.ForEach(conn, q, func(stmt *sqlite3.Stmt) error {
					if tid := stmt.ColumnText(0); tid != "" {
						snap.BlockedTasks[tid] = struct{}{}
					}
					return nil
				}, args...); err != nil {
					return err
				}
			}
			return nil
		}
		if err := collectBlockedTasks("repository_id", blockedRepoKeys); err != nil {
			return err
		}
		if err := collectBlockedTasks("worktree_id", blockedWtKeys); err != nil {
			return err
		}
	}

	return sqlite.ForEach(conn, `
		SELECT source_key, session_id, source_instance_id, body_state, access_decision,
		       resolved_repository_id, resolved_worktree_id,
		       prospective_repository_id, prospective_worktree_id, metadata_json
		FROM sessions
	`, func(stmt *sqlite3.Stmt) error {
		sourceKey := stmt.ColumnText(0)
		sessionID := stmt.ColumnText(1)
		sourceInstID := nullTextVal(stmt, 2)
		bodyState := stmt.ColumnText(3)
		accDec := nullTextVal(stmt, 4)
		resRepo := nullTextVal(stmt, 5)
		resWt := nullTextVal(stmt, 6)
		prosRepo := nullTextVal(stmt, 7)
		prosWt := nullTextVal(stmt, 8)
		blocked := store.IsSessionBlocked(bodyState, accDec) ||
			snap.IsRepoIDStringBlocked(resRepo) ||
			snap.IsRepoIDStringBlocked(prosRepo) ||
			snap.IsWorktreeBlocked(resWt) ||
			snap.IsWorktreeBlocked(prosWt)
		if !blocked {
			if raw := stmt.ColumnText(9); raw != "" {
				var meta struct {
					RepositoryReadRestrictions []string `json:"repository_read_restrictions"`
				}
				if json.Unmarshal([]byte(raw), &meta) == nil {
					for _, rid := range meta.RepositoryReadRestrictions {
						if snap.IsRepoIDStringBlocked(rid) {
							blocked = true
							break
						}
					}
				}
			}
		}
		if !blocked {
			return nil
		}
		if sourceKey != "" {
			snap.BlockedSessionInsts[sourceKey] = struct{}{}
			snap.BlockedSessionIDs[sourceKey] = struct{}{}
		}
		if sourceInstID != "" {
			snap.BlockedSessionInsts[sourceInstID] = struct{}{}
		}
		if sessionID != "" {
			snap.BlockedSessionIDs[sessionID] = struct{}{}
		}
		return nil
	})
}

func nullTextVal(stmt *sqlite3.Stmt, col int) string {
	if v := sqlite.ScanNullText(stmt, col); v != nil {
		return *v
	}
	return ""
}

func stringsToAny(ss []string) []any {
	args := make([]any, len(ss))
	for i, s := range ss {
		args[i] = s
	}
	return args
}

func parseSucceededAtUS(job store.Job) *int64 {
	if term, ok := store.DecodeTerminalAudit(job.TerminalJSON); ok && term.ResultRef != nil {
		prefix := job.TargetRevision + ":"
		if rest, ok := strings.CutPrefix(*term.ResultRef, prefix); ok {
			if tsStr, _, ok := strings.Cut(rest, ":"); ok {
				if ts, err := strconv.ParseInt(tsStr, 10, 64); err == nil {
					return &ts
				}
			}
		}
	}
	if job.OccurredAtUS > 0 {
		ts := job.OccurredAtUS
		return &ts
	}
	return nil
}

func repoLastSucceededRun(conn *sqlite3.Conn, repoKey string) (int64, *int64, error) {
	var lastSeq int64
	var lastAt *int64
	err := sqlite.ForEach(conn, `
		SELECT target_watermark, updated_seq, occurred_at_us, terminal_json, target_revision
		FROM jobs
		WHERE kind = ? AND target_revision = ? AND state = 'succeeded'
	`, func(stmt *sqlite3.Stmt) error {
		wm := stmt.ColumnInt64(0)
		updSeq := stmt.ColumnInt64(1)
		occ := stmt.ColumnInt64(2)
		termPtr := sqlite.ScanNullText(stmt, 3)
		tRev := stmt.ColumnText(4)
		if wm > lastSeq {
			lastSeq = wm
		}
		if updSeq > lastSeq {
			lastSeq = updSeq
		}
		if at := parseSucceededAtUS(store.Job{
			TargetRevision: tRev,
			OccurredAtUS:   occ,
			TerminalJSON:   termPtr,
		}); at != nil {
			if lastAt == nil || *at > *lastAt {
				v := *at
				lastAt = &v
			}
		}
		return nil
	}, Kind, repoKey)
	return lastSeq, lastAt, err
}

func repoHasActiveJob(conn *sqlite3.Conn, repoKey string) (bool, error) {
	n, err := sqlite.QuerySingleInt64(conn, `
		SELECT EXISTS (
			SELECT 1 FROM jobs
			WHERE kind = ? AND target_revision = ? AND state IN ('queued', 'leased')
		)
	`, Kind, repoKey)
	return n != 0, err
}

func loadProposalsInto(conn *sqlite3.Conn, repoKey string, snap *repoSnapshot) error {
	recordProposalRow := func(stmt *sqlite3.Stmt) error {
		isCur := sqlite.ScanBool(stmt, 0)
		seq := stmt.ColumnInt64(1)
		var p model.RevisionProposal
		if json.Unmarshal([]byte(stmt.ColumnText(2)), &p) != nil {
			return nil
		}
		snap.ProposalRevisions[p.ProposalRevisionID] = p
		snap.ProposalSeqs[p.ProposalRevisionID] = seq
		if isCur {
			snap.Proposals[p.ProposalID] = p
			switch p.Status {
			case model.ProposalStatusPending, model.ProposalStatusValidating, model.ProposalStatusDeferred:
				snap.OpenProposalFPs[p.Fingerprint] = struct{}{}
			case model.ProposalStatusRejected:
				snap.RejectedProposalKeys[p.SuppressionKey()] = struct{}{}
			case model.ProposalStatusAccepted:
				snap.AcceptedProposalFPs[p.Fingerprint] = struct{}{}
			}
		}
		return nil
	}

	if err := sqlite.ForEach(conn, `
		SELECT is_current, updated_seq, payload_json
		FROM proposals
		WHERE repository_id = ? OR repository_id IS NULL
	`, recordProposalRow, repoKey); err != nil {
		return err
	}

	for {
		missingSet := make(map[string]struct{})
		for _, p := range snap.ProposalRevisions {
			if p.ParentProposalRevisionID != nil {
				if _, ok := snap.ProposalRevisions[*p.ParentProposalRevisionID]; !ok {
					missingSet[p.ParentProposalRevisionID.String()] = struct{}{}
				}
			}
		}
		if len(missingSet) == 0 {
			break
		}
		missing := slices.Sorted(maps.Keys(missingSet))
		before := len(snap.ProposalRevisions)
		for start := 0; start < len(missing); start += 64 {
			chunk := missing[start:min(start+64, len(missing))]
			q := `SELECT is_current, updated_seq, payload_json FROM proposals ` +
				`WHERE proposal_revision_id IN (` + sqlite.Placeholders(len(chunk)) + `)`
			if err := sqlite.ForEach(conn, q, recordProposalRow, stringsToAny(chunk)...); err != nil {
				return err
			}
		}
		if len(snap.ProposalRevisions) == before {
			break
		}
	}
	return nil
}

func loadAtomsInto(conn *sqlite3.Conn, repoKey string, snap *repoSnapshot) error {
	recordAtomRow := func(stmt *sqlite3.Stmt) error {
		isCur := sqlite.ScanBool(stmt, 0)
		seq := stmt.ColumnInt64(1)
		var a model.Atom
		if json.Unmarshal([]byte(stmt.ColumnText(2)), &a) != nil {
			return nil
		}
		snap.AtomRevisions[a.RevisionID] = a
		snap.AtomSeqs[a.RevisionID] = seq
		if isCur {
			snap.Atoms[a.AtomID] = a
		}
		return nil
	}

	if err := sqlite.ForEach(conn, `
		SELECT is_current, updated_seq, payload_json
		FROM atoms
		WHERE repository_id = ? OR repository_id IS NULL
	`, recordAtomRow, repoKey); err != nil {
		return err
	}

	missingRevs := make(map[string]struct{})
	missingIDs := make(map[string]struct{})
	addRev := func(rev model.RevisionID) {
		if _, ok := snap.AtomRevisions[rev]; !ok {
			missingRevs[rev.String()] = struct{}{}
		}
	}
	for _, p := range snap.Proposals {
		if p.TargetKind != model.ProposalTargetAtom {
			continue
		}
		if p.TargetID != nil && p.TargetID.Kind == model.ProposalTargetAtom {
			if _, ok := snap.Atoms[p.TargetID.AtomID]; !ok {
				missingIDs[p.TargetID.AtomID.String()] = struct{}{}
			}
		}
		if p.BaseRevisionID != nil {
			addRev(*p.BaseRevisionID)
		}
		if p.Payload.Atom != nil {
			for _, rev := range p.Payload.Atom.MergedRevisionRefs {
				addRev(rev)
			}
		}
	}
	for _, a := range snap.Atoms {
		if a.ParentRevisionID != nil {
			addRev(*a.ParentRevisionID)
		}
		for _, rev := range a.SupersedesRevisionRefs {
			addRev(rev)
		}
		for _, rev := range a.SupportsRevisionRefs {
			addRev(rev)
		}
		for _, rev := range a.ContradictsRevisionRefs {
			addRev(rev)
		}
	}
	if len(missingRevs) > 0 {
		revs := slices.Sorted(maps.Keys(missingRevs))
		for start := 0; start < len(revs); start += 64 {
			chunk := revs[start:min(start+64, len(revs))]
			q := `SELECT is_current, updated_seq, payload_json FROM atoms ` +
				`WHERE revision_id IN (` + sqlite.Placeholders(len(chunk)) + `)`
			if err := sqlite.ForEach(conn, q, recordAtomRow, stringsToAny(chunk)...); err != nil {
				return err
			}
		}
	}
	if len(missingIDs) > 0 {
		ids := slices.Sorted(maps.Keys(missingIDs))
		for start := 0; start < len(ids); start += 64 {
			chunk := ids[start:min(start+64, len(ids))]
			q := `SELECT is_current, updated_seq, payload_json FROM atoms ` +
				`WHERE is_current = 1 AND atom_id IN (` + sqlite.Placeholders(len(chunk)) + `)`
			if err := sqlite.ForEach(conn, q, recordAtomRow, stringsToAny(chunk)...); err != nil {
				return err
			}
		}
	}
	return nil
}

func loadProcedureUsageSummaries(
	r store.Reader,
	procRevs map[model.RevisionID]model.ProcedurePublicationState,
) (map[model.RevisionID]*ProcedureUsageSummary, error) {
	if len(procRevs) == 0 {
		return nil, nil
	}
	revIDs := make([]string, 0, len(procRevs))
	for revID := range procRevs {
		revIDs = append(revIDs, revID.String())
	}
	raw, err := store.LoadProcedureUsageSummaries(r, revIDs)
	if err != nil {
		return nil, err
	}
	summaries := make(map[model.RevisionID]*ProcedureUsageSummary, len(procRevs))
	for revID, pub := range procRevs {
		pubStr := string(pub)
		dst := &ProcedureUsageSummary{PublicationState: &pubStr}
		if src := raw[revID.String()]; src != nil {
			dst.RoutedCount = src.RoutedCount
			dst.ExecutedCount = src.ExecutedCount
			dst.PositiveCount = src.PositiveCount
			dst.NegativePendingCount = src.NegativePendingCount
			dst.NegativeUpheldCount = src.NegativeUpheldCount
			dst.IneffectiveCount = src.IneffectiveCount
			dst.HarmfulCount = src.HarmfulCount
			dst.QuarantinedContexts = src.QuarantinedContexts
			dst.LatestNegativeSeq = src.LatestNegativeSeq
		}
		summaries[revID] = dst
	}
	return summaries, nil
}

func loadProceduresInto(r store.Reader, repoKey string, snap *repoSnapshot) error {
	conn := r.Conn()
	type activeCand struct {
		rev model.ProcedureRevision
		pub model.ProcedurePublicationState
		seq int64
	}
	activeCands := make(map[model.ProcedureID]activeCand)
	activePubByRev := make(map[model.RevisionID]model.ProcedurePublicationState)

	recordProcRow := func(stmt *sqlite3.Stmt) error {
		isCur := sqlite.ScanBool(stmt, 0)
		rowRepo := nullTextVal(stmt, 1)
		pub := model.ProcedurePublicationState(stmt.ColumnText(2))
		seq := stmt.ColumnInt64(3)
		var rev model.ProcedureRevision
		if json.Unmarshal([]byte(stmt.ColumnText(4)), &rev) != nil {
			return nil
		}
		snap.AllProcRevisions[rev.RevisionID] = rev
		if !isCur {
			return nil
		}
		pRepo, _, ok := scopeRepoAndWorktree(rev.Draft.Scope)
		if !ok || (pRepo.String() != repoKey && rowRepo != repoKey) {
			return nil
		}
		if pub != model.ProcedureActiveProbationary && pub != model.ProcedureActiveStable {
			return nil
		}
		prev, exists := activeCands[rev.ProcedureID]
		if !exists || rev.RevisionGeneration > prev.rev.RevisionGeneration {
			activeCands[rev.ProcedureID] = activeCand{rev: rev, pub: pub, seq: seq}
		}
		return nil
	}

	if err := sqlite.ForEach(conn, `
		SELECT is_current, repository_id, publication_state, updated_seq, payload_json
		FROM procedures
		WHERE repository_id = ? OR repository_id IS NULL
	`, recordProcRow, repoKey); err != nil {
		return err
	}

	missingRevs := make(map[string]struct{})
	addRev := func(rev model.RevisionID) {
		if _, ok := snap.AllProcRevisions[rev]; !ok {
			missingRevs[rev.String()] = struct{}{}
		}
	}
	for _, p := range snap.Proposals {
		if p.TargetKind != model.ProposalTargetProcedure {
			continue
		}
		if p.BaseRevisionID != nil {
			addRev(*p.BaseRevisionID)
		}
		if p.Payload.Procedure != nil {
			for _, rev := range p.Payload.Procedure.MergedRevisionRefs {
				addRev(rev)
			}
			if p.Payload.Procedure.Draft != nil {
				for _, rev := range p.Payload.Procedure.Draft.SupportRevisionRefs {
					addRev(rev)
				}
			}
		}
	}
	for _, c := range activeCands {
		for _, rev := range c.rev.Draft.SupportRevisionRefs {
			addRev(rev)
		}
	}
	if len(missingRevs) > 0 {
		revs := slices.Sorted(maps.Keys(missingRevs))
		for start := 0; start < len(revs); start += 64 {
			chunk := revs[start:min(start+64, len(revs))]
			q := `SELECT is_current, repository_id, publication_state, updated_seq, payload_json ` +
				`FROM procedures WHERE revision_id IN (` + sqlite.Placeholders(len(chunk)) + `)`
			if err := sqlite.ForEach(conn, q, recordProcRow, stringsToAny(chunk)...); err != nil {
				return err
			}
		}
	}

	for _, c := range activeCands {
		activePubByRev[c.rev.RevisionID] = c.pub
	}
	summaries, err := loadProcedureUsageSummaries(r, activePubByRev)
	if err != nil {
		return err
	}
	for pid, c := range activeCands {
		snap.ActiveProcs[pid] = activeRepoProcedure{
			Revision:         c.rev,
			PublicationState: c.pub,
			Seq:              c.seq,
			Usage:            summaries[c.rev.RevisionID],
		}
	}
	return nil
}

func loadDigestsInto(conn *sqlite3.Conn, repoKey string, snap *repoSnapshot) error {
	if len(snap.BlockedRepos) > 0 || len(snap.BlockedWorktrees) > 0 || len(snap.BlockedTasks) > 0 {
		if err := sqlite.ForEach(conn, `
			SELECT semantic_digest_id, repository_id, worktree_id, task_id
			FROM semantic_digests
		`, func(stmt *sqlite3.Stmt) error {
			digID, parseErr := model.ParseSemanticDigestID(stmt.ColumnText(0))
			if parseErr != nil {
				return nil
			}
			dRepo := nullTextVal(stmt, 1)
			dWt := nullTextVal(stmt, 2)
			dTask := nullTextVal(stmt, 3)
			if snap.IsRepoIDStringBlocked(dRepo) || snap.IsWorktreeBlocked(dWt) || snap.IsTaskBlocked(dTask) {
				snap.BlockedDigests[digID] = struct{}{}
			}
			return nil
		}); err != nil {
			return err
		}
	}

	return sqlite.ForEach(conn, `
		SELECT updated_seq, payload_json
		FROM semantic_digests
		WHERE repository_id = ? AND status <> ?
	`, func(stmt *sqlite3.Stmt) error {
		seq := stmt.ColumnInt64(0)
		var d model.SemanticDigest
		if json.Unmarshal([]byte(stmt.ColumnText(1)), &d) != nil {
			return nil
		}
		if d.Status == model.DigestStatusRejectedInvalid || d.RepositoryID == nil || *d.RepositoryID != snap.RepoID {
			return nil
		}
		snap.Digests[d.SemanticDigestID] = digestWithSeq{Digest: d, Seq: seq}
		return nil
	}, repoKey, string(model.DigestStatusRejectedInvalid))
}

func collectSnapshotCitedSourceRefs(snap *repoSnapshot) []string {
	refSet := make(map[string]struct{})
	addRef := func(raw string) {
		if raw == "" {
			return
		}
		if ev, err := model.ParseEvidenceCandidateRef(raw); err == nil {
			refSet[ev.ObservationID.String()] = struct{}{}
			return
		}
		if strings.HasPrefix(raw, "obs:") || strings.HasPrefix(raw, "src:") {
			refSet[raw] = struct{}{}
		}
	}
	addRefs := func(refs []string) {
		for _, r := range refs {
			addRef(r)
		}
	}
	for _, p := range snap.ProposalRevisions {
		addRefs(proposalAllCitedRefs(p))
		if p.Payload.Atom != nil {
			for i := range p.Payload.Atom.Drafts {
				for _, obs := range p.Payload.Atom.Drafts[i].SourceObservationRefs {
					addRef(obs.String())
				}
				addRefs(p.Payload.Atom.Drafts[i].EvidenceRefs)
			}
		}
	}
	for _, a := range snap.AtomRevisions {
		addRefs(atomAllCitedRefs(a))
	}
	for _, pr := range snap.AllProcRevisions {
		addRefs(procAllCitedRefs(pr))
	}
	for _, entry := range snap.Digests {
		d := entry.Digest
		addRefs(d.SelectedDirectRefs)
		for _, list := range [][]model.SemanticStructuredDelta{
			d.Application.ProgressDelta,
			d.Application.DecisionDelta,
			d.Application.FailedRoutes,
			d.Application.OutcomeDelta,
			d.Application.ResolvedItems,
			d.Application.OpenLoops,
		} {
			for _, delta := range list {
				addRefs(delta.DirectRefs)
			}
		}
		for _, cand := range d.Application.Candidates {
			if cand.AtomPayload != nil && cand.AtomPayload.Draft != nil {
				for _, obs := range cand.AtomPayload.Draft.SourceObservationRefs {
					addRef(obs.String())
				}
				addRefs(cand.AtomPayload.Draft.EvidenceRefs)
			}
			if cand.ProcedurePayload != nil && cand.ProcedurePayload.Draft != nil {
				addRefs(cand.ProcedurePayload.Draft.EvidenceRefs)
			}
		}
	}
	return slices.Sorted(maps.Keys(refSet))
}

func loadSourceRecordsInto(conn *sqlite3.Conn, snap *repoSnapshot) error {
	lookups := collectSnapshotCitedSourceRefs(snap)
	if len(lookups) == 0 {
		return nil
	}
	for start := 0; start < len(lookups); start += 64 {
		chunk := lookups[start:min(start+64, len(lookups))]
		ph := sqlite.Placeholders(len(chunk))
		q := `SELECT source_observation_id, source_receipt_id, source_instance_id, source_session_ref,
			       event_time_us, repository_id, worktree_id, task_id,
			       surface_text, surface_span_hash, suppression_ref_hash,
			       surface_json, observation_json
			FROM source_records
			WHERE source_observation_id IN (` + ph + `) OR source_receipt_id IN (` + ph + `)`
		args := make([]any, 0, len(chunk)*2)
		for range 2 {
			for _, id := range chunk {
				args = append(args, id)
			}
		}
		if err := sqlite.ForEach(conn, q, func(stmt *sqlite3.Stmt) error {
			obsID := stmt.ColumnText(0)
			recID := stmt.ColumnText(1)
			info := sourceRecordInfo{
				ObservationID:      obsID,
				ReceiptID:          recID,
				SourceInstanceID:   stmt.ColumnText(2),
				SourceSessionRef:   stmt.ColumnText(3),
				EventTimeUS:        stmt.ColumnInt64(4),
				WorktreeID:         nullTextVal(stmt, 6),
				TaskID:             nullTextVal(stmt, 7),
				SurfaceText:        sqlite.ScanNullText(stmt, 8),
				SurfaceSpanHash:    sqlite.ScanNullText(stmt, 9),
				SuppressionRefHash: sqlite.ScanNullText(stmt, 10),
				SurfaceJSON:        sqlite.ScanNullText(stmt, 11),
				ObservationJSON:    stmt.ColumnText(12),
			}
			if rawRepo := nullTextVal(stmt, 5); rawRepo != "" {
				info.RawRepositoryID = rawRepo
				if rid, err := model.ParseRepositoryID(rawRepo); err == nil {
					info.RepositoryID = &rid
				}
			}
			snap.SourceByObs[obsID] = info
			snap.SourceByReceipt[recID] = obsID
			return nil
		}, args...); err != nil {
			return err
		}
	}
	return nil
}

func loadDeletionsInto(conn *sqlite3.Conn, snap *repoSnapshot) error {
	stmt, _, err := conn.Prepare(`
		SELECT target_kind, target_id, exact_revision_ids_json,
		       semantic_kind_hash, canonical_payload_hash, scope_identity_hash,
		       source_derivation_guard_hash, recorded_at_us, deletion_generation
		FROM object_deletions
	`)
	if err != nil {
		return err
	}
	for stmt.Step() {
		kind := stmt.ColumnText(0)
		tid := stmt.ColumnText(1)
		var exactStrs []string
		_ = json.Unmarshal([]byte(stmt.ColumnText(2)), &exactStrs)
		exactRevs := make([]model.RevisionID, 0, len(exactStrs))
		for _, r := range exactStrs {
			if rev, err := model.ParseRevisionID(r); err == nil {
				exactRevs = append(exactRevs, rev)
				snap.DeletedExactRevs[rev] = struct{}{}
			}
		}
		row := objectDeletionRow{
			TargetKind:                kind,
			TargetID:                  tid,
			ExactRevisionIDs:          exactRevs,
			SemanticKindHash:          stmt.ColumnText(3),
			CanonicalPayloadHash:      stmt.ColumnText(4),
			ScopeIdentityHash:         stmt.ColumnText(5),
			SourceDerivationGuardHash: stmt.ColumnText(6),
			RecordedAtUS:              stmt.ColumnInt64(7),
			DeletionGeneration:        stmt.ColumnInt64(8),
		}
		snap.Deletions = append(snap.Deletions, row)
		snap.DeletedTargets[kind+":"+tid] = struct{}{}
	}
	if err := stmt.Err(); err != nil {
		stmt.Close()
		return err
	}
	stmt.Close()

	hStmt, _, err := conn.Prepare(`SELECT ref_hash, target_kind, target_id FROM suppression_hashes`)
	if err != nil {
		return err
	}
	defer hStmt.Close()
	for hStmt.Step() {
		snap.SuppressionHashes[hStmt.ColumnText(0)] = struct{}{}
		tk := hStmt.ColumnText(1)
		tid := hStmt.ColumnText(2)
		if tk != "" && tid != "" {
			snap.SuppressedTargets[tk+":"+tid] = struct{}{}
		}
	}
	return hStmt.Err()
}

func loadArtifactsAndResultsInto(conn *sqlite3.Conn, snap *repoSnapshot) error {
	aStmt, _, err := conn.Prepare(`SELECT work_artifact_id, payload_status FROM work_artifacts WHERE is_current = 1`)
	if err != nil {
		return err
	}
	for aStmt.Step() {
		snap.ArtifactStatusByID[aStmt.ColumnText(0)] = aStmt.ColumnText(1)
	}
	if err := aStmt.Err(); err != nil {
		aStmt.Close()
		return err
	}
	aStmt.Close()

	rStmt, _, err := conn.Prepare(`SELECT result_evidence_id, completeness, payload_json FROM result_evidence WHERE is_current = 1`)
	if err != nil {
		return err
	}
	defer rStmt.Close()
	for rStmt.Step() {
		rid := rStmt.ColumnText(0)
		comp := rStmt.ColumnText(1)
		var meta struct {
			VerifierReceipt *struct {
				Status string `json:"status"`
			} `json:"verifier_receipt"`
		}
		passed := false
		if json.Unmarshal([]byte(rStmt.ColumnText(2)), &meta) == nil && meta.VerifierReceipt != nil {
			passed = meta.VerifierReceipt.Status == "passed"
		}
		snap.ResultEvidenceByID[rid] = resultEvidenceInfo{
			Completeness: comp,
			VerifierPass: passed,
		}
	}
	return rStmt.Err()
}

func loadDormantIDsFromDB(conn *sqlite3.Conn, out map[string]struct{}) error {
	stmt, _, err := conn.Prepare(`SELECT object_id FROM memory_vitality WHERE state = 'dormant'`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for stmt.Step() {
		out[stmt.ColumnText(0)] = struct{}{}
	}
	return stmt.Err()
}

func loadProposalAuditsInto(conn *sqlite3.Conn, out map[string]store.ProposalAudit) error {
	stmt, _, err := conn.Prepare(`
		SELECT proposal_id, proposal_revision_id, deep_dream_ignore_count,
		       recurrence_count, last_recurred_at_us, updated_at_us
		FROM proposal_audits
	`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for stmt.Step() {
		pa := store.ProposalAudit{
			ProposalID:           stmt.ColumnText(0),
			ProposalRevisionID:   stmt.ColumnText(1),
			DeepDreamIgnoreCount: stmt.ColumnInt64(2),
			RecurrenceCount:      stmt.ColumnInt64(3),
			LastRecurredAtUS:     stmt.ColumnInt64(4),
			UpdatedAtUS:          stmt.ColumnInt64(5),
		}
		out[pa.ProposalID] = pa
	}
	return stmt.Err()
}

func loadNegativePairsInto(conn *sqlite3.Conn, out map[string]negativePairRev) error {
	stmt, _, err := conn.Prepare(`
		SELECT pair_key, left_rev, right_rev
		FROM deep_dream_negative_pairs
	`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for stmt.Step() {
		out[stmt.ColumnText(0)] = negativePairRev{
			LeftRev:  stmt.ColumnText(1),
			RightRev: stmt.ColumnText(2),
		}
	}
	return stmt.Err()
}
