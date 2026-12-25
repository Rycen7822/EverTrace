package procedure

import (
	"cmp"
	"encoding/json"
	"slices"

	"evertrace/internal/model"
	"evertrace/internal/store"
)

// StageFrame is one ordered checkpoint observation frame in a StageTrace.
type StageFrame struct {
	SourceRefs      []string              `json:"source_refs"`
	State           model.ConstraintState `json:"state"`
	Sequence        uint64                `json:"-"`
	VerifierWitness *uint64               `json:"-"`
}

// StageTrace is a bounded (<= 256 frames) ordered trace of typed checkpoint states
// with VerifierOrigin freshness witnesses.
type StageTrace struct {
	Frames    []StageFrame `json:"frames"`
	Truncated bool         `json:"truncated"`
}

// ActionWindow bounds the sequence interval during which a stage step executed.
type ActionWindow struct {
	Text           string
	AfterSequence  uint64
	BeforeSequence *uint64
}

// EpisodeWithSeq pairs a WorkEpisode revision with its monotonic store sequence.
type EpisodeWithSeq struct {
	Episode model.WorkEpisode
	Seq     uint64
}

// CheckpointWithSeq pairs a WorkCheckpointRecord with its monotonic store sequence.
type CheckpointWithSeq struct {
	Checkpoint WorkCheckpointRecord
	Seq        uint64
}

// AttemptWithSeq pairs an AttemptRecord with its monotonic store sequence.
type AttemptWithSeq struct {
	Attempt AttemptRecord
	Seq     uint64
}

// CorrectionWithSeq pairs a capture-revision segmentation correction with its sequence.
type CorrectionWithSeq struct {
	CorrectionRevisionID model.RevisionID
	SourceEpisodeID      model.WorkEpisodeID
	SourceWatermark      uint64
	IsCaptureRevision    bool
	Seq                  uint64
}

// CompileStageTrace compiles a StageTrace up to target's boundary sequence (<= 256 frames),
// aborting fail-closed on competing attempts, unverified segmentation corrections, or truncation.
func CompileStageTrace(
	episodes []EpisodeWithSeq,
	checkpoints []CheckpointWithSeq,
	attempts []AttemptWithSeq,
	corrections []CorrectionWithSeq,
	target model.WorkEpisode,
	targetAttempt *model.AttemptID,
) (*StageTrace, error) {
	var boundary uint64
	foundTarget := false
	for _, ep := range episodes {
		if ep.Episode.RevisionID == target.RevisionID {
			boundary = ep.Seq
			foundTarget = true
			break
		}
	}
	if !foundTarget {
		return nil, ErrInvalidInput
	}

	attemptByRev := make(map[model.RevisionID]AttemptWithSeq, len(attempts))
	for _, att := range attempts {
		if att.Seq <= boundary {
			attemptByRev[att.Attempt.RevisionID] = att
		}
	}

	correctionIdx := make(map[model.RevisionID]CorrectionWithSeq)
	for _, corr := range corrections {
		if corr.Seq <= boundary && corr.IsCaptureRevision {
			correctionIdx[corr.CorrectionRevisionID] = corr
		}
	}

	epByRev := make(map[model.RevisionID]EpisodeWithSeq)
	holders := make(map[string]EpisodeWithSeq)
	for _, ep := range episodes {
		if ep.Seq > boundary {
			continue
		}
		e := ep.Episode
		if e.TaskID != target.TaskID ||
			e.WorkstreamID != target.WorkstreamID ||
			!equalRepoPtr(e.RepositoryInstanceID, target.RepositoryInstanceID) ||
			!equalWorktreePtr(e.WorktreeInstanceID, target.WorktreeInstanceID) ||
			e.SourceWatermark > target.SourceWatermark {
			continue
		}
		if len(e.CompetingAttemptGroupIDs) > 0 {
			return &StageTrace{}, nil
		}
		if len(e.SegmentationCorrectionRefs) > 0 {
			if e.LifecycleStatus != model.EpisodeClosed {
				return &StageTrace{}, nil
			}
			for _, corrID := range e.SegmentationCorrectionRefs {
				corr, ok := correctionIdx[corrID]
				if !ok || corr.SourceEpisodeID != e.EpisodeID || corr.Seq > ep.Seq || corr.SourceWatermark > e.SourceWatermark {
					return &StageTrace{}, nil
				}
			}
		}
		for _, ref := range e.CheckpointRefs {
			if _, exists := holders[ref]; !exists {
				holders[ref] = ep
			}
		}
		epByRev[e.RevisionID] = ep
	}

	type matchedCP struct {
		cp      WorkCheckpointRecord
		seq     uint64
		episode model.WorkEpisode
	}
	seenKeys := make(map[string]struct{})
	matched := make([]matchedCP, 0, len(checkpoints))
	for _, item := range checkpoints {
		key := item.Checkpoint.StableKey()
		holder, hasHolder := holders[key]
		if !hasHolder {
			continue
		}
		base, hasBase := epByRev[item.Checkpoint.EpisodeRevisionID]
		if !hasBase {
			continue
		}
		if holder.Episode.EpisodeID != item.Checkpoint.EpisodeID ||
			holder.Episode.SourceWatermark < item.Checkpoint.SourceWatermark ||
			!holder.Episode.PhaseContract.Equal(item.Checkpoint.PhaseContract) {
			continue
		}
		if _, dup := seenKeys[key]; dup {
			continue
		}
		seenKeys[key] = struct{}{}
		if len(matched) == MaxStageFrames {
			return &StageTrace{Truncated: true}, nil
		}
		matched = append(matched, matchedCP{
			cp:      item.Checkpoint,
			seq:     item.Seq,
			episode: base.Episode,
		})
	}

	slices.SortFunc(matched, func(a, b matchedCP) int {
		if c := cmp.Compare(a.cp.SourceWatermark, b.cp.SourceWatermark); c != 0 {
			return c
		}
		return cmp.Compare(a.seq, b.seq)
	})

	trace := &StageTrace{Frames: make([]StageFrame, 0, len(matched))}
	origins := make(map[model.RevisionID]*uint64)

	for _, item := range matched {
		if err := item.cp.Validate(); err != nil {
			return nil, ErrInvalidInput
		}
		selectedID := selectCheckpointAttempt(item.cp, item.episode, targetAttempt)
		var attRef *CheckpointAttemptRef
		if selectedID != nil {
			for i := range item.cp.AttemptRevisionRefs {
				if item.cp.AttemptRevisionRefs[i].AttemptID == *selectedID {
					attRef = &item.cp.AttemptRevisionRefs[i]
					break
				}
			}
		}

		var resolvedAtt *AttemptWithSeq
		if attRef != nil {
			if candidate, ok := attemptByRev[attRef.RevisionID]; ok && candidate.Seq <= item.seq {
				a := candidate.Attempt
				if a.AttemptID == attRef.AttemptID &&
					a.TaskID == item.episode.TaskID &&
					a.WorkstreamID == item.episode.WorkstreamID &&
					a.EpisodeID != nil && *a.EpisodeID == item.episode.EpisodeID &&
					equalRepoPtr(a.RepositoryID, item.episode.RepositoryInstanceID) &&
					(item.episode.WorktreeInstanceID != nil && slices.Contains(a.WorktreeIDs, *item.episode.WorktreeInstanceID)) {
					cp := candidate
					resolvedAtt = &cp
				}
			}
		}

		bindings := []model.ConstraintBinding{
			{Field: model.FieldPhaseKind, Value: model.TextValue(string(item.cp.PhaseContract.PhaseKind))},
			{Field: model.FieldRevisionActive, Value: model.BoolValue(true)},
			{Field: model.FieldPhase, Value: model.TextValue(item.cp.PhaseContract.PhaseLabel)},
		}
		refs := []string{item.episode.RevisionID.String(), item.cp.StableKey()}

		var witness *uint64
		if resolvedAtt != nil {
			witness = VerifierOrigin(attemptByRev, origins, resolvedAtt.Attempt, resolvedAtt.Seq)
			if witness != nil {
				bindings = append(bindings, model.ConstraintBinding{
					Field: model.FieldVerifierState,
					Value: model.TextValue(string(resolvedAtt.Attempt.Verification)),
				})
			}
			if resolvedAtt.Attempt.FailureSignature != nil {
				bindings = append(bindings, model.ConstraintBinding{
					Field: model.FieldFailureSignature,
					Value: model.TextValue(*resolvedAtt.Attempt.FailureSignature),
				})
			}
			refs = append(refs, resolvedAtt.Attempt.RevisionID.String())
		}

		state := sortConstraintState(bindings)
		if err := state.Validate(); err != nil {
			return nil, ErrInvalidInput
		}
		slices.Sort(refs)
		refs = slices.Compact(refs)
		trace.Frames = append(trace.Frames, StageFrame{
			SourceRefs:      refs,
			State:           state,
			Sequence:        item.seq,
			VerifierWitness: witness,
		})
	}
	return trace, nil
}

// CompileStageTraceFromStore loads episodes, checkpoints, and attempts for target from SQLite
// and compiles a bounded StageTrace.
func CompileStageTraceFromStore(r *store.ReadTx, target model.WorkEpisode, targetAttempt *model.AttemptID) (*StageTrace, error) {
	if r == nil {
		return nil, ErrInvalidInput
	}
	episodes, err := loadEpisodesForTaskStream(r, target.TaskID.String(), target.WorkstreamID.String())
	if err != nil {
		return nil, err
	}
	epRevSet := make(map[string]struct{}, len(episodes))
	for _, ep := range episodes {
		epRevSet[ep.Episode.RevisionID.String()] = struct{}{}
	}
	checkpoints, err := loadCheckpointsForEpisodes(r, epRevSet)
	if err != nil {
		return nil, err
	}
	attempts, err := loadAttemptsForTaskStream(r, target.TaskID.String(), target.WorkstreamID.String())
	if err != nil {
		return nil, err
	}
	return CompileStageTrace(episodes, checkpoints, attempts, nil, target, targetAttempt)
}

func selectCheckpointAttempt(cp WorkCheckpointRecord, ep model.WorkEpisode, target *model.AttemptID) *model.AttemptID {
	if target != nil {
		for i := range cp.AttemptRevisionRefs {
			if cp.AttemptRevisionRefs[i].AttemptID == *target {
				id := cp.AttemptRevisionRefs[i].AttemptID
				return &id
			}
		}
		return nil
	}
	if len(cp.ActiveAttemptIDs) == 1 {
		id := cp.ActiveAttemptIDs[0]
		return &id
	}
	if len(cp.ActiveAttemptIDs) == 0 && len(ep.SelectedAttemptIDs) == 1 {
		id := ep.SelectedAttemptIDs[0]
		return &id
	}
	if len(cp.ActiveAttemptIDs) == 0 && len(cp.AttemptRevisionRefs) == 1 {
		id := cp.AttemptRevisionRefs[0].AttemptID
		return &id
	}
	return nil
}

// VerifierOrigin walks Attempt.PredecessorRevisionID (strictly decreasing sequence,
// same AttemptID) to find the exact sequence where attempt.Verification was first established.
// Returns nil if predecessor lineage is broken or cyclic.
func VerifierOrigin(
	attempts map[model.RevisionID]AttemptWithSeq,
	memo map[model.RevisionID]*uint64,
	attempt AttemptRecord,
	seq uint64,
) *uint64 {
	cur := attempt
	origin := seq
	visited := make([]model.RevisionID, 0, 8)
	var result *uint64

	maxSteps := len(attempts)
	if maxSteps < 1 {
		maxSteps = 1
	}
	for step := 0; step < maxSteps; step++ {
		if known, ok := memo[cur.RevisionID]; ok {
			result = known
			break
		}
		visited = append(visited, cur.RevisionID)
		if cur.PredecessorRevisionID == nil {
			v := origin
			result = &v
			break
		}
		pred, ok := attempts[*cur.PredecessorRevisionID]
		if !ok || pred.Seq >= origin {
			break
		}
		if pred.Attempt.AttemptID != attempt.AttemptID {
			break
		}
		if pred.Attempt.Verification != attempt.Verification {
			v := origin
			result = &v
			break
		}
		cur = pred.Attempt
		origin = pred.Seq
	}
	for _, rev := range visited {
		memo[rev] = result
	}
	return result
}

// ClearAttemptState strips verifier, failure_signature, and experiment_state bindings
// and witnesses from all frames (used when no active attempt is confirmed).
func (t *StageTrace) ClearAttemptState() {
	for i := range t.Frames {
		kept := t.Frames[i].State.Bindings[:0]
		for _, b := range t.Frames[i].State.Bindings {
			if b.Field == model.FieldVerifierState ||
				b.Field == model.FieldFailureSignature ||
				b.Field == model.FieldExperimentState {
				continue
			}
			kept = append(kept, b)
		}
		t.Frames[i].State.Bindings = kept
		t.Frames[i].VerifierWitness = nil
	}
}

// ClearCurrentVerifierState strips verifier_state and witness from the latest frame.
func (t *StageTrace) ClearCurrentVerifierState() {
	if len(t.Frames) == 0 {
		return
	}
	last := &t.Frames[len(t.Frames)-1]
	kept := last.State.Bindings[:0]
	for _, b := range last.State.Bindings {
		if b.Field == model.FieldVerifierState {
			continue
		}
		kept = append(kept, b)
	}
	last.State.Bindings = kept
	last.VerifierWitness = nil
}

// Current returns the latest frame's ConstraintState, or nil if empty.
func (t *StageTrace) Current() *model.ConstraintState {
	if len(t.Frames) == 0 {
		return nil
	}
	return &t.Frames[len(t.Frames)-1].State
}

// Previous returns the penultimate frame's ConstraintState, or nil if < 2 frames.
func (t *StageTrace) Previous() *model.ConstraintState {
	if len(t.Frames) < 2 {
		return nil
	}
	return &t.Frames[len(t.Frames)-2].State
}

// CurrentForSearch overlays ExperimentState and VerifierState from search constraints
// onto the trace's current frame state.
func (t *StageTrace) CurrentForSearch(current model.ConstraintState) *model.ConstraintState {
	cur := t.Current()
	if cur == nil {
		return nil
	}
	bindings := make([]model.ConstraintBinding, 0, len(cur.Bindings)+2)
	for _, b := range cur.Bindings {
		if b.Field == model.FieldExperimentState || b.Field == model.FieldVerifierState {
			continue
		}
		bindings = append(bindings, b)
	}
	for _, b := range current.Bindings {
		if b.Field == model.FieldExperimentState || b.Field == model.FieldVerifierState {
			bindings = append(bindings, b)
		}
	}
	st := sortConstraintState(bindings)
	return &st
}

// Supports validates that every stage_alignment and branch condition operand uses either
// a valid closed enum value (PhaseKind, VerifierState, RevisionActive) or an actually
// observed free vocabulary value (Phase, FailureSignature) in the trace.
func (t *StageTrace) Supports(draft model.ProcedureDraft) bool {
	if draft.StageAlignment == nil {
		return true
	}
	if t.Truncated || len(t.Frames) == 0 {
		return false
	}
	for _, st := range draft.StageAlignment.Main {
		if !t.supportsExpr(st.Entry) || !t.supportsExpr(st.Progress) || !t.supportsExpr(st.Completed) {
			return false
		}
	}
	for _, br := range draft.StageAlignment.Branches {
		for _, st := range br.Steps {
			if !t.supportsExpr(st.Entry) || !t.supportsExpr(st.Progress) || !t.supportsExpr(st.Completed) {
				return false
			}
		}
	}
	for _, br := range draft.Actions.Branches {
		if !t.supportsExpr(br.Condition) {
			return false
		}
	}
	return true
}

func (t *StageTrace) supportsExpr(expr model.ConstraintExpr) bool {
	switch expr.Op {
	case model.OpAll, model.OpAny:
		for _, term := range expr.Terms {
			if !t.supportsExpr(term) {
				return false
			}
		}
		return true
	case model.OpNot:
		return expr.Term != nil && t.supportsExpr(*expr.Term)
	case model.OpEq:
		return t.supportsOperand(expr.Field, expr.Value)
	case model.OpIn:
		for _, v := range expr.Values {
			if !t.supportsOperand(expr.Field, v) {
				return false
			}
		}
		return true
	case model.OpTransitioned:
		return t.supportsOperand(expr.Field, expr.From) && t.supportsOperand(expr.Field, expr.To)
	case model.OpExists, model.OpChanged:
		switch expr.Field {
		case model.FieldPhase, model.FieldPhaseKind, model.FieldFailureSignature,
			model.FieldVerifierState, model.FieldExperimentState, model.FieldRevisionActive:
			return true
		default:
			return false
		}
	default:
		return false
	}
}

func (t *StageTrace) supportsOperand(field model.ConstraintField, value model.ConstraintValue) bool {
	switch field {
	case model.FieldPhaseKind:
		return value.Kind == model.ConstraintValueText && model.PhaseKind(value.Text).Valid()
	case model.FieldVerifierState:
		return value.Kind == model.ConstraintValueText && model.CheckpointVerifierState(value.Text).Valid()
	case model.FieldRevisionActive:
		return value.Kind == model.ConstraintValueBoolean
	case model.FieldPhase, model.FieldFailureSignature:
		for _, frame := range t.Frames {
			for _, b := range frame.State.Bindings {
				if b.Field == field && b.Value == value {
					return true
				}
			}
		}
		return false
	default:
		return false
	}
}

// Align aligns draft against the StageTrace and returns the active phase plus
// ONLY the remaining active stages (never re-emitting prior completed stages).
func (t *StageTrace) Align(draft model.ProcedureDraft) (ProcedurePhase, model.ProcedureActions, bool) {
	phase, actions, _, ok := t.alignWithWindows(draft)
	return phase, actions, ok
}

// ActionWindows returns the aligned phase and sequence-bounded ActionWindows for each step.
func (t *StageTrace) ActionWindows(draft model.ProcedureDraft) (ProcedurePhase, []ActionWindow, bool) {
	phase, _, windows, ok := t.alignWithWindows(draft)
	return phase, windows, ok
}

func (t *StageTrace) makeActionWindow(text string, entry int, completed *int) ActionWindow {
	w := ActionWindow{
		Text:          text,
		AfterSequence: t.Frames[entry].Sequence,
	}
	if completed != nil {
		seq := t.Frames[*completed].Sequence
		w.BeforeSequence = &seq
	}
	return w
}

func (t *StageTrace) alignWithWindows(draft model.ProcedureDraft) (ProcedurePhase, model.ProcedureActions, []ActionWindow, bool) {
	if draft.StageAlignment == nil || t.Truncated || len(t.Frames) == 0 {
		return "", model.ProcedureActions{}, nil, false
	}
	mapping := draft.StageAlignment
	from := 0
	var windows []ActionWindow

	for mainIdx, step := range mapping.Main {
		entered, ok := t.entry(step, from)
		if !ok {
			if mainIdx == 0 && t.allFalseOnAllFrames(step) {
				actions := cloneProcedureActions(draft.Actions)
				actions.Branches = []model.ProcedureBranch{}
				return PhaseBeforeEntry, actions, windows, true
			}
			return "", model.ProcedureActions{}, nil, false
		}

		cursor := entered
		branchFrom := entered
		for {
			mainCompleted, hasMainCompleted := t.completed(step, entered, cursor)

			var selFrame, selBranchIdx int
			var selBranch model.ProcedureBranchAlignment
			hasSelected := false

			for idx := branchFrom; idx < len(t.Frames); idx++ {
				if hasMainCompleted && mainCompleted <= idx {
					break
				}
				var matches []int
				for bIdx, br := range mapping.Branches {
					if br.AtMainStep != mainIdx {
						continue
					}
					cond := draft.Actions.Branches[bIdx].Condition.Evaluate(
						t.Frames[idx].State,
						t.prevState(idx),
					)
					switch cond {
					case model.TruthTrue:
						matches = append(matches, bIdx)
					case model.TruthUnknown:
						return "", model.ProcedureActions{}, nil, false
					}
				}
				if len(matches) > 1 {
					return "", model.ProcedureActions{}, nil, false
				}
				if len(matches) == 1 {
					selFrame = idx
					selBranchIdx = matches[0]
					selBranch = mapping.Branches[selBranchIdx]
					hasSelected = true
					break
				}
			}

			if hasSelected {
				branchCursor := selFrame
				for stepIdx, bStep := range selBranch.Steps {
					bEntry, ok := t.entry(bStep, branchCursor)
					if !ok {
						return "", model.ProcedureActions{}, nil, false
					}
					if bComp, ok := t.completed(bStep, bEntry, bEntry); ok {
						compIdx := bComp
						windows = append(windows, t.makeActionWindow(
							draft.Actions.Branches[selBranchIdx].Stages[stepIdx],
							bEntry,
							&compIdx,
						))
						branchCursor = bComp
					} else {
						if _, ok := t.position(bStep); !ok {
							return "", model.ProcedureActions{}, nil, false
						}
						windows = append(windows, t.makeActionWindow(
							draft.Actions.Branches[selBranchIdx].Stages[stepIdx],
							bEntry,
							nil,
						))
						windows = append(windows, t.makeActionWindow(
							draft.Actions.Stages[mainIdx],
							entered,
							nil,
						))
						actions := cloneProcedureActions(draft.Actions)
						actions.Stages = slices.Clone(draft.Actions.Branches[selBranchIdx].Stages[stepIdx:])
						actions.Branches = []model.ProcedureBranch{}
						return PhaseRecoverableDeviation, actions, windows, true
					}
				}
				cursor = branchCursor
				branchFrom = branchCursor + 1
				continue
			}

			if hasMainCompleted {
				compIdx := mainCompleted
				windows = append(windows, t.makeActionWindow(
					draft.Actions.Stages[mainIdx],
					entered,
					&compIdx,
				))
				from = mainCompleted
				break
			}

			phase, ok := t.position(step)
			if !ok {
				return "", model.ProcedureActions{}, nil, false
			}
			windows = append(windows, t.makeActionWindow(draft.Actions.Stages[mainIdx], entered, nil))
			actions := cloneProcedureActions(draft.Actions)
			actions.Stages = slices.Clone(actions.Stages[mainIdx:])
			actions.Branches = []model.ProcedureBranch{}
			return phase, actions, windows, true
		}
	}

	return PhaseAlreadyCompleted, model.ProcedureActions{
		Stages:   []string{},
		Branches: []model.ProcedureBranch{},
		Avoid:    slices.Clone(draft.Actions.Avoid),
	}, windows, true
}

func (t *StageTrace) prevState(idx int) *model.ConstraintState {
	if idx <= 0 {
		return nil
	}
	return &t.Frames[idx-1].State
}

func (t *StageTrace) allFalseOnAllFrames(step model.ProcedureStepAlignment) bool {
	for idx, frame := range t.Frames {
		prev := t.prevState(idx)
		if step.Entry.Evaluate(frame.State, prev) != model.TruthFalse ||
			step.Progress.Evaluate(frame.State, prev) != model.TruthFalse ||
			step.Completed.Evaluate(frame.State, prev) != model.TruthFalse {
			return false
		}
	}
	return true
}

func (t *StageTrace) entry(step model.ProcedureStepAlignment, from int) (int, bool) {
	for idx := from; idx < len(t.Frames); idx++ {
		if step.Entry.Evaluate(t.Frames[idx].State, t.prevState(idx)) == model.TruthTrue {
			return idx, true
		}
	}
	return 0, false
}

// completed enforces VerifierOrigin freshness checks:
//   - verifier_witness must strictly exceed entry frame sequence
//   - an already-true OR arm cannot be falsely renewed by an irrelevant fresh verifier
func (t *StageTrace) completed(step model.ProcedureStepAlignment, entry, from int) (int, bool) {
	seenNotComplete := false
	refsVerifier := false
	if _, ok := ReferencedFields(step.Completed)[model.FieldVerifierState]; ok {
		refsVerifier = true
	}

	for idx := entry; idx < len(t.Frames); idx++ {
		prev := t.prevState(idx)
		val := step.Completed.Evaluate(t.Frames[idx].State, prev)
		if val == model.TruthFalse {
			seenNotComplete = true
		}
		freshVerifier := t.Frames[idx].VerifierWitness != nil &&
			*t.Frames[idx].VerifierWitness > t.Frames[entry].Sequence

		newPositive := false
		if freshVerifier && val == model.TruthTrue {
			withoutVerifier := stripField(t.Frames[idx].State, model.FieldVerifierState)
			if step.Completed.Evaluate(withoutVerifier, prev) != model.TruthTrue {
				newPositive = true
			}
		}

		if idx > entry &&
			idx >= from &&
			(seenNotComplete || newPositive) &&
			val == model.TruthTrue &&
			(!refsVerifier || freshVerifier) {
			return idx, true
		}
	}
	return 0, false
}

func (t *StageTrace) position(step model.ProcedureStepAlignment) (ProcedurePhase, bool) {
	cur := t.Current()
	if cur == nil {
		return "", false
	}
	prev := t.Previous()
	if step.Completed.Evaluate(*cur, prev) != model.TruthFalse {
		return "", false
	}
	if step.Progress.Evaluate(*cur, prev) == model.TruthTrue {
		return PhaseInProgress, true
	}
	if step.Entry.Evaluate(*cur, prev) == model.TruthTrue {
		return PhaseAtEntry, true
	}
	return "", false
}

func stripField(state model.ConstraintState, field model.ConstraintField) model.ConstraintState {
	out := make([]model.ConstraintBinding, 0, len(state.Bindings))
	for _, b := range state.Bindings {
		if b.Field == field {
			continue
		}
		out = append(out, b)
	}
	return model.ConstraintState{Bindings: out}
}

func sortConstraintState(bindings []model.ConstraintBinding) model.ConstraintState {
	cp := slices.Clone(bindings)
	slices.SortFunc(cp, func(a, b model.ConstraintBinding) int {
		return cmp.Compare(fieldOrderIndex(a.Field), fieldOrderIndex(b.Field))
	})
	return model.ConstraintState{Bindings: cp}
}

func fieldOrderIndex(f model.ConstraintField) int {
	switch f {
	case model.FieldAgentKind:
		return 0
	case model.FieldTaskKind:
		return 1
	case model.FieldProjectFamily:
		return 2
	case model.FieldToolchain:
		return 3
	case model.FieldOperationKind:
		return 4
	case model.FieldPhaseKind:
		return 5
	case model.FieldArtifactKind:
		return 6
	case model.FieldEnvironmentProfile:
		return 7
	case model.FieldRevisionActive:
		return 8
	case model.FieldVerifierState:
		return 9
	case model.FieldPhase:
		return 10
	case model.FieldFailureSignature:
		return 11
	case model.FieldWorktreeLineage:
		return 12
	case model.FieldArtifactVersion:
		return 13
	case model.FieldExperimentState:
		return 14
	default:
		return 99
	}
}

func equalRepoPtr(a, b *model.RepositoryID) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func equalWorktreePtr(a, b *model.WorktreeID) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// --- SQLite loaders for StageTrace ---

func loadEpisodesForTaskStream(r *store.ReadTx, taskID, workstreamID string) ([]EpisodeWithSeq, error) {
	stmt, _, err := r.Conn().Prepare(`
		SELECT updated_seq, payload_json
		FROM work_episodes
		WHERE task_id = ? AND workstream_id = ?
		ORDER BY updated_seq ASC, revision_id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, taskID)
	stmt.BindText(2, workstreamID)
	var out []EpisodeWithSeq
	for stmt.Step() {
		seq := uint64(stmt.ColumnInt64(0))
		raw := stmt.ColumnText(1)
		var ep model.WorkEpisode
		if err := json.Unmarshal([]byte(raw), &ep); err != nil {
			return nil, ErrStoreCorrupt
		}
		out = append(out, EpisodeWithSeq{Episode: ep, Seq: seq})
	}
	return out, stmt.Err()
}

func loadCheckpointsForEpisodes(r *store.ReadTx, epRevs map[string]struct{}) ([]CheckpointWithSeq, error) {
	if len(epRevs) == 0 {
		return nil, nil
	}
	stmt, _, err := r.Conn().Prepare(`
		SELECT episode_revision_id, updated_seq, payload_json
		FROM work_checkpoints
		ORDER BY updated_seq ASC, checkpoint_key ASC
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	var out []CheckpointWithSeq
	for stmt.Step() {
		epRev := stmt.ColumnText(0)
		if _, ok := epRevs[epRev]; !ok {
			continue
		}
		seq := uint64(stmt.ColumnInt64(1))
		raw := stmt.ColumnText(2)
		var cp WorkCheckpointRecord
		if err := json.Unmarshal([]byte(raw), &cp); err != nil {
			return nil, ErrStoreCorrupt
		}
		out = append(out, CheckpointWithSeq{Checkpoint: cp, Seq: seq})
	}
	return out, stmt.Err()
}

func loadAttemptsForTaskStream(r *store.ReadTx, taskID, workstreamID string) ([]AttemptWithSeq, error) {
	stmt, _, err := r.Conn().Prepare(`
		SELECT updated_seq, payload_json
		FROM work_attempts
		WHERE task_id = ? AND workstream_id = ?
		ORDER BY updated_seq ASC, revision_id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, taskID)
	stmt.BindText(2, workstreamID)
	var out []AttemptWithSeq
	for stmt.Step() {
		seq := uint64(stmt.ColumnInt64(0))
		raw := stmt.ColumnText(1)
		var att AttemptRecord
		if err := json.Unmarshal([]byte(raw), &att); err != nil {
			return nil, ErrStoreCorrupt
		}
		out = append(out, AttemptWithSeq{Attempt: att, Seq: seq})
	}
	return out, stmt.Err()
}
