package procedure_test

import (
	"slices"
	"testing"

	"evertrace/internal/codec"
	"evertrace/internal/model"
	"evertrace/internal/procedure"
)

func phaseEq(label string) model.ConstraintExpr {
	return model.ConstraintEq(model.FieldPhase, model.TextValue(label))
}

func alignStep(entry, completed string) model.ProcedureStepAlignment {
	return model.ProcedureStepAlignment{
		Entry:     phaseEq(entry),
		Progress:  phaseEq(entry),
		Completed: phaseEq(completed),
	}
}

func makeAlignedDraft() model.ProcedureDraft {
	d := makeDraft(model.RepositoryScope(model.NewRepositoryID()), "bounded aligned path")
	d.ApplicabilityExpr = phaseEq("one")
	d.AvoidExpr = phaseEq("unsafe")
	d.CompletionExpr = phaseEq("done")
	d.Actions = model.ProcedureActions{
		Stages: codec.NonNilSlice[string]{"first", "second"},
		Branches: codec.NonNilSlice[model.ProcedureBranch]{
			{
				Label:     "repair",
				Condition: phaseEq("repair1"),
				Stages:    codec.NonNilSlice[string]{"repair first", "repair second"},
			},
		},
		Avoid: codec.NonNilSlice[string]{},
	}
	d.StageAlignment = &model.ProcedureStageAlignment{
		Main: codec.NonNilSlice[model.ProcedureStepAlignment]{
			alignStep("one", "two"),
			alignStep("two", "done"),
		},
		Branches: codec.NonNilSlice[model.ProcedureBranchAlignment]{
			{
				AtMainStep: 0,
				Steps: codec.NonNilSlice[model.ProcedureStepAlignment]{
					alignStep("repair1", "repair2"),
					alignStep("repair2", "one"),
				},
			},
		},
	}
	return d
}

func makeTrace(phases ...string) *procedure.StageTrace {
	frames := make([]procedure.StageFrame, len(phases))
	for i, ph := range phases {
		frames[i] = procedure.StageFrame{
			SourceRefs: []string{"cp"},
			Sequence:   uint64(i + 1),
			State: model.ConstraintState{
				Bindings: []model.ConstraintBinding{
					{Field: model.FieldPhase, Value: model.TextValue(ph)},
				},
			},
		}
	}
	return &procedure.StageTrace{Frames: frames}
}

func u64Ptr(v uint64) *uint64 { return &v }

func TestStageTraceBranchesRejoinAndVerifierOriginFreshness(t *testing.T) {
	draft := makeAlignedDraft()
	if err := draft.Validate(); err != nil {
		t.Fatalf("draft invalid: %v", err)
	}

	// Full branch rejoin + exact action windows.
	phase, windows, ok := makeTrace("one", "repair1", "repair2", "one", "two", "done").ActionWindows(draft)
	if !ok || phase != procedure.PhaseAlreadyCompleted {
		t.Fatalf("expected AlreadyCompleted, got ok=%v phase=%s", ok, phase)
	}
	if len(windows) != 4 ||
		windows[0].Text != "repair first" || windows[0].AfterSequence != 2 || *windows[0].BeforeSequence != 3 ||
		windows[1].Text != "repair second" || windows[1].AfterSequence != 3 || *windows[1].BeforeSequence != 4 ||
		windows[2].Text != "first" || windows[2].AfterSequence != 1 || *windows[2].BeforeSequence != 5 ||
		windows[3].Text != "second" || windows[3].AfterSequence != 5 || *windows[3].BeforeSequence != 6 {
		t.Fatalf("unexpected action windows: %+v", windows)
	}

	// Active remaining stages only (never re-emitting prior completed stages).
	cases := []struct {
		phases  []string
		wantPh  procedure.ProcedurePhase
		wantStg []string
	}{
		{[]string{"one"}, procedure.PhaseInProgress, []string{"first", "second"}},
		{[]string{"one", "repair1"}, procedure.PhaseRecoverableDeviation, []string{"repair first", "repair second"}},
		{[]string{"one", "repair1", "repair2"}, procedure.PhaseRecoverableDeviation, []string{"repair second"}},
		{[]string{"one", "repair1", "repair2", "one"}, procedure.PhaseInProgress, []string{"first", "second"}},
		{[]string{"one", "repair1", "repair2", "one", "two"}, procedure.PhaseInProgress, []string{"second"}},
		{[]string{"one", "repair1", "repair2", "one", "two", "done"}, procedure.PhaseAlreadyCompleted, []string{}},
	}
	for _, tc := range cases {
		gotPh, gotAct, ok := makeTrace(tc.phases...).Align(draft)
		if !ok || gotPh != tc.wantPh || !slices.Equal(gotAct.Stages, tc.wantStg) {
			t.Fatalf("phases=%v: got (%v, %s, %v), want (true, %s, %v)", tc.phases, ok, gotPh, gotAct.Stages, tc.wantPh, tc.wantStg)
		}
	}

	// Truncated trace fails closed.
	trunc := makeTrace("one")
	trunc.Truncated = true
	if _, _, ok := trunc.Align(draft); ok {
		t.Fatalf("truncated trace must fail closed")
	}

	// BeforeEntry on non-matching prefix; jumping directly to step 2 ("two") fails closed.
	if ph, _, ok := makeTrace("display only").Align(draft); !ok || ph != procedure.PhaseBeforeEntry {
		t.Fatalf("expected BeforeEntry, got ok=%v ph=%s", ok, ph)
	}
	if _, _, ok := makeTrace("two").Align(draft); ok {
		t.Fatalf("later step without witnessed prefix must fail closed")
	}

	// Duplicate matching branches -> fail closed!
	dupDraft := makeAlignedDraft()
	dupDraft.Actions.Branches = append(dupDraft.Actions.Branches, dupDraft.Actions.Branches[0])
	dupDraft.StageAlignment.Branches = append(dupDraft.StageAlignment.Branches, dupDraft.StageAlignment.Branches[0])
	if _, _, ok := makeTrace("one", "repair1").Align(dupDraft); ok {
		t.Fatalf("duplicate matching branch must fail closed")
	}

	// VerifierOrigin freshness checks:
	verDraft := makeAlignedDraft()
	verDraft.StageAlignment.Main[1].Completed = model.ConstraintEq(model.FieldVerifierState, model.TextValue("passed"))

	// 1. Old passing verifier (witness = 0 <= entry seq 2) CANNOT complete step 2!
	oldPass := makeTrace("one", "two", "two")
	for i := range oldPass.Frames {
		oldPass.Frames[i].State.Bindings = []model.ConstraintBinding{
			{Field: model.FieldVerifierState, Value: model.TextValue("passed")},
			{Field: model.FieldPhase, Value: oldPass.Frames[i].State.Bindings[0].Value},
		}
		oldPass.Frames[i].VerifierWitness = u64Ptr(0)
	}
	if _, _, ok := oldPass.Align(verDraft); ok {
		t.Fatalf("stale passing verifier (witness=0) must NOT complete later step")
	}

	// 2. Fresh passing verifier (witness = 3 > entry seq 2) completes step 2!
	fresh := makeTrace("one", "two", "two")
	fresh.Frames[2].State.Bindings = []model.ConstraintBinding{
		{Field: model.FieldVerifierState, Value: model.TextValue("passed")},
		{Field: model.FieldPhase, Value: model.TextValue("two")},
	}
	fresh.Frames[2].VerifierWitness = u64Ptr(3)
	if ph, _, ok := fresh.Align(verDraft); !ok || ph != procedure.PhaseAlreadyCompleted {
		t.Fatalf("fresh verifier witness > entry seq must complete step, got ok=%v ph=%s", ok, ph)
	}

	// 3. Revealing an old passing verifier (witness = 1 <= entry seq 2) is NOT a fresh completion!
	fresh.Frames[2].VerifierWitness = u64Ptr(1)
	if _, _, ok := fresh.Align(verDraft); ok {
		t.Fatalf("old verifier witness <= entry seq must fail closed")
	}

	// 4. Irrelevant fresh OR arm cannot falsely renew an already-true completion!
	fresh.Frames[2].VerifierWitness = u64Ptr(3)
	verDraft.StageAlignment.Main[1].Completed = model.ConstraintAny(
		phaseEq("two"),
		model.ConstraintEq(model.FieldVerifierState, model.TextValue("passed")),
	)
	if _, _, ok := fresh.Align(verDraft); ok {
		t.Fatalf("irrelevant fresh OR arm must NOT renew already-true completion")
	}
}

func TestStageTraceCompile256CapAndVerifierOriginLineage(t *testing.T) {
	taskID := model.NewTaskID()
	wsID := model.NewWorkstreamID()
	epID := model.NewWorkEpisodeID()
	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()
	attID := model.NewAttemptID()

	// Verify multi-hop VerifierOrigin lineage walk:
	// rev1 (seq 10, unverified) -> rev2 (seq 20, passed) -> rev3 (seq 30, passed)
	// Origin of rev3's Passed verification MUST be 20 (where it changed), NOT 30!
	rev1 := model.NewRevisionID()
	rev2 := model.NewRevisionID()
	rev3 := model.NewRevisionID()
	attempts := map[model.RevisionID]procedure.AttemptWithSeq{
		rev1: {Seq: 10, Attempt: procedure.AttemptRecord{AttemptID: attID, RevisionID: rev1, Verification: model.VerifierUnverified}},
		rev2: {Seq: 20, Attempt: procedure.AttemptRecord{AttemptID: attID, RevisionID: rev2, PredecessorRevisionID: &rev1, Verification: model.VerifierPassed}},
		rev3: {Seq: 30, Attempt: procedure.AttemptRecord{AttemptID: attID, RevisionID: rev3, PredecessorRevisionID: &rev2, Verification: model.VerifierPassed}},
	}
	memo := make(map[model.RevisionID]*uint64)
	origin := procedure.VerifierOrigin(attempts, memo, attempts[rev3].Attempt, 30)
	if origin == nil || *origin != 20 {
		t.Fatalf("expected VerifierOrigin == 20, got %v", origin)
	}

	// Broken predecessor chain -> nil (fail-closed).
	missing := model.NewRevisionID()
	broken := procedure.AttemptRecord{AttemptID: attID, RevisionID: model.NewRevisionID(), PredecessorRevisionID: &missing, Verification: model.VerifierPassed}
	if got := procedure.VerifierOrigin(attempts, memo, broken, 40); got != nil {
		t.Fatalf("expected nil VerifierOrigin on broken predecessor lineage, got %d", *got)
	}

	// 300 episode successors referencing the SAME checkpoint do NOT exhaust MaxStageFrames=256!
	pc := model.PhaseContract{
		LocalGoal:               "goal",
		PhaseKind:               model.PhaseImplement,
		PhaseLabel:              "one",
		PrimaryTargets:          codec.NonNilSlice[string]{},
		EntryConditions:         codec.NonNilSlice[string]{},
		AcceptanceBoundary:      "done",
		ExpectedStateTransition: "done",
	}
	ep1Rev := model.NewRevisionID()
	cp := procedure.WorkCheckpointRecord{
		EpisodeID:         epID,
		EpisodeRevisionID: ep1Rev,
		SourceWatermark:   1,
		PhaseContract:     pc,
		VerifierState:     model.VerifierUnverified,
		CreatedReason:     model.CheckpointManual,
		AlgorithmRevision: 1,
	}
	ep1 := model.WorkEpisode{
		EpisodeID:            epID,
		RevisionID:           ep1Rev,
		RevisionGeneration:   1,
		TaskID:               taskID,
		WorkstreamID:         wsID,
		RepositoryInstanceID: &repoID,
		WorktreeInstanceID:   &wtID,
		PhaseContract:        pc,
		LifecycleStatus:      model.EpisodeOpen,
		BoundaryStatus:       model.BoundaryProvisional,
		SourceWatermark:      1,
		SemanticWatermark:    1,
		CheckpointRefs:       codec.NonNilSlice[string]{cp.StableKey()},
		CaptureSummary:       model.DefaultCaptureSummary(),
	}
	epRows := []procedure.EpisodeWithSeq{{Episode: ep1, Seq: 1}}
	lastEp := ep1
	for i := 2; i <= 300; i++ {
		next := lastEp
		pred := lastEp.RevisionID
		next.PredecessorRevisionID = &pred
		next.RevisionID = model.NewRevisionID()
		next.RevisionGeneration = uint64(i)
		epRows = append(epRows, procedure.EpisodeWithSeq{Episode: next, Seq: uint64(i)})
		lastEp = next
	}
	cpRows := []procedure.CheckpointWithSeq{{Checkpoint: cp, Seq: 2}}
	trace, err := procedure.CompileStageTrace(epRows, cpRows, nil, nil, lastEp, nil)
	if err != nil {
		t.Fatalf("CompileStageTrace: %v", err)
	}
	if trace.Truncated || len(trace.Frames) != 1 {
		t.Fatalf("300 episode successors sharing 1 checkpoint must NOT truncate; truncated=%v frames=%d", trace.Truncated, len(trace.Frames))
	}

	// 257 distinct checkpoints MUST truncate (MaxStageFrames = 256)!
	manyCPs := make([]procedure.CheckpointWithSeq, 0, 257)
	cpKeys := make([]string, 0, 257)
	for i := 1; i <= 257; i++ {
		c := cp
		c.SourceWatermark = uint64(i)
		cpKeys = append(cpKeys, c.StableKey())
		manyCPs = append(manyCPs, procedure.CheckpointWithSeq{Checkpoint: c, Seq: uint64(i)})
	}
	slices.Sort(cpKeys)
	bigEp := ep1
	bigEp.SourceWatermark = 300
	bigEp.SemanticWatermark = 300
	bigEp.CheckpointRefs = codec.NonNilSlice[string](cpKeys)
	truncTrace, err := procedure.CompileStageTrace([]procedure.EpisodeWithSeq{{Episode: bigEp, Seq: 500}}, manyCPs, nil, nil, bigEp, nil)
	if err != nil {
		t.Fatalf("CompileStageTrace 257: %v", err)
	}
	if !truncTrace.Truncated || len(truncTrace.Frames) != 0 {
		t.Fatalf("expected truncated=true at 257th checkpoint, got truncated=%v frames=%d", truncTrace.Truncated, len(truncTrace.Frames))
	}

	// Vocabulary check: closed enums valid, invented free labels rejected!
	single := makeTrace("one")
	vDraft := makeAlignedDraft()
	vDraft.Actions.Stages = vDraft.Actions.Stages[:1]
	vDraft.Actions.Branches = codec.NonNilSlice[model.ProcedureBranch]{}
	vDraft.StageAlignment.Main = vDraft.StageAlignment.Main[:1]
	vDraft.StageAlignment.Branches = codec.NonNilSlice[model.ProcedureBranchAlignment]{}
	vDraft.StageAlignment.Main[0].Completed = model.ConstraintEq(model.FieldVerifierState, model.TextValue("passed"))
	if !single.Supports(vDraft) {
		t.Fatalf("closed future VerifierState='passed' should be supported")
	}
	vDraft.StageAlignment.Main[0].Completed = phaseEq("invented_label")
	if single.Supports(vDraft) {
		t.Fatalf("unobserved free Phase label must be rejected by Supports")
	}
}
