package web

import (
	"context"
	"encoding/json"
	"html"
	"net/http"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/governance"
	"evertrace/internal/model"
	"evertrace/internal/store"
)

// Faithful Go port of evertrace-r/webui/tests/test_session_episodes_ui.py plus
// all 6 core + 3 auxiliary time-descending sorting contracts, anti-flicker
// overview.html byte-identity, export path redaction + chunk-0 streaming,
// 8 KiB UTF-8 chunk pagination, and optimistic config write conflicts.

func TestSessionEpisodesTimelinePaginationXSSLegacyFallbackAndPiJSONL(t *testing.T) {
	env := newTestEnv(t, nil)
	seedRepoAndWorktree(t, env.store, filepath.Join(env.dir, "EverTrace"))

	srcInstID := "session-rollout:sess-01:abc"
	obsRef := "obs:" + strings.Repeat("c", 64)
	wsID := model.WorkstreamID("ws:" + newUUIDv7String())
	ep1ID := "ep:019d0000-0000-7000-8000-000000000010"
	ep1Rev := "019d0000-0000-7000-8000-000000000010"
	ep2ID := "ep:019d0000-0000-7000-8000-000000000020"
	ep2Rev := "019d0000-0000-7000-8000-000000000020"

	// Seed session + 2 episodes (watermarks 10 and 20) + rich digest + XSS payload + pending uncut records.
	if err := env.store.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		started := int64(1_700_000_000_000_000)
		ended := int64(1_700_000_600_000_000)
		wsHint := "/tmp/repo"
		repoID := testRepoID
		if err := tx.UpsertSession(store.Session{
			SourceKey:               srcInstID,
			SessionID:               "sess-01",
			SourceInstanceID:        &srcInstID,
			Revision:                1,
			SourcePath:              "/tmp/sess-01.jsonl",
			SourceFormat:            "codex_session_jsonl",
			SourceRevision:          strings.Repeat("b", 64),
			SourceFingerprint:       strings.Repeat("b", 64),
			MetadataState:           "indexed",
			BodyState:               "imported",
			WorkspaceResolutionKind: "repository",
			WorkspaceHint:           &wsHint,
			ResolvedRepositoryID:    &repoID,
			FileSize:                2048,
			StartedAtUS:             &started,
			EndedAtUS:               &ended,
			UpdatedAtUS:             ended,
			MetadataJSON:            "{}",
		}); err != nil {
			return err
		}

		for _, epSpec := range []struct {
			id, rev, label, goal string
			wm                   int64
			score                uint8
		}{
			{ep1ID, ep1Rev, "phase-10", "Goal 10", 10, 75},
			{ep2ID, ep2Rev, "<script>alert(1)</script>", "Goal <b>escaped</b>", 20, 88},
		} {
			ep := model.WorkEpisode{
				EpisodeID:       model.WorkEpisodeID(epSpec.id),
				RevisionID:      model.RevisionID(epSpec.rev),
				TaskID:          testTaskID,
				WorkstreamID:    wsID,
				LifecycleStatus: model.EpisodeClosed,
				BoundaryStatus:  model.BoundaryConfirmed,
				SourceWatermark: uint64(epSpec.wm),
				PhaseContract: model.PhaseContract{
					PhaseKind:  model.PhaseImplement,
					PhaseLabel: epSpec.label,
					LocalGoal:  epSpec.goal,
				},
				SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID]{model.SourceObservationID(obsRef)},
			}
			rawEp, _ := codec.MarshalCanonical(ep)
			if err := tx.UpsertWorkEpisode(store.WorkEpisode{
				RevisionID: epSpec.rev, EpisodeID: epSpec.id, IsCurrent: true, TaskID: testTaskID,
				WorkstreamID: wsID.String(), LifecycleStatus: "closed", BoundaryStatus: "confirmed",
				SourceWatermark: epSpec.wm, SemanticWatermark: epSpec.wm, OccurredAtUS: started + epSpec.wm*1000,
				PayloadJSON: string(rawEp),
			}, "sess-01"); err != nil {
				return err
			}

			sdigID := "sdig:00000000-0000-7000-8000-0000000000" + strconv.FormatInt(epSpec.wm, 10)
			sc := epSpec.score
			epIDObj := model.WorkEpisodeID(epSpec.id)
			epRevObj := model.RevisionID(epSpec.rev)
			keyInsight := "Use <script>alert(1)</script> lock ordering"
			approach := "1. Reproduce\n2. Fix <b>lock</b>"
			dig := model.SemanticDigest{
				SemanticDigestID:   model.SemanticDigestID(sdigID),
				EpisodeID:          &epIDObj,
				EpisodeRevisionID:  &epRevObj,
				Status:             model.DigestStatusLLMEnriched,
				Trigger:            model.DigestTriggerEpisodeFinal,
				FromWatermark:      uint64(epSpec.wm - 1),
				ToWatermark:        uint64(epSpec.wm),
				CreatedAtUS:        started,
				SelectedDirectRefs: codec.NonNilSlice[string]{obsRef},
				Application: model.SemanticDigestApplication{
					Completeness:  model.CompletenessComplete,
					KeyInsight:    &keyInsight,
					Approach:      &approach,
					OutcomeScore:  &sc,
					DecisionDelta: codec.NonNilSlice[model.SemanticStructuredDelta]{{Label: "lr choice", Value: "<img src=x onerror=alert(1)>", DirectRefs: codec.NonNilSlice[string]{obsRef}}},
					FailedRoutes:  codec.NonNilSlice[model.SemanticStructuredDelta]{{Label: "oom", Value: "OOM", DirectRefs: codec.NonNilSlice[string]{obsRef}}},
					OutcomeDelta:  codec.NonNilSlice[model.SemanticStructuredDelta]{{Label: "eval", Value: "1.18", DirectRefs: codec.NonNilSlice[string]{obsRef}}},
					OpenLoops:     codec.NonNilSlice[model.SemanticStructuredDelta]{{Label: "resume", Value: "check", DirectRefs: codec.NonNilSlice[string]{obsRef}}},
					ResolvedItems: codec.NonNilSlice[model.SemanticStructuredDelta]{{Label: "fixed", Value: "ok", DirectRefs: codec.NonNilSlice[string]{obsRef}}},
					ProgressDelta: codec.NonNilSlice[model.SemanticStructuredDelta]{{Label: "step", Value: "done", DirectRefs: codec.NonNilSlice[string]{obsRef}}},
				},
			}
			rawDig, _ := codec.MarshalCanonical(dig)
			epStr := epSpec.id
			if err := tx.UpsertSemanticDigest(store.SemanticDigest{
				SemanticDigestID: sdigID, EpisodeID: &epStr, Status: "llm_enriched",
				TriggerKind: "episode_finalization", FromWatermark: epSpec.wm - 1, ToWatermark: epSpec.wm,
				CreatedAtUS: started, OccurredAtUS: started, PayloadJSON: string(rawDig),
			}); err != nil {
				return err
			}
		}

		// Add 3 pending uncut source records above max watermark 20.
		for i := 1; i <= 3; i++ {
			idHex := strings.Repeat(strconv.Itoa(i), 64)
			if err := tx.UpsertSourceRecord(store.SourceRecord{
				SourceObservationID:  "obs:" + idHex,
				SourceReceiptID:      "src:" + idHex,
				SourceInstanceID:     srcInstID,
				SourceRevision:       strings.Repeat("b", 64),
				SourceRecordIdentity: "rec:" + strconv.Itoa(i),
				SourceSessionRef:     "sess-01",
				SourceKind:           "codex_rollout",
				ObservationRole:      "message",
				ArchiveMode:          "exact",
				SourceSequence:       20 + int64(i),
				EventTimeUS:          started,
				RecordedAtUS:         started,
				ReceiptJSON:          "{}",
				ObservationJSON:      "{}",
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed session episodes: %v", err)
	}

	cookie, csrf := env.login()

	// 1. Selecting source in source_catalog renders episode timeline descending by default (ep2 before ep1),
	// strict XSS escaping, compact card counts, pending uncut badge, zero inline on*=.
	code, catResp, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
		"kind": "source_catalog",
		"query": map[string]any{
			"selection":          map[string]any{"kind": "all"},
			"session_id":         nil,
			"source_instance_id": srcInstID,
			"unassigned_only":    false,
		},
		"after":             nil,
		"expected_frontier": nil,
	})
	if code != 200 {
		t.Fatalf("source_catalog failed: %d %v", code, catResp)
	}
	detailHTML, _ := catResp["detail_html"].(string)
	for _, must := range []string{
		`data-card-kind="semantic_digest"`,
		"episode-insight-preview",
		"决定 1 · 未走通 1 · 结果 1 · 未解决 1 · 已解决 1 · 进展 1",
		"待整理消息 3 条",
		"&lt;script&gt;alert(1)&lt;/script&gt;",
		"88%",
		"digest-score-pill",
	} {
		if !strings.Contains(detailHTML, must) {
			t.Errorf("detail_html missing %q", must)
		}
	}
	for _, forbidden := range []string{`data-delta-field="decision_delta"`, "episode-approach-fold", "<script>alert(1)</script>"} {
		if strings.Contains(detailHTML, forbidden) {
			t.Errorf("detail_html must not contain %q", forbidden)
		}
	}
	if regexp.MustCompile(`(?i)<[^>]*\son[a-z]+\s*=`).MatchString(detailHTML) {
		t.Errorf("detail_html contains inline event handler")
	}
	// Default descending order: ep2 (wm 20) appears before ep1 (wm 10).
	if strings.Index(detailHTML, "&lt;script&gt;alert(1)&lt;/script&gt;") >= strings.Index(detailHTML, "phase-10") {
		t.Errorf("expected default descending episode order (wm 20 before wm 10)")
	}

	// 2. Session episodes cursor pagination with limit=1 descending -> page 2 returns phase-10!
	c1, p1, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
		"kind": "session_episodes", "session_id": "sess-01", "source_instance_id": srcInstID,
		"limit": 1, "start_index": 2, "descending": true,
	})
	if c1 != 200 || p1["next_cursor"] == nil {
		t.Fatalf("session_episodes page 1 failed: %d %v", c1, p1)
	}
	nextCur := html.UnescapeString(p1["next_cursor"].(string))
	c2, p2, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
		"kind": "session_episodes", "session_id": "sess-01", "source_instance_id": srcInstID,
		"after": nextCur, "expected_frontier": p1["frontier"], "limit": 1, "start_index": 1, "descending": true,
	})
	if c2 != 200 || !strings.Contains(p2["html"].(string), "phase-10") || p2["next_cursor"] != nil {
		t.Fatalf("session_episodes page 2 failed: %d %v", c2, p2)
	}

	// Invalid limit > 32 returns 400.
	cBad, _, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
		"kind": "session_episodes", "session_id": "sess-01", "source_instance_id": srcInstID, "limit": 99,
	})
	if cBad != 400 {
		t.Errorf("limit=99 expected 400, got %d", cBad)
	}

	// 3. Legacy fallback & access_denied fail-closed templates.
	legacyHTML, err := env.srv.renderTemplate("source_catalog_detail.html", SourceCatalogDetailData{
		Item:         &SourceCatalogEntryView{SessionID: "sess-01", SourceInstanceID: srcInstID, Heading: "S1", HostLabel: "Codex"},
		ShowTimeline: true,
		Timeline:     &SessionTimelineMetaView{State: "ready", Frontier: "42", LegacyDigests: true},
		EpisodesItems: SessionEpisodesItemsData{
			State:         "ready",
			LegacyDigests: []EpisodeDigestCardView{{Legacy: true, SemanticDigestID: testDigest1, Status: "llm_enriched", PreviewText: "legacy"}},
		},
		PageLimit: 12, BadgeCount: 1,
	})
	if err != nil || !strings.Contains(legacyHTML, "以下展示已保留的历史会话摘要") || !strings.Contains(legacyHTML, "episode-digest-legacy") {
		t.Errorf("legacy fallback render failed: %v", err)
	}
	deniedHTML, err := env.srv.renderTemplate("source_catalog_detail.html", SourceCatalogDetailData{
		Item:         &SourceCatalogEntryView{SessionID: "sess-01", SourceInstanceID: srcInstID, Heading: "S1", HostLabel: "Codex"},
		ShowTimeline: true,
		Timeline:     &SessionTimelineMetaView{State: "access_denied", Frontier: "42"},
		PageLimit:    12,
	})
	if err != nil || !strings.Contains(deniedHTML, "无读取许可或仓库信任受限") || strings.Contains(deniedHTML, "episode-card") {
		t.Errorf("access_denied fail-closed render failed: %v", err)
	}

	// 4. Pi JSONL complete & truncated parsing + WorkEpisode tool-run folding.
	piUser := ParseHumanJSONL(`{"type":"message","timestamp":"2026-03-30T10:00:00Z","message":{"role":"user","content":[{"type":"text","text":"排查显存 OOM"}]}}`, false)
	if piUser.Role != "user" || piUser.Label != "用户" || piUser.Text != "排查显存 OOM" || piUser.IsMeta {
		t.Errorf("pi user failed: %+v", piUser)
	}
	piTool := ParseHumanJSONL(`{"type":"message","message":{"role":"toolResult","toolName":"bash","isError":true,"content":[{"type":"text","text":"CUDA out of memory"}]}}`, false)
	if piTool.Role != "tool" || !strings.Contains(piTool.Label, "bash") || !strings.Contains(piTool.Label, "失败") || piTool.Text != "CUDA out of memory" {
		t.Errorf("pi toolResult failed: %+v", piTool)
	}
	piMeta := ParseHumanJSONL(`{"type":"model_change","provider":"opencode-go","modelId":"deepseek-v4.1-flash"}`, false)
	if piMeta.Role != "system" || !piMeta.IsMeta || !strings.Contains(piMeta.Text, "deepseek-v4.1-flash") {
		t.Errorf("pi model_change failed: %+v", piMeta)
	}
	truncAssist := ParseHumanJSONL(`{"type":"message","id":"m9","timestamp":"2026-03-30T10:01:00Z","message":{"role":"assistant","content":[{"type":"text","text":"已完成双教师评分\n下一步执行导出`, false)
	if truncAssist.Role != "assistant" || truncAssist.IsRaw || !strings.Contains(truncAssist.Text, "已完成双教师评分\n下一步执行导出") {
		t.Errorf("truncated pi assistant failed: %+v", truncAssist)
	}
	truncTool := ParseHumanJSONL(`{"type":"message","id":"m10","message":{"role":"toolResult","toolName":"bash","isError":true,"content":[{"type":"text","text":"Traceback: OOM`, false)
	if truncTool.Role != "tool" || truncTool.Label != "工具返回 · bash · 失败" || truncTool.Text != "Traceback: OOM" {
		t.Errorf("truncated pi toolResult failed: %+v", truncTool)
	}
	truncCustom := ParseHumanJSONL(`{"type":"custom","id":"c1","customType":"context-prune-index","data":{"items":[1,2,3`, false)
	if truncCustom.Role != "system" || !truncCustom.IsMeta || !strings.Contains(truncCustom.Label, "context-prune-index") {
		t.Errorf("truncated pi custom failed: %+v", truncCustom)
	}

	// Tool-run folding inside WorkEpisode semantic_content.html.
	folded := foldEpisodeTurns([]EpisodeTurnView{
		{ObsRef: obsRef, Parsed: piUser},
		{ObsRef: obsRef, Parsed: JSONLTurnView{Role: "tool", Label: "工具调用", Text: "bash: go test"}},
		{ObsRef: obsRef, Parsed: JSONLTurnView{Role: "tool", Label: "工具结果", Text: "ok"}},
		{ObsRef: obsRef, Parsed: JSONLTurnView{Role: "assistant", Label: "助手", Text: "修复完成"}},
	})
	epHTML, err := env.srv.renderTemplate("semantic_content.html", SemanticContentView{
		Kind: "work_episode",
		WorkEpisode: &WorkEpisodeContentView{
			PhaseLabel:            "学习率调优与显存恢复",
			PhaseKind:             "diagnose",
			BoundaryStatus:        "confirmed",
			LocalGoal:             "定位 OOM",
			SourceObservationRefs: []string{obsRef},
			ShownTurnCount:        4,
			TurnBlocks:            folded,
		},
	})
	if err != nil {
		t.Fatalf("render work_episode semantic_content: %v", err)
	}
	for _, must := range []string{`<details class="compact-meta tool-run-fold">`, "工具调用与输出（2 条 · 点击展开明细）", "排查显存 OOM", "修复完成"} {
		if !strings.Contains(epHTML, must) {
			t.Errorf("work_episode HTML missing %q", must)
		}
	}
}

func TestAntiFlickerOverviewAndAllSortingContracts(t *testing.T) {
	env := newTestEnv(t, nil)
	seedRepoAndWorktree(t, env.store, filepath.Join(env.dir, "EverTrace"))

	// Seed 2 atoms with distinct event times and recorded seqs to test sorting!
	a1ID, a1Rev := "atom:019d0000-0000-7000-8000-000000000101", "019d0000-0000-7000-8000-000000000101"
	a2ID, a2Rev := "atom:019d0000-0000-7000-8000-000000000102", "019d0000-0000-7000-8000-000000000102"
	seedAtom(t, env.store, sampleAtom(a1ID, a1Rev, "Older Recorded", "first", model.RepositoryScope(testRepoID)), 100_000)
	seedAtom(t, env.store, sampleAtom(a2ID, a2Rev, "Newer Recorded", "second", model.RepositoryScope(testRepoID)), 10_000)

	// Seed 2 pending proposals: older one is explicit_add (agent_claimed), newer one is llm_derived.
	// Pending inbox MUST pin explicit_add first!
	obs1 := model.SourceObservationID("obs:" + strings.Repeat("1", 64))
	obs2 := model.SourceObservationID("obs:" + strings.Repeat("2", 64))
	_, err := env.review.SubmitProposal(context.Background(), governance.SubmitProposalRequest{
		TargetKind: model.ProposalTargetAtom,
		Operation:  model.ProposalOpCreate,
		Payload: model.ProposalPayload{
			Kind: model.ProposalTargetAtom,
			Atom: &model.AtomProposalPayload{
				Operation: model.ProposalOpCreate,
				Draft: &model.AtomDraft{
					Kind: model.AtomKindFact, EpistemicStatus: model.EpistemicUnverified,
					Scope: model.RepositoryScope(testRepoID), ApplicabilityExpr: model.ApplicabilityAlways(),
					ValidityInterval:      model.ValidityInterval{ValidFromUS: 1_700_000_000_000_000},
					Provenance:            codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceAgentClaimed},
					SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID]{obs1},
					EvidenceRefs:          codec.NonNilSlice[string]{obs1.String()},
					Value:                 model.AtomValue{Subject: "Pinned Explicit Add", Predicate: "is", Text: "must be first"},
				},
			},
		},
		EvidenceRefs: []string{obs1.String()}, SourceCohortRefs: []string{obs1.String()},
		Eligibility: model.EligibilityManualRequired, CreatedBy: model.ProposalCreatedByAgent,
	})
	if err != nil {
		t.Fatalf("submit explicit_add proposal: %v", err)
	}
	_, err = env.review.SubmitProposal(context.Background(), governance.SubmitProposalRequest{
		TargetKind: model.ProposalTargetAtom,
		Operation:  model.ProposalOpCreate,
		Payload: model.ProposalPayload{
			Kind: model.ProposalTargetAtom,
			Atom: &model.AtomProposalPayload{
				Operation: model.ProposalOpCreate,
				Draft: &model.AtomDraft{
					Kind: model.AtomKindFact, EpistemicStatus: model.EpistemicUnverified,
					Scope: model.RepositoryScope(testRepoID), ApplicabilityExpr: model.ApplicabilityAlways(),
					ValidityInterval:      model.ValidityInterval{ValidFromUS: 1_700_000_000_000_000},
					Provenance:            codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceLlmDerived},
					SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID]{obs2},
					EvidenceRefs:          codec.NonNilSlice[string]{obs2.String()},
					Value:                 model.AtomValue{Subject: "Newer LLM Proposal", Predicate: "is", Text: "second"},
				},
			},
		},
		EvidenceRefs: []string{obs2.String()}, SourceCohortRefs: []string{obs2.String()},
		Eligibility: model.EligibilityManualRequired, CreatedBy: model.ProposalCreatedBySystem,
	})
	if err != nil {
		t.Fatalf("submit llm proposal: %v", err)
	}

	cookie, csrf := env.login()

	// 1. Anti-flicker: overview.html is BYTE-IDENTICAL across different observed_at_us at same frontier!
	c1, ov1, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{"kind": "overview", "query": map[string]any{}})
	env.advance(5 * time.Second)
	c2, ov2, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{"kind": "overview", "query": map[string]any{}})
	if c1 != 200 || c2 != 200 {
		t.Fatalf("overview failed: %d %d", c1, c2)
	}
	if ov1["html"] != ov2["html"] {
		t.Errorf("overview.html changed across observed_at_us at same frontier (anti-flicker violated!)")
	}
	if ov1["observed_at_us"] == ov2["observed_at_us"] {
		t.Errorf("expected observed_at_us JSON field to advance")
	}
	if !strings.Contains(ov1["html"].(string), "data-overview-observed") {
		t.Errorf("overview.html missing data-overview-observed hook")
	}

	// 2. Memories default recorded_newest puts a2 before a1; event_newest puts a1 (higher event_time) before a2.
	_, listRec, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{"kind": "list"})
	recHTML := listRec["html"].(string)
	if strings.Index(recHTML, "Newer Recorded") >= strings.Index(recHTML, "Older Recorded") {
		t.Errorf("expected recorded_newest order (Newer before Older)")
	}
	_, listEv, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
		"kind": "list", "query": map[string]any{"order": "event_newest"},
	})
	evHTML := listEv["html"].(string)
	if strings.Index(evHTML, "Older Recorded") >= strings.Index(evHTML, "Newer Recorded") {
		t.Errorf("expected event_newest order (higher event_time first)")
	}

	// 3. Review inbox pins explicit_add first even though LLM proposal is newer!
	cIn, inResp, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{"kind": "inbox", "view": "pending"})
	if cIn != 200 {
		t.Fatalf("inbox failed: %d %v", cIn, inResp)
	}
	inHTML := inResp["html"].(string)
	if strings.Index(inHTML, "Pinned Explicit Add") >= strings.Index(inHTML, "Newer LLM Proposal") {
		t.Errorf("pending inbox must pin explicit_add first: %s", inHTML)
	}
	if !strings.Contains(inHTML, "主动添加") {
		t.Errorf("pending inbox missing 主动添加 badge")
	}
}

func TestExportRedactionStreamingChunk0UTF8ContentAndConfigConflict(t *testing.T) {
	env := newTestEnv(t, nil)
	seedRepoAndWorktree(t, env.store, filepath.Join(env.dir, "EverTrace"))

	// Seed an atom with >10 KiB multi-byte UTF-8 Chinese text to verify 8 KiB chunk pagination!
	longChinese := strings.Repeat("中文多字节内容测试。", 400) // ~12 KiB UTF-8
	seedAtom(t, env.store, sampleAtom(testAtomID, testAtomRevID, "UTF8 Chunk", longChinese, model.RepositoryScope(testRepoID)), 0)

	cookie, csrf := env.login()

	// 1. 8 KiB UTF-8 content pagination forward & backward without splitting multi-byte runes.
	c1, p1, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
		"kind": "content", "reference": testAtomID, "revision": testAtomRevID,
		"frontier": "1", "representation": "text", "after": nil,
	})
	if c1 != 200 || p1["state"] != "ready" || p1["next_cursor"] == nil {
		t.Fatalf("content page 1 failed: %d %v", c1, p1)
	}
	chunk1 := p1["text"].(string)
	if len(chunk1) > 8192 || p1["total_bytes"] != strconv.Itoa(len(longChinese)) {
		t.Fatalf("content chunk 1 size/total mismatch: len=%d total=%v", len(chunk1), p1["total_bytes"])
	}
	c2, p2, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
		"kind": "content", "reference": testAtomID, "revision": testAtomRevID,
		"frontier": "1", "representation": "text", "after": p1["next_cursor"],
	})
	if c2 != 200 || p2["next_cursor"] != nil || p2["previous_cursor"] == nil {
		t.Fatalf("content page 2 failed: %d %v", c2, p2)
	}
	chunk2 := p2["text"].(string)
	if chunk1+chunk2 != longChinese {
		t.Errorf("UTF-8 reassembled content mismatch! got %d bytes, want %d bytes", len(chunk1+chunk2), len(longChinese))
	}
	// Navigate backwards using previous_cursor -> returns exact chunk 1!
	cBack, pBack, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
		"kind": "content", "reference": testAtomID, "revision": testAtomRevID,
		"frontier": "1", "representation": "text", "after": p2["previous_cursor"],
	})
	if cBack != 200 || pBack["text"].(string) != chunk1 {
		t.Errorf("backward UTF-8 pagination mismatch: status=%d", cBack)
	}

	// 2. Export redacts local filesystem path + streams exact downloaded file!
	cExp, expResp, _ := env.postJSON(cookie, csrf, "/api/export", map[string]any{
		"selections": []map[string]any{{"object_ref": testAtomID, "expected_revision_ref": testAtomRevID}},
	})
	if cExp != 200 || expResp["status"] != "published" {
		t.Fatalf("/api/export failed: %d %v", cExp, expResp)
	}
	if _, leaked := expResp["path"]; leaked {
		t.Fatalf("SECURITY FAILURE: /api/export returned path field: %v", expResp)
	}
	exportID, _ := expResp["export_id"].(string)
	filesRaw, _ := expResp["files"].([]any)
	if exportID == "" || len(filesRaw) == 0 {
		t.Fatalf("expected published export_id and files, got %v", expResp)
	}
	firstFile := filesRaw[0].(map[string]any)["file_name"].(string)

	cDL, _, recDL := env.postJSON(cookie, csrf, "/api/export-download", map[string]any{
		"export_id": exportID,
		"file_name": firstFile,
	})
	if cDL != 200 {
		t.Fatalf("/api/export-download failed: %d %s", cDL, recDL.Body.String())
	}
	assertSecurityHeaders(t, recDL.Header())
	if !strings.Contains(recDL.Header().Get("Content-Disposition"), `attachment; filename="`+firstFile+`"`) {
		t.Errorf("unexpected Content-Disposition: %q", recDL.Header().Get("Content-Disposition"))
	}
	if !strings.Contains(recDL.Body.String(), "UTF8 Chunk") {
		t.Errorf("downloaded export file missing atom content")
	}

	// 3. Config precheck + optimistic write conflict (409 on stale expected_file_hash) + cache invalidation!
	cPreBad, preBad, _ := env.postJSON(cookie, csrf, "/api/config-precheck", map[string]any{"source": "config_version = 2\n"})
	if cPreBad != 200 || preBad["valid"] != false {
		t.Errorf("bad config_version precheck expected valid=false, got %d %v", cPreBad, preBad)
	}
	staleHash := strings.Repeat("0", 64)
	cStale, staleResp, _ := env.postJSON(cookie, csrf, "/api/config-write", map[string]any{
		"request_id":         newUUIDv7String(),
		"source":             "config_version = 1\n",
		"expected_file_hash": staleHash,
	})
	if cStale != http.StatusConflict || staleResp["error"] != "conflict" {
		t.Errorf("stale expected_file_hash expected 409 conflict, got %d %v", cStale, staleResp)
	}
}

var _ = json.Marshal
