package synthesis

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"evertrace/internal/codec"
	"evertrace/internal/model"
	"evertrace/internal/store"
)

func TestPersistDigestTxRejectedInvalidSkippedAndZeroTimeDomain(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir store dir: %v", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod store dir: %v", err)
	}
	st, err := store.Open(dir)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	ctx := context.Background()
	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()
	taskID := model.NewTaskID()
	epID := model.NewWorkEpisodeID()
	epRevID := model.NewRevisionID()
	srcWM := uint64(5)
	confWM := uint64(5)
	insight := "rejected invalid digest must not enter search_docs"

	makeDigest := func(status model.SemanticDigestStatus, createdAtUS int64) model.SemanticDigest {
		return model.SemanticDigest{
			SemanticDigestID:             model.NewSemanticDigestID(),
			EpisodeID:                    &epID,
			EpisodeRevisionID:            &epRevID,
			TaskID:                       &taskID,
			RepositoryID:                 &repoID,
			WorktreeID:                   &wtID,
			FromWatermark:                0,
			ToWatermark:                  srcWM,
			EpisodeSourceWatermark:       &srcWM,
			EpisodeConfirmationWatermark: &confWM,
			Trigger:                      model.DigestTriggerEpisodeFinal,
			SelectedDirectRefs:           codec.NonNilSlice[string]{"obs:test"},
			Application: model.SemanticDigestApplication{
				ProgressDelta: codec.NonNilSlice[model.SemanticStructuredDelta]{},
				DecisionDelta: codec.NonNilSlice[model.SemanticStructuredDelta]{},
				FailedRoutes:  codec.NonNilSlice[model.SemanticStructuredDelta]{},
				ResolvedItems: codec.NonNilSlice[model.SemanticStructuredDelta]{},
				OpenLoops:     codec.NonNilSlice[model.SemanticStructuredDelta]{},
				OutcomeDelta:  codec.NonNilSlice[model.SemanticStructuredDelta]{},
				Omissions:     codec.NonNilSlice[model.SemanticOmission]{},
				Candidates:    codec.NonNilSlice[model.SemanticCandidate]{},
				Completeness:  model.CompletenessComplete,
				KeyInsight:    &insight,
			},
			ModelID:           "test-model",
			SchemaVersion:     SingleHopSchemaVersion,
			AlgorithmRevision: "semantic_synthesis_v2",
			Status:            status,
			CreatedAtUS:       createdAtUS,
		}
	}

	rejected := makeDigest(model.DigestStatusRejectedInvalid, 1_000_000)
	zeroTime := makeDigest(model.DigestStatusLLMEnriched, 0)

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := persistDigestTx(tx, rejected, 1_000_000); err != nil {
			return err
		}
		return persistDigestTx(tx, zeroTime, 0)
	}); err != nil {
		t.Fatalf("persistDigestTx failed: %v", err)
	}

	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		// RejectedInvalid MUST be persisted in semantic_digests, NOT indexed in search_docs.
		var count int
		stmt, _, err := rx.Conn().Prepare(`SELECT COUNT(*) FROM semantic_digests WHERE semantic_digest_id = ?`)
		if err != nil {
			return err
		}
		stmt.BindText(1, rejected.SemanticDigestID.String())
		if stmt.Step() {
			count = int(stmt.ColumnInt64(0))
		}
		stmt.Close()
		if count != 1 {
			t.Fatalf("expected rejected_invalid digest row persisted in semantic_digests, got count=%d", count)
		}
		if _, err := rx.GetSearchDoc(rejected.SemanticDigestID.String()); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("rejected_invalid digest MUST NOT be indexed in search_docs, got err=%v", err)
		}

		// occurredAtUS == 0 MUST fall back to time_domain="none" while keeping active/derived/agent_inferred.
		doc, err := rx.GetSearchDoc(zeroTime.SemanticDigestID.String())
		if err != nil || doc == nil {
			t.Fatalf("zero-time digest search_doc missing: err=%v", err)
		}
		if doc.Lifecycle == nil || *doc.Lifecycle != "active" ||
			doc.Epistemic == nil || *doc.Epistemic != "derived" ||
			doc.Authority == nil || *doc.Authority != "agent_inferred" ||
			doc.TimeDomain != "none" {
			t.Fatalf("unexpected zero-time search_doc: lifecycle=%v epistemic=%v authority=%v time_domain=%q",
				doc.Lifecycle, doc.Epistemic, doc.Authority, doc.TimeDomain)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
