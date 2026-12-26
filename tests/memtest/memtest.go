//go:build linux

package memtest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ncruces/go-sqlite3"

	"evertrace/core/codec"
	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/edge/wire"
	"evertrace/hosts/repo"
	"evertrace/storage/store"
	"evertrace/tests/testkit"
)

func StrPtr(s string) *string { return &s }
func Int64Ptr(v int64) *int64 { return &v }
func BoolPtr(b bool) *bool    { return &b }

func SHA256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func UnitVec(dims, axis int) []float32 {
	v := make([]float32, dims)
	if axis >= 0 && axis < dims {
		v[axis] = 1.0
	}
	return v
}

func MustBaseURL(t *testing.T, raw string) config.ValidatedBaseUrl {
	t.Helper()
	u, err := config.ParseBaseURL(raw)
	if err != nil {
		t.Fatalf("ParseBaseURL(%q): %v", raw, err)
	}
	return u
}

func MustDurationSec(t *testing.T, sec uint64) config.DurationValue {
	t.Helper()
	d, ok := config.DurationFromSeconds(sec)
	if !ok {
		t.Fatalf("DurationFromSeconds(%d) failed", sec)
	}
	return d
}

func OpenStore(t *testing.T, dataDir string, opts ...store.Option) *store.Store {
	t.Helper()
	st, err := store.Open(dataDir, opts...)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func OpenWriter(t *testing.T, dataDir string, opts ...store.Option) *store.Store {
	t.Helper()
	st, err := store.OpenWriter(dataDir, opts...)
	if err != nil {
		t.Fatalf("store.OpenWriter: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func CountSQLRows(t *testing.T, conn *sqlite3.Conn, query string, args ...any) int64 {
	t.Helper()
	stmt, _, err := conn.Prepare(query)
	if err != nil {
		t.Fatalf("prepare %q: %v", query, err)
	}
	defer stmt.Close()
	for i, a := range args {
		switch v := a.(type) {
		case string:
			_ = stmt.BindText(i+1, v)
		case int64:
			_ = stmt.BindInt64(i+1, v)
		case int:
			_ = stmt.BindInt(i+1, v)
		default:
			t.Fatalf("unsupported bind arg type %T", a)
		}
	}
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			t.Fatalf("step %q: %v", query, err)
		}
		t.Fatalf("query %q returned no rows", query)
	}
	return stmt.ColumnInt64(0)
}

func TestGuards(seed byte) model.ObjectDeletionGuards {
	h := strings.Repeat(string([]byte{'0' + seed}), 64)
	return model.ObjectDeletionGuards{
		SemanticKindHash:          h,
		CanonicalPayloadHash:      h,
		ScopeIdentityHash:         h,
		SourceDerivationGuardHash: h,
	}
}

func SanitizeRuntimeSnapshotForBackup(raw []byte) ([]byte, error) {
	snap, err := wire.DecodeSnapshot(raw)
	if err != nil {
		return nil, err
	}
	san, err := snap.SanitizedForBackup()
	if err != nil {
		return nil, err
	}
	return san.Encode()
}

func ValidateRuntimeSnapshotForBackup(raw []byte) error {
	_, err := wire.DecodeSnapshot(raw)
	return err
}

func WriteCodexTrustConfig(t *testing.T, codexDir string, entries map[string]string) {
	t.Helper()
	var b strings.Builder
	for p, level := range entries {
		b.WriteString("[projects.\"")
		b.WriteString(p)
		b.WriteString("\"]\ntrust_level = \"")
		b.WriteString(level)
		b.WriteString("\"\n\n")
	}
	testkit.WriteFile600(t, filepath.Join(codexDir, "config.toml"), []byte(b.String()))
	repo.ResetTrustCaches()
}

func WriteCodexRolloutJSONL(t *testing.T, path string, lines []map[string]any) {
	t.Helper()
	var b strings.Builder
	for _, line := range lines {
		raw, err := json.Marshal(line)
		if err != nil {
			t.Fatalf("marshal rollout line: %v", err)
		}
		b.Write(raw)
		b.WriteByte('\n')
	}
	testkit.WriteFile600(t, path, []byte(b.String()))
}

func SeedRepository(t *testing.T, st *store.Store, repoID model.RepositoryID, path string, ino, nowUS int64) {
	t.Helper()
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertRepository(store.Repository{
			RepositoryID:       repoID.String(),
			RepositoryRevision: 1,
			ObjectFormat:       "sha1",
			CommonDirDev:       1,
			CommonDirIno:       ino,
			CurrentPath:        path,
			RecordedAtUS:       nowUS,
			PayloadJSON:        fmt.Sprintf(`{"repository_id":%q}`, repoID.String()),
		})
	}); err != nil {
		t.Fatalf("SeedRepository: %v", err)
	}
}

func SeedWorktree(t *testing.T, st *store.Store, wtID model.WorktreeID, repoID model.RepositoryID, path string, nowUS int64) {
	t.Helper()
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertWorktree(store.Worktree{
			WorktreeID:       wtID.String(),
			WorktreeRevision: 1,
			IsCurrent:        true,
			RepositoryID:     repoID.String(),
			Kind:             "main",
			Lifecycle:        "active",
			CurrentPath:      StrPtr(path),
			RecordedAtUS:     nowUS,
			PayloadJSON:      fmt.Sprintf(`{"worktree_id":%q}`, wtID.String()),
		})
	}); err != nil {
		t.Fatalf("SeedWorktree: %v", err)
	}
}

func SeedAtomWithSearchDoc(
	t *testing.T,
	st *store.Store,
	atomID model.AtomID,
	revID model.RevisionID,
	scopeKind string,
	repoID *model.RepositoryID,
	subject, text string,
	nowUS int64,
) {
	t.Helper()
	var repoStr *string
	scope := model.Scope{Kind: model.ScopeKind(scopeKind)}
	if repoID != nil {
		s := repoID.String()
		repoStr = &s
		scope.RepositoryID = *repoID
	}
	obsID := model.SourceObservationID("obs:" + SHA256Hex("seed:"+revID.String()))
	evRef := "accept:" + revID.String()
	atom := model.Atom{
		AtomID:          atomID,
		RevisionID:      revID,
		Kind:            model.AtomKindFact,
		EpistemicStatus: model.EpistemicUnverified,
		Value: model.AtomValue{
			Text:                 text,
			Subject:              subject,
			Predicate:            "records",
			Qualifiers:           codec.NonNilSlice[model.SemanticQualifier]{},
			CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		},
		Scope:             scope,
		ApplicabilityExpr: model.ApplicabilityAlways(),
		ValidityInterval:  model.ValidityInterval{ValidFromUS: nowUS},
		LifecycleStatus:   model.AtomLifecycleActive,
		Authority:         model.AuthorityUserExplicit,
		Provenance:        codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceUserAsserted},
		UserAuthorizationProvenance: &model.UserAuthorizationProvenance{
			Mode:                     model.UserAuthWebAcceptance,
			UserSourceObservationRef: obsID,
			AuthorizedScopeCeiling:   scope,
			AcceptanceEventRef:       &evRef,
		},
		SourceObservationRefs:   codec.NonNilSlice[model.SourceObservationID]{obsID},
		EvidenceRefs:            codec.NonNilSlice[string]{obsID.String()},
		SupersedesRevisionRefs:  codec.NonNilSlice[model.RevisionID]{},
		SupportsRevisionRefs:    codec.NonNilSlice[model.RevisionID]{},
		ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		CreatedAtUS:             nowUS,
	}
	raw, err := codec.MarshalCanonical(atom)
	if err != nil {
		t.Fatalf("MarshalCanonical atom: %v", err)
	}
	aidStr := atomID.String()
	revStr := revID.String()
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertAtom(store.Atom{
			RevisionID:      revStr,
			AtomID:          aidStr,
			IsCurrent:       true,
			Kind:            string(model.AtomKindFact),
			ScopeKind:       scopeKind,
			RepositoryID:    repoStr,
			LifecycleStatus: string(model.AtomLifecycleActive),
			EpistemicStatus: string(model.EpistemicUnverified),
			Authority:       string(model.AuthorityUserExplicit),
			Subject:         subject,
			Predicate:       "records",
			Text:            text,
			CreatedAtUS:     nowUS,
			OccurredAtUS:    nowUS,
			IngestedAtUS:    nowUS,
			PayloadJSON:     string(raw),
		}); err != nil {
			return err
		}
		_, err := tx.UpsertSearchDoc(store.SearchDoc{
			DocID:                 revStr,
			RowVariant:            "object",
			CandidateID:           &revStr,
			SourceRef:             &aidStr,
			ObjectKind:            StrPtr("atom_revision"),
			Currentness:           StrPtr("current"),
			Lifecycle:             StrPtr("active"),
			Epistemic:             StrPtr(string(model.EpistemicUnverified)),
			Authority:             StrPtr(string(model.AuthorityUserExplicit)),
			InstructionAuthority:  string(model.InstructionAuthorityNone),
			ContentTrust:          StrPtr(string(model.ContentTrustObserved)),
			CaptureCompleteness:   StrPtr("complete"),
			RepositoryID:          repoStr,
			EventTimeUS:           nowUS,
			RecordedAtUS:          nowUS,
			TimeDomain:            "event_time",
			RetrievalCompleteness: "complete",
			Text:                  text,
		})
		return err
	}); err != nil {
		t.Fatalf("SeedAtomWithSearchDoc: %v", err)
	}
}

func MakeProcedureDraft(
	scope model.Scope,
	title, summary string,
	goals, stages, verify, evidenceRefs []string,
) model.ProcedureDraft {
	return model.ProcedureDraft{
		Kind:               model.ProcedureKindWorkflow,
		Scope:              scope,
		Title:              title,
		Summary:            summary,
		ConditionIRVersion: 1,
		When: model.ProcedureWhen{
			Goals:    codec.NonNilSlice[string](goals),
			Targets:  codec.NonNilSlice[string]{"repo"},
			Signals:  codec.NonNilSlice[string]{title},
			Stage:    "implement",
			Requires: codec.NonNilSlice[string]{},
			Excludes: codec.NonNilSlice[string]{},
		},
		ApplicabilityExpr: model.ConstraintEq(model.FieldPhaseKind, model.TextValue(string(model.PhaseImplement))),
		AvoidExpr:         model.ConstraintEq(model.FieldPhaseKind, model.TextValue(string(model.PhaseDeliver))),
		CompletionExpr:    model.ConstraintEq(model.FieldPhaseKind, model.TextValue(string(model.PhaseVerify))),
		Actions: model.ProcedureActions{
			Stages:   codec.NonNilSlice[string](stages),
			Branches: codec.NonNilSlice[model.ProcedureBranch]{},
			Avoid:    codec.NonNilSlice[string]{},
		},
		Done: model.ProcedureDone{
			Success: codec.NonNilSlice[string]{"completed cleanly"},
			Abort:   codec.NonNilSlice[string]{"abort on error"},
			Verify:  codec.NonNilSlice[string](verify),
		},
		Pitfalls:            codec.NonNilSlice[string]{},
		EvidenceRefs:        codec.NonNilSlice[string](evidenceRefs),
		SupportRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
	}
}

func InsertCodexSourceRec(
	t *testing.T,
	tx *store.Tx,
	sessionID, instance, rev string,
	seq, eventUS int64,
	repoID *model.RepositoryID,
	wtID *model.WorktreeID,
	surfaceText string,
	closeWM *int64,
	obsJSON string,
) model.SourceObservationID {
	t.Helper()
	ident := fmt.Sprintf("%s:%d:message", sessionID, seq)
	obsID, err := model.DeriveSourceObservationID(instance, rev, ident)
	if err != nil {
		t.Fatalf("DeriveSourceObservationID: %v", err)
	}
	srcID, err := model.DeriveSourceReceiptID(instance, rev, ident)
	if err != nil {
		t.Fatalf("DeriveSourceReceiptID: %v", err)
	}
	var rStr, wStr *string
	if repoID != nil {
		s := repoID.String()
		rStr = &s
	}
	if wtID != nil {
		s := wtID.String()
		wStr = &s
	}
	if obsJSON == "" {
		obsJSON = `{}`
	}
	if err := tx.UpsertSourceRecord(store.SourceRecord{
		SourceObservationID:  obsID.String(),
		SourceReceiptID:      srcID.String(),
		SourceInstanceID:     instance,
		SourceRevision:       rev,
		SourceRecordIdentity: fmt.Sprintf("rec:%d", seq),
		SourceSessionRef:     sessionID,
		SourceKind:           string(model.EvidenceSourceCodexSessionJSONL),
		ObservationRole:      string(model.ObservationRoleMessage),
		ArchiveMode:          "external_indexed",
		SourceSequence:       seq,
		CloseWatermark:       closeWM,
		CasRef:               "cas:test",
		ProtectedLength:      int64(len(surfaceText)),
		OriginalLength:       int64(len(surfaceText)),
		EventTimeUS:          eventUS,
		RecordedAtUS:         eventUS,
		RepositoryID:         rStr,
		WorktreeID:           wStr,
		SurfaceText:          StrPtr(surfaceText),
		ReceiptJSON:          `{}`,
		ObservationJSON:      obsJSON,
	}); err != nil {
		t.Fatalf("InsertCodexSourceRec(%s seq=%d): %v", sessionID, seq, err)
	}
	return obsID
}
