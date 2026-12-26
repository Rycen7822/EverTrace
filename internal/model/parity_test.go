package model

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"evertrace/internal/codec"
)

func findModelParityVectorsPath() string {
	if env := os.Getenv("EVERTRACE_PARITY_VECTORS"); env != "" {
		if _, err := os.Stat(env); err == nil {
			return env
		}
	}
	for _, p := range []string{
		filepath.Join("..", "..", "fixtures", "parity", "etc1_canonical_vectors.json"),
		filepath.Join("fixtures", "parity", "etc1_canonical_vectors.json"),
	} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

// TestModelDomainHashParity verifies byte-for-byte Rust parity across all ETC1
// model hash domains whenever fixtures/parity/etc1_canonical_vectors.json exists.
func TestModelDomainHashParity(t *testing.T) {
	path := findModelParityVectorsPath()
	if path == "" {
		t.Skip("fixtures/parity/etc1_canonical_vectors.json not present in workspace")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}

	var doc struct {
		DomainHashes struct {
			AtomValueV1 []struct {
				Name         string    `json:"name"`
				AtomValue    AtomValue `json:"atom_value"`
				ExactHashHex string    `json:"exact_hash_hex"`
			} `json:"atom_value_v1"`
			EvidenceSurfaceSpan []struct {
				Name                    string              `json:"name"`
				SourceObservationRef    SourceObservationID `json:"source_observation_revision_ref"`
				CanonicalizationVersion uint32              `json:"canonicalization_version"`
				ProtectedText           string              `json:"protected_text"`
				DigestHex               string              `json:"digest_hex"`
			} `json:"evidence_surface_span"`
			HostOccurrenceExact []struct {
				Name                     string               `json:"name"`
				SchemaVersion            uint32               `json:"schema_version"`
				HostInstanceID           string               `json:"host_instance_id"`
				HostTraceLineageID       string               `json:"host_trace_lineage_id"`
				HostLaneKey              string               `json:"host_lane_key"`
				CanonicalEventFamily     CanonicalEventFamily `json:"canonical_event_family"`
				NativeRequestID          string               `json:"native_request_id"`
				PhysicalExecutionOrdinal uint32               `json:"physical_execution_ordinal"`
				ID                       HostOccurrenceID     `json:"id"`
			} `json:"host_occurrence_id_exact"`
			HostOccurrenceNonExact []struct {
				Name                string              `json:"name"`
				SourceObservationID SourceObservationID `json:"source_observation_id"`
				CorrelationStrength CorrelationStrength `json:"correlation_strength"`
				ID                  HostOccurrenceID    `json:"id"`
			} `json:"host_occurrence_id_nonexact"`
			ObjectDeletionGuards []struct {
				Name                 string               `json:"name"`
				Target               ObjectDeletionTarget `json:"target"`
				SemanticKind         string               `json:"semantic_kind"`
				CanonicalPayloads    []string             `json:"canonical_payloads"`
				ScopeIdentity        string               `json:"scope_identity"`
				SourceDerivationRefs []string             `json:"source_derivation_refs"`
				Guards               map[string]struct {
					HashHex string `json:"hash_hex"`
				} `json:"guards"`
			} `json:"object_deletion_guards"`
			RecallCueSnapshotV2 []struct {
				Name        string            `json:"name"`
				Snapshot    RecallCueSnapshot `json:"snapshot"`
				ChecksumHex string            `json:"checksum_hex"`
			} `json:"recall_cue_snapshot_v2"`
			SourceObservationID []struct {
				Name                 string              `json:"name"`
				SourceInstanceID     string              `json:"source_instance_id"`
				SourceRevision       string              `json:"source_revision"`
				SourceRecordIdentity string              `json:"source_record_identity"`
				ID                   SourceObservationID `json:"id"`
			} `json:"source_observation_id"`
			SourceReceiptID []struct {
				Name                 string          `json:"name"`
				SourceInstanceID     string          `json:"source_instance_id"`
				SourceRevision       string          `json:"source_revision"`
				SourceRecordIdentity string          `json:"source_record_identity"`
				ID                   SourceReceiptID `json:"id"`
			} `json:"source_receipt_id"`
		} `json:"domain_hashes"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal parity doc: %v", err)
	}

	for _, tc := range doc.DomainHashes.AtomValueV1 {
		t.Run("atom_value_v1/"+tc.Name, func(t *testing.T) {
			h, err := tc.AtomValue.ExactHash()
			if err != nil {
				t.Fatalf("ExactHash: %v", err)
			}
			if got := hex.EncodeToString(h[:]); got != tc.ExactHashHex {
				t.Fatalf("got %s, want %s", got, tc.ExactHashHex)
			}
		})
	}

	for _, tc := range doc.DomainHashes.EvidenceSurfaceSpan {
		t.Run("evidence_surface_span/"+tc.Name, func(t *testing.T) {
			h, err := DeriveEvidenceSpanHash(tc.SourceObservationRef, tc.CanonicalizationVersion, tc.ProtectedText)
			if err != nil {
				t.Fatalf("DeriveEvidenceSpanHash: %v", err)
			}
			if got := hex.EncodeToString(h[:]); got != tc.DigestHex {
				t.Fatalf("got %s, want %s", got, tc.DigestHex)
			}
		})
	}

	for _, tc := range doc.DomainHashes.HostOccurrenceExact {
		t.Run("host_occurrence_exact/"+tc.Name, func(t *testing.T) {
			got, err := DeriveHostOccurrenceIDExact(HostOccurrenceExactKey{
				OccurrenceSchemaVersion:  tc.SchemaVersion,
				HostInstanceID:           tc.HostInstanceID,
				HostTraceLineageID:       tc.HostTraceLineageID,
				HostLaneKey:              tc.HostLaneKey,
				CanonicalEventFamily:     tc.CanonicalEventFamily,
				NativeRequestID:          tc.NativeRequestID,
				PhysicalExecutionOrdinal: tc.PhysicalExecutionOrdinal,
			})
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.ID {
				t.Fatalf("got %s, want %s", got, tc.ID)
			}
		})
	}

	for _, tc := range doc.DomainHashes.HostOccurrenceNonExact {
		t.Run("host_occurrence_nonexact/"+tc.Name, func(t *testing.T) {
			got, err := DeriveHostOccurrenceIDNonExact(tc.SourceObservationID, tc.CorrelationStrength)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.ID {
				t.Fatalf("got %s, want %s", got, tc.ID)
			}
		})
	}

	for _, tc := range doc.DomainHashes.ObjectDeletionGuards {
		t.Run("object_deletion_guards/"+tc.Name, func(t *testing.T) {
			got, err := DeriveObjectDeletionGuards(tc.Target, tc.SemanticKind, tc.CanonicalPayloads, tc.ScopeIdentity, tc.SourceDerivationRefs)
			if err != nil {
				t.Fatal(err)
			}
			if got.SemanticKindHash != tc.Guards["object_deletion_semantic_kind"].HashHex {
				t.Fatalf("semantic_kind_hash mismatch: got %s", got.SemanticKindHash)
			}
			if got.CanonicalPayloadHash != tc.Guards["object_deletion_canonical_payload"].HashHex {
				t.Fatalf("canonical_payload_hash mismatch: got %s", got.CanonicalPayloadHash)
			}
			if got.ScopeIdentityHash != tc.Guards["object_deletion_scope_identity"].HashHex {
				t.Fatalf("scope_identity_hash mismatch: got %s", got.ScopeIdentityHash)
			}
			if got.SourceDerivationGuardHash != tc.Guards["object_deletion_source_derivation_guard"].HashHex {
				t.Fatalf("source_derivation_guard_hash mismatch: got %s", got.SourceDerivationGuardHash)
			}
		})
	}

	for _, tc := range doc.DomainHashes.RecallCueSnapshotV2 {
		t.Run("recall_cue_snapshot_v2/"+tc.Name, func(t *testing.T) {
			if err := tc.Snapshot.Validate(); err != nil {
				t.Fatalf("Validate: %v", err)
			}
			sum, err := tc.Snapshot.ComputeChecksum()
			if err != nil {
				t.Fatal(err)
			}
			if got := hex.EncodeToString(sum[:]); got != tc.ChecksumHex {
				t.Fatalf("checksum mismatch: got %s want %s", got, tc.ChecksumHex)
			}
			// Also verify strict codec round-trip of RecallCueSnapshot!
			wire, err := codec.MarshalCanonical(tc.Snapshot)
			if err != nil {
				t.Fatal(err)
			}
			var rt RecallCueSnapshot
			if err := codec.UnmarshalStrict(wire, &rt); err != nil || rt != tc.Snapshot {
				t.Fatalf("roundtrip failed: err=%v", err)
			}
		})
	}

	for _, tc := range doc.DomainHashes.SourceObservationID {
		t.Run("source_observation_id/"+tc.Name, func(t *testing.T) {
			got, err := DeriveSourceObservationID(tc.SourceInstanceID, tc.SourceRevision, tc.SourceRecordIdentity)
			if err != nil || got != tc.ID {
				t.Fatalf("got (%s, %v), want %s", got, err, tc.ID)
			}
		})
	}

	for _, tc := range doc.DomainHashes.SourceReceiptID {
		t.Run("source_receipt_id/"+tc.Name, func(t *testing.T) {
			got, err := DeriveSourceReceiptID(tc.SourceInstanceID, tc.SourceRevision, tc.SourceRecordIdentity)
			if err != nil || got != tc.ID {
				t.Fatalf("got (%s, %v), want %s", got, err, tc.ID)
			}
		})
	}
}
