package web

import (
	"context"
	"strconv"
	"strings"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/edge/ipc"
	"evertrace/storage/store"
)

const directRelationScanLimit = 4096

type sourceLinksWireCursor struct {
	Algorithm    string               `json:"algorithm"`
	Reference    string               `json:"reference"`
	Revision     string               `json:"revision"`
	Frontier     uint64               `json:"frontier"`
	DataIdentity ipc.ReadDataIdentity `json:"data_identity"`
	Position     string               `json:"position"`
}

func (s *Server) handleReadSources(ctx context.Context, payload map[string]any) (any, error) {
	if !hasOnlyKeys(payload, "kind", "reference", "frontier", "revision", "after", "limit") {
		return nil, errInvalidInput()
	}
	reqFrontier, afterStr, hasAfter, err := parseReadPagingEnvelope(payload, "frontier", false)
	if err != nil {
		return nil, err
	}
	if !validRef(payload["reference"], false) || !validRef(payload["revision"], false) {
		return nil, errInvalidInput()
	}
	ref := payload["reference"].(string)
	rev := payload["revision"].(string)
	limit, err := parseOptionalLimit(payload, 32, 32)
	if err != nil {
		return nil, err
	}

	state, err := s.readCurrentState(ctx)
	if err != nil {
		return nil, err
	}

	afterKey := ""
	if hasAfter {
		var cur sourceLinksWireCursor
		if err := codec.UnmarshalStrict([]byte(afterStr), &cur); err != nil ||
			cur.Algorithm != "source_revision_reference_metadata_v23" ||
			cur.Reference != ref ||
			cur.Revision != rev ||
			cur.Position == "" {
			return nil, errInvalidInput()
		}
		conflict, cErr := checkCursorState(state, cur.DataIdentity, cur.Frontier, cursorFrontierAtMost, nil)
		if cErr != nil {
			return nil, cErr
		}
		if conflict {
			return map[string]any{"conflict": true}, nil
		}
		afterKey = cur.Position
	}
	if state.Frontier < *reqFrontier {
		return map[string]any{"conflict": true}, nil
	}

	var (
		frontier uint64
		status   = "ready"
		items    []SourceLinkItemView
	)
	if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		meta, err := rx.GetStoreMeta()
		if err != nil {
			return err
		}
		frontier = uint64(max(meta.SeqCounter, 0))
		if frontier < *reqFrontier {
			return store.ErrConflict
		}
		revRec, found, denied, aErr := checkSourceRootAccessTx(rx, ref, rev)
		if aErr != nil {
			return aErr
		}
		if denied {
			status = "access_denied"
			return nil
		}
		if !found {
			status = "missing"
			return nil
		}
		seen := make(map[string]struct{})
		addLink := func(targetRef, objKind string) {
			if targetRef == "" {
				return
			}
			if _, dup := seen[targetRef]; dup {
				return
			}
			seen[targetRef] = struct{}{}
			if ok, lErr := isLinkedTargetReadableTx(rx, targetRef); lErr != nil || !ok {
				return
			}
			if objKind == "" {
				objKind = inferKindFromRef(targetRef)
			}
			items = append(items, SourceLinkItemView{
				StableKey:   targetRef,
				RevisionRef: targetRef,
				ObjectRef:   targetRef,
				PrimaryRef:  targetRef,
				ObjectKind:  objKind,
				Openable:    isOpenableKind(objKind),
				Layer:       MemoryLayer(objKind, ""),
			})
		}

		if revRec != nil {
			switch {
			case revRec.atom != nil:
				a := revRec.atom
				for _, r := range a.SourceObservationRefs {
					addLink(r.String(), "source_observation")
				}
				for _, r := range a.EvidenceRefs {
					addLink(r, "")
				}
				for _, r := range a.SupportsRevisionRefs {
					addLink(r.String(), "atom_revision")
				}
				for _, r := range a.SupersedesRevisionRefs {
					addLink(r.String(), "atom_revision")
				}
				for _, r := range a.ContradictsRevisionRefs {
					addLink(r.String(), "atom_revision")
				}
			case revRec.procedure != nil:
				pr := revRec.procedure
				for _, r := range pr.Draft.EvidenceRefs {
					addLink(r, "")
				}
				for _, r := range pr.Draft.SupportRevisionRefs {
					addLink(r.String(), "atom_revision")
				}
			case revRec.workEpisode != nil:
				for _, r := range revRec.workEpisode.SourceObservationRefs {
					addLink(r.String(), "source_observation")
				}
			case revRec.digest != nil:
				dig := revRec.digest
				for _, r := range dig.SelectedDirectRefs {
					addLink(r, "")
				}
				if dig.EpisodeRevisionID != nil {
					addLink(dig.EpisodeRevisionID.String(), "work_episode")
				}
			case revRec.proposal != nil:
				prop := revRec.proposal
				for _, r := range prop.EvidenceRefs {
					addLink(r, "")
				}
				for _, r := range prop.SourceCohortRefs {
					addLink(r, "")
				}
				if prop.BaseRevisionID != nil {
					baseKind := ""
					switch prop.TargetKind {
					case model.ProposalTargetAtom:
						baseKind = "atom_revision"
					case model.ProposalTargetProcedure:
						baseKind = "procedure_revision"
					case model.ProposalTargetCoreMembership:
						baseKind = "core_membership"
					}
					addLink(prop.BaseRevisionID.String(), baseKind)
				}
			case revRec.coreMembership != nil:
				addLink(revRec.coreMembership.AtomRevisionID.String(), "atom_revision")
			}
		}

		if rels, err := rx.ListOutgoingRelations(rev, "", directRelationScanLimit); err == nil {
			for _, rel := range rels {
				addLink(rel.TargetID, "")
			}
		}
		if rels, err := rx.ListIncomingRelations(rev, "", directRelationScanLimit); err == nil {
			for _, rel := range rels {
				addLink(rel.SourceID, "")
			}
		}
		if ref != rev {
			if rels, err := rx.ListOutgoingRelations(ref, "", directRelationScanLimit); err == nil {
				for _, rel := range rels {
					addLink(rel.TargetID, "")
				}
			}
		}
		negs, err := rx.ListProcedureNegativesByRevision(rev, 16)
		if err == nil {
			for _, n := range negs {
				if ok, aErr := rx.IsScopeReadable(derefStr(n.RepositoryID), derefStr(n.WorktreeID), n.TaskID); aErr != nil || !ok {
					continue
				}
				addLink(n.NegativeEvidenceID, "procedure_negative_evidence")
			}
		}
		return nil
	}); err != nil {
		if err == store.ErrConflict {
			return map[string]any{"conflict": true}, nil
		}
		return nil, err
	}

	if status != "ready" {
		htmlStr, err := s.renderTemplate("sources.html", SourcesData{Status: status})
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"html":           htmlStr,
			"frontier":       strconv.FormatUint(frontier, 10),
			"next_cursor":    nil,
			"status":         status,
			"matching_count": nil,
			"count_basis": map[string]any{
				"unit":      "direct_reference_result",
				"accuracy":  "unknown",
				"time_kind": "current",
			},
		}, nil
	}

	totalCount := int64(len(items))
	if afterKey != "" {
		foundIdx := -1
		for i, item := range items {
			if item.StableKey == afterKey {
				foundIdx = i
				break
			}
		}
		if foundIdx < 0 {
			return nil, errInvalidInput()
		}
		items = items[foundIdx+1:]
	}

	var nextCur any
	if len(items) > limit {
		items = items[:limit]
		last := items[len(items)-1]
		nextCur = marshalCursorJSON(sourceLinksWireCursor{
			Algorithm:    "source_revision_reference_metadata_v23",
			Reference:    ref,
			Revision:     rev,
			Frontier:     frontier,
			DataIdentity: state.DataIdentity,
			Position:     last.StableKey,
		})
	}

	htmlStr, err := s.renderTemplate("sources.html", SourcesData{
		Status:        "ready",
		MatchingCount: &totalCount,
		Items:         items,
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"html":           htmlStr,
		"frontier":       strconv.FormatUint(frontier, 10),
		"next_cursor":    nextCur,
		"status":         "ready",
		"matching_count": strconv.FormatInt(totalCount, 10),
		"count_basis": map[string]any{
			"unit":      "direct_reference_result",
			"accuracy":  "exact",
			"time_kind": "current",
		},
	}, nil
}

func inferKindFromRef(ref string) string {
	switch {
	case strings.HasPrefix(ref, "obs:"):
		return "source_observation"
	case strings.HasPrefix(ref, "src:"):
		return "source_receipt"
	case strings.HasPrefix(ref, "sdig:"):
		return "semantic_digest"
	case strings.HasPrefix(ref, "atom:"):
		return "atom_revision"
	case strings.HasPrefix(ref, "proc:"):
		return "procedure_revision"
	case strings.HasPrefix(ref, "coremem:"):
		return "core_membership"
	case strings.HasPrefix(ref, "proposal:"):
		return "revision_proposal_revision"
	case strings.HasPrefix(ref, "ep:"):
		return "work_episode"
	case strings.HasPrefix(ref, "pneg:"):
		return "procedure_negative_evidence"
	default:
		return "atom_revision"
	}
}

func isOpenableKind(kind string) bool {
	switch kind {
	case "atom_revision", "procedure_revision", "core_membership", "semantic_digest",
		"revision_proposal_revision", "work_episode", "procedure_negative_evidence",
		"procedure_negative_review", "source_receipt", "source_observation":
		return true
	default:
		return false
	}
}

type revisionWireCursor struct {
	Algorithm    string               `json:"algorithm"`
	Reference    string               `json:"reference"`
	Revision     string               `json:"revision"`
	Frontier     uint64               `json:"frontier"`
	DataIdentity ipc.ReadDataIdentity `json:"data_identity"`
	Position     struct {
		UpdatedSeq int64  `json:"updated_seq"`
		RevisionID string `json:"revision_id"`
	} `json:"position"`
}

func (s *Server) handleReadRevisions(ctx context.Context, payload map[string]any) (any, error) {
	if !hasOnlyKeys(payload, "kind", "reference", "frontier", "revision", "after", "limit") {
		return nil, errInvalidInput()
	}
	reqFrontier, afterStr, hasAfter, err := parseReadPagingEnvelope(payload, "frontier", false)
	if err != nil {
		return nil, err
	}
	if !validRef(payload["reference"], false) || !validRef(payload["revision"], false) {
		return nil, errInvalidInput()
	}
	ref := payload["reference"].(string)
	rev := payload["revision"].(string)
	limit, err := parseOptionalLimit(payload, 32, 64)
	if err != nil {
		return nil, err
	}

	state, err := s.readCurrentState(ctx)
	if err != nil {
		return nil, err
	}

	var revAfter *store.RevisionCursor
	if hasAfter {
		var cur revisionWireCursor
		if err := codec.UnmarshalStrict([]byte(afterStr), &cur); err != nil ||
			cur.Algorithm != "revision_metadata_v1" ||
			cur.Reference != ref ||
			cur.Revision != rev ||
			cur.Position.RevisionID == "" {
			return nil, errInvalidInput()
		}
		conflict, cErr := checkCursorState(state, cur.DataIdentity, cur.Frontier, cursorFrontierAtMost, nil)
		if cErr != nil {
			return nil, cErr
		}
		if conflict {
			return map[string]any{"conflict": true}, nil
		}
		revAfter = &store.RevisionCursor{
			UpdatedSeq: cur.Position.UpdatedSeq,
			RevisionID: cur.Position.RevisionID,
		}
	}
	if state.Frontier < *reqFrontier {
		return map[string]any{"conflict": true}, nil
	}

	lineageKind, objectID := resolveLineageTarget(ref)
	var (
		frontier   uint64
		status     = "ready"
		items      []RevisionItemView
		nextCur    any
		totalCount int64
	)
	if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		meta, err := rx.GetStoreMeta()
		if err != nil {
			return err
		}
		frontier = uint64(max(meta.SeqCounter, 0))
		if frontier < *reqFrontier {
			return store.ErrConflict
		}
		revRec, found, denied, aErr := checkRecordTargetAccessTx(rx, ref, rev)
		if aErr != nil {
			return aErr
		}
		if denied {
			status = "access_denied"
			return nil
		}
		if !found {
			status = "missing"
			return nil
		}
		if lineageKind == "" {
			lineageKind, objectID = revRec.inferLineage()
		}
		if lineageKind == "" {
			if revAfter != nil {
				return errInvalidInput()
			}
			return nil
		}
		totalCount, err = rx.CountReadableRevisions(lineageKind, objectID)
		if err != nil {
			return err
		}
		revs, hasMore, err := rx.ListRevisions(lineageKind, objectID, revAfter, limit)
		if err != nil {
			return err
		}
		for _, rv := range revs {
			view := RevisionItemView{
				StableKey:      rv.ObjectID,
				RevisionRef:    rv.RevisionID,
				ObjectKind:     storeKindToObjectKind(rv.Kind),
				SourceEventSeq: uint64(max(rv.UpdatedSeq, 0)),
			}
			switch rv.Kind {
			case "atom":
				var a model.Atom
				if codec.UnmarshalStrict([]byte(rv.PayloadJSON), &a) == nil {
					view.Lifecycle = string(a.LifecycleStatus)
					view.Epistemic = string(a.EpistemicStatus)
					view.Authority = string(a.Authority)
				}
			case "proposal":
				var p model.RevisionProposal
				if codec.UnmarshalStrict([]byte(rv.PayloadJSON), &p) == nil {
					view.Lifecycle = string(p.Status)
				}
			case "procedure":
				if cur, err := rx.GetCurrentProcedure(rv.ObjectID); err == nil && cur != nil && cur.RevisionID == rv.RevisionID {
					view.PublicationState = cur.PublicationState
					if cur.SupportState != nil {
						view.SupportState = *cur.SupportState
					}
				}
			}
			items = append(items, view)
		}
		if hasMore && len(revs) > 0 {
			last := revs[len(revs)-1]
			var nextWire revisionWireCursor
			nextWire.Algorithm = "revision_metadata_v1"
			nextWire.Reference = ref
			nextWire.Revision = rev
			nextWire.Frontier = frontier
			nextWire.DataIdentity = state.DataIdentity
			nextWire.Position.UpdatedSeq = last.UpdatedSeq
			nextWire.Position.RevisionID = last.RevisionID
			nextCur = marshalCursorJSON(nextWire)
		}
		return nil
	}); err != nil {
		if err == store.ErrConflict {
			return map[string]any{"conflict": true}, nil
		}
		return nil, err
	}

	htmlStr, err := s.renderTemplate("revisions.html", RevisionsData{
		Status:         status,
		MatchingCount:  totalCount,
		SourceRevision: rev,
		Items:          items,
	})
	if err != nil {
		return nil, err
	}
	var matchingOut any
	if status == "ready" {
		matchingOut = strconv.FormatInt(totalCount, 10)
	}
	return map[string]any{
		"html":           htmlStr,
		"frontier":       strconv.FormatUint(frontier, 10),
		"next_cursor":    nextCur,
		"matching_count": matchingOut,
		"state":          status,
	}, nil
}

func checkRecordTargetAccessTx(rx *store.ReadTx, ref, rev string) (revRec *checkedRecord, found, denied bool, err error) {
	revRec, revDenied, err := checkRecordAccessTx(rx, rev)
	if err != nil {
		return nil, false, false, err
	}
	if revDenied {
		return nil, true, true, nil
	}
	revFound := revRec.found()
	if ref != "" && ref != rev {
		refRec, refDenied, err := checkRecordAccessTx(rx, ref)
		if err != nil {
			return nil, false, false, err
		}
		if refDenied {
			return nil, true, true, nil
		}
		return revRec, revFound || refRec.found(), false, nil
	}
	return revRec, revFound, false, nil
}

func checkNegativeEvidenceAccessTx(rx *store.ReadTx, id string) (found, denied bool, err error) {
	row, err := lookupNegativeEvidenceByRef(rx, id)
	if err != nil || row == nil {
		return false, false, err
	}
	ok, aErr := isNegativeEvidenceReadableTx(rx, row)
	if aErr != nil {
		return false, false, aErr
	}
	return true, !ok, nil
}

func checkSourceRootAccessTx(rx *store.ReadTx, ref, rev string) (revRec *checkedRecord, found, denied bool, err error) {
	revRec, found, denied, err = checkRecordTargetAccessTx(rx, ref, rev)
	if err != nil || denied {
		return revRec, found, denied, err
	}
	if rec, sErr := lookupSourceRecord(rx, ref, rev); sErr != nil {
		return nil, false, false, sErr
	} else if rec != nil {
		ok, aErr := rx.IsSourceRecordReadable(rec)
		if aErr != nil {
			return nil, false, false, aErr
		}
		if !ok {
			return nil, true, true, nil
		}
		found = true
	}
	for _, id := range []string{rev, ref} {
		if id == "" {
			continue
		}
		nFound, nDenied, nErr := checkNegativeEvidenceAccessTx(rx, id)
		if nErr != nil {
			return nil, false, false, nErr
		}
		if nDenied {
			return nil, true, true, nil
		}
		if nFound {
			found = true
		}
	}
	return revRec, found, false, nil
}

func isLinkedTargetReadableTx(rx *store.ReadTx, targetRef string) (bool, error) {
	if targetRef == "" {
		return false, nil
	}
	if rec, err := lookupSourceRecord(rx, targetRef, targetRef); err != nil {
		return false, err
	} else if rec != nil {
		return rx.IsSourceRecordReadable(rec)
	}
	_, denied, err := checkRecordAccessTx(rx, targetRef)
	if err != nil {
		return false, err
	}
	if denied {
		return false, nil
	}
	_, nDenied, err := checkNegativeEvidenceAccessTx(rx, targetRef)
	if err != nil {
		return false, err
	}
	return !nDenied, nil
}

func resolveLineageTarget(ref string) (kind, objectID string) {
	switch {
	case strings.HasPrefix(ref, "atom:"):
		return "atom", ref
	case strings.HasPrefix(ref, "proc:"):
		return "procedure", ref
	case strings.HasPrefix(ref, "proposal:"):
		return "proposal", ref
	case strings.HasPrefix(ref, "coremem:"):
		return "core_membership", ref
	case strings.HasPrefix(ref, "sdig:"):
		return "semantic_digest", ref
	default:
		return "", ""
	}
}
