package web

import (
	"context"
	"strconv"
	"strings"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/storage/store"
)

const directRelationScanLimit = 4096

type readSourcesReq struct {
	Kind      string  `json:"kind"`
	Reference string  `json:"reference"`
	Revision  string  `json:"revision"`
	After     *string `json:"after,omitempty"`
	Limit     int     `json:"limit,omitempty"`
}

type sourceLinkItem struct {
	StableKey   string `json:"stable_key"`
	RevisionRef string `json:"revision_ref"`
	ObjectRef   string `json:"object_ref"`
	ObjectKind  string `json:"object_kind"`
	Openable    bool   `json:"openable"`
}

func (s *Server) handleReadSources(ctx context.Context, raw []byte) (any, error) {
	req, err := decodeStrictStruct[readSourcesReq](raw)
	if err != nil {
		return nil, err
	}
	if !validRef(req.Reference) || !validRef(req.Revision) {
		return nil, errInvalidInput()
	}
	limit, err := clampLimit(req.Limit, 32, 32)
	if err != nil {
		return nil, err
	}
	afterKey := derefStr(req.After)
	if req.After != nil && !validRef(afterKey) {
		return nil, errInvalidInput()
	}

	var (
		frontier uint64
		status   = "ready"
		items    []sourceLinkItem
	)
	if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		meta, err := rx.GetStoreMeta()
		if err != nil {
			return err
		}
		frontier = uint64(max(meta.SeqCounter, 0))
		revRec, found, denied, err := checkSourceRootAccessTx(rx, req.Reference, req.Revision)
		if err != nil {
			return err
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
			if ok, err := isLinkedTargetReadableTx(rx, targetRef); err != nil || !ok {
				return
			}
			if objKind == "" {
				objKind = inferKindFromRef(targetRef)
			}
			items = append(items, sourceLinkItem{
				StableKey: targetRef, RevisionRef: targetRef, ObjectRef: targetRef,
				ObjectKind: objKind, Openable: isOpenableKind(objKind),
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
				for _, r := range revRec.procedure.Draft.EvidenceRefs {
					addLink(r, "")
				}
				for _, r := range revRec.procedure.Draft.SupportRevisionRefs {
					addLink(r.String(), "atom_revision")
				}
			case revRec.workEpisode != nil:
				for _, r := range revRec.workEpisode.SourceObservationRefs {
					addLink(r.String(), "source_observation")
				}
			case revRec.digest != nil:
				for _, r := range revRec.digest.SelectedDirectRefs {
					addLink(r, "")
				}
				if revRec.digest.EpisodeRevisionID != nil {
					addLink(revRec.digest.EpisodeRevisionID.String(), "work_episode")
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
					addLink(prop.BaseRevisionID.String(), baseKindForTarget(prop.TargetKind))
				}
			case revRec.coreMembership != nil:
				addLink(revRec.coreMembership.AtomRevisionID.String(), "atom_revision")
			}
		}

		if rels, err := rx.ListOutgoingRelations(req.Revision, "", directRelationScanLimit); err == nil {
			for _, rel := range rels {
				addLink(rel.TargetID, "")
			}
		}
		if rels, err := rx.ListIncomingRelations(req.Revision, "", directRelationScanLimit); err == nil {
			for _, rel := range rels {
				addLink(rel.SourceID, "")
			}
		}
		if req.Reference != req.Revision {
			if rels, err := rx.ListOutgoingRelations(req.Reference, "", directRelationScanLimit); err == nil {
				for _, rel := range rels {
					addLink(rel.TargetID, "")
				}
			}
		}
		return nil
	}); err != nil {
		return nil, err
	}

	if status != "ready" {
		return map[string]any{
			"status": status, "items": []sourceLinkItem{},
			"frontier": strconv.FormatUint(frontier, 10), "next_cursor": nil, "matching_count": nil,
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
	var nextCur *string
	if len(items) > limit {
		items = items[:limit]
		c := items[len(items)-1].StableKey
		nextCur = &c
	}
	return map[string]any{
		"status": "ready", "items": items,
		"frontier": strconv.FormatUint(frontier, 10), "next_cursor": nextCur,
		"matching_count": strconv.FormatInt(totalCount, 10),
	}, nil
}

func baseKindForTarget(tk model.ProposalTargetKind) string {
	switch tk {
	case model.ProposalTargetProcedure:
		return "procedure_revision"
	case model.ProposalTargetCoreMembership:
		return "core_membership"
	default:
		return "atom_revision"
	}
}

func inferKindFromRef(ref string) string {
	switch {
	case strings.HasPrefix(ref, "obs:"):
		return "source_observation"
	case strings.HasPrefix(ref, "src:"):
		return "source_receipt"
	case strings.HasPrefix(ref, "sdig:"):
		return "semantic_digest"
	case strings.HasPrefix(ref, "proc:"):
		return "procedure_revision"
	case strings.HasPrefix(ref, "coremem:"):
		return "core_membership"
	case strings.HasPrefix(ref, "proposal:"):
		return "revision_proposal_revision"
	case strings.HasPrefix(ref, "ep:"):
		return "work_episode"
	default:
		return "atom_revision"
	}
}

func isOpenableKind(kind string) bool {
	switch kind {
	case "atom_revision", "procedure_revision", "core_membership", "semantic_digest",
		"revision_proposal_revision", "work_episode", "source_receipt", "source_observation":
		return true
	default:
		return false
	}
}

type revisionCursorPos struct {
	UpdatedSeq int64  `json:"s"`
	RevisionID string `json:"r"`
}

type revisionItem struct {
	StableKey        string `json:"stable_key"`
	RevisionRef      string `json:"revision_ref"`
	ObjectKind       string `json:"object_kind"`
	SourceEventSeq   uint64 `json:"source_event_seq"`
	Lifecycle        string `json:"lifecycle,omitempty"`
	Epistemic        string `json:"epistemic,omitempty"`
	Authority        string `json:"authority,omitempty"`
	PublicationState string `json:"publication_state,omitempty"`
	SupportState     string `json:"support_state,omitempty"`
}

func (s *Server) handleReadRevisions(ctx context.Context, raw []byte) (any, error) {
	req, err := decodeStrictStruct[readSourcesReq](raw)
	if err != nil {
		return nil, err
	}
	if !validRef(req.Reference) || !validRef(req.Revision) {
		return nil, errInvalidInput()
	}
	limit, err := clampLimit(req.Limit, 32, 64)
	if err != nil {
		return nil, err
	}

	var revAfter *store.RevisionCursor
	if req.After != nil && *req.After != "" {
		pos, err := decodeCursor[revisionCursorPos](*req.After)
		if err != nil || pos.RevisionID == "" {
			return nil, errInvalidInput()
		}
		revAfter = &store.RevisionCursor{UpdatedSeq: pos.UpdatedSeq, RevisionID: pos.RevisionID}
	}

	lineageKind, objectID := resolveLineageTarget(req.Reference)
	var (
		frontier   uint64
		status     = "ready"
		items      []revisionItem
		nextCur    *string
		totalCount int64
	)
	if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		meta, err := rx.GetStoreMeta()
		if err != nil {
			return err
		}
		frontier = uint64(max(meta.SeqCounter, 0))
		revRec, found, denied, err := checkRecordTargetAccessTx(rx, req.Reference, req.Revision)
		if err != nil {
			return err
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
		revs, total, hasMore, err := rx.ListRevisionsWithTotal(ctx, lineageKind, objectID, revAfter, limit)
		if err != nil {
			return err
		}
		totalCount = total
		for _, rv := range revs {
			view := revisionItem{
				StableKey: rv.ObjectID, RevisionRef: rv.RevisionID,
				ObjectKind: storeKindToObjectKind(rv.Kind), SourceEventSeq: uint64(max(rv.UpdatedSeq, 0)),
			}
			switch rv.Kind {
			case "atom":
				var a model.Atom
				if codec.UnmarshalStrict([]byte(rv.PayloadJSON), &a) == nil {
					view.Lifecycle, view.Epistemic, view.Authority = string(a.LifecycleStatus), string(a.EpistemicStatus), string(a.Authority)
				}
			case "proposal":
				var p model.RevisionProposal
				if codec.UnmarshalStrict([]byte(rv.PayloadJSON), &p) == nil {
					view.Lifecycle = string(p.Status)
				}
			case "procedure":
				if cur, err := rx.GetCurrentProcedure(rv.ObjectID); err == nil && cur != nil && cur.RevisionID == rv.RevisionID {
					view.PublicationState = cur.PublicationState
					view.SupportState = derefStr(cur.SupportState)
				}
			}
			items = append(items, view)
		}
		if hasMore && len(revs) > 0 {
			last := revs[len(revs)-1]
			c := encodeCursor(revisionCursorPos{UpdatedSeq: last.UpdatedSeq, RevisionID: last.RevisionID})
			nextCur = &c
		}
		return nil
	}); err != nil {
		return nil, err
	}

	var matchingOut any
	if status == "ready" {
		matchingOut = strconv.FormatInt(totalCount, 10)
	}
	return map[string]any{
		"state": status, "source_revision": req.Revision, "items": items,
		"frontier": strconv.FormatUint(frontier, 10), "next_cursor": nextCur, "matching_count": matchingOut,
	}, nil
}

func checkRecordTargetAccessTx(rx *store.ReadTx, ref, rev string) (*checkedRecord, bool, bool, error) {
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

func checkSourceRootAccessTx(rx *store.ReadTx, ref, rev string) (*checkedRecord, bool, bool, error) {
	revRec, found, denied, err := checkRecordTargetAccessTx(rx, ref, rev)
	if err != nil || denied {
		return revRec, found, denied, err
	}
	if rec, err := lookupSourceRecord(rx, ref, rev); err != nil {
		return nil, false, false, err
	} else if rec != nil {
		ok, err := rx.IsSourceRecordReadable(rec)
		if err != nil {
			return nil, false, false, err
		}
		if !ok {
			return nil, true, true, nil
		}
		found = true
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
	return !denied, nil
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
