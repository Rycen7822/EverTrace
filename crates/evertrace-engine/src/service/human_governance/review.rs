use evertrace_domain::{
    ids::{RequestId, RevisionProposalId},
    revision::RevisionId,
    semantic::{
        RevisionProposal, WebAcceptanceIntent, WebAtomEdit, WebProcedureEdit, WebProposalEdit,
    },
};
use evertrace_protocol::dto::{
    HumanContentState, HumanGovernanceResponse, HumanProposalMetadata, HumanProposalReview,
    HumanSemanticDetail, ProposalConfirmation, WebProcedureEditPreview, WebProposalDisposition,
    web_disposition_available, web_review_confirmation,
};

use super::{HumanActionOutcome, HumanGovernanceError, HumanGovernanceService};

#[derive(Default)]
struct WebReview {
    stable_key: Option<String>,
    restricted: Option<(HumanProposalMetadata, HumanContentState)>,
    review: Option<HumanProposalReview>,
    base: Option<HumanSemanticDetail>,
    core_anchor: Option<Box<HumanSemanticDetail>>,
    digest: Option<String>,
    accept: Option<WebAcceptanceIntent>,
    can_keep_core_atom: bool,
    can_edit: bool,
    can_dispose: bool,
}

fn web_edit_input<'a>(
    atom: Option<&'a WebAtomEdit>,
    procedure: Option<&'a WebProcedureEdit>,
) -> Option<WebProposalEdit<'a>> {
    atom.map(WebProposalEdit::Atom)
        .or_else(|| procedure.map(WebProposalEdit::Procedure))
}

impl HumanGovernanceService {
    async fn resolve_web_edit(
        &self,
        proposal: &RevisionProposal,
        frontier: u64,
        edit: WebProposalEdit<'_>,
    ) -> Result<Option<WebAcceptanceIntent>, HumanGovernanceError> {
        match edit {
            WebProposalEdit::Atom(edit) => Ok(WebAcceptanceIntent::for_atom_edit(
                proposal,
                frontier,
                Box::new(edit.clone()),
            )),
            WebProposalEdit::Procedure(edit) => {
                let Some(draft) = edit.edited_draft(proposal) else {
                    return Ok(None);
                };
                let Some(coverage) = self
                    .web_procedure_edit_coverage(proposal, &draft, frontier)
                    .await?
                else {
                    return Ok(None);
                };
                Ok(WebAcceptanceIntent::for_procedure_edit(
                    proposal,
                    frontier,
                    Box::new(edit.clone()),
                    &coverage,
                ))
            }
        }
    }

    async fn prepare_web_review(
        &self,
        id: RevisionProposalId,
        revision: RevisionId,
        expected_frontier: u64,
        expected_digest: Option<&str>,
        include_metadata: bool,
    ) -> Result<Result<(u64, WebReview), u64>, HumanGovernanceError> {
        let (frontier, selected) = match Box::pin(self.web_proposal_review(
            id,
            revision,
            expected_frontier,
            include_metadata,
        ))
        .await?
        {
            Ok(value) => value,
            Err(frontier) => return Ok(Err(frontier)),
        };
        if frontier < expected_frontier {
            return Ok(Err(frontier));
        }
        let digest_frontier = if expected_digest.is_some() {
            expected_frontier
        } else {
            frontier
        };
        let base = selected.base;
        let core_anchor = selected.core_anchor;
        let mut result = WebReview {
            stable_key: selected.stable_key,
            restricted: selected.restricted,
            review: selected.review,
            ..WebReview::default()
        };
        if let Some(review) = &result.review {
            let proposal = &review.proposal;
            if let Some((digest, intent)) = web_review_confirmation(
                review,
                base.as_ref(),
                digest_frontier,
                core_anchor.as_ref(),
            ) {
                if expected_digest.is_some_and(|expected| expected != digest) {
                    return Ok(Err(frontier));
                }
                result.digest = Some(digest);
                if selected.acceptance_current {
                    result.accept = intent;
                    result.can_keep_core_atom =
                        WebAcceptanceIntent::core_conflict_digest(proposal, digest_frontier)
                            .is_some();
                }
            }
            result.can_edit = selected.base_current
                && review.plain_accept_eligible
                && review.reauthorization.is_none()
                && (WebAtomEdit::available(proposal)
                    || WebProcedureEdit::draft(proposal).is_some());
            result.can_dispose =
                selected.base_current && web_disposition_available(review, base.as_ref());
        }
        if include_metadata {
            result.base = base;
            result.core_anchor = core_anchor.map(Box::new);
        }
        Ok(Ok((frontier, result)))
    }

    pub async fn read_proposal_review(
        &self,
        id: RevisionProposalId,
        revision: RevisionId,
        frontier: u64,
        expected_digest: Option<&str>,
        atom_edit: Option<&WebAtomEdit>,
        procedure_edit: Option<&WebProcedureEdit>,
    ) -> Result<HumanGovernanceResponse, HumanGovernanceError> {
        let edit = web_edit_input(atom_edit, procedure_edit);
        let (frontier, mut selected) =
            match Box::pin(self.prepare_web_review(id, revision, frontier, expected_digest, true))
                .await?
            {
                Ok(value) => value,
                Err(current_frontier) => {
                    return Ok(HumanGovernanceResponse::Conflict {
                        current_frontier,
                        current_revision_ref: None,
                    });
                }
            };
        let mut atom_edit_preview = None;
        let mut procedure_edit_preview = None;
        if let Some(edit) = edit {
            let review = selected
                .review
                .as_ref()
                .filter(|_| selected.can_edit)
                .ok_or(HumanGovernanceError::InvalidInput)?;
            let proposal = &review.proposal;
            let intent = Box::pin(self.resolve_web_edit(proposal, frontier, edit))
                .await?
                .ok_or(HumanGovernanceError::InvalidInput)?;
            selected.digest = Some(intent.digest_hex());
            match edit {
                WebProposalEdit::Atom(edit) => {
                    let draft = edit
                        .edited_draft(proposal)
                        .ok_or(HumanGovernanceError::Store)?;
                    atom_edit_preview = Some(Box::new(draft));
                }
                WebProposalEdit::Procedure(edit) => {
                    let draft = edit
                        .edited_draft(proposal)
                        .ok_or(HumanGovernanceError::Store)?;
                    let coverage = *intent
                        .procedure_coverage
                        .ok_or(HumanGovernanceError::Store)?;
                    procedure_edit_preview =
                        Some(Box::new(WebProcedureEditPreview { draft, coverage }));
                }
            }
        }
        let web_accept_available =
            edit.is_none() && (selected.accept.is_some() || selected.can_keep_core_atom);
        let web_support_repair = web_accept_available
            && selected.review.as_ref().is_some_and(|review| {
                review.proposal.atom_support_replacement().is_some()
                    || review.proposal.procedure_support_replacement().is_some()
            });
        let (restricted_proposal, content_state) = match selected.restricted {
            Some((summary, state)) => (Some(Box::new(summary)), state),
            None if selected.review.is_some() => (None, HumanContentState::Ready),
            None => (None, HumanContentState::Missing),
        };
        Ok(HumanGovernanceResponse::ProposalReview {
            frontier,
            stable_key: selected.stable_key,
            content_state,
            restricted_proposal,
            review: selected.review.map(Box::new),
            proposal_base: selected.base.map(Box::new),
            web_support_repair,
            web_disposition_available: edit.is_none() && selected.can_dispose,
            confirmation_digest: selected.digest,
            web_accept_available,
            web_edit_available: selected.can_edit,
            atom_edit_preview,
            core_anchor: selected.core_anchor,
            procedure_edit_preview,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn accept_web_review(
        &self,
        request_id: RequestId,
        frontier: u64,
        review: ProposalConfirmation,
        atom_edit: Option<&WebAtomEdit>,
        procedure_edit: Option<&WebProcedureEdit>,
        reauthorize: bool,
        keep_core_atom: Option<RevisionId>,
    ) -> Result<HumanActionOutcome, HumanGovernanceError> {
        let edit = web_edit_input(atom_edit, procedure_edit);
        let acceptance = self.acceptance();
        let (id, revision, digest) = (
            review.proposal_id,
            review.expected_revision_id,
            review.expected_digest,
        );
        if let HumanActionOutcome::Applied {
            current_revision_ref,
            ..
        } = Box::pin(acceptance.reviewed_web_outcome(
            self,
            request_id,
            frontier,
            (id, revision, &digest),
            Some((edit, reauthorize, keep_core_atom)),
        ))
        .await?
        {
            return Ok(HumanActionOutcome::NoDelta {
                current_revision_ref,
            });
        }
        let conflict = || HumanActionOutcome::Conflict {
            current_revision_ref: None,
        };
        let unavailable = || HumanActionOutcome::Unavailable {
            reason: "web_acceptance_unavailable_for_proposal",
        };
        let (current_frontier, selected) = match Box::pin(self.prepare_web_review(
            id,
            revision,
            frontier,
            edit.is_none().then_some(digest.as_str()),
            false,
        ))
        .await?
        {
            Ok(value) => value,
            Err(_) => return Ok(conflict()),
        };
        if current_frontier < frontier {
            return Ok(conflict());
        }
        let Some(review) = selected.review else {
            return Ok(unavailable());
        };
        let proposal = &review.proposal;
        let intent = if let Some(edit) = edit {
            if !selected.can_edit {
                return Ok(unavailable());
            }
            let Some(intent) = Box::pin(self.resolve_web_edit(proposal, frontier, edit))
                .await?
                .filter(|intent| intent.digest_hex() == digest)
            else {
                return Ok(conflict());
            };
            intent
        } else {
            if selected.accept.is_none() && !selected.can_keep_core_atom {
                return Ok(unavailable());
            }
            let intent = if let Some(keep) = keep_core_atom {
                WebAcceptanceIntent::for_core_conflict(proposal, frontier, keep)
                    .filter(|intent| intent.digest_hex() == digest)
            } else {
                selected.accept
            };
            let Some(intent) =
                intent.filter(|intent| intent.reauthorization.is_some() == reauthorize)
            else {
                return Ok(HumanActionOutcome::Unavailable {
                    reason: "web_acceptance_action_does_not_match_review",
                });
            };
            intent
        };
        drop(review);
        Box::pin(acceptance.accept_reviewed_web(self, request_id, id, revision, intent)).await
    }

    pub async fn dispose_web_review(
        &self,
        request_id: RequestId,
        frontier: u64,
        review: ProposalConfirmation,
        decision: WebProposalDisposition,
    ) -> Result<HumanActionOutcome, HumanGovernanceError> {
        let acceptance = self.acceptance();
        let (id, revision, digest) = (
            review.proposal_id,
            review.expected_revision_id,
            review.expected_digest.as_str(),
        );
        let lookup = || {
            acceptance.web_disposition_outcome(
                self,
                request_id,
                frontier,
                (id, revision, digest),
                decision.waiting_on(),
            )
        };
        let retry = |outcome| match outcome {
            HumanActionOutcome::Applied {
                current_revision_ref,
                ..
            } => Some(HumanActionOutcome::NoDelta {
                current_revision_ref,
            }),
            _ => None,
        };
        if let Some(outcome) = retry(Box::pin(lookup()).await?) {
            return Ok(outcome);
        }
        let selected =
            Box::pin(self.prepare_web_review(id, revision, frontier, Some(digest), false)).await?;
        let outcome = match selected {
            Ok((_, selected)) if selected.can_dispose => {
                let review = selected.review.ok_or(HumanGovernanceError::Store)?;
                Box::pin(acceptance.dispose_reviewed_web(
                    request_id,
                    frontier,
                    &review.proposal,
                    digest,
                    decision.waiting_on(),
                ))
                .await?
            }
            Err(_) => HumanActionOutcome::Conflict {
                current_revision_ref: None,
            },
            _ => HumanActionOutcome::Unavailable {
                reason: "web_disposition_unavailable_for_proposal",
            },
        };
        if matches!(outcome, HumanActionOutcome::Conflict { .. })
            && let Some(committed) = retry(Box::pin(lookup()).await?)
        {
            return Ok(committed);
        }
        Ok(outcome)
    }
}
