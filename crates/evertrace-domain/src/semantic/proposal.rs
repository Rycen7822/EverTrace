use serde::{Deserialize, Serialize};

use crate::{
    canonical::{CanonicalValue, sha256},
    evidence::{
        CaptureCompleteness, ContentTrust, EvidenceSourceKind, IdentityStrength, ObservationRole,
        SourceArchiveMode, SourceObservation, SourceReceipt, SourceRole, hex, payload_fingerprint,
    },
    ids::{
        AtomId, CoreMembershipId, ProcedureId, RepositoryId, RevisionProposalId,
        SourceObservationId, TaskId,
    },
    inventory::{CapabilityCoverageOmission, CapabilityCoverageSummary, CapabilityEvidenceLevel},
    procedure::{
        ProcedureActions, ProcedureAutoFullAudit, ProcedureDone, ProcedureDraft, ProcedureKind,
        ProcedureScope, ProcedureWhen,
    },
    purge::{ObjectDeletionTarget, ObjectReauthorizationRef},
    revision::RevisionId,
};

use super::{
    ApplicabilityExpr, Atom, AtomDraft, AtomKind, AtomLifecycleStatus, AtomProvenance, AtomScope,
    AtomValue, CoreScopeIdentity, EpistemicStatus, SemanticError, ValidityInterval,
    valid_identifier,
};

const MAX_REFS: usize = 256;
const MAX_SPLIT_OUTPUTS: usize = 16;
const MAX_REVIEW_TEXT: usize = 2048;

pub const WEB_ACCEPTANCE_EVENT_MANIFEST_REF: &str = "evertrace_web_acceptance_v1";
pub const HUMAN_CORRECTION_MANIFEST: &str = "evertrace_human_atom_correction_v1";
pub const HUMAN_CREATION_MANIFEST: &str = "evertrace_human_atom_creation_v1";
pub const HUMAN_PROCEDURE_SEED_MANIFEST: &str = "evertrace_human_procedure_seed_v1";

pub fn is_human_authoring_manifest(manifest: &str) -> bool {
    matches!(
        manifest,
        HUMAN_CORRECTION_MANIFEST | HUMAN_CREATION_MANIFEST | HUMAN_PROCEDURE_SEED_MANIFEST
    )
}
const PROPOSAL_EDIT_INTENT_SCHEMA_VERSION: u32 = 1;

pub fn proposal_review_digest<Review: Serialize, Base: Serialize>(
    frontier: u64,
    review: Review,
    base: Base,
) -> Option<[u8; 32]> {
    let body = serde_json::to_vec(&(frontier, review, base)).ok()?;
    sha256(
        "evertrace.proposal_review_confirmation",
        1,
        &CanonicalValue::Bytes(body),
    )
    .ok()
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WebAcceptanceIntent {
    pub reviewed_frontier: u64,
    pub review_digest: [u8; 32],
    /// The Native-reviewed observation is not an automatic eligibility certificate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub procedure_coverage: Option<Box<WebProcedureCoverage>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub atom_edit: Option<Box<WebAtomEdit>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub procedure_edit: Option<Box<WebProcedureEdit>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reauthorization: Option<Box<ObjectReauthorizationRef>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep_core_atom: Option<RevisionId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deprecated_atom_scope: Option<AtomScope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deprecated_procedure_scope: Option<ProcedureScope>,
}

/// Content-only edit; identity, authority, conditions and provenance stay with the reviewed proposal.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WebAtomEdit {
    pub text: String,
    pub subject: String,
    pub predicate: String,
    pub object: Option<String>,
}

impl WebAtomEdit {
    fn apply(&self, value: &mut AtomValue) {
        value.text.clone_from(&self.text);
        value.subject.clone_from(&self.subject);
        value.predicate.clone_from(&self.predicate);
        value.object.clone_from(&self.object);
    }

    fn from_value(value: &AtomValue) -> Self {
        Self {
            text: value.text.clone(),
            subject: value.subject.clone(),
            predicate: value.predicate.clone(),
            object: value.object.clone(),
        }
    }

    fn draft(proposal: &RevisionProposal) -> Option<&AtomDraft> {
        if !proposal.status.is_open()
            || proposal.eligibility == ProposalEligibility::AutoEligibleFull
        {
            return None;
        }
        let ProposalPayload::Atom(payload) = &proposal.payload else {
            return None;
        };
        let draft = match (proposal.operation, payload.as_ref()) {
            (ProposalOperation::Create, AtomProposalPayload::Create { draft })
            | (ProposalOperation::Replace, AtomProposalPayload::Replace { draft })
            | (ProposalOperation::Reclassify, AtomProposalPayload::Reclassify { draft }) => draft,
            _ => return None,
        };
        draft.scope.is_local().then_some(draft)
    }

    pub fn available(proposal: &RevisionProposal) -> bool {
        Self::draft(proposal).is_some()
    }

    pub fn edited_draft(&self, proposal: &RevisionProposal) -> Option<AtomDraft> {
        let original = Self::draft(proposal)?;
        let mut draft = original.clone();
        self.apply(&mut draft.value);
        draft.validate_unprivileged().ok()?;
        (draft != *original).then_some(draft)
    }

    pub fn payload(&self, proposal: &RevisionProposal) -> Option<ProposalPayload> {
        let draft = self.edited_draft(proposal)?;
        let atom = match proposal.operation {
            ProposalOperation::Create => AtomProposalPayload::Create { draft },
            ProposalOperation::Replace => AtomProposalPayload::Replace { draft },
            ProposalOperation::Reclassify => AtomProposalPayload::Reclassify { draft },
            _ => return None,
        };
        Some(ProposalPayload::Atom(Box::new(atom)))
    }
}

/// Editable Procedure content. Typed conditions, scope and source references are not browser input.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WebProcedureEdit {
    pub title: String,
    pub summary: String,
    pub stages: Vec<String>,
    pub done: ProcedureDone,
}

impl WebProcedureEdit {
    pub fn draft(proposal: &RevisionProposal) -> Option<&ProcedureDraft> {
        if proposal.procedure_support_replacement().is_some() {
            return None;
        }
        WebAcceptanceIntent::scope(proposal)?;
        let ProposalPayload::Procedure(payload) = &proposal.payload else {
            return None;
        };
        match (proposal.operation, payload.as_ref()) {
            (ProposalOperation::Create, ProcedureProposalPayload::Create { draft })
            | (ProposalOperation::Replace, ProcedureProposalPayload::Replace { draft }) => {
                Some(draft)
            }
            _ => None,
        }
    }

    pub fn from_draft(draft: &ProcedureDraft) -> Self {
        Self {
            title: draft.title.clone(),
            summary: draft.summary.clone(),
            stages: draft.actions.stages.clone(),
            done: draft.done.clone(),
        }
    }

    pub fn edited_draft(&self, proposal: &RevisionProposal) -> Option<ProcedureDraft> {
        let original = Self::draft(proposal)?;
        // Changing the sequence independently would invalidate the meaning of typed step predicates.
        if original.stage_alignment.is_some() && self.stages != original.actions.stages {
            return None;
        }
        let mut draft = original.clone();
        draft.title.clone_from(&self.title);
        draft.summary.clone_from(&self.summary);
        draft.actions.stages.clone_from(&self.stages);
        draft.done.clone_from(&self.done);
        draft.validate().ok()?;
        (draft != *original).then_some(draft)
    }

    fn payload(&self, proposal: &RevisionProposal) -> Option<ProposalPayload> {
        let draft = self.edited_draft(proposal)?;
        let payload = match proposal.operation {
            ProposalOperation::Create => ProcedureProposalPayload::Create { draft },
            ProposalOperation::Replace => ProcedureProposalPayload::Replace { draft },
            _ => return None,
        };
        Some(ProposalPayload::Procedure(Box::new(payload)))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WebProposalEdit<'a> {
    Atom(&'a WebAtomEdit),
    Procedure(&'a WebProcedureEdit),
}

impl WebProposalEdit<'_> {
    pub fn payload(&self, proposal: &RevisionProposal) -> Option<ProposalPayload> {
        match self {
            Self::Atom(edit) => edit.payload(proposal),
            Self::Procedure(edit) => edit.payload(proposal),
        }
    }
}

/// A statement proposing a correction, never an acceptance or an authority grant.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HumanAtomCorrection {
    pub atom_id: AtomId,
    pub base_revision_id: RevisionId,
    pub content: WebAtomEdit,
}

impl HumanAtomCorrection {
    pub fn eligible_base(base: &Atom) -> bool {
        base.lifecycle_status == AtomLifecycleStatus::Active && base.scope.is_local()
    }

    pub fn replacement_value(&self, base: &Atom) -> Option<AtomValue> {
        if base.atom_id != self.atom_id
            || base.revision_id != self.base_revision_id
            || !Self::eligible_base(base)
        {
            return None;
        }
        let mut value = base.value.clone();
        self.content.apply(&mut value);
        value.validate().ok()?;
        (value != base.value).then_some(value)
    }

    pub fn draft(&self, base: &Atom, source: SourceObservationId) -> Option<AtomDraft> {
        let value = self.replacement_value(base)?;
        let mut provenance = base.provenance.clone();
        provenance.push(AtomProvenance::UserAsserted);
        provenance.sort_unstable();
        provenance.dedup();
        let mut observations = base.source_observation_refs.clone();
        observations.push(source);
        observations.sort_unstable();
        observations.dedup();
        let mut evidence = base.evidence_refs.clone();
        evidence.push(source.to_string());
        evidence.sort_unstable();
        evidence.dedup();
        let draft = AtomDraft {
            kind: base.kind,
            epistemic_status: if base.kind.is_normative() {
                EpistemicStatus::NotApplicable
            } else {
                EpistemicStatus::Unverified
            },
            value,
            scope: base.scope.clone(),
            applicability_expr: base.applicability_expr.clone(),
            future_cue_lifecycle_exprs: base.future_cue_lifecycle_exprs.clone(),
            validity_interval: base.validity_interval.clone(),
            provenance,
            source_observation_refs: observations,
            evidence_refs: evidence,
            supersedes_revision_refs: vec![base.revision_id],
            supports_revision_refs: base.supports_revision_refs.clone(),
            contradicts_revision_refs: base.contradicts_revision_refs.clone(),
        };
        draft.validate_unprivileged().ok()?;
        Some(draft)
    }

    pub fn from_pending(proposal: &RevisionProposal) -> Option<Self> {
        if proposal.status != ProposalStatus::Pending
            || proposal.operation != ProposalOperation::Replace
            || proposal.eligibility != ProposalEligibility::ManualRequired
            || proposal.created_by != ProposalCreatedBy::User
            || proposal.parent_proposal_revision_id.is_some()
        {
            return None;
        }
        let Some(ProposalTargetId::Atom(atom_id)) = proposal.target_id else {
            return None;
        };
        let ProposalPayload::Atom(payload) = &proposal.payload else {
            return None;
        };
        let AtomProposalPayload::Replace { draft } = payload.as_ref() else {
            return None;
        };
        Some(Self {
            atom_id,
            base_revision_id: proposal.base_revision_id?,
            content: WebAtomEdit::from_value(&draft.value),
        })
    }
}

/// New material can name exactly one existing Task or repository, not a guessed or global scope.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", deny_unknown_fields, rename_all = "snake_case")]
pub enum HumanCreationScope {
    Task {
        task_id: TaskId,
    },
    Repository {
        repository_instance_id: RepositoryId,
    },
}

impl From<HumanCreationScope> for AtomScope {
    fn from(value: HumanCreationScope) -> Self {
        match value {
            HumanCreationScope::Task { task_id } => Self::Task { task_id },
            HumanCreationScope::Repository {
                repository_instance_id,
            } => Self::Repository {
                repository_instance_id,
            },
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HumanCreationKind {
    Constraint,
    Claim,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HumanAtomCreation {
    pub scope: HumanCreationScope,
    pub kind: HumanCreationKind,
    pub content: WebAtomEdit,
}

impl HumanAtomCreation {
    pub fn value(&self) -> Option<AtomValue> {
        let value = AtomValue {
            text: self.content.text.clone(),
            subject: self.content.subject.clone(),
            predicate: self.content.predicate.clone(),
            object: self.content.object.clone(),
            qualifiers: Vec::new(),
            critical_revision_refs: Vec::new(),
        };
        value.validate().ok()?;
        Some(value)
    }

    fn draft(&self, source: SourceObservationId, recorded_at_us: i64) -> Option<AtomDraft> {
        let (kind, epistemic_status) = match self.kind {
            HumanCreationKind::Constraint => (AtomKind::Constraint, EpistemicStatus::NotApplicable),
            HumanCreationKind::Claim => (AtomKind::Claim, EpistemicStatus::Unverified),
        };
        Some(AtomDraft {
            kind,
            epistemic_status,
            value: self.value()?,
            scope: self.scope.into(),
            applicability_expr: ApplicabilityExpr::Always,
            future_cue_lifecycle_exprs: None,
            validity_interval: ValidityInterval {
                valid_from_us: recorded_at_us,
                valid_until_us: None,
            },
            provenance: vec![AtomProvenance::UserAsserted],
            source_observation_refs: vec![source],
            evidence_refs: vec![source.to_string()],
            supersedes_revision_refs: Vec::new(),
            supports_revision_refs: Vec::new(),
            contradicts_revision_refs: Vec::new(),
        })
    }

    fn from_draft(draft: &AtomDraft, authored_at: i64) -> Option<Self> {
        let scope = match draft.scope {
            AtomScope::Task { task_id } => HumanCreationScope::Task { task_id },
            AtomScope::Repository {
                repository_instance_id,
            } => HumanCreationScope::Repository {
                repository_instance_id,
            },
            _ => return None,
        };
        let kind = match draft.kind {
            AtomKind::Constraint => HumanCreationKind::Constraint,
            AtomKind::Claim => HumanCreationKind::Claim,
            _ => return None,
        };
        let [source] = draft.source_observation_refs.as_slice() else {
            return None;
        };
        let intent = Self {
            scope,
            kind,
            content: WebAtomEdit::from_value(&draft.value),
        };
        (intent.draft(*source, authored_at).as_ref() == Some(draft)).then_some(intent)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HumanProcedureSeed {
    pub repository_instance_id: RepositoryId,
    pub kind: ProcedureKind,
    pub title: String,
    pub description: String,
    #[serde(default)]
    pub stage: String,
    #[serde(default)]
    pub goals: Vec<String>,
    #[serde(default)]
    pub excludes: Vec<String>,
    #[serde(default)]
    pub stages: Vec<String>,
}

impl HumanProcedureSeed {
    pub fn draft(&self, source: SourceObservationId) -> Option<ProcedureDraft> {
        use super::{ConstraintExpr, ConstraintField, ConstraintValue};
        let stage = if self.stage.trim().is_empty() {
            "implement".to_owned()
        } else {
            self.stage.trim().to_owned()
        };
        let stages = if self.stages.is_empty() {
            vec!["Review repository evidence and refine steps on next maintenance pass.".into()]
        } else {
            self.stages.clone()
        };
        let goals = if self.goals.is_empty() {
            vec![self.title.trim().to_owned()]
        } else {
            self.goals.clone()
        };
        let draft = ProcedureDraft {
            scope: ProcedureScope::Repository {
                repository_id: self.repository_instance_id,
            },
            title: self.title.trim().to_owned(),
            summary: self.description.trim().to_owned(),
            kind: self.kind,
            when: ProcedureWhen {
                goals,
                targets: Vec::new(),
                signals: Vec::new(),
                stage,
                requires: Vec::new(),
                excludes: self.excludes.clone(),
            },
            condition_ir_version: 1,
            applicability_expr: ConstraintExpr::Eq {
                field: ConstraintField::RevisionActive,
                value: ConstraintValue::Boolean(true),
            },
            avoid_expr: ConstraintExpr::Eq {
                field: ConstraintField::RevisionActive,
                value: ConstraintValue::Boolean(false),
            },
            completion_expr: ConstraintExpr::Eq {
                field: ConstraintField::RevisionActive,
                value: ConstraintValue::Boolean(false),
            },
            stage_alignment: None,
            actions: ProcedureActions {
                stages,
                branches: Vec::new(),
                avoid: Vec::new(),
            },
            done: ProcedureDone {
                success: vec!["Procedure steps completed and verified in repository.".into()],
                abort: vec!["Stop if scope or preconditions do not match current task.".into()],
                verify: vec!["Run repository test or verification command.".into()],
            },
            pitfalls: Vec::new(),
            evidence_refs: vec![source.to_string()],
            support_revision_refs: Vec::new(),
        };
        draft.validate().ok()?;
        Some(draft)
    }

    pub fn canonical(
        &self,
        proposal_id: RevisionProposalId,
        revision: RevisionId,
    ) -> Option<String> {
        serde_json::to_string(&(HUMAN_PROCEDURE_SEED_MANIFEST, proposal_id, revision, self)).ok()
    }

    pub fn capture_matches(
        &self,
        proposal_id: RevisionProposalId,
        revision: RevisionId,
        receipt: &SourceReceipt,
        observation: &SourceObservation,
    ) -> bool {
        receipt.task_id.is_none()
            && receipt.repository_instance_id == Some(self.repository_instance_id)
            && receipt.worktree_instance_id.is_none()
            && self
                .canonical(proposal_id, revision)
                .is_some_and(|canonical| {
                    human_capture_matches(
                        (proposal_id, revision),
                        &canonical,
                        &format!("human-proc-seed-{proposal_id}-{revision}"),
                        "human-procedure-seed",
                        HUMAN_PROCEDURE_SEED_MANIFEST,
                        receipt,
                        observation,
                    )
                })
    }
}

/// Both variants share one reservation/commit path. The old correction encoding stays unchanged.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(untagged)]
pub enum HumanAtomAuthoring {
    Correct(HumanAtomCorrection),
    Create(HumanAtomCreation),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HumanAuthoringTarget {
    Correct(AtomId, RevisionId),
    Create(HumanCreationScope),
}

impl HumanAtomAuthoring {
    pub fn target(&self) -> HumanAuthoringTarget {
        match self {
            Self::Correct(value) => {
                HumanAuthoringTarget::Correct(value.atom_id, value.base_revision_id)
            }
            Self::Create(value) => HumanAuthoringTarget::Create(value.scope),
        }
    }

    pub fn scope(&self, base: Option<&Atom>) -> Option<AtomScope> {
        match self {
            Self::Correct(value) => base
                .filter(|base| {
                    base.atom_id == value.atom_id
                        && base.revision_id == value.base_revision_id
                        && HumanAtomCorrection::eligible_base(base)
                })
                .map(|base| base.scope.clone()),
            Self::Create(value) => Some(value.scope.into()),
        }
    }

    pub fn operation(&self) -> ProposalOperation {
        match self {
            Self::Correct(_) => ProposalOperation::Replace,
            Self::Create(_) => ProposalOperation::Create,
        }
    }

    pub fn payload(
        &self,
        base: Option<&Atom>,
        source: SourceObservationId,
        recorded_at_us: i64,
    ) -> Option<AtomProposalPayload> {
        match self {
            Self::Correct(value) => Some(AtomProposalPayload::Replace {
                draft: value.draft(base?, source)?,
            }),
            Self::Create(value) => Some(AtomProposalPayload::Create {
                draft: value.draft(source, recorded_at_us)?,
            }),
        }
    }

    pub fn from_pending(proposal: &RevisionProposal) -> Option<Self> {
        if proposal.status != ProposalStatus::Pending
            || proposal.created_by != ProposalCreatedBy::User
            || proposal.eligibility != ProposalEligibility::ManualRequired
            || proposal.parent_proposal_revision_id.is_some()
        {
            return None;
        }
        if proposal.operation == ProposalOperation::Replace {
            return HumanAtomCorrection::from_pending(proposal).map(Self::Correct);
        }
        Self::creation_for_review(proposal).map(Self::Create)
    }

    pub fn creation_scope_for_review(proposal: &RevisionProposal) -> Option<HumanCreationScope> {
        Self::creation_for_review(proposal).map(|value| value.scope)
    }

    fn creation_for_review(proposal: &RevisionProposal) -> Option<HumanAtomCreation> {
        if proposal.operation != ProposalOperation::Create
            || proposal.target_id.is_some()
            || proposal.base_revision_id.is_some()
            || proposal.created_by != ProposalCreatedBy::User
            || proposal.eligibility != ProposalEligibility::ManualRequired
        {
            return None;
        }
        let ProposalPayload::Atom(payload) = &proposal.payload else {
            return None;
        };
        let AtomProposalPayload::Create { draft } = payload.as_ref() else {
            return None;
        };
        if draft.evidence_refs != proposal.evidence_refs
            || draft.evidence_refs != proposal.source_cohort_refs
        {
            return None;
        }
        HumanAtomCreation::from_draft(draft, proposal.created_at_us)
    }

    pub fn capture_identity(&self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::Correct(_) => (
                "human-correction",
                "human-correct",
                HUMAN_CORRECTION_MANIFEST,
            ),
            Self::Create(_) => ("human-creation", "human-create", HUMAN_CREATION_MANIFEST),
        }
    }

    pub fn canonical(
        &self,
        proposal_id: RevisionProposalId,
        revision: RevisionId,
    ) -> Option<String> {
        serde_json::to_string(&(self.capture_identity().2, proposal_id, revision, self)).ok()
    }

    pub fn read_canonical(
        bytes: &[u8],
        proposal_id: RevisionProposalId,
        revision: RevisionId,
    ) -> Option<Self> {
        let (_, _, _, intent): (String, RevisionProposalId, RevisionId, Self) =
            serde_json::from_slice(bytes).ok()?;
        (intent.canonical(proposal_id, revision)?.as_bytes() == bytes).then_some(intent)
    }

    pub fn exact_capture(receipt: &SourceReceipt) -> bool {
        receipt.archive_mode == SourceArchiveMode::Exact
            && receipt.protected_secret_digest.is_none()
            && receipt.redaction_spans.is_empty()
            && receipt.protected_length == receipt.original_length
    }

    pub fn capture_matches(
        &self,
        scope: &AtomScope,
        proposal_id: RevisionProposalId,
        revision: RevisionId,
        receipt: &SourceReceipt,
        observation: &SourceObservation,
    ) -> bool {
        let (instance, record, manifest) = self.capture_identity();
        receipt.task_id == scope.task_id()
            && receipt.repository_instance_id == scope.repository_id()
            && receipt.worktree_instance_id == scope.worktree_id()
            && self
                .canonical(proposal_id, revision)
                .is_some_and(|canonical| {
                    human_capture_matches(
                        (proposal_id, revision),
                        &canonical,
                        &format!("{record}-{proposal_id}-{revision}"),
                        instance,
                        manifest,
                        receipt,
                        observation,
                    )
                })
    }
}

/// Only the displayed coverage, with no inventory identifiers or protected CAS locators.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WebProcedureCoverage {
    inventory_count: usize,
    present_assets: u32,
    unobserved_sources: u32,
    unknown_contracts: u32,
    equivalent_levels: Vec<CapabilityEvidenceLevel>,
    incremental_base_revision: Option<RevisionId>,
    omissions: Vec<CapabilityCoverageOmission>,
    likely_redundant: bool,
}

impl WebProcedureCoverage {
    fn from_summary(value: &CapabilityCoverageSummary) -> Option<Self> {
        value.validate().then(|| Self {
            inventory_count: value.inventory_refs.len(),
            present_assets: value.present_assets,
            unobserved_sources: value.unobserved_sources,
            unknown_contracts: value.unknown_contracts,
            equivalent_levels: value
                .equivalent_assets
                .iter()
                .map(|asset| asset.level)
                .collect(),
            incremental_base_revision: value.incremental_base_revision,
            omissions: value.omissions.clone(),
            likely_redundant: value.likely_redundant,
        })
    }

    fn permits_manual(&self, operation: ProposalOperation) -> bool {
        self.inventory_count <= 8
            && self.equivalent_levels.len() <= 64
            && self.unknown_contracts <= self.present_assets
            && self.omissions.windows(2).all(|pair| pair[0] < pair[1])
            && (operation != ProposalOperation::Create
                || !self
                    .equivalent_levels
                    .contains(&CapabilityEvidenceLevel::OutcomeSupported))
    }
}

impl From<ProcedureScope> for AtomScope {
    fn from(scope: ProcedureScope) -> Self {
        match scope {
            ProcedureScope::Worktree {
                repository_id,
                worktree_id,
            } => AtomScope::Worktree {
                repository_instance_id: repository_id,
                worktree_instance_id: worktree_id,
            },
            ProcedureScope::Repository { repository_id } => AtomScope::Repository {
                repository_instance_id: repository_id,
            },
            ProcedureScope::Global => AtomScope::Global,
        }
    }
}

impl WebAcceptanceIntent {
    pub fn scope(proposal: &RevisionProposal) -> Option<AtomScope> {
        if !proposal.status.is_open()
            || (proposal.eligibility == ProposalEligibility::AutoEligibleFull
                && !matches!(proposal.payload, ProposalPayload::Procedure(_)))
        {
            return None;
        }
        match &proposal.payload {
            ProposalPayload::Atom(payload) => match payload.as_ref() {
                AtomProposalPayload::Create { draft }
                    if proposal.operation == ProposalOperation::Create
                        && proposal.eligibility == ProposalEligibility::ManualRequired
                        && (draft.scope.is_local()
                            || proposal.web_global_creation_draft().is_some()) =>
                {
                    Some(draft.scope.clone())
                }
                AtomProposalPayload::Replace { draft }
                    if proposal.operation == ProposalOperation::Replace
                        && proposal.eligibility == ProposalEligibility::ManualRequired
                        && (draft.scope.is_local()
                            || proposal.atom_support_replacement().is_some()) =>
                {
                    Some(draft.scope.clone())
                }
                AtomProposalPayload::Deprecate { .. }
                    if proposal.support_deprecation_validation().is_some() =>
                {
                    Some(AtomScope::Global)
                }
                AtomProposalPayload::Merge { draft, .. }
                    if proposal.operation == ProposalOperation::Merge && draft.scope.is_local() =>
                {
                    Some(draft.scope.clone())
                }
                _ => None,
            },
            ProposalPayload::CoreMembership(payload)
                if !matches!(
                    payload.as_ref(),
                    CoreMembershipProposalPayload::ResolveConflict { .. }
                ) =>
            {
                Some(payload.scope_identity().atom_scope())
            }
            ProposalPayload::Procedure(payload) if proposal.operation == payload.operation() => {
                payload.draft().map(|draft| draft.scope.into())
            }
            _ => None,
        }
    }

    pub fn for_review(
        proposal: &RevisionProposal,
        frontier: u64,
        coverage: Option<&CapabilityCoverageSummary>,
    ) -> Option<Self> {
        let procedure_coverage = match coverage {
            Some(value) => Some(Box::new(WebProcedureCoverage::from_summary(value)?)),
            None => None,
        };
        Some(Self {
            reviewed_frontier: frontier,
            review_digest: Self::digest(proposal, frontier, procedure_coverage.as_deref())?,
            procedure_coverage,
            atom_edit: None,
            procedure_edit: None,
            reauthorization: None,
            keep_core_atom: None,
            deprecated_atom_scope: None,
            deprecated_procedure_scope: None,
        })
    }

    pub fn for_atom_deprecation(
        proposal: &RevisionProposal,
        frontier: u64,
        scope: AtomScope,
    ) -> Option<Self> {
        let review_digest = Self::atom_deprecation_digest(proposal, frontier, &scope)?;
        Some(Self {
            reviewed_frontier: frontier,
            review_digest,
            procedure_coverage: None,
            atom_edit: None,
            procedure_edit: None,
            reauthorization: None,
            keep_core_atom: None,
            deprecated_atom_scope: Some(scope),
            deprecated_procedure_scope: None,
        })
    }

    pub fn for_procedure_deprecation(
        proposal: &RevisionProposal,
        frontier: u64,
        scope: ProcedureScope,
    ) -> Option<Self> {
        let review_digest = Self::procedure_deprecation_digest(proposal, frontier, &scope)?;
        Some(Self {
            reviewed_frontier: frontier,
            review_digest,
            procedure_coverage: None,
            atom_edit: None,
            procedure_edit: None,
            reauthorization: None,
            keep_core_atom: None,
            deprecated_atom_scope: None,
            deprecated_procedure_scope: Some(scope),
        })
    }

    fn procedure_deprecation_digest(
        proposal: &RevisionProposal,
        frontier: u64,
        scope: &ProcedureScope,
    ) -> Option<[u8; 32]> {
        if frontier == 0
            || !proposal.status.is_open()
            || proposal.eligibility != ProposalEligibility::ManualRequired
            || proposal.operation != ProposalOperation::Deprecate
            || !matches!(
                &proposal.payload,
                ProposalPayload::Procedure(payload)
                    if matches!(payload.as_ref(), ProcedureProposalPayload::Deprecate { .. })
            )
        {
            return None;
        }
        proposal_review_digest(
            frontier,
            ("deprecate_procedure", proposal, scope),
            proposal.base_revision_id,
        )
    }

    fn atom_deprecation_digest(
        proposal: &RevisionProposal,
        frontier: u64,
        scope: &AtomScope,
    ) -> Option<[u8; 32]> {
        if frontier == 0
            || !proposal.status.is_open()
            || proposal.eligibility != ProposalEligibility::ManualRequired
            || proposal.operation != ProposalOperation::Deprecate
            || !scope.is_local()
            || !matches!(
                &proposal.payload,
                ProposalPayload::Atom(payload)
                    if matches!(payload.as_ref(), AtomProposalPayload::Deprecate { .. })
            )
        {
            return None;
        }
        proposal_review_digest(
            frontier,
            ("deprecate", proposal, scope),
            proposal.base_revision_id,
        )
    }

    pub fn core_conflict_digest(proposal: &RevisionProposal, frontier: u64) -> Option<[u8; 32]> {
        proposal.core_conflict()?;
        if frontier == 0
            || !proposal.status.is_open()
            || proposal.eligibility != ProposalEligibility::ManualRequired
        {
            return None;
        }
        proposal_review_digest(
            frontier,
            ("resolve_core_conflict", proposal),
            proposal.base_revision_id,
        )
    }

    pub fn for_core_conflict(
        proposal: &RevisionProposal,
        frontier: u64,
        keep: RevisionId,
    ) -> Option<Self> {
        let intent = Self {
            reviewed_frontier: frontier,
            review_digest: Self::core_conflict_digest(proposal, frontier)?,
            procedure_coverage: None,
            atom_edit: None,
            procedure_edit: None,
            reauthorization: None,
            keep_core_atom: Some(keep),
            deprecated_atom_scope: None,
            deprecated_procedure_scope: None,
        };
        intent.core_conflict_loser(proposal)?;
        Some(intent)
    }

    pub fn core_conflict_loser(&self, proposal: &RevisionProposal) -> Option<RevisionId> {
        let (left, right, _) = proposal.core_conflict()?;
        match self.keep_core_atom? {
            keep if keep == left => Some(right),
            keep if keep == right => Some(left),
            _ => None,
        }
    }

    pub fn for_reauthorization(
        proposal: &RevisionProposal,
        frontier: u64,
        reference: &ObjectReauthorizationRef,
        coverage: Option<&CapabilityCoverageSummary>,
    ) -> Option<Self> {
        let mut intent = Self {
            reviewed_frontier: frontier,
            review_digest: [0; 32],
            procedure_coverage: match coverage {
                Some(value) => Some(Box::new(WebProcedureCoverage::from_summary(value)?)),
                None => None,
            },
            atom_edit: None,
            procedure_edit: None,
            reauthorization: Some(Box::new(reference.clone())),
            keep_core_atom: None,
            deprecated_atom_scope: None,
            deprecated_procedure_scope: None,
        };
        intent.review_digest = intent.reauthorization_digest(proposal, reference)?;
        Some(intent)
    }

    fn reauthorization_scope(
        proposal: &RevisionProposal,
        target: ObjectDeletionTarget,
    ) -> Option<AtomScope> {
        if proposal.eligibility != ProposalEligibility::ManualRequired
            || !proposal.status.is_open()
            || proposal.operation != ProposalOperation::Create
            || proposal.base_revision_id.is_some()
            || proposal.target_id.is_some()
        {
            return None;
        }
        match (target, &proposal.payload) {
            (ObjectDeletionTarget::Atom { .. }, ProposalPayload::Atom(payload)) => {
                let AtomProposalPayload::Create { draft } = payload.as_ref() else {
                    return None;
                };
                if draft.scope.is_local() {
                    Some(draft.scope.clone())
                } else if !draft.supports_revision_refs.is_empty() {
                    Some(AtomScope::Global)
                } else {
                    None
                }
            }
            (ObjectDeletionTarget::Procedure { .. }, ProposalPayload::Procedure(_))
            | (ObjectDeletionTarget::CoreMembership { .. }, ProposalPayload::CoreMembership(_)) => {
                Self::scope(proposal)
            }
            _ => None,
        }
    }

    fn reauthorization_digest(
        &self,
        proposal: &RevisionProposal,
        reference: &ObjectReauthorizationRef,
    ) -> Option<[u8; 32]> {
        Self::reauthorization_scope(proposal, reference.target)?;
        let coverage = self.procedure_coverage.as_deref();
        if self.reviewed_frontier == 0
            || self.edit().is_some()
            || reference.deletion_generation == 0
            || reference.purge_job_audit_ref.is_empty()
            || !Self::manual_coverage_valid(proposal, coverage)
        {
            return None;
        }
        proposal_review_digest(
            self.reviewed_frontier,
            ("reauthorize", proposal, reference, coverage),
            proposal.base_revision_id,
        )
    }

    pub fn digest_hex(&self) -> String {
        hex(&self.review_digest)
    }

    pub fn for_atom_edit(
        proposal: &RevisionProposal,
        frontier: u64,
        edit: Box<WebAtomEdit>,
    ) -> Option<Self> {
        let review_digest = Self::edit_digest(proposal, frontier, &edit)?;
        Some(Self {
            reviewed_frontier: frontier,
            review_digest,
            procedure_coverage: None,
            atom_edit: Some(edit),
            procedure_edit: None,
            reauthorization: None,
            keep_core_atom: None,
            deprecated_atom_scope: None,
            deprecated_procedure_scope: None,
        })
    }

    pub fn for_procedure_edit(
        proposal: &RevisionProposal,
        frontier: u64,
        edit: Box<WebProcedureEdit>,
        coverage: &CapabilityCoverageSummary,
    ) -> Option<Self> {
        let coverage = Box::new(WebProcedureCoverage::from_summary(coverage)?);
        Some(Self {
            reviewed_frontier: frontier,
            review_digest: Self::procedure_edit_digest(proposal, frontier, &edit, &coverage)?,
            procedure_coverage: Some(coverage),
            atom_edit: None,
            procedure_edit: Some(edit),
            reauthorization: None,
            keep_core_atom: None,
            deprecated_atom_scope: None,
            deprecated_procedure_scope: None,
        })
    }

    pub fn procedure_edit_digest(
        proposal: &RevisionProposal,
        frontier: u64,
        edit: &WebProcedureEdit,
        coverage: &WebProcedureCoverage,
    ) -> Option<[u8; 32]> {
        if frontier == 0 || !coverage.permits_manual(proposal.operation) {
            return None;
        }
        proposal_review_digest(
            frontier,
            (
                "edit_and_accept",
                proposal,
                edit.edited_draft(proposal)?,
                coverage,
            ),
            proposal.base_revision_id,
        )
    }

    pub fn edit(&self) -> Option<WebProposalEdit<'_>> {
        self.atom_edit
            .as_deref()
            .map(WebProposalEdit::Atom)
            .or_else(|| {
                self.procedure_edit
                    .as_deref()
                    .map(WebProposalEdit::Procedure)
            })
    }

    fn edit_digest(
        proposal: &RevisionProposal,
        frontier: u64,
        edit: &WebAtomEdit,
    ) -> Option<[u8; 32]> {
        if frontier == 0 {
            return None;
        }
        let edited = edit.edited_draft(proposal)?;
        proposal_review_digest(
            frontier,
            ("edit_and_accept", proposal, edited),
            proposal.base_revision_id,
        )
    }

    pub fn is_plain_global_creation(&self, proposal: &RevisionProposal) -> bool {
        self.reauthorization.is_none()
            && self.edit().is_none()
            && self.procedure_coverage.is_none()
            && self.deprecated_atom_scope.is_none()
            && self.deprecated_procedure_scope.is_none()
            && proposal.web_global_creation_draft().is_some()
    }

    pub fn reviewed_scope(&self, original: &RevisionProposal) -> Option<AtomScope> {
        if let Some(scope) = &self.deprecated_atom_scope {
            if self.deprecated_procedure_scope.is_some() {
                return None;
            }
            Self::atom_deprecation_digest(original, self.reviewed_frontier, scope)?;
            Some(scope.clone())
        } else if let Some(scope) = &self.deprecated_procedure_scope {
            Self::procedure_deprecation_digest(original, self.reviewed_frontier, scope)?;
            Some((*scope).into())
        } else if self.keep_core_atom.is_some() {
            self.core_conflict_loser(original)?;
            original
                .core_conflict()
                .map(|(_, _, scope)| scope.atom_scope())
        } else if let Some(reference) = &self.reauthorization {
            Self::reauthorization_scope(original, reference.target)
        } else if self.atom_edit.is_some() {
            WebAtomEdit::draft(original).map(|draft| draft.scope.clone())
        } else {
            Self::scope(original)
        }
    }

    pub fn matches_reviewed(
        &self,
        original: &RevisionProposal,
        reviewed: &RevisionProposal,
    ) -> bool {
        match self.edit() {
            Some(edit) => {
                original.validate_edit_candidate(reviewed).is_ok()
                    && edit.payload(original).as_ref() == Some(&reviewed.payload)
            }
            None => original == reviewed,
        }
    }

    fn digest(
        proposal: &RevisionProposal,
        frontier: u64,
        coverage: Option<&WebProcedureCoverage>,
    ) -> Option<[u8; 32]> {
        #[derive(Serialize)]
        struct Review<'a> {
            proposal: &'a RevisionProposal,
            plain_accept_eligible: bool,
            merge_and_accept_eligible: bool,
            #[serde(skip_serializing_if = "Option::is_none")]
            capability_coverage: Option<&'a WebProcedureCoverage>,
        }
        if frontier == 0 {
            return None;
        }
        Self::scope(proposal)?;
        if !Self::manual_coverage_valid(proposal, coverage) {
            return None;
        }
        let merge = proposal.operation == ProposalOperation::Merge;
        let review = Review {
            proposal,
            plain_accept_eligible: !merge,
            merge_and_accept_eligible: merge,
            capability_coverage: coverage,
        };
        // The original base and Core anchor are immutable revisions bound by the proposal, not re-encoded presentation.
        proposal_review_digest(frontier, review, proposal.base_revision_id)
    }

    fn manual_coverage_valid(
        proposal: &RevisionProposal,
        coverage: Option<&WebProcedureCoverage>,
    ) -> bool {
        match (&proposal.payload, coverage) {
            (ProposalPayload::Procedure(payload), None)
                if matches!(payload.as_ref(), ProcedureProposalPayload::Deprecate { .. }) =>
            {
                true
            }
            (ProposalPayload::Procedure(payload), Some(_))
                if matches!(payload.as_ref(), ProcedureProposalPayload::Deprecate { .. }) =>
            {
                false
            }
            (ProposalPayload::Procedure(_), Some(value)) => {
                value.permits_manual(proposal.operation)
            }
            (ProposalPayload::Procedure(_), None) | (_, Some(_)) => false,
            _ => true,
        }
    }

    pub fn canonical(&self, proposal: &RevisionProposal) -> Option<String> {
        if self.atom_edit.is_some() && self.procedure_edit.is_some() {
            return None;
        }
        let (action, digest) = if let Some(scope) = &self.deprecated_atom_scope {
            if self.deprecated_procedure_scope.is_some()
                || self.keep_core_atom.is_some()
                || self.reauthorization.is_some()
                || self.edit().is_some()
                || self.procedure_coverage.is_some()
            {
                return None;
            }
            (
                "accept",
                Self::atom_deprecation_digest(proposal, self.reviewed_frontier, scope)?,
            )
        } else if let Some(scope) = &self.deprecated_procedure_scope {
            if self.keep_core_atom.is_some()
                || self.reauthorization.is_some()
                || self.edit().is_some()
                || self.procedure_coverage.is_some()
            {
                return None;
            }
            (
                "accept",
                Self::procedure_deprecation_digest(proposal, self.reviewed_frontier, scope)?,
            )
        } else {
            match (
                self.keep_core_atom,
                self.reauthorization.as_deref(),
                self.edit(),
            ) {
                (Some(_), None, None) if self.procedure_coverage.is_none() => {
                    self.core_conflict_loser(proposal)?;
                    (
                        "resolve_core_conflict",
                        Self::core_conflict_digest(proposal, self.reviewed_frontier)?,
                    )
                }
                (Some(_), _, _) => return None,
                (None, Some(reference), None) => (
                    "reauthorize",
                    self.reauthorization_digest(proposal, reference)?,
                ),
                (None, Some(_), Some(_)) => return None,
                (None, None, Some(WebProposalEdit::Atom(edit)))
                    if self.procedure_coverage.is_none() =>
                {
                    (
                        "edit_and_accept",
                        Self::edit_digest(proposal, self.reviewed_frontier, edit)?,
                    )
                }
                (None, None, Some(WebProposalEdit::Atom(_))) => return None,
                (None, None, Some(WebProposalEdit::Procedure(edit))) => (
                    "edit_and_accept",
                    Self::procedure_edit_digest(
                        proposal,
                        self.reviewed_frontier,
                        edit,
                        self.procedure_coverage.as_deref()?,
                    )?,
                ),
                (None, None, None) => (
                    if proposal.core_replacement_atom().is_some() {
                        "replace_core"
                    } else if proposal.core_withdrawal().is_some() {
                        "withdraw_core"
                    } else {
                        "accept"
                    },
                    Self::digest(
                        proposal,
                        self.reviewed_frontier,
                        self.procedure_coverage.as_deref(),
                    )?,
                ),
            }
        };
        if digest != self.review_digest {
            return None;
        }
        serde_json::to_string(&(
            WEB_ACCEPTANCE_EVENT_MANIFEST_REF,
            action,
            proposal.proposal_id,
            proposal.proposal_revision_id,
            hex(&proposal.fingerprint),
            self,
        ))
        .ok()
    }

    pub fn read_canonical(bytes: &[u8], proposal: &RevisionProposal) -> Option<Self> {
        type Record = (
            String,
            String,
            RevisionProposalId,
            RevisionId,
            String,
            WebAcceptanceIntent,
        );
        let (_, _, _, _, _, intent): Record = serde_json::from_slice(bytes).ok()?;
        (intent.canonical(proposal)?.as_bytes() == bytes).then_some(intent)
    }

    pub fn record_identity(&self, source: &RevisionProposal) -> String {
        let id = source.proposal_id;
        let revision = source.proposal_revision_id;
        match self
            .core_conflict_loser(source)
            .or_else(|| source.core_member_base().map(|(_, _, atom, _)| atom))
        {
            Some(atom) => Self::withdrawal_record_identity(atom, id, revision),
            None => format!("web-accept-{id}-{revision}"),
        }
    }

    pub fn withdrawal_record_identity(
        atom: RevisionId,
        id: RevisionProposalId,
        revision: RevisionId,
    ) -> String {
        format!("web-withdraw-core-{atom}-{id}-{revision}")
    }

    pub fn capture_matches(
        &self,
        source: &RevisionProposal,
        receipt: &SourceReceipt,
        observation: &SourceObservation,
    ) -> bool {
        self.reviewed_scope(source).is_some_and(|scope| {
            receipt.task_id == scope.task_id()
                && receipt.repository_instance_id == scope.repository_id()
                && receipt.worktree_instance_id == scope.worktree_id()
        }) && self.canonical(source).is_some_and(|canonical| {
            human_capture_matches(
                (source.proposal_id, source.proposal_revision_id),
                &canonical,
                &self.record_identity(source),
                "web-acceptance",
                WEB_ACCEPTANCE_EVENT_MANIFEST_REF,
                receipt,
                observation,
            )
        })
    }
}

fn human_capture_matches(
    (proposal_id, revision): (RevisionProposalId, RevisionId),
    canonical: &str,
    record_identity: &str,
    instance_prefix: &str,
    manifest: &str,
    receipt: &SourceReceipt,
    observation: &SourceObservation,
) -> bool {
    receipt.eligible_event_manifest_ref == manifest
        && receipt.identity_domain == manifest
        && receipt.adapter_manifest_ref == manifest
        && receipt.source_instance_id.as_str() == format!("{instance_prefix}:{proposal_id}")
        && receipt.source_revision.as_str() == revision.to_string()
        && receipt.source_record_identity.as_str() == record_identity
        && receipt.source_ref == proposal_id.to_string()
        && receipt.source_session_ref == "human-governance"
        && receipt.source_sequence == 1
        && receipt.source_sequence_origin == Some(1)
        && receipt.identity_strength == IdentityStrength::StableNative
        && receipt.source_kind == EvidenceSourceKind::Other
        && receipt.adapter_revision == 1
        && receipt.parser_revision == 1
        && receipt.canonicalization_revision == 1
        && receipt.capture_completeness == CaptureCompleteness::Complete
        && observation.capture_completeness == CaptureCompleteness::Complete
        && observation.source_role == SourceRole::User
        && observation.content_trust == ContentTrust::UserStatement
        && observation.observation_role == ObservationRole::Message
        && receipt.archive_mode == SourceArchiveMode::Exact
        && receipt.protected_secret_digest.is_none()
        && receipt.redaction_spans.is_empty()
        && receipt.protected_length == canonical.len() as u64
        && receipt.original_length == canonical.len() as u64
        && payload_fingerprint(1, canonical.as_bytes(), None)
            .is_ok_and(|expected| observation.payload_fingerprint == hex(&expected))
}

pub const MECHANICAL_FORGETTING_REASON_PREFIX: &str = "dream_mechanical_";
pub const MECHANICAL_FORGETTING_EXPIRED_REASON: &str = "dream_mechanical_expired";
pub const MECHANICAL_FORGETTING_DEFERRED_LIMIT_REASON: &str = "dream_mechanical_deferred_limit";

pub fn is_mechanical_forgetting_reason(reason: &str) -> bool {
    matches!(
        reason,
        MECHANICAL_FORGETTING_EXPIRED_REASON | MECHANICAL_FORGETTING_DEFERRED_LIMIT_REASON
    )
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposalTargetKind {
    Procedure,
    Atom,
    CoreMembership,
}

impl ProposalTargetKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Procedure => "procedure",
            Self::Atom => "atom",
            Self::CoreMembership => "core_membership",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "kind",
    content = "id",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum ProposalTargetId {
    Procedure(ProcedureId),
    Atom(AtomId),
    CoreMembership(CoreMembershipId),
}

impl ProposalTargetId {
    const fn kind(self) -> ProposalTargetKind {
        match self {
            Self::Procedure(_) => ProposalTargetKind::Procedure,
            Self::Atom(_) => ProposalTargetKind::Atom,
            Self::CoreMembership(_) => ProposalTargetKind::CoreMembership,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposalOperation {
    Create,
    Replace,
    Merge,
    Split,
    Deprecate,
    Reclassify,
}

impl ProposalOperation {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Replace => "replace",
            Self::Merge => "merge",
            Self::Split => "split",
            Self::Deprecate => "deprecate",
            Self::Reclassify => "reclassify",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum AtomProposalPayload {
    Create {
        draft: AtomDraft,
    },
    Replace {
        draft: AtomDraft,
    },
    Merge {
        draft: AtomDraft,
        merged_revision_refs: Vec<RevisionId>,
    },
    Split {
        drafts: Vec<AtomDraft>,
    },
    Deprecate {
        reason: String,
    },
    Reclassify {
        draft: AtomDraft,
    },
}

impl AtomProposalPayload {
    pub const fn operation(&self) -> ProposalOperation {
        match self {
            Self::Create { .. } => ProposalOperation::Create,
            Self::Replace { .. } => ProposalOperation::Replace,
            Self::Merge { .. } => ProposalOperation::Merge,
            Self::Split { .. } => ProposalOperation::Split,
            Self::Deprecate { .. } => ProposalOperation::Deprecate,
            Self::Reclassify { .. } => ProposalOperation::Reclassify,
        }
    }

    pub fn validate(&self) -> Result<(), SemanticError> {
        match self {
            Self::Create { draft } | Self::Replace { draft } | Self::Reclassify { draft } => {
                draft.validate_unprivileged()
            }
            Self::Merge {
                draft,
                merged_revision_refs,
            } => {
                draft.validate_unprivileged()?;
                if merged_revision_refs.len() < 2
                    || merged_revision_refs.len() > MAX_REFS
                    || !strictly_sorted(merged_revision_refs)
                {
                    return Err(SemanticError::InvalidProposal);
                }
                Ok(())
            }
            Self::Split { drafts } => {
                if !(2..=MAX_SPLIT_OUTPUTS).contains(&drafts.len()) {
                    return Err(SemanticError::InvalidProposal);
                }
                for draft in drafts {
                    draft.validate_unprivileged()?;
                }
                Ok(())
            }
            Self::Deprecate { reason } => {
                if valid_review_text(reason) {
                    Ok(())
                } else {
                    Err(SemanticError::InvalidProposal)
                }
            }
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "kind",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum ProposalPayload {
    Atom(Box<AtomProposalPayload>),
    Procedure(Box<ProcedureProposalPayload>),
    CoreMembership(Box<CoreMembershipProposalPayload>),
    ReservedTarget {
        schema_version: u32,
        summary: String,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum ProcedureProposalPayload {
    Create {
        draft: ProcedureDraft,
    },
    Replace {
        draft: ProcedureDraft,
    },
    Merge {
        draft: ProcedureDraft,
        merged_revision_refs: Vec<RevisionId>,
    },
    Deprecate {
        reason: String,
    },
}

impl ProcedureProposalPayload {
    pub const fn operation(&self) -> ProposalOperation {
        match self {
            Self::Create { .. } => ProposalOperation::Create,
            Self::Replace { .. } => ProposalOperation::Replace,
            Self::Merge { .. } => ProposalOperation::Merge,
            Self::Deprecate { .. } => ProposalOperation::Deprecate,
        }
    }

    pub fn draft(&self) -> Option<&ProcedureDraft> {
        match self {
            Self::Create { draft } | Self::Replace { draft } | Self::Merge { draft, .. } => {
                Some(draft)
            }
            Self::Deprecate { .. } => None,
        }
    }

    pub fn merged_revision_refs(&self) -> Option<&[RevisionId]> {
        match self {
            Self::Merge {
                merged_revision_refs,
                ..
            } => Some(merged_revision_refs),
            _ => None,
        }
    }

    pub fn validate(&self) -> Result<(), SemanticError> {
        match self {
            Self::Create { draft } | Self::Replace { draft } => draft.validate(),
            Self::Merge {
                draft,
                merged_revision_refs,
            } => {
                draft.validate()?;
                if merged_revision_refs.len() < 2
                    || merged_revision_refs.len() > MAX_REFS
                    || !strictly_sorted(merged_revision_refs)
                {
                    return Err(SemanticError::InvalidProposal);
                }
                Ok(())
            }
            Self::Deprecate { reason } => {
                if valid_review_text(reason) {
                    Ok(())
                } else {
                    Err(SemanticError::InvalidProposal)
                }
            }
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum CoreMembershipProposalPayload {
    Create {
        atom_revision_id: RevisionId,
        scope_identity: CoreScopeIdentity,
    },
    Deprecate {
        atom_revision_id: RevisionId,
        scope_identity: CoreScopeIdentity,
        reason: String,
    },
    Replace {
        current_atom_revision_id: RevisionId,
        replacement_atom_revision_id: RevisionId,
        scope_identity: CoreScopeIdentity,
        reason: String,
    },
    DeclareConflict {
        left_atom_revision_id: RevisionId,
        right_atom_revision_id: RevisionId,
        scope_identity: CoreScopeIdentity,
    },
    ResolveConflict {
        left_atom_revision_id: RevisionId,
        right_atom_revision_id: RevisionId,
        scope_identity: CoreScopeIdentity,
    },
}

impl CoreMembershipProposalPayload {
    pub fn creation(&self) -> Option<(RevisionId, &CoreScopeIdentity)> {
        match self {
            Self::Create {
                atom_revision_id,
                scope_identity,
            } => Some((*atom_revision_id, scope_identity)),
            _ => None,
        }
    }

    pub fn operation(&self) -> ProposalOperation {
        match self {
            Self::Create { .. } | Self::DeclareConflict { .. } | Self::ResolveConflict { .. } => {
                ProposalOperation::Create
            }
            Self::Deprecate { .. } => ProposalOperation::Deprecate,
            Self::Replace { .. } => ProposalOperation::Replace,
        }
    }

    /// The old member's exact Atom; replacement does not retarget a stale member.
    pub fn current_member_atom(&self) -> Option<RevisionId> {
        match self {
            Self::Deprecate {
                atom_revision_id, ..
            } => Some(*atom_revision_id),
            Self::Replace {
                current_atom_revision_id,
                ..
            } => Some(*current_atom_revision_id),
            _ => None,
        }
    }

    pub fn replacement_atom(&self) -> Option<RevisionId> {
        match self {
            Self::Replace {
                replacement_atom_revision_id,
                ..
            } => Some(*replacement_atom_revision_id),
            _ => None,
        }
    }

    pub fn scope_identity(&self) -> &CoreScopeIdentity {
        match self {
            Self::Create { scope_identity, .. }
            | Self::Deprecate { scope_identity, .. }
            | Self::Replace { scope_identity, .. }
            | Self::DeclareConflict { scope_identity, .. }
            | Self::ResolveConflict { scope_identity, .. } => scope_identity,
        }
    }
}

impl ProposalPayload {
    pub fn validate_closed_edit(&self, edited: &Self) -> Result<(), SemanticError> {
        if valid_closed_edit(self, edited) {
            Ok(())
        } else {
            Err(SemanticError::InvalidProposal)
        }
    }

    pub fn atom_support_replacement(&self) -> Option<&AtomDraft> {
        let Self::Atom(payload) = self else {
            return None;
        };
        let AtomProposalPayload::Replace { draft } = payload.as_ref() else {
            return None;
        };
        (draft.scope == AtomScope::Global).then_some(draft)
    }

    pub fn procedure_support_replacement(&self) -> Option<&ProcedureDraft> {
        let Self::Procedure(payload) = self else {
            return None;
        };
        let ProcedureProposalPayload::Replace { draft } = payload.as_ref() else {
            return None;
        };
        (draft.scope == ProcedureScope::Global).then_some(draft)
    }

    /// A changed cohort may change only support edges. Ordinary body edits retain the existing rules.
    pub fn validate_support_replacement(&self, edited: &Self) -> Result<(), SemanticError> {
        if self.validate_closed_edit(edited).is_ok() {
            return Ok(());
        }
        if let (Some(base), Some(next)) = (
            self.procedure_support_replacement(),
            edited.procedure_support_replacement(),
        ) {
            next.validate()?;
            let mut same_cohort = next.clone();
            same_cohort
                .support_revision_refs
                .clone_from(&base.support_revision_refs);
            return if !next.support_revision_refs.is_empty()
                && next.support_revision_refs != base.support_revision_refs
                && same_cohort == *base
            {
                Ok(())
            } else {
                Err(SemanticError::InvalidProposal)
            };
        }
        let (Some(base), Some(next)) = (
            self.atom_support_replacement(),
            edited.atom_support_replacement(),
        ) else {
            return Err(SemanticError::InvalidProposal);
        };
        next.validate_unprivileged()?;
        if next.supports_revision_refs.is_empty()
            || next.supports_revision_refs == base.supports_revision_refs
        {
            return Err(SemanticError::InvalidProposal);
        }
        let mut same_cohort = next.clone();
        same_cohort
            .supports_revision_refs
            .clone_from(&base.supports_revision_refs);
        if same_cohort != *base {
            return Err(SemanticError::InvalidProposal);
        }
        Ok(())
    }

    fn validate(&self, target_kind: ProposalTargetKind) -> Result<(), SemanticError> {
        match (target_kind, self) {
            (ProposalTargetKind::Atom, Self::Atom(payload)) => payload.validate(),
            (ProposalTargetKind::Procedure, Self::Procedure(payload)) => payload.validate(),
            (ProposalTargetKind::CoreMembership, Self::CoreMembership(payload)) => {
                match payload.as_ref() {
                    CoreMembershipProposalPayload::DeclareConflict {
                        left_atom_revision_id,
                        right_atom_revision_id,
                        scope_identity,
                    } if left_atom_revision_id >= right_atom_revision_id
                        || *scope_identity != CoreScopeIdentity::Global =>
                    {
                        Err(SemanticError::InvalidProposal)
                    }
                    CoreMembershipProposalPayload::ResolveConflict {
                        left_atom_revision_id,
                        right_atom_revision_id,
                        ..
                    } if left_atom_revision_id == right_atom_revision_id => {
                        Err(SemanticError::InvalidProposal)
                    }
                    CoreMembershipProposalPayload::Replace {
                        current_atom_revision_id,
                        replacement_atom_revision_id,
                        ..
                    } if current_atom_revision_id == replacement_atom_revision_id => {
                        Err(SemanticError::InvalidProposal)
                    }
                    CoreMembershipProposalPayload::Deprecate { reason, .. }
                    | CoreMembershipProposalPayload::Replace { reason, .. }
                        if !valid_review_text(reason) =>
                    {
                        Err(SemanticError::InvalidProposal)
                    }
                    _ => Ok(()),
                }
            }
            (
                ProposalTargetKind::CoreMembership,
                Self::ReservedTarget {
                    schema_version: 1,
                    summary,
                },
            ) if valid_review_text(summary) => Ok(()),
            _ => Err(SemanticError::InvalidProposal),
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposalEligibility {
    ManualRequired,
    AutoEligible,
    AutoEligibleFull,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposalStatus {
    Pending,
    Validating,
    Accepted,
    Rejected,
    Deferred,
    Superseded,
}

impl ProposalStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Validating => "validating",
            Self::Accepted => "accepted",
            Self::Rejected => "rejected",
            Self::Deferred => "deferred",
            Self::Superseded => "superseded",
        }
    }

    pub const fn is_open(self) -> bool {
        matches!(self, Self::Pending | Self::Validating)
    }

    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Accepted | Self::Rejected | Self::Deferred | Self::Superseded
        )
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposalWaitingOn {
    NewEvidence,
    TargetRevisionChange,
    ObjectiveVerifier,
    ConflictResolution,
    ManualReview,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposalCreatedBy {
    System,
    User,
    Agent,
}

pub const CORE_AUTOMATIC_GATE_REVISION: u32 = 2;

/// Checks recorded at publication, not computed from the records' later state.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CoreAutomaticGateResults {
    pub validation_frontier: u64,
    pub current_active_atom: bool,
    pub exact_global_authorization: bool,
    pub applicability_valid: bool,
    pub validity_current: bool,
    pub conflict_free: bool,
    pub no_equivalent_member: bool,
    pub current_support_valid: bool,
    pub protected_observations_verified: u16,
}

impl CoreAutomaticGateResults {
    fn all_passed(&self) -> bool {
        self.validation_frontier != 0
            && self.current_active_atom
            && self.exact_global_authorization
            && self.applicability_valid
            && self.validity_current
            && self.conflict_free
            && self.no_equivalent_member
            && self.current_support_valid
            && (1..=crate::query::METADATA_READ_LIMIT)
                .contains(&self.protected_observations_verified)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ProposalAcceptanceAuthority {
    CurrentTaskExactMessage {
        user_source_observation_ref: crate::ids::SourceObservationId,
    },
    WebAcceptance {
        user_source_observation_ref: crate::ids::SourceObservationId,
        authorized_scope_ceiling: AtomScope,
        intent: WebAcceptanceIntent,
    },
    ObjectiveEvidence {
        user_source_observation_ref: crate::ids::SourceObservationId,
    },
    CoreAutomatic {
        user_source_observation_ref: crate::ids::SourceObservationId,
        atom_acceptance_revision_id: RevisionId,
        support_validation_revision_id: RevisionId,
        validator_revision: u32,
        ceiling: crate::config::PromotionLevel,
        validator_job_id: crate::ids::JobId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        gate_results: Option<CoreAutomaticGateResults>,
    },
    DeepDreamDescriptive {
        job_id: crate::ids::JobId,
        corroborating_refs: Vec<String>,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProposalAcceptance {
    pub reviewer_identity: String,
    pub acceptance_event_ref: String,
    pub reviewed_proposal_revision_id: RevisionId,
    pub reviewed_fingerprint: [u8; 32],
    pub accepted_target: AcceptedProposalTarget,
    pub authority_basis: ProposalAcceptanceAuthority,
    pub accepted_at_us: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AcceptedProposalTarget {
    Atom {
        atom_id: AtomId,
        atom_revision_id: RevisionId,
        structure_hash: [u8; 32],
    },
    CoreMembership {
        core_membership_id: CoreMembershipId,
        membership_revision_id: RevisionId,
    },
    CoreConflict,
    Procedure {
        procedure_id: ProcedureId,
        procedure_revision_id: RevisionId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        auto_full_audit: Option<Box<ProcedureAutoFullAudit>>,
    },
}

impl ProposalAcceptance {
    pub fn authorizes_exact_global_atom(&self, atom: &super::Atom) -> bool {
        use super::{AtomAuthority, AtomKind, AtomLifecycleStatus, UserAuthorizationMode};
        let Some(user) = atom.user_authorization_provenance.as_ref() else {
            return false;
        };
        let authorized = match &self.authority_basis {
            ProposalAcceptanceAuthority::WebAcceptance {
                user_source_observation_ref,
                authorized_scope_ceiling: AtomScope::Global,
                ..
            } if user.mode == UserAuthorizationMode::WebAcceptance => *user_source_observation_ref,
            _ => return false,
        };
        atom.scope == AtomScope::Global
            && atom.kind == AtomKind::Constraint
            && atom.authority == AtomAuthority::UserExplicit
            && atom.lifecycle_status == AtomLifecycleStatus::Active
            && user.authorized_scope_ceiling == AtomScope::Global
            && user.user_source_observation_ref == authorized
            && user.acceptance_event_ref.as_ref() == Some(&self.acceptance_event_ref)
            && self.accepted_atom().is_some_and(|(id, revision, digest)| {
                id == atom.atom_id
                    && revision == atom.revision_id
                    && atom.semantic_structure_hash() == Ok(digest)
            })
    }

    pub const fn accepted_atom(&self) -> Option<(AtomId, RevisionId, [u8; 32])> {
        match self.accepted_target {
            AcceptedProposalTarget::Atom {
                atom_id,
                atom_revision_id,
                structure_hash,
            } => Some((atom_id, atom_revision_id, structure_hash)),
            AcceptedProposalTarget::CoreMembership { .. }
            | AcceptedProposalTarget::CoreConflict
            | AcceptedProposalTarget::Procedure { .. } => None,
        }
    }
}

impl ProposalAcceptance {
    fn validate(&self) -> Result<(), SemanticError> {
        if !valid_identifier(&self.reviewer_identity)
            || !valid_identifier(&self.acceptance_event_ref)
            || self.accepted_at_us < 0
        {
            return Err(SemanticError::InvalidProposal);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RevisionProposal {
    pub proposal_id: RevisionProposalId,
    pub proposal_revision_id: RevisionId,
    pub parent_proposal_revision_id: Option<RevisionId>,
    pub target_kind: ProposalTargetKind,
    pub target_id: Option<ProposalTargetId>,
    pub base_revision_id: Option<RevisionId>,
    pub operation: ProposalOperation,
    pub payload: ProposalPayload,
    pub evidence_refs: Vec<String>,
    pub source_cohort_refs: Vec<String>,
    pub source_cohort_hash: [u8; 32],
    pub fingerprint: [u8; 32],
    pub eligibility: ProposalEligibility,
    pub status: ProposalStatus,
    pub waiting_on: Vec<ProposalWaitingOn>,
    pub review_reason: Option<String>,
    pub created_by: ProposalCreatedBy,
    pub acceptance: Option<ProposalAcceptance>,
    pub created_at_us: i64,
    pub reviewed_at_us: Option<i64>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct ClosedProposalEditIntent {
    schema_version: u32,
    original_proposal_id: RevisionProposalId,
    original_proposal_revision_id: RevisionId,
    original_fingerprint: [u8; 32],
    new_proposal: RevisionProposal,
}

impl ClosedProposalEditIntent {
    fn new(original: &RevisionProposal, new_proposal: RevisionProposal) -> Self {
        Self {
            schema_version: PROPOSAL_EDIT_INTENT_SCHEMA_VERSION,
            original_proposal_id: original.proposal_id,
            original_proposal_revision_id: original.proposal_revision_id,
            original_fingerprint: original.fingerprint,
            new_proposal,
        }
    }

    fn validate(&self, original: &RevisionProposal) -> Result<(), SemanticError> {
        original.validate()?;
        self.new_proposal.validate()?;
        if self.schema_version != PROPOSAL_EDIT_INTENT_SCHEMA_VERSION
            || self.original_proposal_id != original.proposal_id
            || self.original_proposal_revision_id != original.proposal_revision_id
            || self.original_fingerprint != original.fingerprint
            || !original.status.is_open()
            || self.new_proposal.proposal_id == original.proposal_id
            || self.new_proposal.proposal_revision_id == original.proposal_revision_id
            || self.new_proposal.parent_proposal_revision_id.is_some()
            || !matches!(
                self.new_proposal.target_kind,
                ProposalTargetKind::Atom | ProposalTargetKind::Procedure
            )
            || self.new_proposal.target_kind != original.target_kind
            || self.new_proposal.target_id != original.target_id
            || self.new_proposal.base_revision_id != original.base_revision_id
            || self.new_proposal.operation != original.operation
            || self.new_proposal.evidence_refs != original.evidence_refs
            || self.new_proposal.source_cohort_refs != original.source_cohort_refs
            || self.new_proposal.source_cohort_hash != original.source_cohort_hash
            || self.new_proposal.eligibility != ProposalEligibility::ManualRequired
            || self.new_proposal.status != ProposalStatus::Pending
            || !self.new_proposal.waiting_on.is_empty()
            || self.new_proposal.review_reason.is_some()
            || self.new_proposal.created_by != ProposalCreatedBy::User
            || self.new_proposal.acceptance.is_some()
            || self.new_proposal.reviewed_at_us.is_some()
            || self.new_proposal.fingerprint == original.fingerprint
            || original
                .payload
                .validate_closed_edit(&self.new_proposal.payload)
                .is_err()
        {
            return Err(SemanticError::InvalidProposal);
        }
        Ok(())
    }
}

impl RevisionProposal {
    pub fn atom_support_replacement(&self) -> Option<(RevisionId, &AtomDraft)> {
        if self.operation != ProposalOperation::Replace {
            return None;
        }
        Some((
            self.atom_support_validation_reference()?,
            self.payload.atom_support_replacement()?,
        ))
    }

    pub fn procedure_support_replacement(&self) -> Option<(RevisionId, &ProcedureDraft)> {
        if self.operation != ProposalOperation::Replace
            || self.target_kind != ProposalTargetKind::Procedure
            || !matches!(self.target_id, Some(ProposalTargetId::Procedure(_)))
        {
            return None;
        }
        let validation = self.support_validation_reference()?;
        let draft = self.payload.procedure_support_replacement()?;
        // Direct evidence may itself be an Atom revision. A repair instead
        // anchors the review outside the unchanged direct evidence set.
        (!draft.evidence_refs.contains(&self.evidence_refs[0])).then_some((validation, draft))
    }

    fn atom_support_validation_reference(&self) -> Option<RevisionId> {
        if self.target_kind != ProposalTargetKind::Atom
            || !matches!(self.target_id, Some(ProposalTargetId::Atom(_)))
        {
            return None;
        }
        self.support_validation_reference()
    }

    fn support_validation_reference(&self) -> Option<RevisionId> {
        if self.base_revision_id.is_none()
            || self.eligibility != ProposalEligibility::ManualRequired
            || self.created_by != ProposalCreatedBy::User
            || self.evidence_refs != self.source_cohort_refs
        {
            return None;
        }
        let [reference] = self.evidence_refs.as_slice() else {
            return None;
        };
        reference.parse().ok()
    }

    /// The immutable selector, not evidence of current support or authorization.
    pub fn support_atom_validation(&self) -> Option<RevisionId> {
        self.support_deprecation_validation().or_else(|| {
            self.atom_support_replacement()
                .map(|(validation, _)| validation)
        })
    }

    /// The immutable selector in a support-deprecation proposal, not proof that it is still current.
    pub fn support_deprecation_validation(&self) -> Option<RevisionId> {
        if self.operation != ProposalOperation::Deprecate
            || !matches!(&self.payload, ProposalPayload::Atom(payload) if matches!(payload.as_ref(), AtomProposalPayload::Deprecate { .. }))
        {
            return None;
        }
        self.atom_support_validation_reference()
    }

    pub fn global_atom_creation_draft(&self) -> Option<&AtomDraft> {
        if self.operation != ProposalOperation::Create
            || self.target_id.is_some()
            || self.base_revision_id.is_some()
        {
            return None;
        }
        let ProposalPayload::Atom(payload) = &self.payload else {
            return None;
        };
        let AtomProposalPayload::Create { draft } = payload.as_ref() else {
            return None;
        };
        (draft.scope == AtomScope::Global).then_some(draft)
    }

    pub fn web_global_creation_draft(&self) -> Option<&AtomDraft> {
        self.global_atom_creation_draft().filter(|draft| {
            self.eligibility == ProposalEligibility::ManualRequired
                && !draft.supports_revision_refs.is_empty()
                && !draft.source_observation_refs.is_empty()
                && !draft.evidence_refs.is_empty()
                && draft.supersedes_revision_refs.is_empty()
                && draft.contradicts_revision_refs.is_empty()
        })
    }

    pub fn atom_merge_inputs(&self) -> Option<&[RevisionId]> {
        let ProposalPayload::Atom(payload) = &self.payload else {
            return None;
        };
        match payload.as_ref() {
            AtomProposalPayload::Merge {
                merged_revision_refs,
                ..
            } if self.operation == ProposalOperation::Merge => Some(merged_revision_refs),
            _ => None,
        }
    }

    pub fn procedure_merge_inputs(&self) -> Option<&[RevisionId]> {
        let ProposalPayload::Procedure(payload) = &self.payload else {
            return None;
        };
        match payload.as_ref() {
            ProcedureProposalPayload::Merge {
                merged_revision_refs,
                ..
            } if self.operation == ProposalOperation::Merge => Some(merged_revision_refs),
            _ => None,
        }
    }

    pub fn core_creation(&self) -> Option<(RevisionId, &CoreScopeIdentity)> {
        let ProposalPayload::CoreMembership(payload) = &self.payload else {
            return None;
        };
        payload.creation()
    }

    pub fn core_conflict(&self) -> Option<(RevisionId, RevisionId, &CoreScopeIdentity)> {
        let ProposalPayload::CoreMembership(payload) = &self.payload else {
            return None;
        };
        let CoreMembershipProposalPayload::ResolveConflict {
            left_atom_revision_id,
            right_atom_revision_id,
            scope_identity,
        } = payload.as_ref()
        else {
            return None;
        };
        Some((
            *left_atom_revision_id,
            *right_atom_revision_id,
            scope_identity,
        ))
    }

    pub fn core_conflict_declaration(
        &self,
    ) -> Option<(RevisionId, RevisionId, &CoreScopeIdentity)> {
        let ProposalPayload::CoreMembership(payload) = &self.payload else {
            return None;
        };
        let CoreMembershipProposalPayload::DeclareConflict {
            left_atom_revision_id,
            right_atom_revision_id,
            scope_identity,
        } = payload.as_ref()
        else {
            return None;
        };
        Some((
            *left_atom_revision_id,
            *right_atom_revision_id,
            scope_identity,
        ))
    }

    pub fn declares_core_conflict(&self, left: RevisionId, right: RevisionId) -> bool {
        self.status == ProposalStatus::Accepted
            && self
                .core_conflict_declaration()
                .is_some_and(|(a, b, _)| (a, b) == (left.min(right), left.max(right)))
    }

    pub fn resolution_after_declaration(
        &self,
        proposal_id: RevisionProposalId,
        revision_id: RevisionId,
    ) -> Result<Self, SemanticError> {
        let (left, right, scope) = self
            .core_conflict_declaration()
            .ok_or(SemanticError::InvalidProposal)?;
        let audit = self
            .acceptance
            .as_ref()
            .ok_or(SemanticError::InvalidProposal)?;
        let mut next = self.clone();
        next.proposal_id = proposal_id;
        next.proposal_revision_id = revision_id;
        next.parent_proposal_revision_id = None;
        next.payload = ProposalPayload::CoreMembership(Box::new(
            CoreMembershipProposalPayload::ResolveConflict {
                left_atom_revision_id: left,
                right_atom_revision_id: right,
                scope_identity: scope.clone(),
            },
        ));
        next.status = ProposalStatus::Pending;
        next.waiting_on.clear();
        next.review_reason = None;
        next.created_by = ProposalCreatedBy::System;
        next.acceptance = None;
        next.created_at_us = audit.accepted_at_us;
        next.reviewed_at_us = None;
        next.fingerprint = next.recompute_fingerprint()?;
        next.validate()?;
        Ok(next)
    }

    pub fn core_withdrawal(
        &self,
    ) -> Option<(CoreMembershipId, RevisionId, RevisionId, &CoreScopeIdentity)> {
        (self.operation == ProposalOperation::Deprecate)
            .then(|| self.core_member_base())
            .flatten()
    }

    pub fn core_member_base(
        &self,
    ) -> Option<(CoreMembershipId, RevisionId, RevisionId, &CoreScopeIdentity)> {
        let ProposalPayload::CoreMembership(payload) = &self.payload else {
            return None;
        };
        let Some(ProposalTargetId::CoreMembership(id)) = self.target_id else {
            return None;
        };
        Some((
            id,
            self.base_revision_id?,
            payload.current_member_atom()?,
            payload.scope_identity(),
        ))
    }

    pub fn core_replacement_atom(&self) -> Option<RevisionId> {
        match &self.payload {
            ProposalPayload::CoreMembership(payload) => payload.replacement_atom(),
            _ => None,
        }
    }

    pub fn validate_edit_candidate(&self, new_proposal: &Self) -> Result<(), SemanticError> {
        ClosedProposalEditIntent::new(self, new_proposal.clone()).validate(self)
    }

    pub fn validate(&self) -> Result<(), SemanticError> {
        self.payload.validate(self.target_kind)?;
        if self.created_at_us < 0
            || self
                .reviewed_at_us
                .is_some_and(|reviewed| reviewed < self.created_at_us)
            || self.evidence_refs.is_empty()
            || self.evidence_refs.len() > MAX_REFS
            || !strictly_sorted(&self.evidence_refs)
            || self.source_cohort_refs.is_empty()
            || self.source_cohort_refs.len() > MAX_REFS
            || !strictly_sorted(&self.source_cohort_refs)
            || self
                .evidence_refs
                .iter()
                .chain(&self.source_cohort_refs)
                .any(|value| !valid_identifier(value))
            || self.waiting_on.len() > MAX_REFS
            || !strictly_sorted(&self.waiting_on)
            || self
                .review_reason
                .as_deref()
                .is_some_and(|value| !valid_review_text(value))
            || self
                .target_id
                .is_some_and(|target| target.kind() != self.target_kind)
            || self.source_cohort_hash != self.recompute_source_cohort_hash()?
            || self.fingerprint != self.recompute_fingerprint()?
            || self.parent_proposal_revision_id.is_none() && self.status != ProposalStatus::Pending
        {
            return Err(SemanticError::InvalidProposal);
        }
        self.validate_shape()?;
        self.validate_status()?;
        Ok(())
    }

    fn validate_shape(&self) -> Result<(), SemanticError> {
        match (&self.payload, self.operation) {
            (ProposalPayload::Atom(payload), operation) if payload.operation() == operation => {}
            (ProposalPayload::Procedure(payload), operation)
                if payload.operation() == operation =>
            {
                match payload.as_ref() {
                    ProcedureProposalPayload::Merge {
                        merged_revision_refs,
                        ..
                    } => {
                        if self.eligibility != ProposalEligibility::ManualRequired
                            || !self
                                .base_revision_id
                                .is_some_and(|base| merged_revision_refs.contains(&base))
                        {
                            return Err(SemanticError::InvalidProposal);
                        }
                    }
                    ProcedureProposalPayload::Deprecate { .. } => {
                        if self.eligibility != ProposalEligibility::ManualRequired {
                            return Err(SemanticError::InvalidProposal);
                        }
                    }
                    ProcedureProposalPayload::Create { .. }
                    | ProcedureProposalPayload::Replace { .. } => {}
                }
            }
            (ProposalPayload::CoreMembership(payload), operation)
                if payload.operation() == operation =>
            {
                if (matches!(
                    operation,
                    ProposalOperation::Deprecate | ProposalOperation::Replace
                ) || self.core_conflict_declaration().is_some())
                    && self.eligibility != ProposalEligibility::ManualRequired
                {
                    return Err(SemanticError::InvalidProposal);
                }
            }
            (ProposalPayload::ReservedTarget { .. }, _) => {}
            _ => return Err(SemanticError::InvalidProposal),
        }
        match self.operation {
            ProposalOperation::Create => {
                if self.target_id.is_some() || self.base_revision_id.is_some() {
                    return Err(SemanticError::InvalidProposal);
                }
            }
            ProposalOperation::Replace
            | ProposalOperation::Merge
            | ProposalOperation::Split
            | ProposalOperation::Deprecate
            | ProposalOperation::Reclassify => {
                if self.target_id.is_none() || self.base_revision_id.is_none() {
                    return Err(SemanticError::InvalidProposal);
                }
            }
        }
        Ok(())
    }

    fn validate_status(&self) -> Result<(), SemanticError> {
        if self.status == ProposalStatus::Deferred {
            if self.waiting_on.is_empty() || self.reviewed_at_us.is_none() {
                return Err(SemanticError::InvalidProposal);
            }
        } else if !self.waiting_on.is_empty() {
            return Err(SemanticError::InvalidProposal);
        }
        if self.status.is_terminal() && self.reviewed_at_us.is_none()
            || !self.status.is_terminal() && self.reviewed_at_us.is_some()
            || self.status == ProposalStatus::Accepted && self.acceptance.is_none()
            || self.status != ProposalStatus::Accepted && self.acceptance.is_some()
        {
            return Err(SemanticError::InvalidProposal);
        }
        if let Some(acceptance) = &self.acceptance {
            let conflict = self.core_conflict().is_some();
            if conflict
                && !(self.eligibility == ProposalEligibility::ManualRequired
                    && matches!(&acceptance.authority_basis, ProposalAcceptanceAuthority::WebAcceptance { intent, .. }
                        if intent.core_conflict_loser(self).is_some())
                    && acceptance.accepted_atom().is_some())
            {
                return Err(SemanticError::InvalidProposal);
            }
            if let Some((id, _, _, _)) = self.core_member_base()
                && (!matches!(&acceptance.authority_basis, ProposalAcceptanceAuthority::WebAcceptance { intent, .. }
                    if intent.edit().is_none() && intent.reauthorization.is_none() && intent.keep_core_atom.is_none())
                    || !matches!(acceptance.accepted_target, AcceptedProposalTarget::CoreMembership { core_membership_id, .. }
                        if core_membership_id == id))
            {
                return Err(SemanticError::InvalidProposal);
            }
            acceptance.validate()?;
            let declaration = self.core_conflict_declaration().is_some();
            let target_matches = if declaration {
                matches!(
                    acceptance.accepted_target,
                    AcceptedProposalTarget::CoreConflict
                ) && matches!(&acceptance.authority_basis, ProposalAcceptanceAuthority::WebAcceptance { intent, .. }
                        if intent.edit().is_none() && intent.reauthorization.is_none() && intent.keep_core_atom.is_none())
            } else {
                conflict
                    || matches!(
                        (self.target_kind, &acceptance.accepted_target),
                        (
                            ProposalTargetKind::Atom,
                            AcceptedProposalTarget::Atom { .. }
                        ) | (
                            ProposalTargetKind::CoreMembership,
                            AcceptedProposalTarget::CoreMembership { .. }
                        ) | (
                            ProposalTargetKind::Procedure,
                            AcceptedProposalTarget::Procedure { .. }
                        )
                    )
            };
            if let ProposalAcceptanceAuthority::CoreAutomatic {
                validator_revision,
                ceiling,
                gate_results,
                ..
            } = &acceptance.authority_basis
                && (!match (*validator_revision, gate_results) {
                    (1, None) => true,
                    (CORE_AUTOMATIC_GATE_REVISION, Some(gates)) => gates.all_passed(),
                    _ => false,
                } || *ceiling != crate::config::PromotionLevel::FullAuto
                    || self.eligibility != ProposalEligibility::AutoEligibleFull
                    || self
                        .core_creation()
                        .is_none_or(|(_, scope)| *scope != CoreScopeIdentity::Global))
            {
                return Err(SemanticError::InvalidProposal);
            }
            if let ProposalAcceptanceAuthority::DeepDreamDescriptive {
                job_id,
                corroborating_refs,
            } = &acceptance.authority_basis
            {
                let valid_draft = matches!(
                    &self.payload,
                    ProposalPayload::Atom(payload) if matches!(
                        payload.as_ref(),
                        AtomProposalPayload::Create { draft }
                            if draft
                                .kind
                                .is_valid_agent_inferred_descriptive_epistemic(draft.epistemic_status)
                                && matches!(
                                    draft.scope,
                                    AtomScope::Repository { .. } | AtomScope::Worktree { .. }
                                )
                    )
                );
                let valid_refs = (2..=MAX_REFS).contains(&corroborating_refs.len())
                    && strictly_sorted(corroborating_refs)
                    && corroborating_refs.iter().all(|reference| {
                        reference.parse::<crate::ids::SemanticDigestId>().is_ok()
                            || reference.parse::<SourceObservationId>().is_ok()
                    });
                if self.target_kind != ProposalTargetKind::Atom
                    || self.operation != ProposalOperation::Create
                    || self.target_id.is_some()
                    || self.base_revision_id.is_some()
                    || self.created_by == ProposalCreatedBy::User
                    || self.eligibility != ProposalEligibility::AutoEligible
                    || !valid_draft
                    || !valid_refs
                    || acceptance.reviewer_identity != format!("deep_dream_v1:{job_id}")
                    || acceptance.acceptance_event_ref != job_id.to_string()
                {
                    return Err(SemanticError::InvalidProposal);
                }
            }
            if !target_matches
                || acceptance.reviewed_fingerprint != self.fingerprint
                || acceptance.reviewed_proposal_revision_id == self.proposal_revision_id
            {
                return Err(SemanticError::InvalidProposal);
            }
        }
        Ok(())
    }

    pub fn validate_successor(&self, next: &Self) -> Result<(), SemanticError> {
        if self.payload != next.payload
            && next.review_reason.as_deref() == Some("procedure_review_v1")
        {
            return self.validate_procedure_review_successor(next);
        }
        if is_asset_reconcile_reason(next.review_reason.as_deref())
            && ((next.status == self.status && self.status.is_open())
                || (self.status == ProposalStatus::Deferred
                    && next.status == ProposalStatus::Pending))
        {
            return self.validate_asset_reconcile_successor(next);
        }
        next.validate()?;
        if self.created_by == ProposalCreatedBy::User
            && next.review_reason.as_deref().is_some_and(|reason| {
                reason.starts_with("deep_dream_")
                    || reason.starts_with(MECHANICAL_FORGETTING_REASON_PREFIX)
            })
        {
            return Err(SemanticError::InvalidProposalSuccessor);
        }
        if self.proposal_id != next.proposal_id
            || next.parent_proposal_revision_id != Some(self.proposal_revision_id)
            || self.target_kind != next.target_kind
            || self.target_id != next.target_id
            || next.created_at_us < self.created_at_us
        {
            return Err(SemanticError::InvalidProposalSuccessor);
        }
        if matches!(
            self.status,
            ProposalStatus::Accepted | ProposalStatus::Rejected | ProposalStatus::Superseded
        ) {
            return Err(SemanticError::InvalidProposalSuccessor);
        }
        if self.is_mechanical_expiry_reject(next) {
            return Ok(());
        }
        if self.status == ProposalStatus::Deferred {
            let condition_changed = self.waiting_on != next.waiting_on
                && (self.base_revision_id != next.base_revision_id
                    || self.source_cohort_hash != next.source_cohort_hash
                    || is_strict_superset(&next.evidence_refs, &self.evidence_refs));
            if !condition_changed
                || !matches!(
                    next.status,
                    ProposalStatus::Pending | ProposalStatus::Validating
                )
                || self.operation != next.operation
                || self.payload != next.payload
                || self.eligibility != next.eligibility
                || self.created_by != next.created_by
                || !contains_all(&next.evidence_refs, &self.evidence_refs)
            {
                return Err(SemanticError::InvalidProposalSuccessor);
            }
        } else {
            if self.base_revision_id != next.base_revision_id
                || self.operation != next.operation
                || self.payload != next.payload
                || self.source_cohort_refs != next.source_cohort_refs
                || self.source_cohort_hash != next.source_cohort_hash
                || self.fingerprint != next.fingerprint
                || self.created_by != next.created_by
                || !contains_all(&next.evidence_refs, &self.evidence_refs)
            {
                return Err(SemanticError::InvalidProposalSuccessor);
            }
            let is_deep_dream_accept = next.status == ProposalStatus::Accepted
                && matches!(
                    next.acceptance.as_ref().map(|audit| &audit.authority_basis),
                    Some(ProposalAcceptanceAuthority::DeepDreamDescriptive { .. })
                );
            let valid_status = match self.status {
                ProposalStatus::Pending => {
                    matches!(
                        next.status,
                        ProposalStatus::Pending
                            | ProposalStatus::Validating
                            | ProposalStatus::Rejected
                            | ProposalStatus::Deferred
                            | ProposalStatus::Superseded
                    ) || is_deep_dream_accept
                }
                ProposalStatus::Validating => matches!(
                    next.status,
                    ProposalStatus::Validating
                        | ProposalStatus::Accepted
                        | ProposalStatus::Rejected
                        | ProposalStatus::Deferred
                        | ProposalStatus::Superseded
                ),
                _ => false,
            };
            let eligibility_ok = !matches!(
                (self.eligibility, next.eligibility, next.status),
                (
                    ProposalEligibility::ManualRequired,
                    ProposalEligibility::AutoEligible,
                    ProposalStatus::Accepted
                )
            ) || is_deep_dream_accept;
            if !valid_status
                || !eligibility_ok
                || self.status == next.status
                    && self.eligibility == next.eligibility
                    && !is_strict_superset(&next.evidence_refs, &self.evidence_refs)
            {
                return Err(SemanticError::InvalidProposalSuccessor);
            }
        }
        Ok(())
    }

    fn is_mechanical_expiry_reject(&self, next: &Self) -> bool {
        self.created_by == ProposalCreatedBy::Agent
            && next.created_by == ProposalCreatedBy::Agent
            && matches!(
                self.status,
                ProposalStatus::Pending | ProposalStatus::Deferred
            )
            && next.status == ProposalStatus::Rejected
            && next.acceptance.is_none()
            && next.waiting_on.is_empty()
            && next
                .review_reason
                .as_deref()
                .is_some_and(is_mechanical_forgetting_reason)
            && self.base_revision_id == next.base_revision_id
            && self.operation == next.operation
            && self.payload == next.payload
            && self.source_cohort_refs == next.source_cohort_refs
            && self.source_cohort_hash == next.source_cohort_hash
            && self.fingerprint == next.fingerprint
            && self.eligibility == next.eligibility
            && contains_all(&next.evidence_refs, &self.evidence_refs)
    }

    /// A bounded background review preserves the Inbox identity and cannot
    /// inherit acceptance or automatic eligibility for changed content.
    pub fn validate_procedure_review_successor(&self, next: &Self) -> Result<(), SemanticError> {
        next.validate()?;
        let (ProposalPayload::Procedure(before), ProposalPayload::Procedure(after)) =
            (&self.payload, &next.payload)
        else {
            return Err(SemanticError::InvalidProposalSuccessor);
        };
        let (Some(before_draft), Some(after_draft)) = (before.draft(), after.draft()) else {
            return Err(SemanticError::InvalidProposalSuccessor);
        };
        if !matches!(
            (before.as_ref(), after.as_ref()),
            (
                ProcedureProposalPayload::Create { .. },
                ProcedureProposalPayload::Create { .. },
            ) | (
                ProcedureProposalPayload::Replace { .. },
                ProcedureProposalPayload::Replace { .. },
            )
        ) || !matches!(
            self.status,
            ProposalStatus::Pending | ProposalStatus::Validating
        ) || next.status != self.status
            || self.proposal_id != next.proposal_id
            || next.parent_proposal_revision_id != Some(self.proposal_revision_id)
            || self.proposal_revision_id == next.proposal_revision_id
            || self.target_kind != next.target_kind
            || self.target_id != next.target_id
            || self.base_revision_id != next.base_revision_id
            || self.operation != next.operation
            || self.created_by != next.created_by
            || !contains_all(&next.source_cohort_refs, &self.source_cohort_refs)
            || !contains_all(&next.evidence_refs, &self.evidence_refs)
            || before_draft.scope != after_draft.scope
            || !contains_all(&after_draft.evidence_refs, &before_draft.evidence_refs)
            || before_draft.support_revision_refs != after_draft.support_revision_refs
            || next.eligibility != ProposalEligibility::ManualRequired
            || next.created_at_us < self.created_at_us
            || next.review_reason.as_deref() != Some("procedure_review_v1")
            || self.payload == next.payload
        {
            return Err(SemanticError::InvalidProposalSuccessor);
        }
        Ok(())
    }

    /// A bounded background reconcile pass preserves the Inbox identity for
    /// agent-created proposals while accumulating evidence and refining content.
    pub fn validate_asset_reconcile_successor(&self, next: &Self) -> Result<(), SemanticError> {
        next.validate()?;
        let compatible_payload = match (&self.payload, &next.payload) {
            (ProposalPayload::Atom(before), ProposalPayload::Atom(after)) => {
                match (before.as_ref(), after.as_ref()) {
                    (
                        AtomProposalPayload::Create { draft: before },
                        AtomProposalPayload::Create { draft: after },
                    )
                    | (
                        AtomProposalPayload::Replace { draft: before },
                        AtomProposalPayload::Replace { draft: after },
                    ) => {
                        before.scope == after.scope
                            && !(next.review_reason.as_deref() == Some("deep_dream_v1")
                                && before.kind.is_normative()
                                && !after.kind.is_normative())
                    }
                    _ => false,
                }
            }
            (ProposalPayload::Procedure(before), ProposalPayload::Procedure(after)) => {
                matches!(
                    (before.as_ref(), after.as_ref()),
                    (
                        ProcedureProposalPayload::Create { .. },
                        ProcedureProposalPayload::Create { .. },
                    ) | (
                        ProcedureProposalPayload::Replace { .. },
                        ProcedureProposalPayload::Replace { .. },
                    )
                ) && before
                    .draft()
                    .zip(after.draft())
                    .is_some_and(|(before, after)| {
                        before.scope == after.scope
                            && before.support_revision_refs == after.support_revision_refs
                    })
            }
            _ => false,
        };
        let is_deferred_revival =
            self.status == ProposalStatus::Deferred && next.status == ProposalStatus::Pending;
        let status_ok = (matches!(
            self.status,
            ProposalStatus::Pending | ProposalStatus::Validating
        ) && next.status == self.status)
            || (is_deferred_revival && next.waiting_on.is_empty());
        let corroborated = is_strict_superset(&next.evidence_refs, &self.evidence_refs)
            || is_strict_superset(&next.source_cohort_refs, &self.source_cohort_refs);
        let has_delta = if is_deferred_revival {
            corroborated
        } else {
            self.payload != next.payload || corroborated
        };
        if !compatible_payload
            || !has_delta
            || !status_ok
            || self.proposal_id != next.proposal_id
            || next.parent_proposal_revision_id != Some(self.proposal_revision_id)
            || self.proposal_revision_id == next.proposal_revision_id
            || self.target_kind != next.target_kind
            || self.target_id != next.target_id
            || self.base_revision_id != next.base_revision_id
            || self.operation != next.operation
            || self.created_by != ProposalCreatedBy::Agent
            || next.created_by != ProposalCreatedBy::Agent
            || !contains_all(&next.evidence_refs, &self.evidence_refs)
            || !contains_all(&next.source_cohort_refs, &self.source_cohort_refs)
            || next.eligibility != ProposalEligibility::ManualRequired
            || next.created_at_us < self.created_at_us
            || !is_asset_reconcile_reason(next.review_reason.as_deref())
        {
            return Err(SemanticError::InvalidProposalSuccessor);
        }
        Ok(())
    }

    pub fn recompute_source_cohort_hash(&self) -> Result<[u8; 32], SemanticError> {
        sha256(
            "revision_proposal_source_cohort_v1",
            1,
            &CanonicalValue::Sequence(
                self.source_cohort_refs
                    .iter()
                    .cloned()
                    .map(CanonicalValue::String)
                    .collect(),
            ),
        )
        .map_err(|_| SemanticError::InvalidProposal)
    }

    pub fn recompute_fingerprint(&self) -> Result<[u8; 32], SemanticError> {
        let serialized =
            toml::to_string(&self.payload).map_err(|_| SemanticError::InvalidProposal)?;
        sha256(
            "revision_proposal_fingerprint_v1",
            1,
            &CanonicalValue::Map(vec![
                (
                    "target_kind".into(),
                    CanonicalValue::String(self.target_kind.as_str().into()),
                ),
                (
                    "target_id".into(),
                    self.target_id.map_or(CanonicalValue::Null, |value| {
                        CanonicalValue::String(match value {
                            ProposalTargetId::Procedure(id) => id.to_string(),
                            ProposalTargetId::Atom(id) => id.to_string(),
                            ProposalTargetId::CoreMembership(id) => id.to_string(),
                        })
                    }),
                ),
                (
                    "base_revision_id".into(),
                    self.base_revision_id.map_or(CanonicalValue::Null, |value| {
                        CanonicalValue::String(value.to_string())
                    }),
                ),
                (
                    "operation".into(),
                    CanonicalValue::String(self.operation.as_str().into()),
                ),
                ("payload".into(), CanonicalValue::String(serialized)),
                (
                    "source_cohort_hash".into(),
                    CanonicalValue::Bytes(self.source_cohort_hash.to_vec()),
                ),
            ]),
        )
        .map_err(|_| SemanticError::InvalidProposal)
    }

    pub fn suppression_key(&self) -> ([u8; 32], [u8; 32], Option<RevisionId>) {
        (
            self.fingerprint,
            self.source_cohort_hash,
            self.base_revision_id,
        )
    }
}

fn is_asset_reconcile_reason(reason: Option<&str>) -> bool {
    matches!(
        reason,
        Some("asset_extraction_v1" | "procedure_distillation_v1" | "deep_dream_v1")
    )
}

fn valid_review_text(value: &str) -> bool {
    !value.is_empty() && value.len() <= MAX_REVIEW_TEXT && !value.contains('\0')
}

fn valid_closed_edit(original: &ProposalPayload, edited: &ProposalPayload) -> bool {
    match (original, edited) {
        (ProposalPayload::Atom(original), ProposalPayload::Atom(edited)) => {
            valid_atom_edit(original, edited)
        }
        (ProposalPayload::Procedure(original), ProposalPayload::Procedure(edited)) => {
            valid_procedure_edit(original, edited)
        }
        _ => false,
    }
}

fn valid_atom_edit(original: &AtomProposalPayload, edited: &AtomProposalPayload) -> bool {
    match (original, edited) {
        (
            AtomProposalPayload::Create { draft: original },
            AtomProposalPayload::Create { draft: edited },
        )
        | (
            AtomProposalPayload::Replace { draft: original },
            AtomProposalPayload::Replace { draft: edited },
        )
        | (
            AtomProposalPayload::Reclassify { draft: original },
            AtomProposalPayload::Reclassify { draft: edited },
        ) => {
            original != edited
                && original.value.critical_revision_refs == edited.value.critical_revision_refs
                && original.provenance == edited.provenance
                && original.source_observation_refs == edited.source_observation_refs
                && original.evidence_refs == edited.evidence_refs
                && original.supersedes_revision_refs == edited.supersedes_revision_refs
                && original.supports_revision_refs == edited.supports_revision_refs
                && original.contradicts_revision_refs == edited.contradicts_revision_refs
        }
        (
            AtomProposalPayload::Deprecate { reason: original },
            AtomProposalPayload::Deprecate { reason: edited },
        ) => original != edited,
        _ => false,
    }
}

fn valid_procedure_edit(
    original: &ProcedureProposalPayload,
    edited: &ProcedureProposalPayload,
) -> bool {
    let (original, edited) = match (original, edited) {
        (
            ProcedureProposalPayload::Create { draft: original },
            ProcedureProposalPayload::Create { draft: edited },
        )
        | (
            ProcedureProposalPayload::Replace { draft: original },
            ProcedureProposalPayload::Replace { draft: edited },
        ) => (original, edited),
        _ => return false,
    };
    original != edited
        && original.evidence_refs == edited.evidence_refs
        && original.support_revision_refs == edited.support_revision_refs
}

fn strictly_sorted<T: Ord>(values: &[T]) -> bool {
    values.windows(2).all(|pair| pair[0] < pair[1])
}

fn contains_all<T: Eq>(values: &[T], required: &[T]) -> bool {
    required.iter().all(|value| values.contains(value))
}

fn is_strict_superset<T: Eq>(values: &[T], required: &[T]) -> bool {
    values.len() > required.len() && contains_all(values, required)
}

#[cfg(test)]
mod asset_reconcile_tests {
    use super::*;
    use crate::ids::RepositoryId;
    use crate::semantic::{
        ApplicabilityExpr, AtomDraft, AtomKind, AtomProvenance, AtomScope, AtomValue,
        EpistemicStatus, ValidityInterval,
    };

    fn sample_pending_atom_proposal(repo: RepositoryId, text: &str) -> RevisionProposal {
        let draft = AtomDraft {
            kind: AtomKind::Decision,
            epistemic_status: EpistemicStatus::NotApplicable,
            value: AtomValue {
                text: text.into(),
                subject: "负例筛选策略".into(),
                predicate: "要求".into(),
                object: Some("先独立盲审再入负例".into()),
                qualifiers: Vec::new(),
                critical_revision_refs: Vec::new(),
            },
            scope: AtomScope::Repository {
                repository_instance_id: repo,
            },
            applicability_expr: ApplicabilityExpr::Always,
            future_cue_lifecycle_exprs: None,
            validity_interval: ValidityInterval {
                valid_from_us: 1_000,
                valid_until_us: None,
            },
            provenance: vec![AtomProvenance::LlmDerived],
            source_observation_refs: Vec::new(),
            evidence_refs: vec!["obs:001".into()],
            supersedes_revision_refs: Vec::new(),
            supports_revision_refs: Vec::new(),
            contradicts_revision_refs: Vec::new(),
        };
        let mut proposal = RevisionProposal {
            proposal_id: RevisionProposalId::new_v7(),
            proposal_revision_id: RevisionId::new_v7(),
            parent_proposal_revision_id: None,
            target_kind: ProposalTargetKind::Atom,
            target_id: None,
            base_revision_id: None,
            operation: ProposalOperation::Create,
            payload: ProposalPayload::Atom(Box::new(AtomProposalPayload::Create { draft })),
            evidence_refs: vec!["sdig:001".into()],
            source_cohort_refs: vec!["obs:001".into()],
            source_cohort_hash: [0; 32],
            fingerprint: [0; 32],
            eligibility: ProposalEligibility::ManualRequired,
            status: ProposalStatus::Pending,
            waiting_on: Vec::new(),
            review_reason: None,
            created_by: ProposalCreatedBy::Agent,
            acceptance: None,
            created_at_us: 1_000,
            reviewed_at_us: None,
        };
        proposal.source_cohort_hash = proposal.recompute_source_cohort_hash().unwrap();
        proposal.fingerprint = proposal.recompute_fingerprint().unwrap();
        proposal
    }

    #[test]
    fn asset_reconcile_successor_updates_pending_agent_proposal_and_guards_invariants() {
        let repo = RepositoryId::new_v7();
        let before = sample_pending_atom_proposal(repo, "未审竞争段不能自动当负例");

        let mut next = before.clone();
        next.proposal_revision_id = RevisionId::new_v7();
        next.parent_proposal_revision_id = Some(before.proposal_revision_id);
        next.created_at_us = 2_000;
        next.review_reason = Some("asset_extraction_v1".into());
        next.evidence_refs = vec!["sdig:001".into(), "sdig:002".into()];
        next.source_cohort_refs = vec!["obs:001".into(), "obs:002".into()];
        if let ProposalPayload::Atom(payload) = &mut next.payload
            && let AtomProposalPayload::Create { draft } = payload.as_mut()
        {
            draft.value.text = "未盲审的竞争段禁止自动作为强负例，须经独立盲审后采信".into();
            draft.evidence_refs = vec!["obs:001".into(), "obs:002".into()];
        }
        next.source_cohort_hash = next.recompute_source_cohort_hash().unwrap();
        next.fingerprint = next.recompute_fingerprint().unwrap();
        assert!(before.validate_successor(&next).is_ok());

        let mut distilled = next.clone();
        distilled.review_reason = Some("procedure_distillation_v1".into());
        assert!(before.validate_successor(&distilled).is_ok());

        let mut shrunk = next.clone();
        shrunk.evidence_refs = vec!["sdig:002".into()];
        assert_eq!(
            before.validate_successor(&shrunk),
            Err(SemanticError::InvalidProposalSuccessor)
        );

        let mut changed_scope = next.clone();
        if let ProposalPayload::Atom(payload) = &mut changed_scope.payload
            && let AtomProposalPayload::Create { draft } = payload.as_mut()
        {
            draft.scope = AtomScope::Repository {
                repository_instance_id: RepositoryId::new_v7(),
            };
        }
        changed_scope.fingerprint = changed_scope.recompute_fingerprint().unwrap();
        assert_eq!(
            before.validate_successor(&changed_scope),
            Err(SemanticError::InvalidProposalSuccessor)
        );

        // Transitioning a reconciled Pending proposal to Validating must succeed even if
        // review_reason is inherited or cleared, while payload mutation across a status change
        // must still be rejected.
        for reconciled in [&next, &distilled] {
            let mut validating = reconciled.clone();
            validating.proposal_revision_id = RevisionId::new_v7();
            validating.parent_proposal_revision_id = Some(reconciled.proposal_revision_id);
            validating.status = ProposalStatus::Validating;
            validating.created_at_us = 3_000;
            assert!(reconciled.validate_successor(&validating).is_ok());

            let mut cleared = validating.clone();
            cleared.review_reason = None;
            assert!(reconciled.validate_successor(&cleared).is_ok());

            let mut mutated = validating.clone();
            if let ProposalPayload::Atom(payload) = &mut mutated.payload
                && let AtomProposalPayload::Create { draft } = payload.as_mut()
            {
                draft.value.text = "tampered during validating".into();
            }
            mutated.fingerprint = mutated.recompute_fingerprint().unwrap();
            assert_eq!(
                reconciled.validate_successor(&mutated),
                Err(SemanticError::InvalidProposalSuccessor)
            );
        }
    }

    fn sample_procedure_draft(repo: RepositoryId, title: &str) -> ProcedureDraft {
        use crate::procedure::{
            ProcedureActions, ProcedureDone, ProcedureKind, ProcedureScope, ProcedureWhen,
        };
        use crate::semantic::{ConstraintExpr, ConstraintField};
        ProcedureDraft {
            scope: ProcedureScope::Repository {
                repository_id: repo,
            },
            title: title.into(),
            summary: "summary".into(),
            kind: ProcedureKind::Workflow,
            when: ProcedureWhen {
                goals: vec!["goal".into()],
                targets: vec!["target".into()],
                signals: vec!["signal".into()],
                stage: "build".into(),
                requires: vec!["req".into()],
                excludes: Vec::new(),
            },
            condition_ir_version: 1,
            applicability_expr: ConstraintExpr::Exists {
                field: ConstraintField::Toolchain,
            },
            avoid_expr: ConstraintExpr::Exists {
                field: ConstraintField::FailureSignature,
            },
            completion_expr: ConstraintExpr::Exists {
                field: ConstraintField::VerifierState,
            },
            stage_alignment: None,
            actions: ProcedureActions {
                stages: vec!["step-1".into()],
                branches: Vec::new(),
                avoid: Vec::new(),
            },
            done: ProcedureDone {
                success: vec!["ok".into()],
                abort: vec!["err".into()],
                verify: vec!["cargo test".into()],
            },
            pitfalls: vec!["pitfall".into()],
            evidence_refs: vec!["obs:001".into()],
            support_revision_refs: Vec::new(),
        }
    }

    #[test]
    fn deep_dream_successor_and_descriptive_authority_invariants() {
        use crate::ids::{JobId, SemanticDigestId, WorktreeId};

        let repo = RepositoryId::new_v7();
        let wt = WorktreeId::new_v7();
        let job_id = JobId::new_v7();
        let mut refs = vec![
            SemanticDigestId::new_v7().to_string(),
            SemanticDigestId::new_v7().to_string(),
        ];
        refs.sort();

        // Deep Dream can refine pending Procedure steps while keeping scope & support invariant.
        let mut proc_before = RevisionProposal {
            proposal_id: RevisionProposalId::new_v7(),
            proposal_revision_id: RevisionId::new_v7(),
            parent_proposal_revision_id: None,
            target_kind: ProposalTargetKind::Procedure,
            target_id: None,
            base_revision_id: None,
            operation: ProposalOperation::Create,
            payload: ProposalPayload::Procedure(Box::new(ProcedureProposalPayload::Create {
                draft: sample_procedure_draft(repo, "old"),
            })),
            evidence_refs: vec!["obs:001".into()],
            source_cohort_refs: vec!["obs:001".into()],
            source_cohort_hash: [0; 32],
            fingerprint: [0; 32],
            eligibility: ProposalEligibility::ManualRequired,
            status: ProposalStatus::Pending,
            waiting_on: Vec::new(),
            review_reason: None,
            created_by: ProposalCreatedBy::Agent,
            acceptance: None,
            created_at_us: 1_000,
            reviewed_at_us: None,
        };
        proc_before.source_cohort_hash = proc_before.recompute_source_cohort_hash().unwrap();
        proc_before.fingerprint = proc_before.recompute_fingerprint().unwrap();

        let mut proc_refined = proc_before.clone();
        proc_refined.proposal_revision_id = RevisionId::new_v7();
        proc_refined.parent_proposal_revision_id = Some(proc_before.proposal_revision_id);
        proc_refined.created_at_us = 2_000;
        proc_refined.review_reason = Some("deep_dream_v1".into());
        if let ProposalPayload::Procedure(p) = &mut proc_refined.payload
            && let ProcedureProposalPayload::Create { draft } = p.as_mut()
        {
            draft.actions.stages.push("step-2".into());
            draft.pitfalls.push("watch out".into());
        }
        proc_refined.fingerprint = proc_refined.recompute_fingerprint().unwrap();
        assert!(proc_before.validate_successor(&proc_refined).is_ok());

        // Deep Dream can reject or defer unchanged pending proposals using review_reason="deep_dream_v1".
        let mut proc_rejected = proc_before.clone();
        proc_rejected.proposal_revision_id = RevisionId::new_v7();
        proc_rejected.parent_proposal_revision_id = Some(proc_before.proposal_revision_id);
        proc_rejected.status = ProposalStatus::Rejected;
        proc_rejected.review_reason = Some("deep_dream_v1".into());
        proc_rejected.reviewed_at_us = Some(2_000);
        assert!(proc_before.validate_successor(&proc_rejected).is_ok());

        // Mechanical forgetting can close Agent Pending or Deferred proposals as Rejected.
        let mut proc_deferred = proc_before.clone();
        proc_deferred.proposal_revision_id = RevisionId::new_v7();
        proc_deferred.parent_proposal_revision_id = Some(proc_before.proposal_revision_id);
        proc_deferred.status = ProposalStatus::Deferred;
        proc_deferred.waiting_on = vec![ProposalWaitingOn::NewEvidence];
        proc_deferred.review_reason = Some("deep_dream_v1".into());
        proc_deferred.reviewed_at_us = Some(2_000);
        assert!(proc_before.validate_successor(&proc_deferred).is_ok());

        for (base, reason) in [
            (&proc_before, MECHANICAL_FORGETTING_EXPIRED_REASON),
            (&proc_deferred, MECHANICAL_FORGETTING_EXPIRED_REASON),
            (&proc_deferred, MECHANICAL_FORGETTING_DEFERRED_LIMIT_REASON),
        ] {
            let mut expired = base.clone();
            expired.proposal_revision_id = RevisionId::new_v7();
            expired.parent_proposal_revision_id = Some(base.proposal_revision_id);
            expired.status = ProposalStatus::Rejected;
            expired.waiting_on.clear();
            expired.review_reason = Some(reason.into());
            expired.reviewed_at_us = Some(3_000);
            assert!(base.validate_successor(&expired).is_ok());
        }

        // Corroborated reconcile/deep_dream revival transitions Deferred back to Pending
        // both with unchanged payload and with refined payload.
        let mut revived = proc_deferred.clone();
        revived.proposal_revision_id = RevisionId::new_v7();
        revived.parent_proposal_revision_id = Some(proc_deferred.proposal_revision_id);
        revived.status = ProposalStatus::Pending;
        revived.waiting_on.clear();
        revived.reviewed_at_us = None;
        revived.review_reason = Some("deep_dream_v1".into());
        revived.evidence_refs.push("sdig:recurred-2".into());
        revived.fingerprint = revived.recompute_fingerprint().unwrap();
        assert!(proc_deferred.validate_successor(&revived).is_ok());

        let mut revived_refined = revived.clone();
        revived_refined.proposal_revision_id = RevisionId::new_v7();
        if let ProposalPayload::Procedure(pl) = &mut revived_refined.payload
            && let ProcedureProposalPayload::Create { draft } = pl.as_mut()
        {
            draft.summary = "Refined recurring procedure summary after second digest".into();
        }
        revived_refined.fingerprint = revived_refined.recompute_fingerprint().unwrap();
        assert!(proc_deferred.validate_successor(&revived_refined).is_ok());

        // Uncorroborated Deferred -> Pending revival (no new evidence/cohort) must fail.
        let mut uncorroborated = proc_deferred.clone();
        uncorroborated.proposal_revision_id = RevisionId::new_v7();
        uncorroborated.parent_proposal_revision_id = Some(proc_deferred.proposal_revision_id);
        uncorroborated.status = ProposalStatus::Pending;
        uncorroborated.waiting_on.clear();
        uncorroborated.reviewed_at_us = None;
        uncorroborated.review_reason = Some("deep_dream_v1".into());
        assert_eq!(
            proc_deferred.validate_successor(&uncorroborated),
            Err(SemanticError::InvalidProposalSuccessor)
        );

        // Mechanical forgetting cannot expire Deferred with an unapproved reason.
        let mut bad_reason = proc_deferred.clone();
        bad_reason.proposal_revision_id = RevisionId::new_v7();
        bad_reason.parent_proposal_revision_id = Some(proc_deferred.proposal_revision_id);
        bad_reason.status = ProposalStatus::Rejected;
        bad_reason.waiting_on.clear();
        bad_reason.review_reason = Some("dream_mechanical_other".into());
        bad_reason.reviewed_at_us = Some(3_000);
        assert_eq!(
            proc_deferred.validate_successor(&bad_reason),
            Err(SemanticError::InvalidProposalSuccessor)
        );

        // Deep Dream must never reject, defer, or supersede User-created proposals.
        let mut user_prop = proc_before.clone();
        user_prop.created_by = ProposalCreatedBy::User;
        for (status, waiting_on, reason) in [
            (ProposalStatus::Rejected, Vec::new(), "deep_dream_v1"),
            (ProposalStatus::Rejected, Vec::new(), "deep_dream_v1:stale"),
            (
                ProposalStatus::Rejected,
                Vec::new(),
                MECHANICAL_FORGETTING_EXPIRED_REASON,
            ),
            (
                ProposalStatus::Rejected,
                Vec::new(),
                MECHANICAL_FORGETTING_DEFERRED_LIMIT_REASON,
            ),
            (
                ProposalStatus::Deferred,
                vec![ProposalWaitingOn::NewEvidence],
                "deep_dream_v1",
            ),
            (ProposalStatus::Superseded, Vec::new(), "deep_dream_merged"),
        ] {
            let mut next = user_prop.clone();
            next.proposal_revision_id = RevisionId::new_v7();
            next.parent_proposal_revision_id = Some(user_prop.proposal_revision_id);
            next.status = status;
            next.waiting_on = waiting_on;
            next.review_reason = Some(reason.into());
            next.reviewed_at_us = Some(2_000);
            assert_eq!(
                user_prop.validate_successor(&next),
                Err(SemanticError::InvalidProposalSuccessor)
            );
        }

        // Historical procedure_review_v1 replay stays valid.
        let mut legacy = proc_refined.clone();
        legacy.review_reason = Some("procedure_review_v1".into());
        assert!(proc_before.validate_successor(&legacy).is_ok());

        // Deep Dream cannot downgrade normative Atom to descriptive during refinement.
        let norm_before = sample_pending_atom_proposal(repo, "normative rule");
        let mut downgraded = norm_before.clone();
        downgraded.proposal_revision_id = RevisionId::new_v7();
        downgraded.parent_proposal_revision_id = Some(norm_before.proposal_revision_id);
        downgraded.review_reason = Some("deep_dream_v1".into());
        if let ProposalPayload::Atom(p) = &mut downgraded.payload
            && let AtomProposalPayload::Create { draft } = p.as_mut()
        {
            draft.kind = AtomKind::Claim;
            draft.epistemic_status = EpistemicStatus::Unverified;
        }
        downgraded.fingerprint = downgraded.recompute_fingerprint().unwrap();
        assert_eq!(
            norm_before.validate_successor(&downgraded),
            Err(SemanticError::InvalidProposalSuccessor)
        );

        // Positive DeepDreamDescriptive auto-accept on Worktree descriptive Claim & Annotation.
        for (kind, epistemic, scope) in [
            (
                AtomKind::Claim,
                EpistemicStatus::Unverified,
                AtomScope::Worktree {
                    repository_instance_id: repo,
                    worktree_instance_id: wt,
                },
            ),
            (
                AtomKind::Annotation,
                EpistemicStatus::NotApplicable,
                AtomScope::Repository {
                    repository_instance_id: repo,
                },
            ),
        ] {
            let mut pending = sample_pending_atom_proposal(repo, "descriptive note");
            if let ProposalPayload::Atom(p) = &mut pending.payload
                && let AtomProposalPayload::Create { draft } = p.as_mut()
            {
                draft.kind = kind;
                draft.epistemic_status = epistemic;
                draft.scope = scope;
            }
            pending.fingerprint = pending.recompute_fingerprint().unwrap();

            let mut accepted = pending.clone();
            accepted.proposal_revision_id = RevisionId::new_v7();
            accepted.parent_proposal_revision_id = Some(pending.proposal_revision_id);
            accepted.eligibility = ProposalEligibility::AutoEligible;
            accepted.status = ProposalStatus::Accepted;
            accepted.reviewed_at_us = Some(2_000);
            accepted.acceptance = Some(ProposalAcceptance {
                reviewer_identity: format!("deep_dream_v1:{job_id}"),
                acceptance_event_ref: job_id.to_string(),
                reviewed_proposal_revision_id: pending.proposal_revision_id,
                reviewed_fingerprint: pending.fingerprint,
                accepted_target: AcceptedProposalTarget::Atom {
                    atom_id: AtomId::new_v7(),
                    atom_revision_id: RevisionId::new_v7(),
                    structure_hash: [3; 32],
                },
                authority_basis: ProposalAcceptanceAuthority::DeepDreamDescriptive {
                    job_id,
                    corroborating_refs: refs.clone(),
                },
                accepted_at_us: 2_000,
            });
            assert!(pending.validate_successor(&accepted).is_ok());

            // Must fail for User-created or <2 corroborating refs.
            let mut user_created = accepted.clone();
            user_created.created_by = ProposalCreatedBy::User;
            assert!(user_created.validate().is_err());

            let mut single_ref = accepted.clone();
            if let Some(a) = &mut single_ref.acceptance {
                a.authority_basis = ProposalAcceptanceAuthority::DeepDreamDescriptive {
                    job_id,
                    corroborating_refs: vec![refs[0].clone()],
                };
            }
            assert!(single_ref.validate().is_err());
        }

        // Negative: normative Atom cannot use DeepDreamDescriptive.
        let mut bad_norm = norm_before.clone();
        bad_norm.proposal_revision_id = RevisionId::new_v7();
        bad_norm.parent_proposal_revision_id = Some(norm_before.proposal_revision_id);
        bad_norm.eligibility = ProposalEligibility::AutoEligible;
        bad_norm.status = ProposalStatus::Accepted;
        bad_norm.reviewed_at_us = Some(2_000);
        bad_norm.acceptance = Some(ProposalAcceptance {
            reviewer_identity: format!("deep_dream_v1:{job_id}"),
            acceptance_event_ref: job_id.to_string(),
            reviewed_proposal_revision_id: norm_before.proposal_revision_id,
            reviewed_fingerprint: norm_before.fingerprint,
            accepted_target: AcceptedProposalTarget::Atom {
                atom_id: AtomId::new_v7(),
                atom_revision_id: RevisionId::new_v7(),
                structure_hash: [3; 32],
            },
            authority_basis: ProposalAcceptanceAuthority::DeepDreamDescriptive {
                job_id,
                corroborating_refs: refs,
            },
            accepted_at_us: 2_000,
        });
        assert!(bad_norm.validate().is_err());
    }

    #[test]
    fn procedure_merge_and_deprecate_payloads_and_web_intent() {
        let repo = RepositoryId::new_v7();
        let proc_id = ProcedureId::new_v7();
        let mut merged = vec![RevisionId::new_v7(), RevisionId::new_v7()];
        merged.sort();
        let draft = sample_procedure_draft(repo, "merged");

        let merge_payload = ProcedureProposalPayload::Merge {
            draft: draft.clone(),
            merged_revision_refs: merged.clone(),
        };
        assert_eq!(merge_payload.operation(), ProposalOperation::Merge);
        assert_eq!(merge_payload.draft(), Some(&draft));
        assert!(merge_payload.validate().is_ok());

        let mut merge_prop = RevisionProposal {
            proposal_id: RevisionProposalId::new_v7(),
            proposal_revision_id: RevisionId::new_v7(),
            parent_proposal_revision_id: None,
            target_kind: ProposalTargetKind::Procedure,
            target_id: Some(ProposalTargetId::Procedure(proc_id)),
            base_revision_id: Some(merged[0]),
            operation: ProposalOperation::Merge,
            payload: ProposalPayload::Procedure(Box::new(merge_payload)),
            evidence_refs: vec!["obs:001".into()],
            source_cohort_refs: vec!["obs:001".into()],
            source_cohort_hash: [0; 32],
            fingerprint: [0; 32],
            eligibility: ProposalEligibility::ManualRequired,
            status: ProposalStatus::Pending,
            waiting_on: Vec::new(),
            review_reason: None,
            created_by: ProposalCreatedBy::Agent,
            acceptance: None,
            created_at_us: 1_000,
            reviewed_at_us: None,
        };
        merge_prop.source_cohort_hash = merge_prop.recompute_source_cohort_hash().unwrap();
        merge_prop.fingerprint = merge_prop.recompute_fingerprint().unwrap();
        assert!(merge_prop.validate().is_ok());
        assert!(WebProcedureEdit::draft(&merge_prop).is_none());

        // Deprecate payload has no draft, supports for_procedure_deprecation with coverage=None.
        let dep_payload = ProcedureProposalPayload::Deprecate {
            reason: "obsolete workflow".into(),
        };
        assert_eq!(dep_payload.draft(), None);
        assert!(dep_payload.validate().is_ok());

        let mut dep_prop = merge_prop.clone();
        dep_prop.operation = ProposalOperation::Deprecate;
        dep_prop.payload = ProposalPayload::Procedure(Box::new(dep_payload));
        dep_prop.fingerprint = dep_prop.recompute_fingerprint().unwrap();
        assert!(dep_prop.validate().is_ok());
        assert!(WebProcedureEdit::draft(&dep_prop).is_none());
        assert!(WebAcceptanceIntent::for_review(&dep_prop, 10, None).is_none());

        let scope = ProcedureScope::Repository {
            repository_id: repo,
        };
        let intent = WebAcceptanceIntent::for_procedure_deprecation(&dep_prop, 10, scope).unwrap();
        assert_eq!(intent.deprecated_procedure_scope, Some(scope));
        assert!(intent.procedure_coverage.is_none());
        assert_eq!(intent.reviewed_scope(&dep_prop), Some(scope.into()));
        assert!(intent.canonical(&dep_prop).is_some());
    }

    #[test]
    fn human_procedure_seed_produces_valid_repository_procedure_draft() {
        let repo = RepositoryId::new_v7();
        let obs = SourceObservationId::from_digest([0x33; 32]);
        let seed = HumanProcedureSeed {
            repository_instance_id: repo,
            kind: ProcedureKind::Workflow,
            title: "Build and test cycle".into(),
            description: "Use after code changes in repo; skip for docs-only tweaks.".into(),
            stage: String::new(),
            goals: Vec::new(),
            excludes: vec!["docs-only changes".into()],
            stages: Vec::new(),
        };
        let draft = seed.draft(obs).expect("valid seed draft");
        assert_eq!(
            draft.scope,
            ProcedureScope::Repository {
                repository_id: repo
            }
        );
        assert_eq!(draft.title, "Build and test cycle");
        assert_eq!(draft.when.stage, "implement");
        assert_eq!(draft.when.excludes, vec!["docs-only changes"]);
        assert_eq!(draft.evidence_refs, vec![obs.to_string()]);
        assert!(draft.validate().is_ok());
    }
}
