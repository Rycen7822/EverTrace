use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    time::Instant,
};

use evertrace_domain::{
    canonical::{CanonicalValue, sha256},
    error::ErrorCode,
    ids::{RepositoryId, TaskId, WorkstreamId},
    query::{
        ExactFieldsQuery, ExactReadQuery, ExactRecordQuery, ExactRecordRef, MetadataReadOutcome,
    },
    revision::RevisionId,
    semantic::ValidityInterval,
};
use evertrace_store::{JournalPayload, ObjectRow, projections::StoredFieldsContext};

use crate::{WriterHandle, repository::RepositoryReadAuthority};

pub(crate) struct SearchReadAccess<'a> {
    pub(crate) writer: &'a WriterHandle,
    pub(crate) authority: RepositoryReadAuthority<'a>,
    pub(crate) selected_task: Option<TaskId>,
    pub(crate) frontier: u64,
    pub(crate) config_hash: [u8; 32],
    pub(crate) deadline: Instant,
}

impl SearchReadAccess<'_> {
    pub(crate) async fn check_revision(&self, revision: &str) -> Result<(), ErrorCode> {
        self.checked_atom_revision(revision).await.map(drop)
    }

    pub(crate) async fn check_current(
        &self,
        key: &str,
        revision: &str,
        kind: &str,
    ) -> Result<(), ErrorCode> {
        self.checked_current(key, revision, kind).await.map(drop)
    }

    pub(crate) async fn check_record(
        &self,
        key: &str,
        revision: &str,
        kind: &str,
    ) -> Result<Box<StoredFieldsContext>, ErrorCode> {
        self.check_current_record(key, Some(revision), kind).await
    }

    pub(crate) async fn check_procedure_revision(
        &self,
        key: &str,
        revision: &str,
    ) -> Result<(), ErrorCode> {
        let context = self
            .check_exact(key, revision, Some("procedure_revision"))
            .await?;
        if context
            .selected
            .as_ref()
            .and_then(|row| row.object_id.as_deref())
            != Some(key)
        {
            return Err(ErrorCode::StoreCorrupt);
        }
        Ok(())
    }

    pub(crate) async fn checked_atom_revision(
        &self,
        revision: &str,
    ) -> Result<Box<StoredFieldsContext>, ErrorCode> {
        self.check(
            ExactReadQuery::Fields(ExactFieldsQuery {
                revision_ref: revision.to_owned(),
            }),
            Some(revision),
            Some("atom_revision"),
        )
        .await
    }

    pub(crate) async fn checked_core_membership(
        &self,
        revision: RevisionId,
    ) -> Result<Box<StoredFieldsContext>, ErrorCode> {
        let revision = revision.to_string();
        self.check_exact(&revision, &revision, Some("core_membership"))
            .await
    }

    pub(crate) async fn checked_current(
        &self,
        key: &str,
        revision: &str,
        kind: &str,
    ) -> Result<Box<StoredFieldsContext>, ErrorCode> {
        self.check_current_record(key, Some(revision), kind).await
    }

    pub(crate) async fn check_evidence(&self, source: &str) -> Result<(), ErrorCode> {
        self.check_current_record(source, Some(source), "source_observation")
            .await
            .map(drop)
    }

    pub(crate) async fn checked_task_member_root(
        &self,
        selection: &evertrace_domain::query::ExactFieldIdentity,
        state: &evertrace_domain::query::ObjectReadState,
    ) -> Result<(), ErrorCode> {
        let context = Box::pin(self.check_current_record(
            &selection.object_ref,
            Some(&selection.revision_ref),
            "task",
        ))
        .await?;
        let row = context
            .selected
            .as_ref()
            .filter(|row| row.object_id.as_ref() == Some(&selection.object_ref))
            .ok_or(ErrorCode::Untrusted)?;
        let JournalPayload::TaskRecorded(value) = decode_payload(row)? else {
            return Err(ErrorCode::StoreCorrupt);
        };
        if context.state != *state || self.selected_task != Some(value.task_id) {
            return Err(ErrorCode::Untrusted);
        }
        Ok(())
    }

    pub(crate) async fn checked_workstream(
        &self,
        id: WorkstreamId,
    ) -> Result<(ObjectRow, Box<evertrace_domain::work::Workstream>), ErrorCode> {
        let mut context =
            Box::pin(self.check_current_record(&id.to_string(), None, "workstream")).await?;
        let row = context.selected.take().ok_or(ErrorCode::StoreCorrupt)?;
        let JournalPayload::WorkstreamRecorded(work) = decode_payload(&row)? else {
            return Err(ErrorCode::StoreCorrupt);
        };
        if work.workstream_id != id {
            return Err(ErrorCode::StoreCorrupt);
        }
        Ok((row, work))
    }

    async fn check_current_record(
        &self,
        key: &str,
        revision: Option<&str>,
        kind: &str,
    ) -> Result<Box<StoredFieldsContext>, ErrorCode> {
        let query = ExactReadQuery::Record(ExactRecordQuery {
            reference: ExactRecordRef {
                stable_key: key.to_owned(),
                revision_ref: None,
            },
            field: None,
            range: None,
            expected_data_identity: None,
            expected_selection: None,
        });
        self.check(query, revision, Some(kind)).await
    }

    async fn check_exact(
        &self,
        key: &str,
        revision: &str,
        kind: Option<&str>,
    ) -> Result<Box<StoredFieldsContext>, ErrorCode> {
        self.check(
            ExactReadQuery::Record(ExactRecordQuery {
                reference: ExactRecordRef {
                    stable_key: key.to_owned(),
                    revision_ref: Some(revision.to_owned()),
                },
                field: None,
                range: None,
                expected_data_identity: None,
                expected_selection: None,
            }),
            Some(revision),
            kind,
        )
        .await
    }

    async fn check(
        &self,
        query: ExactReadQuery,
        revision: Option<&str>,
        kind: Option<&str>,
    ) -> Result<Box<StoredFieldsContext>, ErrorCode> {
        let read = async {
            let (cancelled, _cancel_on_drop) =
                evertrace_store::StoreReadHandle::cancellation_scope();
            let MetadataReadOutcome::Page(context) = self
                .writer
                .read_stored_fields_context(
                    Box::new(query),
                    cancelled,
                    self.deadline,
                    self.config_hash,
                )
                .await
                .map_err(|_| ErrorCode::StoreCorrupt)?
            else {
                return Err(ErrorCode::ResourceExhausted);
            };
            if context.state.frontier != self.frontier {
                return Err(ErrorCode::Conflict);
            }
            if context.selected.as_ref().is_none_or(|row| {
                row.current_revision_id.is_none()
                    || revision.is_some_and(|expected| {
                        row.current_revision_id.as_deref() != Some(expected)
                    })
                    || kind.is_some_and(|k| row.object_kind.as_deref() != Some(k))
            }) {
                return Err(ErrorCode::StoreCorrupt);
            }
            if context.source_suppressed {
                return Err(ErrorCode::Untrusted);
            }
            let refs = context
                .rows
                .iter()
                .filter(|row| {
                    kind != Some("source_observation") || row.object_kind.as_deref() != Some("task")
                })
                .collect::<Vec<_>>();
            check_source_access(
                self.writer,
                &self.authority,
                &context.rows,
                &refs,
                self.deadline,
            )
            .await?;
            Ok(context)
        };
        tokio::time::timeout_at(tokio::time::Instant::from_std(self.deadline), read)
            .await
            .map_err(|_| ErrorCode::ResourceExhausted)?
    }
}

pub(crate) struct BatchSourceAccessResult {
    pub(crate) blocked_source_rows: BTreeSet<String>,
    pub(crate) blocked_repositories: BTreeSet<RepositoryId>,
    pub(crate) row_scopes: BTreeMap<String, BTreeSet<RepositoryId>>,
}

pub(crate) async fn assess_source_access_batch(
    writer: &WriterHandle,
    authority: &RepositoryReadAuthority<'_>,
    all_rows: &[ObjectRow],
    rows: &[&ObjectRow],
    index: &BTreeMap<&str, Vec<&ObjectRow>>,
    episode_obs_auth: Option<&BTreeMap<String, evertrace_store::EpisodeObsAuth>>,
    deadline: Instant,
) -> Result<BatchSourceAccessResult, ErrorCode> {
    if Instant::now() >= deadline {
        return Err(ErrorCode::ResourceExhausted);
    }
    let mut blocked_source_rows = BTreeSet::new();
    if !rows.is_empty() {
        let needs_obs_lookup = rows.iter().any(|row| {
            matches!(
                row.object_kind.as_deref(),
                Some("evidence_surface" | "work_episode" | "semantic_digest")
            )
        });
        let obs_lookup = if needs_obs_lookup {
            all_rows
                .iter()
                .filter(|row| row.object_kind.as_deref() == Some("source_observation"))
                .map(|row| (row.row_id.as_str(), row))
                .collect::<BTreeMap<_, _>>()
        } else {
            BTreeMap::new()
        };
        blocked_source_rows = crate::session_import::source_rows_read_assessment_with_episode_auth(
            writer,
            authority,
            all_rows,
            rows,
            Some(&obs_lookup),
            episode_obs_auth,
            Some(deadline),
        )
        .await
        .map_err(|_| ErrorCode::StoreCorrupt)?
        .0;
    }
    use crate::repository::row_repository_contexts_from_scopes;
    let requested = rows
        .iter()
        .flat_map(|row| [row.task_id.as_deref(), row.worktree_id.as_deref()])
        .flatten()
        .collect::<BTreeSet<_>>();
    let scope_rows = requested.into_iter().flat_map(|reference| {
        index
            .get(reference)
            .into_iter()
            .flatten()
            .copied()
            .filter(move |row| row.object_id.as_deref() == Some(reference))
    });
    let scopes = row_repository_contexts_from_scopes(scope_rows, rows)
        .map_err(|_| ErrorCode::StoreCorrupt)?;
    let blocked_repositories = crate::repository::repository_read_assessment(
        writer,
        scopes.values().flatten().copied().collect(),
        authority,
        deadline,
    )
    .await
    .map_err(|_| ErrorCode::StoreCorrupt)?
    .0;
    if Instant::now() >= deadline {
        return Err(ErrorCode::ResourceExhausted);
    }
    Ok(BatchSourceAccessResult {
        blocked_source_rows,
        blocked_repositories,
        row_scopes: scopes.into_iter().map(|(k, v)| (k.to_owned(), v)).collect(),
    })
}

pub(crate) async fn check_source_access(
    writer: &WriterHandle,
    authority: &RepositoryReadAuthority<'_>,
    all_rows: &[ObjectRow],
    rows: &[&ObjectRow],
    deadline: Instant,
) -> Result<(), ErrorCode> {
    check_source_access_split(writer, authority, all_rows, rows, rows, None, deadline).await
}

pub(crate) async fn check_source_access_split(
    writer: &WriterHandle,
    authority: &RepositoryReadAuthority<'_>,
    all_rows: &[ObjectRow],
    rows: &[&ObjectRow],
    source_rows: &[&ObjectRow],
    index: Option<&BTreeMap<&str, Vec<&ObjectRow>>>,
    deadline: Instant,
) -> Result<(), ErrorCode> {
    if Instant::now() >= deadline {
        return Err(ErrorCode::ResourceExhausted);
    }
    if !source_rows.is_empty() {
        let needs_obs_lookup = source_rows.iter().any(|row| {
            matches!(
                row.object_kind.as_deref(),
                Some("evidence_surface" | "work_episode" | "semantic_digest")
            )
        });
        let obs_lookup = if needs_obs_lookup {
            all_rows
                .iter()
                .filter(|row| row.object_kind.as_deref() == Some("source_observation"))
                .map(|row| (row.row_id.as_str(), row))
                .collect::<BTreeMap<_, _>>()
        } else {
            BTreeMap::new()
        };
        if !crate::session_import::source_rows_read_assessment(
            writer,
            authority,
            all_rows,
            source_rows,
            Some(&obs_lookup),
            Some(deadline),
        )
        .await
        .map_err(|_| ErrorCode::StoreCorrupt)?
        .0
        .is_empty()
        {
            return Err(ErrorCode::Untrusted);
        }
    }
    use crate::repository::row_repository_contexts_from_scopes;
    let scopes = if let Some(index) = index {
        let requested = rows
            .iter()
            .flat_map(|row| [row.task_id.as_deref(), row.worktree_id.as_deref()])
            .flatten()
            .collect::<BTreeSet<_>>();
        let scope_rows = requested.into_iter().flat_map(|reference| {
            index
                .get(reference)
                .into_iter()
                .flatten()
                .copied()
                .filter(move |row| row.object_id.as_deref() == Some(reference))
        });
        row_repository_contexts_from_scopes(scope_rows, rows)
    } else {
        row_repository_contexts_from_scopes(all_rows.iter(), rows)
    }
    .map_err(|_| ErrorCode::StoreCorrupt)?;
    if !crate::repository::repository_read_assessment(
        writer,
        scopes.values().flatten().copied().collect(),
        authority,
        deadline,
    )
    .await
    .map_err(|_| ErrorCode::StoreCorrupt)?
    .0
    .is_empty()
    {
        return Err(ErrorCode::Untrusted);
    }
    if Instant::now() >= deadline {
        return Err(ErrorCode::ResourceExhausted);
    }
    Ok(())
}

pub(crate) fn atom_validity(row: &ObjectRow, revision: &str) -> Option<ValidityInterval> {
    if row.object_kind.as_deref() != Some("atom_revision")
        || row.current_revision_id.as_deref() != Some(revision)
    {
        return None;
    }
    let JournalPayload::AtomRecorded(atom) =
        serde_json::from_str(row.payload_json.as_deref()?).ok()?
    else {
        return None;
    };
    if atom.revision_id.to_string() != revision
        || row.object_id.as_deref() != Some(atom.atom_id.to_string().as_str())
        || atom.validate().is_err()
    {
        return None;
    }
    Some(atom.validity_interval)
}

fn decode_payload(row: &ObjectRow) -> Result<JournalPayload, ErrorCode> {
    let value: JournalPayload =
        serde_json::from_str(row.payload_json.as_deref().ok_or(ErrorCode::StoreCorrupt)?)
            .map_err(|_| ErrorCode::StoreCorrupt)?;
    value.validate().map_err(|_| ErrorCode::StoreCorrupt)?;
    Ok(value)
}

const SEARCH_CURSOR_BYTES: usize = 28;
const SEARCH_CURSOR_HEX_LEN: usize = SEARCH_CURSOR_BYTES * 2;
const USAGE_CURSOR_BYTES: usize = 64;
const USAGE_CURSOR_HEX_LEN: usize = USAGE_CURSOR_BYTES * 2;

pub(crate) fn cursor_binding_hash(domain: &str, binding_bytes: &[u8]) -> [u8; 32] {
    sha256(domain, 1, &CanonicalValue::Bytes(binding_bytes.to_vec())).unwrap_or([0; 32])
}

pub(crate) fn encode_search_cursor(frontier: u64, offset: u32, binding_hash: &[u8; 32]) -> String {
    let mut raw = [0u8; SEARCH_CURSOR_BYTES];
    raw[..8].copy_from_slice(&frontier.to_be_bytes());
    raw[8..12].copy_from_slice(&offset.to_be_bytes());
    raw[12..28].copy_from_slice(&binding_hash[..16]);
    to_hex(&raw)
}

pub(crate) fn decode_search_cursor(token: &str) -> Option<(u64, u32, [u8; 16])> {
    if token.len() != SEARCH_CURSOR_HEX_LEN {
        return None;
    }
    let bytes = from_hex(token)?;
    let frontier = u64::from_be_bytes(bytes[..8].try_into().ok()?);
    let offset = u32::from_be_bytes(bytes[8..12].try_into().ok()?);
    let mut binding = [0u8; 16];
    binding.copy_from_slice(&bytes[12..28]);
    Some((frontier, offset, binding))
}

pub(crate) fn encode_usage_cursor(
    frontier: u64,
    revision_id: RevisionId,
    binding_hash: &[u8; 32],
) -> String {
    let mut raw = [0u8; USAGE_CURSOR_BYTES];
    raw[..8].copy_from_slice(&frontier.to_be_bytes());
    raw[8..24].copy_from_slice(revision_id.as_uuid().as_bytes());
    raw[24..56].copy_from_slice(binding_hash);
    to_hex(&raw)
}

pub(crate) fn decode_usage_cursor(
    token: &str,
    expected_frontier: u64,
    expected_binding: &[u8; 32],
) -> Option<RevisionId> {
    if token.len() != USAGE_CURSOR_HEX_LEN {
        return None;
    }
    let bytes = from_hex(token)?;
    let frontier = u64::from_be_bytes(bytes[..8].try_into().ok()?);
    if frontier != expected_frontier
        || bytes[24..56] != expected_binding[..]
        || bytes[56..64] != [0; 8]
    {
        return None;
    }
    let u = &bytes[8..24];
    let text = format!(
        "{}-{}-{}-{}-{}",
        to_hex(&u[0..4]),
        to_hex(&u[4..6]),
        to_hex(&u[6..8]),
        to_hex(&u[8..10]),
        to_hex(&u[10..16]),
    );
    text.parse::<RevisionId>().ok()
}

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn from_hex(token: &str) -> Option<Vec<u8>> {
    if !token.len().is_multiple_of(2)
        || !token
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return None;
    }
    (0..token.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&token[i..i + 2], 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_hex_cursors_preserve_webui_wire_shape_and_reject_tamper() {
        let binding = cursor_binding_hash("evertrace.test.cursor", b"query-binding-v1");
        let search = encode_search_cursor(42, 12, &binding);
        assert_eq!(search.len(), 56);
        assert!(
            search
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        assert_eq!(
            decode_search_cursor(&search),
            Some((42, 12, binding[..16].try_into().unwrap()))
        );
        assert_eq!(decode_search_cursor(&search.to_uppercase()), None);
        assert_eq!(decode_search_cursor(&search[..54]), None);

        let rev: RevisionId = "0194b838-1b7c-7000-8000-000000000001".parse().unwrap();
        let usage = encode_usage_cursor(99, rev, &binding);
        assert_eq!(usage.len(), 128);
        assert_eq!(decode_usage_cursor(&usage, 99, &binding), Some(rev));
        assert_eq!(decode_usage_cursor(&usage, 100, &binding), None);
        let other = cursor_binding_hash("evertrace.test.cursor", b"other");
        assert_eq!(decode_usage_cursor(&usage, 99, &other), None);
    }
}
