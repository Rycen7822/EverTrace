use rusqlite::{Connection, OpenFlags, params_from_iter};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{BufRead, BufReader},
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
    time::Duration,
};

pub const MAX_RECORD_BYTES: usize = 64 * 1024;
const MAX_SESSION_INDEX_BYTES: u64 = 4 * 1024 * 1024;
const STATE_DB_BUSY_TIMEOUT: Duration = Duration::from_millis(100);
const STATE_DB_BATCH_SIZE: usize = 200;

pub fn namespace_from_header(
    call: &evertrace_domain::evidence::SourceLocalNativeCall,
    bytes: &[u8],
    device: u64,
    inode: u64,
    file_length: u64,
) -> Result<evertrace_domain::evidence::SourceLocalNamespaceWitness, SessionMetadataError> {
    use evertrace_domain::evidence::{
        SourceLocalNamespace, SourceLocalNamespaceWitness, SourceLocalProfile,
    };
    let path = call
        .transcript_path
        .as_deref()
        .ok_or(SessionMetadataError)?;
    let (_, relative) = native_session_path(path)?;
    let name = relative
        .file_name()
        .and_then(|value| value.to_str())
        .ok_or(SessionMetadataError)?;
    let (thread, rollout) = rollout_ids_from_name(name)?;
    let header = parse_session_header(name, bytes)?;
    if header.payload.session_id.as_deref() != Some(call.session_id.as_str())
        || call.agent_id.as_ref().is_some_and(|agent| *agent != thread)
    {
        return Err(SessionMetadataError);
    }
    let witness = SourceLocalNamespaceWitness {
        namespace: SourceLocalNamespace {
            profile: SourceLocalProfile::NativeHookV1,
            root_session: call.session_id.clone(),
            thread,
            rollout,
        },
        transcript_path: path.into(),
        filesystem_device: device,
        filesystem_inode: inode,
        observed_file_length: file_length,
        metadata_length: u32::try_from(bytes.len()).map_err(|_| SessionMetadataError)?,
    };
    witness.validate().map_err(|_| SessionMetadataError)?;
    Ok(witness)
}

pub fn native_session_path(transcript: &str) -> Result<(PathBuf, PathBuf), SessionMetadataError> {
    let path = Path::new(transcript);
    if !path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, Component::CurDir | Component::ParentDir))
    {
        return Err(SessionMetadataError);
    }
    let file_name = path
        .file_name()
        .and_then(|value| value.to_str())
        .ok_or(SessionMetadataError)?;
    if session_id_from_name(file_name).is_err() {
        return Err(SessionMetadataError);
    }
    let day = path.parent().ok_or(SessionMetadataError)?;
    let month = day.parent().ok_or(SessionMetadataError)?;
    let year = month.parent().ok_or(SessionMetadataError)?;
    let root = year.parent().ok_or(SessionMetadataError)?;
    if root.file_name().and_then(|value| value.to_str()) != Some("sessions") {
        return Err(SessionMetadataError);
    }
    if !numeric_component(year, 4) || !numeric_component(month, 2) || !numeric_component(day, 2) {
        return Err(SessionMetadataError);
    }
    let relative = path
        .strip_prefix(root)
        .map_err(|_| SessionMetadataError)?
        .to_path_buf();
    Ok((root.to_path_buf(), relative))
}

fn numeric_component(path: &Path, width: usize) -> bool {
    path.file_name()
        .and_then(|value| value.to_str())
        .is_some_and(|value| {
            value.len() == width && value.bytes().all(|byte| byte.is_ascii_digit())
        })
}

#[derive(Clone, Copy, Debug, thiserror::Error)]
#[error("unsupported native session metadata")]
pub struct SessionMetadataError;

#[derive(Deserialize)]
pub struct SessionMetaRecord {
    pub timestamp: String,
    #[serde(rename = "type")]
    pub record_type: String,
    pub payload: SessionMetaPayload,
}

#[derive(Deserialize)]
pub struct SessionMetaPayload {
    pub id: String,
    pub session_id: Option<String>,
    pub cwd: Option<String>,
    pub originator: Option<String>,
    pub model_provider: Option<String>,
    #[serde(default, deserialize_with = "deserialize_session_git")]
    pub git: SessionGit,
    #[serde(default)]
    pub source: Option<serde_json::Value>,
    #[serde(default)]
    pub thread_source: Option<String>,
    #[serde(default)]
    pub parent_thread_id: Option<String>,
    #[serde(default)]
    pub agent_nickname: Option<String>,
    #[serde(default)]
    pub agent_role: Option<String>,
}

impl SessionMetaPayload {
    pub fn is_subagent(&self) -> bool {
        self.thread_source.as_deref() == Some("subagent")
            || self
                .parent_thread_id
                .as_deref()
                .is_some_and(|id| !id.trim().is_empty())
            || self.source.as_ref().is_some_and(json_source_is_subagent)
    }

    pub fn agent_label(&self) -> Option<String> {
        format_agent_label(self.agent_nickname.as_deref(), self.agent_role.as_deref())
    }
}

fn json_source_is_subagent(value: &serde_json::Value) -> bool {
    value
        .as_object()
        .is_some_and(|map| map.contains_key("subagent"))
        || value
            .as_str()
            .is_some_and(|raw| raw == "subagent" || raw.contains("\"subagent\""))
}

fn format_agent_label(nickname: Option<&str>, role: Option<&str>) -> Option<String> {
    let nick = nickname.map(str::trim).filter(|s| !s.is_empty());
    let role = role.map(str::trim).filter(|s| !s.is_empty());
    match (nick, role) {
        (Some(n), Some(r)) if !n.eq_ignore_ascii_case(r) => Some(format!("{n} ({r})")),
        (Some(n), _) => Some(n.to_owned()),
        (None, Some(r)) => Some(r.to_owned()),
        (None, None) => None,
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CodexThreadTitle {
    pub title: Option<String>,
    pub is_subagent: bool,
}

fn own_regular_nofollow(path: &Path, uid: u32) -> Option<fs::Metadata> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() || meta.uid() != uid {
        return None;
    }
    Some(meta)
}

fn non_empty_trimmed(value: Option<String>) -> Option<String> {
    value.and_then(|s| {
        let trimmed = s.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    })
}

/// Best-effort read-only lookup of Codex thread titles and subagent flags from
/// `<sessions_root>/../session_index.jsonl` and `<sessions_root>/../state_5.sqlite`.
/// Display-only metadata; never grants trust, workspace, or import authority.
pub fn fetch_codex_thread_titles(
    sessions_root: &Path,
    thread_ids: &[&str],
) -> BTreeMap<String, CodexThreadTitle> {
    let mut results = BTreeMap::new();
    let wanted: BTreeSet<&str> = thread_ids
        .iter()
        .copied()
        .filter(|id| native_uuid(id))
        .collect();
    let (Some(codex_home), Ok(uid)) = (sessions_root.parent(), crate::install::current_uid())
    else {
        return results;
    };
    if wanted.is_empty() {
        return results;
    }
    let explicit_names = load_codex_session_index_names(codex_home, uid, &wanted);
    for (id, name) in &explicit_names {
        results.insert(
            id.clone(),
            CodexThreadTitle {
                title: Some(name.clone()),
                is_subagent: false,
            },
        );
    }
    load_codex_state_db_titles(codex_home, uid, &wanted, &explicit_names, &mut results);
    results
}

fn load_codex_session_index_names(
    codex_home: &Path,
    uid: u32,
    wanted: &BTreeSet<&str>,
) -> BTreeMap<String, String> {
    #[derive(Deserialize)]
    struct IndexLine {
        id: Option<String>,
        thread_name: Option<String>,
    }
    let mut names = BTreeMap::new();
    let index_path = codex_home.join("session_index.jsonl");
    let Some(meta) = own_regular_nofollow(&index_path, uid) else {
        return names;
    };
    if meta.len() > MAX_SESSION_INDEX_BYTES {
        return names;
    }
    let Ok(file) = fs::File::open(&index_path) else {
        return names;
    };
    for line in BufReader::new(file).lines().map_while(Result::ok) {
        let Ok(parsed) = serde_json::from_str::<IndexLine>(&line) else {
            continue;
        };
        if let (Some(id), Some(name)) = (parsed.id, non_empty_trimmed(parsed.thread_name))
            && wanted.contains(id.as_str())
        {
            names.insert(id, name);
        }
    }
    names
}

fn load_codex_state_db_titles(
    codex_home: &Path,
    uid: u32,
    wanted: &BTreeSet<&str>,
    explicit_names: &BTreeMap<String, String>,
    results: &mut BTreeMap<String, CodexThreadTitle>,
) {
    let db_path = codex_home.join("state_5.sqlite");
    if own_regular_nofollow(&db_path, uid).is_none() {
        return;
    }
    let Ok(conn) = Connection::open_with_flags(
        &db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    ) else {
        return;
    };
    if conn.busy_timeout(STATE_DB_BUSY_TIMEOUT).is_err()
        || conn.execute_batch("PRAGMA query_only = ON;").is_err()
    {
        return;
    }
    let cols = inspect_codex_threads_columns(&conn);
    if !cols.contains("id") {
        return;
    }
    let col_or_empty = |name: &str| {
        if cols.contains(name) {
            format!("COALESCE({name}, '')")
        } else {
            "''".to_owned()
        }
    };
    let wanted_vec: Vec<&str> = wanted.iter().copied().collect();
    for chunk in wanted_vec.chunks(STATE_DB_BATCH_SIZE) {
        let placeholders = (1..=chunk.len())
            .map(|i| format!("?{i}"))
            .collect::<Vec<_>>()
            .join(",");
        let sql = format!(
            "SELECT id, {}, {}, {}, {}, {}, {}, {} FROM threads WHERE id IN ({placeholders})",
            col_or_empty("name"),
            col_or_empty("title"),
            col_or_empty("first_user_message"),
            col_or_empty("agent_nickname"),
            col_or_empty("agent_role"),
            col_or_empty("thread_source"),
            col_or_empty("source"),
        );
        let Ok(mut stmt) = conn.prepare(&sql) else {
            break;
        };
        let Ok(rows) = stmt.query_map(params_from_iter(chunk.iter().copied()), |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, String>(7)?,
            ))
        }) else {
            break;
        };
        for (id, name, title, first_msg, nick, role, thread_source, source) in rows.flatten() {
            let is_subagent = thread_source.trim() == "subagent" || source.contains("\"subagent\"");
            let explicit = explicit_names
                .get(&id)
                .cloned()
                .or_else(|| non_empty_trimmed(Some(name)));
            let fallback =
                non_empty_trimmed(Some(title)).or_else(|| non_empty_trimmed(Some(first_msg)));
            let agent = format_agent_label(
                non_empty_trimmed(Some(nick)).as_deref(),
                non_empty_trimmed(Some(role)).as_deref(),
            );
            let final_title = match (explicit, fallback, is_subagent, agent) {
                (Some(t), _, _, _) => Some(t),
                (None, Some(t), true, Some(a)) => Some(format!("{a} · {t}")),
                (None, Some(t), _, _) => Some(t),
                (None, None, true, Some(a)) => Some(a),
                _ => None,
            };
            results.insert(
                id,
                CodexThreadTitle {
                    title: final_title,
                    is_subagent,
                },
            );
        }
    }
}

fn inspect_codex_threads_columns(conn: &Connection) -> BTreeSet<String> {
    let mut cols = BTreeSet::new();
    let Ok(mut stmt) = conn.prepare("PRAGMA table_info(threads)") else {
        return cols;
    };
    let Ok(rows) = stmt.query_map([], |row| row.get::<_, String>(1)) else {
        return cols;
    };
    for name in rows.flatten() {
        cols.insert(name);
    }
    cols
}

#[derive(Default)]
pub enum SessionGit {
    #[default]
    Missing,
    Object(SessionGitObject),
    Null,
}

#[derive(Deserialize)]
pub struct SessionGitObject {
    pub commit_hash: Option<String>,
    pub branch: Option<String>,
    pub repository_url: Option<String>,
}

fn deserialize_session_git<'de, D>(deserializer: D) -> Result<SessionGit, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<SessionGitObject>::deserialize(deserializer)
        .map(|value| value.map_or(SessionGit::Null, SessionGit::Object))
}

// Rollout basename format. The catalog key remains the thread,
// not the optional distinct rollout suffix and not the shared Hook session.
pub fn rollout_ids_from_name(name: &str) -> Result<(String, String), SessionMetadataError> {
    let core = name
        .strip_prefix("rollout-")
        .and_then(|value| value.strip_suffix(".jsonl"))
        .ok_or(SessionMetadataError)?;
    let timestamp = core.get(..19).ok_or(SessionMetadataError)?;
    if !valid_rollout_timestamp(timestamp) || core.get(19..20) != Some("-") {
        return Err(SessionMetadataError);
    }
    let ids = core.get(20..).ok_or(SessionMetadataError)?;
    let (thread, rollout) = ids.split_once('_').unwrap_or((ids, ids));
    if !native_uuid(thread) || !native_uuid(rollout) {
        return Err(SessionMetadataError);
    }
    Ok((thread.to_owned(), rollout.to_owned()))
}

fn native_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if [8, 13, 18, 23].contains(&index) {
                byte == b'-'
            } else {
                byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
            }
        })
}

fn valid_rollout_timestamp(value: &str) -> bool {
    if value.len() != 19
        || !value.bytes().enumerate().all(|(index, byte)| match index {
            4 | 7 | 13 | 16 => byte == b'-',
            10 => byte == b'T',
            _ => byte.is_ascii_digit(),
        })
    {
        return false;
    }
    let number = |range: std::ops::Range<usize>| value[range].parse::<u32>().unwrap_or(u32::MAX);
    let year = number(0..4);
    let month = number(5..7);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)) => {
            29
        }
        2 => 28,
        _ => return false,
    };
    (1..=days).contains(&number(8..10))
        && number(11..13) < 24
        && number(14..16) < 60
        && number(17..19) < 60
}

pub fn session_id_from_name(name: &str) -> Result<String, SessionMetadataError> {
    rollout_ids_from_name(name).map(|(thread, _)| thread)
}

pub fn parse_session_header(
    name: &str,
    bytes: &[u8],
) -> Result<SessionMetaRecord, SessionMetadataError> {
    let (thread, _) = rollout_ids_from_name(name)?;
    let header: SessionMetaRecord =
        serde_json::from_slice(bytes).map_err(|_| SessionMetadataError)?;
    if header.record_type != "session_meta"
        || header.payload.id != thread
        || header
            .payload
            .session_id
            .as_deref()
            .is_some_and(|id| !native_uuid(id))
    {
        return Err(SessionMetadataError);
    }
    Ok(header)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_header_declares_workspace_roots_without_granting_them_authority() {
        let id = "019d0000-0000-7000-8000-0000000000a1";
        let name = format!("rollout-2026-10-18T00-00-00-{id}.jsonl");
        let mut value = serde_json::json!({
            "timestamp": "2026-10-18T00:00:00Z", "type": "session_meta",
            "payload": {"id": id, "session_id": id, "cwd": "/original-workspace"}
        });
        assert!(parse_session_header(&name, &serde_json::to_vec(&value).unwrap()).is_ok());
        value["payload"]["runtime_workspace_roots"] =
            serde_json::json!(["/not-an-authorized-root"]);
        let parsed = parse_session_header(&name, &serde_json::to_vec(&value).unwrap()).unwrap();
        assert_eq!(parsed.payload.cwd.as_deref(), Some("/original-workspace"));
        value["payload"]["undeclared_native_field"] = serde_json::json!(true);
        let parsed = parse_session_header(&name, &serde_json::to_vec(&value).unwrap()).unwrap();
        assert_eq!(parsed.payload.cwd.as_deref(), Some("/original-workspace"));
        assert!(!parsed.payload.is_subagent());
    }

    #[test]
    fn codex_subagent_detection_and_title_lookup_prefer_index_then_state_db() {
        let id_main = "019d0000-0000-7000-8000-0000000000b1";
        let id_sub = "019d0000-0000-7000-8000-0000000000b2";
        let sub_name = format!("rollout-2026-10-18T00-00-00-{id_sub}.jsonl");
        let sub_header = serde_json::json!({
            "timestamp": "2026-10-18T00:00:00Z",
            "type": "session_meta",
            "payload": {
                "id": id_sub,
                "session_id": id_sub,
                "thread_source": "subagent",
                "source": {"subagent": {"thread_spawn": {"parent_thread_id": id_main}}},
                "agent_nickname": "Turing",
                "agent_role": "explorer"
            }
        });
        let parsed =
            parse_session_header(&sub_name, &serde_json::to_vec(&sub_header).unwrap()).unwrap();
        assert!(parsed.payload.is_subagent());
        assert_eq!(
            parsed.payload.agent_label().as_deref(),
            Some("Turing (explorer)")
        );

        let dir = tempfile::tempdir().unwrap();
        let sessions = dir.path().join("sessions");
        fs::create_dir_all(&sessions).unwrap();
        fs::write(
            dir.path().join("session_index.jsonl"),
            format!(
                "{{\"id\":\"{id_main}\",\"thread_name\":\"Old Name\"}}\n\
                 {{\"id\":\"{id_main}\",\"thread_name\":\"Explicit Index Title\"}}\n"
            ),
        )
        .unwrap();
        let conn = Connection::open(dir.path().join("state_5.sqlite")).unwrap();
        conn.execute_batch(
            "CREATE TABLE threads (
                id TEXT PRIMARY KEY,
                name TEXT,
                title TEXT NOT NULL DEFAULT '',
                first_user_message TEXT NOT NULL DEFAULT '',
                agent_nickname TEXT,
                agent_role TEXT,
                thread_source TEXT,
                source TEXT NOT NULL DEFAULT ''
            );",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO threads VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            (
                id_main,
                "DB Name",
                "DB Title",
                "First",
                None::<&str>,
                None::<&str>,
                "user",
                "cli",
            ),
        )
        .unwrap();
        conn.execute(
            "INSERT INTO threads VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            (
                id_sub,
                None::<&str>,
                "Investigate perf",
                "Investigate perf",
                Some("Turing"),
                Some("explorer"),
                "subagent",
                r#"{"subagent":{"thread_spawn":{}}}"#,
            ),
        )
        .unwrap();
        drop(conn);

        let titles = fetch_codex_thread_titles(&sessions, &[id_main, id_sub]);
        assert_eq!(
            titles.get(id_main),
            Some(&CodexThreadTitle {
                title: Some("Explicit Index Title".into()),
                is_subagent: false,
            })
        );
        assert_eq!(
            titles.get(id_sub),
            Some(&CodexThreadTitle {
                title: Some("Turing (explorer) · Investigate perf".into()),
                is_subagent: true,
            })
        );
    }
}
