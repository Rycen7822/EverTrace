use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use evertrace_capture::CasStore;
use evertrace_domain::{
    ids::{CommandId, SemanticDerivationRunId, SemanticDigestId},
    semantic::{
        AtomProposalPayload, AtomScope, DerivationQuotaUsage, DerivationRunStatus,
        SemanticCandidate, SemanticCompleteness, SemanticDigest, SemanticDigestApplication,
        SemanticDigestStatus, SemanticDigestTrigger, SemanticOmission, SemanticStructuredDelta,
    },
    work::WorkEpisode,
};
use evertrace_store::{
    DurableJob, EventScope, JobBudget, JobStatus, JobTerminalAudit, JobTerminalOutcome,
    JobTerminalReason, JournalCommand, JournalEventDraft, JournalPayload,
    projections::CurrentFacts,
};

use super::{
    SynthesisPlanner, SynthesisResolution, bounded_protected_text_with_limit,
    build_episode_successor, current_episode, daily_usage, durable_resolution,
    for_each_episode_receipt, prior_runs, synthesis_trigger,
};
use crate::{
    jobs::asset_extraction::{
        build_extracted_atom_draft, check_refs_chunked, reconcile::MAX_PROPOSAL_SOURCE_REFS,
        system_event,
    },
    provider::{
        EpisodePriorContext, EpisodeTouchedArtifacts, EpisodeTrajectoryInput,
        EpisodeTrajectoryItem, ProviderEpisodeSummary, ProviderError, ProviderExtractedAtom,
        ProviderSummaryDelta, SINGLE_HOP_SCHEMA_VERSION, SemanticProvider, ToolPreCompressItem,
        episode_summary_prompt_hash, format_prompt_timestamp,
    },
    segmentation::session_episode::{
        SourceOrderKey, SynthesisRole, extract_synthesis_entry, sort_source_chronological,
    },
};

const MAX_SELECTED_DIRECT_REFS: usize = 256;
const MICRO_EPISODE_MAX_MESSAGES: usize = 2;
const MICRO_EPISODE_MAX_BYTES: usize = 120;

const USER_ITEM_MAX_BYTES: usize = 24 * 1024;
const ASSISTANT_ITEM_MAX_BYTES: usize = 16 * 1024;
const TOOL_CALL_ITEM_MAX_BYTES: usize = 4 * 1024;
const TOOL_RESULT_ITEM_MAX_BYTES: usize = 6 * 1024;
const CONTEXT_ITEM_MAX_BYTES: usize = 4 * 1024;

const PRIOR_CONTEXT_MAX_BYTES: usize = 4 * 1024;
const READ_ONLY_ACTION_TARGET_BYTES: usize = 160;

const PRE_COMPRESS_TRIGGER_BYTES: usize = 192 * 1024;
const PRE_COMPRESS_CHUNK_BYTES: usize = 96 * 1024;
const PRE_COMPRESS_SHORT_KEEP_BYTES: usize = 200;
const FINAL_INPUT_MAX_BYTES: usize = 360 * 1024;

const MAX_APPROACH_BYTES: usize = 16 * 1024;
const MAX_DELTA_VALUE_BYTES: usize = 8 * 1024;
const MAX_TEXT_BYTES: usize = 4096;
const MAX_DELTA_ITEMS: usize = 64;
const AGENT_ONLY_MAX_OUTCOME_SCORE: u8 = 59;

#[derive(Clone, Debug)]
struct TrajectoryEntry {
    reference: String,
    role: SynthesisRole,
    event_time_us: i64,
    text: String,
    is_other_role: bool,
    has_objective_grounding: bool,
}

struct PreparedSessionEpisode {
    episode: WorkEpisode,
    trigger: SemanticDigestTrigger,
    entries: Vec<TrajectoryEntry>,
    selected_direct_refs: Vec<String>,
    user_message_count: usize,
    message_count: usize,
    tool_call_rounds: usize,
    total_text_bytes: usize,
}

impl PreparedSessionEpisode {
    fn is_trivial_micro_episode(&self) -> bool {
        self.tool_call_rounds == 0
            && self.message_count <= MICRO_EPISODE_MAX_MESSAGES
            && self.total_text_bytes < MICRO_EPISODE_MAX_BYTES
    }
}

fn collect_session_episode(
    current: &CurrentFacts,
    episode: WorkEpisode,
    trigger: SemanticDigestTrigger,
    cas: Option<&CasStore>,
) -> Result<PreparedSessionEpisode, crate::semantic::SemanticServiceError> {
    struct RawEntry {
        source_instance_id: evertrace_domain::evidence::SourceInstanceId,
        source_revision: evertrace_domain::evidence::SourceRevision,
        source_sequence: u64,
        event_time_us: i64,
        journal_seq: u64,
        obs_id: evertrace_domain::ids::SourceObservationId,
        reference: String,
        role: SynthesisRole,
        is_other_role: bool,
        has_objective_grounding: bool,
        text: String,
    }

    let mut raw_entries = Vec::new();
    for_each_episode_receipt(current, &episode, |reference, receipt, journal_seq| {
        let Some((role, text)) = extract_synthesis_entry(current, cas, receipt) else {
            return;
        };
        if text.trim().is_empty() {
            return;
        }
        let ts = if receipt.event_time_us > 0 {
            receipt.event_time_us
        } else {
            receipt.recorded_at_us
        };
        let obs_is_objective = current
            .source_observation(receipt.source_observation_id)
            .is_some_and(|(obs, _)| {
                matches!(
                    obs.source_role,
                    evertrace_domain::evidence::SourceRole::Tool
                        | evertrace_domain::evidence::SourceRole::Host
                ) && obs.content_trust == evertrace_domain::evidence::ContentTrust::Observed
            });
        raw_entries.push(RawEntry {
            source_instance_id: receipt.source_instance_id.clone(),
            source_revision: receipt.source_revision.clone(),
            source_sequence: receipt.source_sequence,
            event_time_us: ts,
            journal_seq,
            obs_id: receipt.source_observation_id,
            reference,
            role,
            is_other_role: receipt.observation_role
                == evertrace_domain::evidence::ObservationRole::Other,
            has_objective_grounding: role == SynthesisRole::ToolResult || obs_is_objective,
            text,
        });
    })?;

    sort_source_chronological(&mut raw_entries, |entry| SourceOrderKey {
        source_instance_id: &entry.source_instance_id,
        source_revision: &entry.source_revision,
        source_sequence: entry.source_sequence,
        event_time_us: entry.event_time_us,
        journal_seq: entry.journal_seq,
        obs_id: entry.obs_id,
    });

    let mut entries: Vec<TrajectoryEntry> = Vec::with_capacity(raw_entries.len());
    for entry in raw_entries {
        if let Some(prev) = entries.last_mut()
            && prev.role.is_message()
            && entry.role.is_message()
            && prev.is_other_role != entry.is_other_role
            && prev.text == entry.text
        {
            if prev.is_other_role && !entry.is_other_role {
                *prev = TrajectoryEntry {
                    reference: entry.reference,
                    role: entry.role,
                    event_time_us: entry.event_time_us,
                    text: entry.text,
                    is_other_role: entry.is_other_role,
                    has_objective_grounding: prev.has_objective_grounding
                        || entry.has_objective_grounding,
                };
            }
            continue;
        }
        entries.push(TrajectoryEntry {
            reference: entry.reference,
            role: entry.role,
            event_time_us: entry.event_time_us,
            text: entry.text,
            is_other_role: entry.is_other_role,
            has_objective_grounding: entry.has_objective_grounding,
        });
    }
    let selected_direct_refs =
        select_bounded_direct_refs(&entries, &BTreeSet::new(), MAX_SELECTED_DIRECT_REFS);

    let user_message_count = entries
        .iter()
        .filter(|e| e.role == SynthesisRole::User)
        .count();
    let message_count = entries.iter().filter(|e| e.role.is_message()).count();
    let tool_call_rounds = entries
        .iter()
        .filter(|e| e.role == SynthesisRole::ToolCall)
        .count();
    let total_text_bytes = entries.iter().map(|e| e.text.len()).sum();

    Ok(PreparedSessionEpisode {
        episode,
        trigger,
        entries,
        selected_direct_refs,
        user_message_count,
        message_count,
        tool_call_rounds,
        total_text_bytes,
    })
}

fn role_default_limit(role: SynthesisRole) -> usize {
    match role {
        SynthesisRole::User => USER_ITEM_MAX_BYTES,
        SynthesisRole::Assistant => ASSISTANT_ITEM_MAX_BYTES,
        SynthesisRole::ToolCall => TOOL_CALL_ITEM_MAX_BYTES,
        SynthesisRole::ToolResult => TOOL_RESULT_ITEM_MAX_BYTES,
        SynthesisRole::Context => CONTEXT_ITEM_MAX_BYTES,
    }
}

fn role_min_limit(role: SynthesisRole) -> usize {
    match role {
        SynthesisRole::User => 8 * 1024,
        SynthesisRole::Assistant => 6 * 1024,
        SynthesisRole::ToolCall => 1024,
        SynthesisRole::ToolResult => 2048,
        SynthesisRole::Context => 1024,
    }
}

fn tool_name_tail(name: &str) -> String {
    let trimmed = name.trim();
    trimmed
        .rsplit([':', '.', '/'])
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase()
}

fn is_read_only_tool_name(name: &str) -> bool {
    matches!(
        tool_name_tail(name).as_str(),
        "read"
            | "read_file"
            | "view_file"
            | "view_file_outline"
            | "view_code_item"
            | "list_dir"
            | "ls"
            | "glob"
            | "find_by_name"
            | "find_files"
            | "rg"
            | "grep"
            | "grep_search"
            | "search_files"
            | "ripgrep"
    )
}

fn parse_tool_call_name_and_target(text: &str) -> Option<(&str, String)> {
    let rest = text.strip_prefix("[tool_call:")?;
    let end = rest.find(']')?;
    let name = rest[..end].trim();
    let args = rest[end + 1..].trim();
    let target = if let Ok(json) = serde_json::from_str::<serde_json::Value>(args) {
        const KEYS: &[&str] = &[
            "Path",
            "path",
            "file_path",
            "AbsolutePath",
            "DirectoryPath",
            "SearchPath",
            "Query",
            "query",
            "Pattern",
            "pattern",
            "CommandLine",
            "command",
        ];
        KEYS.iter()
            .find_map(|k| json.get(*k).and_then(serde_json::Value::as_str))
            .map(|s| sanitize_single_line_text(s, READ_ONLY_ACTION_TARGET_BYTES))
            .unwrap_or_else(|| sanitize_single_line_text(args, READ_ONLY_ACTION_TARGET_BYTES))
    } else {
        sanitize_single_line_text(args, READ_ONLY_ACTION_TARGET_BYTES)
    };
    Some((name, target))
}

fn is_error_tool_result(text: &str) -> bool {
    let head = &text[..text.floor_char_boundary(512.min(text.len()))];
    let lower = head.to_ascii_lowercase();
    head.starts_with("[tool_output:err")
        || lower.contains(":err]")
        || lower.contains("exit_code=") && !lower.contains("exit_code=0")
        || lower.contains("exited with code ") && !lower.contains("exited with code 0")
        || lower.contains("error:")
        || lower.contains("panic")
        || lower.contains("failed")
}

fn compact_low_signal_tool_entries(entries: &mut [TrajectoryEntry]) -> usize {
    let mut compacted = 0_usize;
    let mut active_read_only: Option<(String, String)> = None;
    for entry in entries.iter_mut() {
        match entry.role {
            SynthesisRole::ToolCall => {
                if let Some((name, target)) = parse_tool_call_name_and_target(&entry.text)
                    && is_read_only_tool_name(name)
                {
                    let name = name.to_owned();
                    let compact_call = if target.is_empty() {
                        format!("[action] {name}")
                    } else {
                        format!("[action] {name} {target}")
                    };
                    if entry.text.len() > compact_call.len() {
                        entry.text = compact_call;
                        compacted += 1;
                    }
                    active_read_only = Some((name, target));
                } else {
                    active_read_only = None;
                }
            }
            SynthesisRole::ToolResult => {
                if is_error_tool_result(&entry.text) {
                    active_read_only = None;
                    continue;
                }
                let result_tool = entry
                    .text
                    .strip_prefix("[tool_output:")
                    .and_then(|s| s.split([']', ':']).next())
                    .filter(|name| is_read_only_tool_name(name));
                if let Some((name, target)) = active_read_only.as_ref() {
                    if entry.text.len() > 240 {
                        entry.text = if target.is_empty() {
                            format!("[action_ok] {name} ({} bytes)", entry.text.len())
                        } else {
                            format!("[action_ok] {name} {target} ({} bytes)", entry.text.len())
                        };
                        compacted += 1;
                    }
                } else if let Some(name) = result_tool
                    && entry.text.len() > 240
                {
                    entry.text = format!("[action_ok] {name} ({} bytes)", entry.text.len());
                    compacted += 1;
                }
            }
            _ => {
                active_read_only = None;
            }
        }
    }
    compacted
}

fn select_bounded_direct_refs(
    entries: &[TrajectoryEntry],
    priority_refs: &BTreeSet<String>,
    cap: usize,
) -> Vec<String> {
    let mut chosen = BTreeSet::new();
    for r in priority_refs {
        if chosen.len() >= cap {
            break;
        }
        chosen.insert(r.clone());
    }
    for entry in entries {
        if chosen.len() >= cap {
            break;
        }
        if entry.role.is_message() {
            chosen.insert(entry.reference.clone());
        }
    }
    for entry in entries {
        if chosen.len() >= cap {
            break;
        }
        if !entry.role.is_message()
            && !entry.text.starts_with("[action")
            && (is_error_tool_result(&entry.text) || entry.role == SynthesisRole::ToolCall)
        {
            chosen.insert(entry.reference.clone());
        }
    }
    for entry in entries {
        if chosen.len() >= cap {
            break;
        }
        chosen.insert(entry.reference.clone());
    }
    chosen.into_iter().collect()
}

fn apply_role_aware_trim(entries: &mut [TrajectoryEntry], scale: f64) -> Vec<String> {
    let mut truncated_refs = Vec::new();
    for entry in entries.iter_mut() {
        let base = role_default_limit(entry.role);
        let floor = role_min_limit(entry.role);
        let limit = if scale >= 0.999 {
            base
        } else {
            ((base as f64) * scale).round().max(floor as f64) as usize
        };
        let head_ratio = if entry.role == SynthesisRole::ToolResult {
            0.6
        } else {
            0.7
        };
        let (trimmed, was_cut) = bounded_multiline_head_tail(&entry.text, limit, head_ratio);
        entry.text = trimmed;
        if was_cut {
            truncated_refs.push(entry.reference.clone());
        }
    }
    truncated_refs.sort();
    truncated_refs.dedup();
    truncated_refs
}

fn collect_tool_groups(entries: &[TrajectoryEntry]) -> Vec<Vec<usize>> {
    let mut groups = Vec::new();
    let mut i = 0;
    while i < entries.len() {
        if entries[i].role == SynthesisRole::ToolCall {
            let mut group = vec![i];
            let mut j = i + 1;
            while j < entries.len() && entries[j].role == SynthesisRole::ToolResult {
                group.push(j);
                j += 1;
            }
            groups.push(group);
            i = j;
        } else if entries[i].role == SynthesisRole::ToolResult {
            groups.push(vec![i]);
            i += 1;
        } else {
            i += 1;
        }
    }
    groups
}

async fn selective_pre_compress_tools(
    entries: &mut [TrajectoryEntry],
    provider: &SemanticProvider,
    max_extra_calls: usize,
) -> (DerivationQuotaUsage, bool) {
    let groups = collect_tool_groups(entries);
    if groups.is_empty() || max_extra_calls == 0 {
        return (DerivationQuotaUsage::default(), false);
    }
    let groups_with_size = groups
        .iter()
        .enumerate()
        .map(|(gi, idxs)| {
            let bytes: usize = idxs.iter().map(|&idx| entries[idx].text.len()).sum();
            (gi, bytes)
        })
        .collect::<Vec<_>>();
    let total_tool_bytes: usize = groups_with_size.iter().map(|(_, b)| *b).sum();
    if total_tool_bytes <= PRE_COMPRESS_TRIGGER_BYTES {
        return (DerivationQuotaUsage::default(), false);
    }

    let mut ranked = groups_with_size.clone();
    ranked.sort_by_key(|&(_, bytes)| std::cmp::Reverse(bytes));
    let mut chosen_groups = BTreeSet::new();
    let mut est_total = total_tool_bytes as f64;
    for (gi, size) in ranked {
        if est_total <= PRE_COMPRESS_TRIGGER_BYTES as f64 {
            break;
        }
        chosen_groups.insert(gi);
        est_total -= (size as f64) * 0.9;
    }

    let mut chunks: Vec<Vec<ToolPreCompressItem>> = Vec::new();
    let mut cur_chunk: Vec<ToolPreCompressItem> = Vec::new();
    let mut cur_bytes = 0_usize;
    for (gi, idxs) in groups.iter().enumerate() {
        if !chosen_groups.contains(&gi) {
            continue;
        }
        let group_items = idxs
            .iter()
            .filter(|&&idx| entries[idx].text.len() >= PRE_COMPRESS_SHORT_KEEP_BYTES)
            .map(|&idx| ToolPreCompressItem {
                idx: idx as u32,
                role: entries[idx].role.as_str(),
                text: entries[idx].text.clone(),
            })
            .collect::<Vec<_>>();
        if group_items.is_empty() {
            continue;
        }
        let group_bytes: usize = group_items.iter().map(|item| item.text.len() + 64).sum();
        if !cur_chunk.is_empty() && cur_bytes + group_bytes > PRE_COMPRESS_CHUNK_BYTES {
            chunks.push(std::mem::take(&mut cur_chunk));
            cur_bytes = 0;
        }
        cur_bytes += group_bytes;
        cur_chunk.extend(group_items);
    }
    if !cur_chunk.is_empty() {
        chunks.push(cur_chunk);
    }
    chunks.truncate(max_extra_calls);
    if chunks.is_empty() {
        return (DerivationQuotaUsage::default(), false);
    }

    let mut join_set = tokio::task::JoinSet::new();
    for chunk in chunks {
        let prov = provider.clone();
        join_set.spawn(async move { prov.compress_tool_chunk(&chunk, &|| async { Ok(()) }).await });
    }

    let mut usage = DerivationQuotaUsage::default();
    let mut any_compressed = false;
    while let Some(joined) = join_set.join_next().await {
        if let Ok(Ok(outcome)) = joined {
            usage.calls = usage.calls.saturating_add(1);
            usage.input_tokens = usage.input_tokens.saturating_add(outcome.input_tokens);
            usage.output_tokens = usage.output_tokens.saturating_add(outcome.output_tokens);
            usage.wall_time_us = usage.wall_time_us.saturating_add(outcome.wall_time_us);
            for item in outcome.items {
                let idx = item.idx as usize;
                if let Some(target) = entries.get_mut(idx) {
                    let clean = sanitize_multiline(&item.text, role_default_limit(target.role));
                    if !clean.is_empty() {
                        target.text = clean;
                        any_compressed = true;
                    }
                }
            }
        }
    }
    (usage, any_compressed)
}

fn collect_prior_context(
    current: &CurrentFacts,
    cas: Option<&CasStore>,
    episode: &WorkEpisode,
) -> Option<EpisodePriorContext> {
    let episodes = super::current_synthesis_episodes(current).ok()?;
    let prev = episodes
        .values()
        .filter(|ep| {
            ep.episode_id != episode.episode_id
                && ep.lifecycle_status == evertrace_domain::work::EpisodeLifecycle::Closed
                && ep.source_watermark < episode.source_watermark
                && (ep.workstream_id == episode.workstream_id || ep.task_id == episode.task_id)
        })
        .max_by_key(|ep| {
            (
                ep.workstream_id == episode.workstream_id,
                ep.source_watermark,
                ep.revision_generation,
            )
        })?
        .clone();

    let digests = crate::jobs::asset_extraction::current_digests_with_seq(current);
    let prev_digest = prev
        .semantic_digest_refs
        .iter()
        .rev()
        .find_map(|r| r.parse::<SemanticDigestId>().ok())
        .and_then(|id| digests.get(&id).map(|(d, _)| d));

    let previous_episode_label = (!prev.phase_contract.phase_label.trim().is_empty())
        .then(|| sanitize_single_line_text(&prev.phase_contract.phase_label, 256));
    let previous_key_insight = prev_digest
        .and_then(|d| d.application.key_insight.as_deref())
        .map(|s| sanitize_single_line_text(s, 512))
        .filter(|s| !s.is_empty());
    let previous_open_loops = prev_digest
        .map(|d| {
            d.application
                .open_loops
                .iter()
                .take(4)
                .map(|o| sanitize_single_line_text(&format!("{}: {}", o.label, o.value), 320))
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let mut trailing_turns = Vec::new();
    let mut used_bytes = previous_episode_label.as_ref().map_or(0, String::len)
        + previous_key_insight.as_ref().map_or(0, String::len)
        + previous_open_loops.iter().map(String::len).sum::<usize>();
    if let Ok(prev_prepared) = collect_session_episode(
        current,
        prev,
        SemanticDigestTrigger::EpisodeFinalization,
        cas,
    ) {
        let last_users = prev_prepared
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| e.role == SynthesisRole::User)
            .rev()
            .take(2)
            .collect::<Vec<_>>();
        let last_assistant = prev_prepared
            .entries
            .iter()
            .enumerate()
            .rev()
            .find(|(_, e)| e.role == SynthesisRole::Assistant);
        let mut selected: Vec<(usize, &TrajectoryEntry)> = last_users;
        if let Some(a) = last_assistant {
            selected.push(a);
        }
        selected.sort_by_key(|(idx, _)| *idx);
        for (_, entry) in selected {
            let remaining = PRIOR_CONTEXT_MAX_BYTES.saturating_sub(used_bytes);
            if remaining < 128 {
                break;
            }
            let cap = remaining.min(1200);
            let snippet = sanitize_multiline(&entry.text, cap);
            if snippet.is_empty() {
                continue;
            }
            let line = format!("[{}] {}", entry.role.as_str(), snippet);
            used_bytes = used_bytes.saturating_add(line.len());
            trailing_turns.push(line);
        }
    }

    if previous_episode_label.is_none()
        && previous_key_insight.is_none()
        && previous_open_loops.is_empty()
        && trailing_turns.is_empty()
    {
        return None;
    }
    Some(EpisodePriorContext {
        previous_episode_label,
        previous_key_insight,
        previous_open_loops,
        trailing_turns,
    })
}

fn extract_touched_artifacts(
    entries: &[TrajectoryEntry],
    episode: &WorkEpisode,
) -> Option<EpisodeTouchedArtifacts> {
    let mut branch_hints = BTreeSet::new();
    let mut edited_paths = BTreeSet::new();
    let mut verification_commands = Vec::new();
    let mut seen_cmds = BTreeSet::new();

    for target in &episode.phase_contract.primary_targets {
        let clean = sanitize_single_line_text(target, 160);
        if !clean.is_empty() && edited_paths.len() < 24 {
            edited_paths.insert(clean);
        }
    }

    for (idx, entry) in entries.iter().enumerate() {
        if entry.role != SynthesisRole::ToolCall {
            continue;
        }
        let Some((name, target)) = parse_tool_call_name_and_target(&entry.text) else {
            continue;
        };
        let tail = tool_name_tail(name);
        if matches!(
            tail.as_str(),
            "edit_file"
                | "write_file"
                | "replace_file_content"
                | "multi_replace_file_content"
                | "apply_patch"
                | "write_to_file"
                | "edit"
                | "write"
        ) {
            if !target.is_empty() && edited_paths.len() < 24 {
                edited_paths.insert(target);
            }
            continue;
        }
        if matches!(tail.as_str(), "run_command" | "bash" | "shell" | "exec") && !target.is_empty()
        {
            for kw in [
                "git checkout ",
                "git switch ",
                "git checkout -b ",
                "git switch -c ",
            ] {
                if let Some(pos) = target.find(kw) {
                    let after = target[pos + kw.len()..].trim_start();
                    if let Some(branch) = after.split_whitespace().next()
                        && !branch.starts_with('-')
                        && branch_hints.len() < 4
                    {
                        branch_hints.insert(sanitize_single_line_text(branch, 80));
                    }
                }
            }
            let lower_cmd = target.to_ascii_lowercase();
            let is_verify = lower_cmd.contains("cargo ")
                || lower_cmd.contains("pytest")
                || lower_cmd.contains("npm test")
                || lower_cmd.contains("npm run test")
                || lower_cmd.contains("git commit")
                || lower_cmd.contains("git push");
            if is_verify && verification_commands.len() < 8 {
                let status = match entries.get(idx + 1) {
                    Some(next) if next.role == SynthesisRole::ToolResult => {
                        if is_error_tool_result(&next.text) {
                            "failed"
                        } else {
                            "ok"
                        }
                    }
                    _ => "unobserved",
                };
                let label = format!("{target} [{status}]");
                if seen_cmds.insert(label.clone()) {
                    verification_commands.push(label);
                }
            }
        }
    }

    let artifacts = EpisodeTouchedArtifacts {
        branch_hints: branch_hints.into_iter().collect(),
        edited_paths: edited_paths.into_iter().collect(),
        verification_commands,
    };
    if artifacts.branch_hints.is_empty()
        && artifacts.edited_paths.is_empty()
        && artifacts.verification_commands.is_empty()
    {
        None
    } else {
        Some(artifacts)
    }
}

fn build_trajectory_input(
    episode: &WorkEpisode,
    entries: &[TrajectoryEntry],
    repository_name: Option<String>,
    prior_context: Option<EpisodePriorContext>,
    touched_artifacts: Option<EpisodeTouchedArtifacts>,
) -> EpisodeTrajectoryInput {
    let start_ts = entries
        .first()
        .map(|e| format_prompt_timestamp(e.event_time_us))
        .unwrap_or_else(|| format_prompt_timestamp(0));
    let messages = entries
        .iter()
        .enumerate()
        .map(|(idx, entry)| EpisodeTrajectoryItem {
            idx: idx as u32,
            role: entry.role.as_str(),
            timestamp: format_prompt_timestamp(entry.event_time_us),
            text: entry.text.clone(),
        })
        .collect();
    let episode_label = (!episode.phase_contract.phase_label.trim().is_empty())
        .then(|| episode.phase_contract.phase_label.clone());
    let episode_goal = (!episode.phase_contract.local_goal.trim().is_empty())
        .then(|| episode.phase_contract.local_goal.clone());
    EpisodeTrajectoryInput {
        repository_name,
        episode_label,
        episode_goal,
        prior_context,
        touched_artifacts,
        conversation_start_time: start_ts,
        messages,
    }
}

fn bounded_multiline_head_tail(raw: &str, max_bytes: usize, head_ratio: f64) -> (String, bool) {
    const OMITTED: &str = "\n... [omitted middle] ...\n";
    let clean = sanitize_multiline_unbounded(raw);
    if clean.len() <= max_bytes {
        return (clean, false);
    }
    if max_bytes <= OMITTED.len() + 4 {
        let end = clean.floor_char_boundary(max_bytes);
        return (clean[..end].trim_end().to_owned(), true);
    }
    let budget = max_bytes - OMITTED.len();
    let head_budget = ((budget as f64) * head_ratio.clamp(0.1, 0.9)).round() as usize;
    let tail_budget = budget.saturating_sub(head_budget);
    let head_end = clean.floor_char_boundary(head_budget.min(clean.len()));
    let tail_start = clean.ceil_char_boundary(clean.len().saturating_sub(tail_budget));
    let head = clean[..head_end].trim_end();
    let tail = clean[tail_start..].trim_start();
    let mut out = String::with_capacity(head.len() + OMITTED.len() + tail.len());
    out.push_str(head);
    out.push_str(OMITTED);
    out.push_str(tail);
    (out, true)
}

fn sanitize_multiline_unbounded(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push('\n');
            }
            '\n' => out.push('\n'),
            '\t' => out.push_str("  "),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out.trim().to_owned()
}

fn sanitize_multiline(raw: &str, max_bytes: usize) -> String {
    let clean = sanitize_multiline_unbounded(raw);
    if clean.len() <= max_bytes {
        return clean;
    }
    let end = clean.floor_char_boundary(max_bytes);
    clean[..end].trim_end().to_owned()
}

fn sanitize_single_line_text(raw: &str, max_bytes: usize) -> String {
    let (clean, _) = bounded_protected_text_with_limit(raw, max_bytes);
    clean
}

fn resolve_indices_to_obs_refs(
    indices: &[u32],
    entries: &[TrajectoryEntry],
    allowed: Option<&BTreeSet<String>>,
    cap: usize,
) -> Vec<String> {
    let mut out = Vec::new();
    for &idx in indices {
        let Some(entry) = entries.get(idx as usize) else {
            continue;
        };
        if let Some(set) = allowed
            && !set.contains(&entry.reference)
        {
            continue;
        }
        out.push(entry.reference.clone());
    }
    out.sort();
    out.dedup();
    out.truncate(cap);
    out
}

fn convert_deltas(
    items: Vec<ProviderSummaryDelta>,
    entries: &[TrajectoryEntry],
    allowed_refs: &BTreeSet<String>,
) -> Vec<SemanticStructuredDelta> {
    items
        .into_iter()
        .filter_map(|item| {
            let label = sanitize_single_line_text(&item.label, MAX_TEXT_BYTES);
            let value = sanitize_multiline(&item.value, MAX_DELTA_VALUE_BYTES);
            if label.is_empty() || value.is_empty() {
                return None;
            }
            let direct_refs = resolve_indices_to_obs_refs(
                &item.evidence_indices,
                entries,
                Some(allowed_refs),
                MAX_PROPOSAL_SOURCE_REFS,
            );
            Some(SemanticStructuredDelta {
                label,
                value,
                direct_refs,
            })
        })
        .take(MAX_DELTA_ITEMS)
        .collect()
}

fn materialize_single_hop_candidates(
    atoms: Vec<ProviderExtractedAtom>,
    episode: &WorkEpisode,
    entries: &[TrajectoryEntry],
    allowed_refs: &BTreeSet<String>,
    occurred_at_us: i64,
) -> Vec<SemanticCandidate> {
    let Some(repository_instance_id) = episode.repository_instance_id else {
        return Vec::new();
    };
    let atom_scope = AtomScope::Repository {
        repository_instance_id,
    };
    let user_fallback: Vec<String> = {
        let mut refs: Vec<String> = entries
            .iter()
            .filter(|e| e.role == SynthesisRole::User && allowed_refs.contains(&e.reference))
            .map(|e| e.reference.clone())
            .collect();
        refs.sort();
        refs.dedup();
        refs.truncate(4);
        if refs.is_empty() {
            allowed_refs.iter().take(4).cloned().collect()
        } else {
            refs
        }
    };
    let mut candidates = Vec::new();
    for atom in atoms.into_iter().take(2) {
        let mut refs = resolve_indices_to_obs_refs(
            &atom.evidence_indices,
            entries,
            Some(allowed_refs),
            MAX_PROPOSAL_SOURCE_REFS,
        );
        if refs.is_empty() {
            refs = user_fallback.clone();
        }
        if refs.is_empty() {
            continue;
        }
        let Some(draft) =
            build_extracted_atom_draft(atom, atom_scope.clone(), refs, occurred_at_us)
        else {
            continue;
        };
        let candidate = SemanticCandidate::AtomProposal {
            target_id: None,
            base_revision_id: None,
            payload: Box::new(AtomProposalPayload::Create { draft }),
        };
        if candidate.validate().is_ok() {
            candidates.push(candidate);
        }
    }
    candidates
}

fn has_external_outcome_signal(entries: &[TrajectoryEntry]) -> bool {
    let mut saw_agent_action = false;
    for entry in entries {
        if entry.has_objective_grounding || entry.role == SynthesisRole::ToolResult {
            return true;
        }
        match entry.role {
            SynthesisRole::Assistant | SynthesisRole::ToolCall => saw_agent_action = true,
            SynthesisRole::User if saw_agent_action => return true,
            _ => {}
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn materialize_episode_summary(
    summary: ProviderEpisodeSummary,
    episode: &WorkEpisode,
    entries: &[TrajectoryEntry],
    selected_direct_refs: &[String],
    user_message_count: usize,
    tool_call_rounds: usize,
    occurred_at_us: i64,
    input_omission: Option<SemanticOmission>,
) -> SemanticDigestApplication {
    let allowed_refs: BTreeSet<String> = selected_direct_refs.iter().cloned().collect();
    let approach = summary
        .approach
        .as_deref()
        .map(|v| sanitize_multiline(v, MAX_APPROACH_BYTES))
        .filter(|v| !v.is_empty());
    let key_insight = summary
        .key_insight
        .as_deref()
        .map(|v| sanitize_multiline(v, MAX_TEXT_BYTES))
        .filter(|v| !v.is_empty());
    let raw_outcome_score = summary.outcome_score.map(|s| s.min(100));
    let outcome_score = if has_external_outcome_signal(entries) {
        raw_outcome_score
    } else {
        raw_outcome_score.map(|score| {
            if score > AGENT_ONLY_MAX_OUTCOME_SCORE {
                tracing::debug!(
                    target: "evertrace_lifecycle",
                    raw_score = score,
                    capped_score = AGENT_ONLY_MAX_OUTCOME_SCORE,
                    "capped agent-only L1 outcome_score without tool/host or post-action user signal"
                );
            }
            score.min(AGENT_ONLY_MAX_OUTCOME_SCORE)
        })
    };
    let has_user_correction = summary.has_user_correction && user_message_count >= 2;
    let has_exploration = summary.has_exploration || tool_call_rounds > 20;

    let mut omissions: Vec<SemanticOmission> = summary
        .omissions
        .into_iter()
        .filter_map(|om| {
            let category = sanitize_single_line_text(&om.category, MAX_TEXT_BYTES);
            let reason = sanitize_single_line_text(&om.reason, MAX_TEXT_BYTES);
            if category.is_empty() || reason.is_empty() {
                return None;
            }
            Some(SemanticOmission {
                category,
                reason,
                direct_refs: Vec::new(),
            })
        })
        .take(MAX_DELTA_ITEMS)
        .collect();

    let mut completeness = summary.completeness;
    if completeness == SemanticCompleteness::Unknown {
        completeness = SemanticCompleteness::Partial;
    }
    if let Some(om) = input_omission {
        if omissions.len() == MAX_DELTA_ITEMS {
            omissions.pop();
        }
        omissions.push(om);
        if completeness == SemanticCompleteness::Complete {
            completeness = SemanticCompleteness::Partial;
        }
    }

    let candidates = materialize_single_hop_candidates(
        summary.atoms,
        episode,
        entries,
        &allowed_refs,
        occurred_at_us,
    );

    SemanticDigestApplication {
        progress_delta: convert_deltas(summary.progress_delta, entries, &allowed_refs),
        decision_delta: convert_deltas(summary.decision_delta, entries, &allowed_refs),
        failed_routes: convert_deltas(summary.failed_routes, entries, &allowed_refs),
        resolved_items: convert_deltas(summary.resolved_items, entries, &allowed_refs),
        open_loops: convert_deltas(summary.open_loops, entries, &allowed_refs),
        outcome_delta: convert_deltas(summary.outcome_delta, entries, &allowed_refs),
        omissions,
        candidates,
        completeness,
        approach,
        key_insight,
        outcome_score,
        has_exploration: Some(has_exploration),
        has_user_correction: Some(has_user_correction),
    }
}

fn terminal_job_state(
    job: &DurableJob,
    state: JobStatus,
    outcome: JobTerminalOutcome,
    reason: JobTerminalReason,
    result_ref: Option<String>,
) -> DurableJob {
    let mut terminal = job.clone();
    terminal.state = state;
    terminal.lease_until_us = None;
    terminal.terminal = Some(Box::new(JobTerminalAudit {
        outcome,
        reason,
        result_ref,
    }));
    terminal
}

struct SummaryMeta<'a> {
    planner: &'a SynthesisPlanner,
    job: &'a DurableJob,
    scope: &'a EventScope,
    fingerprint: [u8; 32],
    prompt_hash: [u8; 32],
    occurred_at_us: i64,
}

impl<'a> SummaryMeta<'a> {
    fn event(&self, payload: JournalPayload) -> JournalEventDraft {
        system_event(
            self.occurred_at_us,
            self.scope,
            self.job.config_hash,
            &self.job.algorithm_revision,
            payload,
        )
    }

    fn build_run(
        &self,
        episode: &WorkEpisode,
        selected_direct_refs: Vec<String>,
        status: DerivationRunStatus,
        quota_usage: DerivationQuotaUsage,
    ) -> Result<
        evertrace_domain::semantic::SemanticDerivationRun,
        crate::semantic::SemanticServiceError,
    > {
        let run = evertrace_domain::semantic::SemanticDerivationRun {
            derivation_run_id: SemanticDerivationRunId::new_v7(),
            episode_id: Some(episode.episode_id),
            episode_revision_id: Some(episode.revision_id),
            from_watermark: episode.semantic_watermark,
            to_watermark: episode.source_watermark,
            selected_direct_refs,
            job_fingerprint: self.fingerprint,
            status,
            quota_usage,
            model_id: self.planner.llm.model.clone(),
            prompt_hash: self.prompt_hash,
            schema_version: SINGLE_HOP_SCHEMA_VERSION,
            algorithm_revision: self.job.algorithm_revision.clone(),
            effective_config_hash: self.job.config_hash,
            created_at_us: self.occurred_at_us,
            source_target: None,
        };
        run.validate()
            .map_err(|_| crate::semantic::SemanticServiceError::InvalidInput)?;
        Ok(run)
    }

    fn build_digest(
        &self,
        episode: &WorkEpisode,
        trigger: SemanticDigestTrigger,
        selected_direct_refs: Vec<String>,
        application: SemanticDigestApplication,
        status: SemanticDigestStatus,
    ) -> SemanticDigest {
        SemanticDigest {
            semantic_digest_id: SemanticDigestId::new_v7(),
            episode_id: Some(episode.episode_id),
            episode_revision_id: Some(episode.revision_id),
            task_id: Some(episode.task_id),
            repository_id: episode.repository_instance_id,
            worktree_id: episode.worktree_instance_id,
            from_watermark: episode.semantic_watermark,
            to_watermark: episode.source_watermark,
            episode_source_watermark: Some(episode.source_watermark),
            episode_confirmation_watermark: Some(episode.confirmation_watermark),
            trigger,
            selected_direct_refs,
            application,
            model_id: self.planner.llm.model.clone(),
            prompt_hash: self.prompt_hash,
            schema_version: SINGLE_HOP_SCHEMA_VERSION,
            algorithm_revision: self.job.algorithm_revision.clone(),
            effective_config_hash: self.job.config_hash,
            job_fingerprint: self.fingerprint,
            status,
            created_at_us: self.occurred_at_us,
            source_target: None,
        }
    }

    fn audit_durable(
        &self,
        episode: &WorkEpisode,
        selected_direct_refs: Vec<String>,
        status: DerivationRunStatus,
        quota_usage: DerivationQuotaUsage,
    ) -> Result<JournalCommand, crate::semantic::SemanticServiceError> {
        let run = self.build_run(episode, selected_direct_refs, status, quota_usage)?;
        let command = JournalCommand::new(
            CommandId::new_v7(),
            vec![
                self.event(JournalPayload::SemanticDerivationRunRecorded(Box::new(
                    run.clone(),
                ))),
            ],
        )
        .map_err(|_| crate::semantic::SemanticServiceError::InvalidInput)?;
        durable_resolution(
            self.job,
            SynthesisResolution::Audit { run, command },
            self.occurred_at_us,
            self.scope.clone(),
            true,
        )
    }

    fn commit_trivial_micro_episode(
        &self,
        prepared: &PreparedSessionEpisode,
    ) -> Result<JournalCommand, crate::semantic::SemanticServiceError> {
        let summary_text = if !prepared.episode.phase_contract.local_goal.trim().is_empty() {
            prepared.episode.phase_contract.local_goal.clone()
        } else {
            sanitize_multiline(&prepared.entries[0].text, MAX_DELTA_VALUE_BYTES)
        };
        let application = SemanticDigestApplication {
            progress_delta: vec![SemanticStructuredDelta {
                label: "简短记录".into(),
                value: summary_text,
                direct_refs: Vec::new(),
            }],
            decision_delta: Vec::new(),
            failed_routes: Vec::new(),
            resolved_items: Vec::new(),
            open_loops: Vec::new(),
            outcome_delta: Vec::new(),
            omissions: Vec::new(),
            candidates: Vec::new(),
            completeness: SemanticCompleteness::Complete,
            approach: None,
            key_insight: None,
            outcome_score: None,
            has_exploration: Some(false),
            has_user_correction: Some(false),
        };
        let digest = self.build_digest(
            &prepared.episode,
            prepared.trigger,
            prepared.selected_direct_refs.clone(),
            application,
            SemanticDigestStatus::DeterministicOnly,
        );
        digest
            .validate()
            .map_err(|_| crate::semantic::SemanticServiceError::InvalidInput)?;
        let digest_id = digest.semantic_digest_id;
        let run = self.build_run(
            &prepared.episode,
            prepared.selected_direct_refs.clone(),
            DerivationRunStatus::Succeeded,
            DerivationQuotaUsage {
                input_tokens: 0,
                output_tokens: 0,
                calls: 1,
                wall_time_us: 1,
            },
        )?;
        let successor = build_episode_successor(&prepared.episode, digest_id, &digest.application)?;
        let terminal = terminal_job_state(
            self.job,
            JobStatus::Succeeded,
            JobTerminalOutcome::Succeeded,
            JobTerminalReason::Completed,
            Some(digest_id.to_string()),
        );
        JournalCommand::new(
            CommandId::new_v7(),
            vec![
                self.event(JournalPayload::SemanticDigestRecorded(Box::new(digest))),
                self.event(JournalPayload::SemanticDerivationRunRecorded(Box::new(run))),
                self.event(JournalPayload::WorkEpisodeRecorded(successor)),
                self.event(JournalPayload::JobState(terminal)),
            ],
        )
        .map_err(|_| crate::semantic::SemanticServiceError::InvalidInput)
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute_session_episode_job<F, Fut>(
    planner: &SynthesisPlanner,
    current: CurrentFacts,
    job: &DurableJob,
    episode: WorkEpisode,
    occurred_at_us: i64,
    max_wall_time: Duration,
    writer: &crate::WriterHandle,
    cas: Option<&CasStore>,
    admission: F,
) -> Result<JournalCommand, crate::semantic::SemanticServiceError>
where
    F: Fn(Vec<String>) -> Fut + Sync,
    Fut: std::future::Future<Output = Result<(), ProviderError>> + Send,
{
    let expected_budget: JobBudget = planner.durable_budget(max_wall_time)?;
    if job.state != JobStatus::Leased
        || !planner.job_is_current(job, job.config_hash, &expected_budget)
    {
        return Err(crate::semantic::SemanticServiceError::InvalidInput);
    }
    let trigger =
        synthesis_trigger(&episode).ok_or(crate::semantic::SemanticServiceError::InvalidInput)?;
    if job.target_watermark != episode.source_watermark
        || job.target_generation != episode.revision_generation
    {
        return Err(crate::semantic::SemanticServiceError::BaseConflict);
    }
    let scope = EventScope {
        task_id: Some(episode.task_id.to_string()),
        workstream_id: Some(episode.workstream_id.to_string()),
        ..EventScope::default()
    };

    let mut prepared = collect_session_episode(&current, episode, trigger, cas)?;
    if prepared.entries.is_empty() || prepared.selected_direct_refs.is_empty() {
        let terminal = terminal_job_state(
            job,
            JobStatus::Failed,
            JobTerminalOutcome::Failed,
            JobTerminalReason::Unsupported,
            Some(job.target_revision.clone()),
        );
        return JournalCommand::new(
            CommandId::new_v7(),
            vec![system_event(
                occurred_at_us,
                &scope,
                job.config_hash,
                &job.algorithm_revision,
                JournalPayload::JobState(terminal),
            )],
        )
        .map_err(|_| crate::semantic::SemanticServiceError::InvalidInput);
    }

    let prompt_hash = episode_summary_prompt_hash();
    let fingerprint = evertrace_domain::semantic::job_fingerprint(
        prepared.episode.episode_id,
        prepared.episode.revision_id,
        prepared.episode.semantic_watermark,
        prepared.episode.source_watermark,
        &prepared.selected_direct_refs,
        &planner.llm.model,
        &prompt_hash,
        SINGLE_HOP_SCHEMA_VERSION,
        &job.algorithm_revision,
        &job.config_hash,
    )
    .map_err(|_| crate::semantic::SemanticServiceError::InvalidInput)?;

    let meta = SummaryMeta {
        planner,
        job,
        scope: &scope,
        fingerprint,
        prompt_hash,
        occurred_at_us,
    };

    let prior = prior_runs(&current)?;
    if prior.iter().any(|run| {
        run.status == DerivationRunStatus::Succeeded && run.job_fingerprint == fingerprint
    }) {
        return durable_resolution(
            job,
            SynthesisResolution::NoDelta,
            occurred_at_us,
            scope,
            true,
        );
    }

    // Rule-based micro-episode filter: skip trivial short greetings without spending LLM calls.
    if prepared.is_trivial_micro_episode() {
        return meta.commit_trivial_micro_episode(&prepared);
    }

    let repository_name = prepared
        .episode
        .repository_instance_id
        .and_then(|id| crate::jobs::asset_extraction::repository_display_name(&current, id));
    let prior_context = collect_prior_context(&current, cas, &prepared.episode);
    let daily = daily_usage(&prior, occurred_at_us);
    let episode_successes = prior
        .iter()
        .filter(|run| {
            run.episode_id == Some(prepared.episode.episode_id)
                && run.status == DerivationRunStatus::Succeeded
        })
        .count();
    drop(current);

    let mut all_episode_refs = prepared
        .episode
        .source_observation_refs
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    all_episode_refs.sort();
    all_episode_refs.dedup();

    let Some(provider) = planner.provider.as_ref() else {
        return meta.audit_durable(
            &prepared.episode,
            prepared.selected_direct_refs,
            DerivationRunStatus::ProviderUnavailable,
            DerivationQuotaUsage::default(),
        );
    };

    // Stage 1: extract deterministic code-change anchors BEFORE read-only tool compaction,
    // then compact low-signal read-only tools and apply role-aware adaptive trim.
    let touched_artifacts = extract_touched_artifacts(&prepared.entries, &prepared.episode);
    let _ = compact_low_signal_tool_entries(&mut prepared.entries);
    let truncated_refs = apply_role_aware_trim(&mut prepared.entries, 1.0);

    // Pre-call admission before any LLM traffic (including optional tool pre-compression).
    let started = Instant::now();
    check_refs_chunked(&all_episode_refs, &admission)
        .await
        .map_err(|_| crate::semantic::SemanticServiceError::BaseConflict)?;

    // Stage 2: selective parallel LLM pre-compression for oversized tool-call groups.
    let max_pre_calls = usize::try_from(
        planner
            .llm
            .daily_call_budget
            .saturating_sub(daily.calls.saturating_add(1)),
    )
    .unwrap_or(0)
    .min(4);
    let (pre_usage, pre_compressed) =
        selective_pre_compress_tools(&mut prepared.entries, provider, max_pre_calls).await;

    // Safety proportional scale trim so final JSON fits cleanly under PROVIDER_REQUEST_MAX_BYTES.
    let mut trajectory = build_trajectory_input(
        &prepared.episode,
        &prepared.entries,
        repository_name.clone(),
        prior_context.clone(),
        touched_artifacts.clone(),
    );
    let mut serialized_len = serde_json::to_vec(&trajectory)
        .map(|b| b.len())
        .unwrap_or(usize::MAX);
    let mut scale_trimmed = false;
    if serialized_len > FINAL_INPUT_MAX_BYTES {
        let scale = (FINAL_INPUT_MAX_BYTES as f64) / (serialized_len as f64);
        let _ = apply_role_aware_trim(&mut prepared.entries, scale);
        trajectory = build_trajectory_input(
            &prepared.episode,
            &prepared.entries,
            repository_name,
            prior_context,
            touched_artifacts,
        );
        serialized_len = serde_json::to_vec(&trajectory)
            .map(|b| b.len())
            .unwrap_or(usize::MAX);
        scale_trimmed = true;
    }

    let estimated_input = u64::try_from(serialized_len.div_ceil(4)).unwrap_or(u64::MAX);
    let quota_blocked = planner.llm.episode_enrichment
        == evertrace_domain::config::EpisodeEnrichment::Off
        || episode_successes >= usize::from(planner.llm.max_episode_enrichments)
        || !crate::jobs::llm_budget::quota_has_pre_call_capacity(
            &planner.llm,
            daily,
            estimated_input.saturating_add(pre_usage.input_tokens),
        );
    if quota_blocked {
        return meta.audit_durable(
            &prepared.episode,
            prepared.selected_direct_refs,
            DerivationRunStatus::BudgetExhausted,
            pre_usage,
        );
    }

    let check_all = || check_refs_chunked(&all_episode_refs, &admission);
    let derived = provider
        .derive_episode_summary(&trajectory, &check_all)
        .await;
    let elapsed = started.elapsed();

    check_refs_chunked(&all_episode_refs, &admission)
        .await
        .map_err(|_| crate::semantic::SemanticServiceError::BaseConflict)?;

    let outcome = match derived {
        Ok(value) => value,
        Err(error) => {
            let (status, main_call) = super::provider_error_audit_parts(error);
            return meta.audit_durable(
                &prepared.episode,
                prepared.selected_direct_refs,
                status,
                DerivationQuotaUsage {
                    input_tokens: pre_usage.input_tokens,
                    output_tokens: pre_usage.output_tokens,
                    calls: pre_usage.calls.saturating_add(main_call),
                    wall_time_us: u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX),
                },
            );
        }
    };

    let current = writer
        .project_current(true)
        .await
        .map_err(|_| evertrace_store::StoreError::StoreCorrupt)?;
    let live_episode = current_episode(&current, prepared.episode.revision_id)?;

    let total_usage = DerivationQuotaUsage {
        input_tokens: pre_usage.input_tokens.saturating_add(outcome.input_tokens),
        output_tokens: pre_usage
            .output_tokens
            .saturating_add(outcome.output_tokens),
        calls: pre_usage.calls.saturating_add(1).min(32),
        wall_time_us: pre_usage
            .wall_time_us
            .saturating_add(outcome.wall_time_us)
            .max(1),
    };
    if !crate::jobs::llm_budget::quota_allows_additional(&planner.llm, daily, total_usage) {
        return meta.audit_durable(
            &live_episode,
            prepared.selected_direct_refs,
            DerivationRunStatus::BudgetExhausted,
            total_usage,
        );
    }

    let input_omission = if !truncated_refs.is_empty() || pre_compressed || scale_trimmed {
        let reason = match (pre_compressed, !truncated_refs.is_empty() || scale_trimmed) {
            (true, true) => {
                "Large tool-call outputs were pre-compressed and oversized fields were head+tail trimmed within the provider budget."
            }
            (true, false) => {
                "Large tool-call outputs were selectively pre-compressed within the provider budget."
            }
            (false, true) => {
                "Oversized protected fields were head+tail trimmed within the provider budget."
            }
            (false, false) => unreachable!(),
        };
        Some(SemanticOmission {
            category: "episode_input_budget".into(),
            reason: reason.into(),
            direct_refs: Vec::new(),
        })
    } else {
        None
    };

    let application = materialize_episode_summary(
        outcome.summary,
        &live_episode,
        &prepared.entries,
        &prepared.selected_direct_refs,
        prepared.user_message_count,
        prepared.tool_call_rounds,
        occurred_at_us,
        input_omission,
    );
    let digest = meta.build_digest(
        &live_episode,
        prepared.trigger,
        prepared.selected_direct_refs.clone(),
        application,
        SemanticDigestStatus::LlmEnriched,
    );
    if let Err(err) = digest.validate() {
        tracing::warn!(
            episode_id = %live_episode.episode_id,
            error = ?err,
            "materialized episode digest failed domain validation"
        );
        return meta.audit_durable(
            &live_episode,
            prepared.selected_direct_refs,
            DerivationRunStatus::SchemaRejected,
            total_usage,
        );
    }

    let run = meta.build_run(
        &live_episode,
        prepared.selected_direct_refs,
        DerivationRunStatus::Succeeded,
        total_usage,
    )?;
    let successor = build_episode_successor(
        &live_episode,
        digest.semantic_digest_id,
        &digest.application,
    )?;
    let command = JournalCommand::new(
        CommandId::new_v7(),
        vec![
            meta.event(JournalPayload::SemanticDigestRecorded(Box::new(
                digest.clone(),
            ))),
            meta.event(JournalPayload::SemanticDerivationRunRecorded(Box::new(
                run.clone(),
            ))),
            meta.event(JournalPayload::WorkEpisodeRecorded(successor.clone())),
        ],
    )
    .map_err(|_| crate::semantic::SemanticServiceError::InvalidInput)?;

    let resolution = SynthesisResolution::Success {
        digest: Box::new(digest),
        run,
        episode: Some(successor),
        command,
    };
    durable_resolution(job, resolution, occurred_at_us, scope, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use evertrace_domain::revision::RevisionId;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn entry(role: SynthesisRole, text: &str, reference: &str) -> TrajectoryEntry {
        TrajectoryEntry {
            reference: reference.into(),
            role,
            event_time_us: 1_796_469_600_000_000,
            text: text.into(),
            is_other_role: matches!(role, SynthesisRole::ToolCall | SynthesisRole::ToolResult),
            has_objective_grounding: role == SynthesisRole::ToolResult,
        }
    }

    #[test]
    fn role_aware_trim_preserves_user_and_keeps_head_tail_on_tool_result() {
        let long_user = "u".repeat(8_000);
        let long_tool = format!(
            "HEAD_START {} TAIL_ERROR_MARKER",
            "padding_log_line_0123456789\n".repeat(250)
        );
        let mut entries = vec![
            entry(SynthesisRole::User, &long_user, "obs:1"),
            entry(SynthesisRole::ToolResult, &long_tool, "obs:2"),
        ];
        let truncated = apply_role_aware_trim(&mut entries, 1.0);
        assert_eq!(entries[0].text, long_user);
        assert!(entries[1].text.len() <= TOOL_RESULT_ITEM_MAX_BYTES);
        assert!(entries[1].text.contains("HEAD_START"));
        assert!(entries[1].text.contains("TAIL_ERROR_MARKER"));
        assert_eq!(truncated, vec!["obs:2".to_owned()]);
    }

    #[test]
    fn micro_episode_filter_skips_only_trivial_short_greetings() {
        let base_ep = WorkEpisode {
            episode_id: evertrace_domain::ids::WorkEpisodeId::new_v7(),
            revision_id: RevisionId::new_v7(),
            predecessor_revision_id: None,
            revision_generation: 1,
            task_id: evertrace_domain::ids::TaskId::new_v7(),
            workstream_id: evertrace_domain::ids::WorkstreamId::new_v7(),
            repository_instance_id: None,
            worktree_instance_id: None,
            phase_contract: evertrace_domain::work::PhaseContract {
                local_goal: "Greet".into(),
                phase_kind: evertrace_domain::work::PhaseKind::Orient,
                phase_label: "Hi".into(),
                primary_targets: Vec::new(),
                entry_conditions: Vec::new(),
                acceptance_boundary: "done".into(),
                expected_state_transition: "done".into(),
            },
            lifecycle_status: evertrace_domain::work::EpisodeLifecycle::Closed,
            boundary_status: evertrace_domain::work::BoundaryStatus::Confirmed,
            source_watermark: 1,
            semantic_watermark: 0,
            confirmation_watermark: 1,
            capture_watermark: 1,
            entry_worktree_snapshot_id: None,
            exit_worktree_snapshot_id: None,
            session_ids: vec!["s1".into()],
            execution_lane_ids: Vec::new(),
            attempt_ids: Vec::new(),
            competing_attempt_group_ids: Vec::new(),
            operation_burst_refs: Vec::new(),
            worktree_transition_refs: Vec::new(),
            failed_attempt_ids: Vec::new(),
            interrupted_attempt_ids: Vec::new(),
            returned_but_unselected_attempt_ids: Vec::new(),
            selected_attempt_ids: Vec::new(),
            failure_refs: Vec::new(),
            interruption_refs: Vec::new(),
            completed_outcome_refs: Vec::new(),
            selected_outcome_refs: Vec::new(),
            verification_refs: Vec::new(),
            open_loops: Vec::new(),
            checkpoint_refs: Vec::new(),
            capture_receipt_revision_ids: Vec::new(),
            capture_gap_refs: Vec::new(),
            capture_outage_refs: Vec::new(),
            pending_delta_stats: evertrace_domain::work::PendingDeltaStats::default(),
            pending_semantic_delta: None,
            boundary_candidate: None,
            capture_summary: evertrace_domain::work::CaptureSummary::default(),
            segmentation_correction_refs: Vec::new(),
            work_artifact_refs: Vec::new(),
            semantic_digest_refs: Vec::new(),
            source_observation_refs: Vec::new(),
        };
        let make = |tool_call_rounds: usize, total_text_bytes: usize| PreparedSessionEpisode {
            episode: base_ep.clone(),
            trigger: SemanticDigestTrigger::EpisodeFinalization,
            entries: vec![
                entry(SynthesisRole::User, "hello", "obs:1"),
                entry(SynthesisRole::Assistant, "hi there", "obs:2"),
            ],
            selected_direct_refs: vec!["obs:1".into(), "obs:2".into()],
            user_message_count: 1,
            message_count: 2,
            tool_call_rounds,
            total_text_bytes,
        };
        assert!(make(0, 13).is_trivial_micro_episode());
        assert!(!make(1, 13).is_trivial_micro_episode());
        assert!(!make(0, MICRO_EPISODE_MAX_BYTES).is_trivial_micro_episode());
    }

    #[tokio::test]
    async fn selective_pre_compress_triggers_above_threshold_and_preserves_messages() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let compress_calls = Arc::new(AtomicUsize::new(0));
        let calls_srv = Arc::clone(&compress_calls);
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = Vec::new();
                let mut tmp = [0_u8; 8192];
                let mut header_end = None;
                let mut content_len = 0_usize;
                loop {
                    let n = stream.read(&mut tmp).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if header_end.is_none()
                        && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        header_end = Some(pos + 4);
                        let headers = String::from_utf8_lossy(&buf[..pos]);
                        for line in headers.lines() {
                            if let Some((k, v)) = line.split_once(':')
                                && k.eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    if let Some(end) = header_end
                        && buf.len() >= end + content_len
                    {
                        break;
                    }
                }
                calls_srv.fetch_add(1, Ordering::SeqCst);
                let body_str = String::from_utf8_lossy(&buf[header_end.unwrap_or(0)..]);
                let parsed: serde_json::Value = serde_json::from_str(&body_str).unwrap();
                let user_msg = parsed["messages"][1]["content"].as_str().unwrap_or("{}");
                let user_val: serde_json::Value =
                    serde_json::from_str(user_msg).unwrap_or_default();
                let items = user_val["items"].as_array().cloned().unwrap_or_default();
                let compressed = items
                    .iter()
                    .map(|item| {
                        serde_json::json!({
                            "idx": item["idx"],
                            "text": "compressed tool summary"
                        })
                    })
                    .collect::<Vec<_>>();
                let resp_json = serde_json::json!({
                    "choices": [{
                        "message": {
                            "content": serde_json::json!({"compressed_items": compressed}).to_string()
                        }
                    }],
                    "usage": {"prompt_tokens": 100, "completion_tokens": 20}
                })
                .to_string();
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_json.len(),
                    resp_json
                );
                stream.write_all(response.as_bytes()).await.unwrap();
            }
        });

        let cfg = evertrace_domain::config::LlmConfig {
            enabled: true,
            base_url: evertrace_domain::config::ValidatedBaseUrl::parse(&format!(
                "http://localhost:{port}/v1"
            ))
            .unwrap(),
            api_key_env: "PATH".into(),
            ..evertrace_domain::config::LlmConfig::default()
        };
        let provider = SemanticProvider::new(&cfg).unwrap();
        let mut entries = vec![entry(SynthesisRole::User, "Please debug build", "obs:0")];
        // 100 tool results x 3.8 KiB = ~380 KiB (excess > 180 KiB -> >= 2 parallel chunks).
        for i in 1..=100 {
            entries.push(entry(
                SynthesisRole::ToolResult,
                &format!("output-{i} {}", "x".repeat(3_800)),
                &format!("obs:{i}"),
            ));
        }
        let (usage, compressed) = selective_pre_compress_tools(&mut entries, &provider, 4).await;
        assert!(compressed);
        assert!(compress_calls.load(Ordering::SeqCst) >= 2);
        assert_eq!(usage.calls, compress_calls.load(Ordering::SeqCst) as u32);
        assert_eq!(entries[0].text, "Please debug build");
        assert!(entries.iter().any(|e| e.text == "compressed tool summary"));
        server.abort();
    }

    #[test]
    fn compact_low_signal_tools_folds_read_only_ok_and_preserves_errors_and_edits() {
        let mut entries = vec![
            entry(SynthesisRole::User, "Fix parser bug", "obs:0"),
            entry(
                SynthesisRole::ToolCall,
                r#"[tool_call:read_file] {"Path":"src/lib.rs","StartLine":1,"EndLine":200}"#,
                "obs:1",
            ),
            entry(
                SynthesisRole::ToolResult,
                &format!("[tool_output:read_file] {}", "fn a() {}\n".repeat(120)),
                "obs:2",
            ),
            entry(
                SynthesisRole::ToolCall,
                r#"[tool_call:edit_file] {"Path":"src/lib.rs","Target":"a","Replacement":"b"}"#,
                "obs:3",
            ),
            entry(
                SynthesisRole::ToolResult,
                &format!(
                    "[tool_output:err] cargo test FAILED: {}",
                    "detail ".repeat(80)
                ),
                "obs:4",
            ),
            entry(
                SynthesisRole::Assistant,
                &"Final deliverable ".repeat(500),
                "obs:5",
            ),
        ];
        let compacted = compact_low_signal_tool_entries(&mut entries);
        assert!(compacted >= 1);
        assert!(entries[1].text.starts_with("[action] read_file src/lib.rs"));
        assert!(
            entries[2]
                .text
                .starts_with("[action_ok] read_file src/lib.rs")
        );
        assert!(entries[3].text.starts_with("[tool_call:edit_file]"));
        assert!(entries[4].text.contains("cargo test FAILED"));

        // Scaled trim keeps assistant floor >= 6 KiB.
        let _ = apply_role_aware_trim(&mut entries, 0.1);
        assert!(entries[5].text.len() >= 5_800);

        // Priority direct_refs selection caps at requested limit and keeps priority + messages first.
        let mut many = (0..300)
            .map(|i| {
                entry(
                    SynthesisRole::ToolResult,
                    "[action_ok] read_file a (400 bytes)",
                    &format!("obs:{i:04}"),
                )
            })
            .collect::<Vec<_>>();
        many[299].role = SynthesisRole::User;
        let prio = BTreeSet::from(["obs:0250".to_owned()]);
        let refs = select_bounded_direct_refs(&many, &prio, MAX_SELECTED_DIRECT_REFS);
        assert_eq!(refs.len(), MAX_SELECTED_DIRECT_REFS);
        assert!(refs.contains(&"obs:0250".to_owned()));
        assert!(refs.contains(&"obs:0299".to_owned()));
    }

    fn sample_episode(repo_id: evertrace_domain::ids::RepositoryId) -> WorkEpisode {
        WorkEpisode {
            episode_id: evertrace_domain::ids::WorkEpisodeId::new_v7(),
            revision_id: RevisionId::new_v7(),
            predecessor_revision_id: None,
            revision_generation: 1,
            task_id: evertrace_domain::ids::TaskId::new_v7(),
            workstream_id: evertrace_domain::ids::WorkstreamId::new_v7(),
            repository_instance_id: Some(repo_id),
            worktree_instance_id: None,
            phase_contract: evertrace_domain::work::PhaseContract {
                local_goal: "Fix sync mode".into(),
                phase_kind: evertrace_domain::work::PhaseKind::Implement,
                phase_label: "SQLite sync".into(),
                primary_targets: vec!["crates/evertrace-store/src/lib.rs".into()],
                entry_conditions: Vec::new(),
                acceptance_boundary: "done".into(),
                expected_state_transition: "done".into(),
            },
            lifecycle_status: evertrace_domain::work::EpisodeLifecycle::Closed,
            boundary_status: evertrace_domain::work::BoundaryStatus::Confirmed,
            source_watermark: 5,
            semantic_watermark: 0,
            confirmation_watermark: 5,
            capture_watermark: 5,
            entry_worktree_snapshot_id: None,
            exit_worktree_snapshot_id: None,
            session_ids: vec!["s1".into()],
            execution_lane_ids: Vec::new(),
            attempt_ids: Vec::new(),
            competing_attempt_group_ids: Vec::new(),
            operation_burst_refs: Vec::new(),
            worktree_transition_refs: Vec::new(),
            failed_attempt_ids: Vec::new(),
            interrupted_attempt_ids: Vec::new(),
            returned_but_unselected_attempt_ids: Vec::new(),
            selected_attempt_ids: Vec::new(),
            failure_refs: Vec::new(),
            interruption_refs: Vec::new(),
            completed_outcome_refs: Vec::new(),
            selected_outcome_refs: Vec::new(),
            verification_refs: Vec::new(),
            open_loops: Vec::new(),
            checkpoint_refs: Vec::new(),
            capture_receipt_revision_ids: Vec::new(),
            capture_gap_refs: Vec::new(),
            capture_outage_refs: Vec::new(),
            pending_delta_stats: evertrace_domain::work::PendingDeltaStats::default(),
            pending_semantic_delta: None,
            boundary_candidate: None,
            capture_summary: evertrace_domain::work::CaptureSummary::default(),
            segmentation_correction_refs: Vec::new(),
            work_artifact_refs: Vec::new(),
            semantic_digest_refs: Vec::new(),
            source_observation_refs: Vec::new(),
        }
    }

    #[test]
    fn single_hop_materializes_evidence_indices_candidates_and_touched_artifacts() {
        let repo_id = evertrace_domain::ids::RepositoryId::new_v7();
        let episode = sample_episode(repo_id);
        let entries = vec![
            entry(
                SynthesisRole::User,
                "PRAGMA synchronous = FULL 保留",
                "obs:0001",
            ),
            entry(
                SynthesisRole::ToolCall,
                r#"[tool_call:edit_file] {"Path":"crates/evertrace-store/src/sqlite.rs"}"#,
                "obs:0002",
            ),
            entry(
                SynthesisRole::ToolCall,
                r#"[tool_call:run_command] {"CommandLine":"git checkout feat/sync && cargo test -p evertrace-store"}"#,
                "obs:0003",
            ),
            entry(
                SynthesisRole::ToolResult,
                "[tool_output] test result: ok. 12 passed",
                "obs:0004",
            ),
        ];
        let artifacts = extract_touched_artifacts(&entries, &episode).expect("artifacts");
        assert_eq!(artifacts.branch_hints, vec!["feat/sync"]);
        assert!(
            artifacts
                .edited_paths
                .iter()
                .any(|p| p.ends_with("sqlite.rs"))
        );
        assert!(
            artifacts
                .verification_commands
                .iter()
                .any(|c| c.ends_with("[ok]"))
        );

        let raw_json = r#"{
            "approach": "1. Kept synchronous=FULL and ran store tests.",
            "key_insight": "EverTrace store must keep PRAGMA synchronous=FULL.",
            "outcome_score": 95,
            "has_exploration": true,
            "has_user_correction": false,
            "decision_delta": [
                {"label": "Keep FULL sync", "value": "Do not downgrade to NORMAL", "evidence_indices": [0, 3, 99]}
            ],
            "failed_routes": [],
            "outcome_delta": [],
            "open_loops": [],
            "resolved_items": [],
            "progress_delta": [],
            "omissions": [],
            "completeness": "complete",
            "atoms": [
                {
                    "atom_kind": "constraint",
                    "value": {
                        "subject": "EverTrace SQLite 持久化同步模式",
                        "predicate": "requires",
                        "object": "PRAGMA synchronous = FULL",
                        "text": "EverTrace store 在 SQLite 连接初始化时必须保留 PRAGMA synchronous = FULL，不得为了吞吐降级为 NORMAL。",
                        "qualifiers": []
                    },
                    "applicability_expr": {"kind": "always"},
                    "evidence_indices": [0, 3]
                },
                {"broken": true}
            ]
        }"#;
        let parsed = crate::provider::parse_episode_summary_output(raw_json).unwrap();
        assert_eq!(parsed.atoms.len(), 1);
        let selected_refs = vec![
            "obs:0001".to_owned(),
            "obs:0002".to_owned(),
            "obs:0003".to_owned(),
            "obs:0004".to_owned(),
        ];
        let app = materialize_episode_summary(
            parsed,
            &episode,
            &entries,
            &selected_refs,
            1,
            2,
            10_000,
            None,
        );
        assert_eq!(
            app.decision_delta[0].direct_refs,
            vec!["obs:0001", "obs:0004"]
        );
        assert_eq!(app.candidates.len(), 1);
        let SemanticCandidate::AtomProposal { payload, .. } = &app.candidates[0] else {
            panic!("expected atom candidate");
        };
        let AtomProposalPayload::Create { draft } = payload.as_ref() else {
            panic!("expected create payload");
        };
        assert_eq!(draft.evidence_refs, vec!["obs:0001", "obs:0004"]);
        assert_eq!(app.outcome_score, Some(95));
    }

    #[test]
    fn outcome_score_caps_agent_only_episodes_and_allows_external_confirmation() {
        let episode = sample_episode(evertrace_domain::ids::RepositoryId::new_v7());
        let make_summary = |score: u8| {
            crate::provider::parse_episode_summary_output(&format!(
                concat!(
                    r#"{{"approach":"edited retry","key_insight":"fixed retry","#,
                    r#""outcome_score":{},"has_exploration":false,"has_user_correction":false,"#,
                    r#""decision_delta":[],"failed_routes":[],"outcome_delta":[],"open_loops":[],"#,
                    r#""resolved_items":[],"progress_delta":[],"omissions":[],"#,
                    r#""completeness":"complete","atoms":[]}}"#,
                ),
                score,
            ))
            .unwrap()
        };

        // Initial user prompt + assistant self-claim only -> capped at 59.
        let agent_only = vec![
            entry(SynthesisRole::User, "Fix the retry bug", "obs:1"),
            entry(
                SynthesisRole::Assistant,
                "Done! Everything passes.",
                "obs:2",
            ),
        ];
        let capped = materialize_episode_summary(
            make_summary(95),
            &episode,
            &agent_only,
            &["obs:1".into(), "obs:2".into()],
            1,
            0,
            10_000,
            None,
        );
        assert_eq!(capped.outcome_score, Some(AGENT_ONLY_MAX_OUTCOME_SCORE));

        // Low score stays untouched (never inflated).
        let low = materialize_episode_summary(
            make_summary(35),
            &episode,
            &agent_only,
            &["obs:1".into(), "obs:2".into()],
            1,
            0,
            10_000,
            None,
        );
        assert_eq!(low.outcome_score, Some(35));

        // Post-action user confirmation unlocks full score.
        let user_confirmed = vec![
            entry(SynthesisRole::User, "Fix the retry bug", "obs:1"),
            entry(SynthesisRole::Assistant, "Updated retry logic.", "obs:2"),
            entry(SynthesisRole::User, "Looks great, confirmed!", "obs:3"),
        ];
        let confirmed = materialize_episode_summary(
            make_summary(92),
            &episode,
            &user_confirmed,
            &["obs:1".into(), "obs:2".into(), "obs:3".into()],
            2,
            0,
            10_000,
            None,
        );
        assert_eq!(confirmed.outcome_score, Some(92));
    }
}
