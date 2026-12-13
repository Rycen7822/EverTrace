use std::collections::BTreeSet;

use evertrace_domain::{procedure::ProcedureDraft, semantic::AtomValue};

const PLACEHOLDER_VALUES: &[&str] = &[
    "",
    "string",
    "str",
    "text",
    "value",
    "values",
    "placeholder",
    "todo",
    "tbd",
    "tbc",
    "n a",
    "na",
    "none",
    "null",
    "nil",
    "undefined",
    "empty",
    "lorem ipsum",
    "etc",
    "xxx",
    "foo",
    "bar",
    "example",
    "sample",
    "dummy",
    "略",
    "详见上文",
    "待补充",
    "待完善",
    "暂无",
    "无",
];

const SELF_DECLARED_MARKERS: &[&str] = &[
    "to be filled",
    "to be added later",
    "to be completed later",
    "to be written later",
    "to be expanded later",
    "placeholder skill",
    "placeholder procedure",
    "placeholder entry",
    "placeholder description",
    "lorem ipsum",
    "kebab-case identifier",
    "concise single-line string",
    "detailed plain text",
];

const OPAQUE_REF_PREFIXES: &[&str] = &[
    "obs:", "src:", "sdig:", "atom:", "proc:", "prop:", "repo:", "wt:", "ep:", "task:", "ws:",
];

fn is_cjk(ch: char) -> bool {
    matches!(
        ch as u32,
        0x4E00..=0x9FFF | 0x3400..=0x4DBF | 0xF900..=0xFAFF | 0x3040..=0x30FF | 0xAC00..=0xD7AF
    )
}

pub(crate) fn content_word_count(text: &str) -> usize {
    let mut count = 0_usize;
    for raw in text.split_whitespace() {
        let mut in_word = false;
        for ch in raw.chars() {
            if is_cjk(ch) {
                if in_word {
                    count += 1;
                    in_word = false;
                }
                count += 1;
            } else if ch.is_alphanumeric() {
                in_word = true;
            } else if in_word {
                count += 1;
                in_word = false;
            }
        }
        if in_word {
            count += 1;
        }
    }
    count
}

fn normalized_phrase(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut prev_space = true;
    for ch in text.chars() {
        if ch.is_alphanumeric() || is_cjk(ch) {
            for lc in ch.to_lowercase() {
                out.push(lc);
            }
            prev_space = false;
        } else if !prev_space {
            out.push(' ');
            prev_space = true;
        }
    }
    out.trim().to_owned()
}

pub(crate) fn is_placeholder_text(text: &str, min_words: usize) -> bool {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return true;
    }
    let words = content_word_count(trimmed);
    if words < min_words {
        return true;
    }
    let norm = normalized_phrase(trimmed);
    if PLACEHOLDER_VALUES.contains(&norm.as_str()) {
        return true;
    }
    if words <= 20 {
        let lower = trimmed.to_lowercase();
        if SELF_DECLARED_MARKERS.iter().any(|m| lower.contains(m)) {
            return true;
        }
        for prefix in ["todo:", "tbd:", "tbc:", "fixme:", "待补充", "待完善"] {
            if lower.starts_with(prefix) {
                return true;
            }
        }
    }
    false
}

pub(crate) fn validate_atom_value_quality(value: &AtomValue) -> bool {
    !is_placeholder_text(&value.subject, 1) && !is_placeholder_text(&value.text, 3)
}

pub(crate) fn validate_procedure_content_quality(draft: &ProcedureDraft) -> bool {
    !is_placeholder_text(&draft.title, 2)
        && !is_placeholder_text(&draft.summary, 3)
        && !draft.actions.stages.is_empty()
        && draft
            .actions
            .stages
            .iter()
            .all(|stage| !is_placeholder_text(stage, 2))
}

fn strip_thousands_commas(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    for (i, &ch) in chars.iter().enumerate() {
        if ch == ','
            && i > 0
            && i + 1 < chars.len()
            && chars[i - 1].is_ascii_digit()
            && chars[i + 1].is_ascii_digit()
        {
            continue;
        }
        out.push(ch);
    }
    out
}

fn normalize_for_match(text: &str) -> String {
    let no_commas = strip_thousands_commas(&text.to_lowercase());
    let mut out = String::with_capacity(no_commas.len());
    let mut prev_space = true;
    for ch in no_commas.chars() {
        let mapped = if ch == '`' { ' ' } else { ch };
        if mapped.is_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(mapped);
            prev_space = false;
        }
    }
    out.trim().to_owned()
}

fn is_token_delimiter(ch: char) -> bool {
    is_cjk(ch)
        || matches!(
            ch,
            '(' | ')'
                | '['
                | ']'
                | '{'
                | '}'
                | '<'
                | '>'
                | '"'
                | '\''
                | ';'
                | ','
                | '，'
                | '。'
                | '；'
                | '（'
                | '）'
        )
}

fn match_tokens(normalized: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for part in normalized.split(|ch: char| ch.is_whitespace() || is_token_delimiter(ch)) {
        let clean = part.trim_matches(|ch: char| matches!(ch, '.' | ':' | '!' | '?' | '`'));
        if !clean.is_empty() {
            out.insert(clean.to_owned());
        }
        for sub in clean.split(|ch: char| !ch.is_alphanumeric() && ch != '_' && ch != '-') {
            if !sub.is_empty() {
                out.insert(sub.to_owned());
            }
        }
    }
    out
}

fn is_leading_list_marker(raw_token: &str, token_idx_in_line: usize) -> bool {
    if token_idx_in_line != 0 {
        return false;
    }
    let stripped = raw_token.trim_start_matches('(');
    let Some(last) = stripped.chars().last() else {
        return false;
    };
    if !matches!(last, '.' | ')') {
        return false;
    }
    let prefix = &stripped[..stripped.len() - last.len_utf8()];
    !prefix.is_empty() && prefix.len() <= 3 && prefix.chars().all(|c| c.is_ascii_digit())
}

fn looks_like_slash_alternative(clean: &str) -> bool {
    if clean.contains('.') || clean.matches('/').count() != 1 {
        return false;
    }
    let Some((left, right)) = clean.split_once('/') else {
        return false;
    };
    !left.is_empty()
        && !right.is_empty()
        && left.len() <= 16
        && right.len() <= 16
        && left.chars().all(|c| c.is_ascii_alphabetic())
        && right.chars().all(|c| c.is_ascii_alphabetic())
}

fn is_opaque_ref(clean: &str) -> bool {
    OPAQUE_REF_PREFIXES
        .iter()
        .any(|prefix| clean.starts_with(prefix))
}

fn is_technical_specific(clean: &str) -> bool {
    if clean.is_empty() || is_opaque_ref(clean) {
        return false;
    }
    if clean.len() == 1 {
        return clean.chars().all(|c| c.is_ascii_digit());
    }
    if clean.starts_with("--")
        && clean.len() >= 4
        && clean[2..]
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return true;
    }
    if clean.contains("::") {
        return clean.chars().filter(|c| c.is_ascii_alphanumeric()).count() >= 3;
    }
    if clean.contains('_') {
        return clean.chars().filter(|c| c.is_ascii_alphanumeric()).count() >= 3;
    }
    if clean.contains('/') && !looks_like_slash_alternative(clean) {
        let parts: Vec<&str> = clean.split('/').filter(|p| !p.is_empty()).collect();
        if parts.len() >= 2
            && parts
                .iter()
                .any(|p| p.chars().any(|c| c.is_ascii_alphanumeric()))
        {
            return true;
        }
    }
    if clean.chars().any(|c| c.is_ascii_digit()) {
        return clean.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '-' | '_' | '/' | '%' | '+')
        });
    }
    false
}

pub(crate) fn extract_technical_specifics(text: &str) -> BTreeSet<String> {
    let mut specifics = BTreeSet::new();
    for line in text.lines() {
        let no_commas = strip_thousands_commas(line);
        for (idx, raw) in no_commas.split_whitespace().enumerate() {
            if is_leading_list_marker(raw, idx) {
                continue;
            }
            for seg in raw.split(is_token_delimiter) {
                let is_backticked = seg.starts_with('`') && seg.ends_with('`') && seg.len() > 2;
                let clean = seg
                    .trim_matches(|ch: char| matches!(ch, '`' | '.' | ':' | '!' | '?'))
                    .to_lowercase();
                if clean.is_empty() || is_opaque_ref(&clean) {
                    continue;
                }
                if is_technical_specific(&clean)
                    || (is_backticked
                        && clean.len() <= 64
                        && clean.chars().filter(|c| c.is_ascii_alphanumeric()).count() >= 3)
                {
                    specifics.insert(clean);
                }
            }
        }
    }
    specifics
}

fn specific_present(specific: &str, norm_new: &str, new_tokens: &BTreeSet<String>) -> bool {
    if specific.len() <= 3 && specific.chars().all(|c| c.is_ascii_digit()) {
        return new_tokens.contains(specific);
    }
    new_tokens.contains(specific) || norm_new.contains(specific)
}

pub(crate) fn missing_merge_specifics(old_texts: &[&str], new_text: &str) -> Vec<String> {
    let mut expected = BTreeSet::new();
    for old in old_texts {
        expected.extend(extract_technical_specifics(old));
    }
    if expected.is_empty() {
        return Vec::new();
    }
    let norm_new = normalize_for_match(new_text);
    let new_tokens = match_tokens(&norm_new);
    expected
        .into_iter()
        .filter(|spec| !specific_present(spec, &norm_new, &new_tokens))
        .collect()
}

pub(crate) fn atom_full_text(value: &AtomValue) -> String {
    let mut parts = vec![value.subject.as_str(), value.predicate.as_str()];
    if let Some(obj) = value.object.as_deref() {
        parts.push(obj);
    }
    parts.push(value.text.as_str());
    for q in &value.qualifiers {
        parts.push(q.name.as_str());
        parts.push(q.value.as_str());
    }
    parts.join("\n")
}

pub(crate) fn procedure_full_text(draft: &ProcedureDraft) -> String {
    let mut parts: Vec<&str> = vec![draft.title.as_str(), draft.summary.as_str()];
    parts.extend(draft.when.goals.iter().map(String::as_str));
    parts.extend(draft.when.signals.iter().map(String::as_str));
    parts.extend(draft.when.targets.iter().map(String::as_str));
    parts.extend(draft.when.requires.iter().map(String::as_str));
    parts.extend(draft.when.excludes.iter().map(String::as_str));
    parts.extend(draft.actions.stages.iter().map(String::as_str));
    for branch in &draft.actions.branches {
        parts.push(branch.label.as_str());
        parts.extend(branch.stages.iter().map(String::as_str));
    }
    parts.extend(draft.actions.avoid.iter().map(String::as_str));
    parts.extend(draft.done.success.iter().map(String::as_str));
    parts.extend(draft.done.abort.iter().map(String::as_str));
    parts.extend(draft.done.verify.iter().map(String::as_str));
    parts.extend(draft.pitfalls.iter().map(String::as_str));
    parts.join("\n")
}

pub(crate) fn atom_refine_strips_all_anchors(old: &AtomValue, new: &AtomValue) -> bool {
    let old_text = atom_full_text(old);
    let old_specs = extract_technical_specifics(&old_text);
    if old_specs.len() < 2 {
        return false;
    }
    let new_text = atom_full_text(new);
    let missing = missing_merge_specifics(&[&old_text], &new_text);
    missing.len() == old_specs.len()
}

fn word_feature_set(text: &str) -> BTreeSet<String> {
    let norm = normalized_phrase(text);
    let mut out = BTreeSet::new();
    let mut ascii_buf = String::new();
    for ch in norm.chars() {
        if is_cjk(ch) {
            if !ascii_buf.is_empty() {
                out.insert(std::mem::take(&mut ascii_buf));
            }
            out.insert(ch.to_string());
        } else if ch.is_alphanumeric() {
            ascii_buf.push(ch);
        } else if !ascii_buf.is_empty() {
            out.insert(std::mem::take(&mut ascii_buf));
        }
    }
    if !ascii_buf.is_empty() {
        out.insert(ascii_buf);
    }
    out
}

fn jaccard(a: &BTreeSet<String>, b: &BTreeSet<String>) -> f64 {
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let inter = a.intersection(b).count();
    let union = a.len() + b.len() - inter;
    if union == 0 {
        0.0
    } else {
        (inter as f64) / (union as f64)
    }
}

pub(crate) fn procedure_rewrite_collapses_content(
    old: &ProcedureDraft,
    new: &ProcedureDraft,
) -> bool {
    if old.actions.stages.len() < 2 {
        return false;
    }
    let new_candidates: Vec<(String, BTreeSet<String>)> = new
        .actions
        .stages
        .iter()
        .chain(new.actions.branches.iter().flat_map(|b| b.stages.iter()))
        .chain(&new.pitfalls)
        .map(|s| (normalized_phrase(s), word_feature_set(s)))
        .collect();
    let mut dropped = 0_usize;
    for stage in &old.actions.stages {
        let norm = normalized_phrase(stage);
        let feats = word_feature_set(stage);
        if feats.len() < 3 {
            continue;
        }
        let kept = new_candidates.iter().any(|(cnorm, cfeats)| {
            (!norm.is_empty() && cnorm.contains(&norm)) || jaccard(&feats, cfeats) >= 0.45
        });
        if !kept {
            dropped += 1;
        }
    }
    if dropped * 2 <= old.actions.stages.len() {
        return false;
    }
    let old_stage_words = content_word_count(&old.actions.stages.join("\n"));
    let new_stage_words = content_word_count(&new.actions.stages.join("\n"));
    if new_stage_words * 10 >= old_stage_words * 6 {
        return false;
    }
    let old_text = procedure_full_text(old);
    let old_specs = extract_technical_specifics(&old_text);
    if old_specs.is_empty() {
        return true;
    }
    let missing = missing_merge_specifics(&[&old_text], &procedure_full_text(new));
    missing.len() * 2 >= old_specs.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use evertrace_domain::{
        ids::RepositoryId,
        procedure::{
            ProcedureActions, ProcedureDone, ProcedureKind, ProcedureScope, ProcedureWhen,
        },
        semantic::{ConstraintExpr, ConstraintField},
    };

    #[test]
    fn placeholder_guard_rejects_stubs_and_accepts_concise_cjk_or_english() {
        assert!(is_placeholder_text("TBD", 1));
        assert!(is_placeholder_text("TODO: fill steps later", 1));
        assert!(is_placeholder_text("待补充", 1));
        assert!(is_placeholder_text("concise single-line string", 1));
        assert!(is_placeholder_text("short", 3));
        assert!(!is_placeholder_text("保持同步写入", 3));
        assert!(!is_placeholder_text("Run cargo +1.97.1 test", 3));
    }

    #[test]
    fn merge_specifics_preserves_paths_flags_symbols_and_respects_digit_boundaries() {
        let old1 = "1. Run cargo +1.97.1 test --lib in crates/evertrace-store/src/writer.rs";
        let old2 = "2. Limit concurrency to 4 workers and keep SCHEMA_DICT_V1 with 1,000 rows";
        let lossy = "Run cargo tests in evertrace-store with 4096 rows";
        let missing = missing_merge_specifics(&[old1, old2], lossy);
        assert!(
            missing
                .iter()
                .any(|s| s == "crates/evertrace-store/src/writer.rs")
        );
        assert!(missing.iter().any(|s| s == "--lib"));
        assert!(missing.iter().any(|s| s == "4"));
        assert!(missing.iter().any(|s| s == "schema_dict_v1"));
        assert!(missing.iter().any(|s| s == "1000"));
        assert!(!missing.iter().any(|s| s == "1" || s == "2"));

        let faithful = "Run `cargo +1.97.1 test --lib` on crates/evertrace-store/src/writer.rs with 4 workers, SCHEMA_DICT_V1, and 1000 rows.";
        assert!(missing_merge_specifics(&[old1, old2], faithful).is_empty());

        // CJK-adjacent technical tokens should extract cleanly and match spaced rewrites.
        let cjk_old = "在crates/evertrace-engine/src/provider.rs中启用4096并发与deep_dream_v1。";
        let cjk_new =
            "在 crates/evertrace-engine/src/provider.rs 里保持 4096 并发和 deep_dream_v1。";
        assert!(missing_merge_specifics(&[cjk_old], cjk_new).is_empty());
    }

    #[test]
    fn refine_anchor_guard_blocks_total_anchor_loss_but_allows_single_value_update() {
        let old = AtomValue {
            text:
                "Use crates/evertrace-engine/src/provider.rs with retry cap 429 and deep_dream_v1."
                    .into(),
            subject: "provider retry".into(),
            predicate: "requires".into(),
            object: None,
            qualifiers: Vec::new(),
            critical_revision_refs: Vec::new(),
        };
        let stripped = AtomValue {
            text: "Handle provider failures gracefully in the background.".into(),
            subject: "provider retry".into(),
            predicate: "requires".into(),
            object: None,
            qualifiers: Vec::new(),
            critical_revision_refs: Vec::new(),
        };
        assert!(atom_refine_strips_all_anchors(&old, &stripped));

        let updated = AtomValue {
            text: "Use crates/evertrace-engine/src/provider.rs with retry cap 503.".into(),
            subject: "provider retry".into(),
            predicate: "requires".into(),
            object: None,
            qualifiers: Vec::new(),
            critical_revision_refs: Vec::new(),
        };
        assert!(!atom_refine_strips_all_anchors(&old, &updated));
    }

    #[test]
    fn procedure_collapse_guard_blocks_destructive_shrinkage() {
        let scope = ProcedureScope::Repository {
            repository_id: RepositoryId::new_v7(),
        };
        let make = |stages: Vec<String>| ProcedureDraft {
            scope,
            title: "Atomic daemon release deploy".into(),
            summary: "Build release binaries and replace ~/.evertrace/bin atomically.".into(),
            kind: ProcedureKind::Workflow,
            when: ProcedureWhen {
                goals: vec!["deploy daemon".into()],
                targets: vec!["evertraced".into()],
                signals: vec!["release build".into()],
                stage: "deliver".into(),
                requires: vec!["cargo +1.97.1".into()],
                excludes: vec!["debug runs".into()],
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
                stages,
                branches: Vec::new(),
                avoid: Vec::new(),
            },
            done: ProcedureDone {
                success: vec!["systemctl status active".into()],
                abort: vec!["build error".into()],
                verify: vec!["cargo +1.97.1 test".into()],
            },
            pitfalls: vec!["Never overwrite running binary directly".into()],
            evidence_refs: vec!["obs:001".into()],
            support_revision_refs: Vec::new(),
        };
        let old = make(vec![
            "Run cargo +1.97.1 build --release for evertraced and evertrace-cli".into(),
            "Copy binaries to ~/.evertrace/bin/evertraced.new and mv -f atomically".into(),
            "Restart evertraced.service via systemctl --user restart and check status".into(),
        ]);
        let mut collapsed = make(vec!["Rebuild and restart service".into()]);
        collapsed.summary = "Restart service cleanly after code edits.".into();
        collapsed.when.requires.clear();
        collapsed.done.verify = vec!["check service".into()];
        assert!(procedure_rewrite_collapses_content(&old, &collapsed));

        let refined = make(vec![
            "Run cargo +1.97.1 build --release -p evertraced -p evertrace-cli".into(),
            "Stage to ~/.evertrace/bin/evertraced.new then atomically mv -f into place".into(),
            "Restart evertraced.service via systemctl --user restart and verify active".into(),
        ]);
        assert!(!procedure_rewrite_collapses_content(&old, &refined));
    }
}
