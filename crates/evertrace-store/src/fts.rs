//! Deterministic CJK + ASCII-folding text normalizer for SQLite FTS5.
//!
//! SQLite FTS5's built-in `unicode61` tokenizer treats contiguous CJK runs as
//! a single opaque token. This module pre-tokenizes indexed text and queries
//! into space-separated normalized terms with zero dictionary heap overhead:
//! - Lowercases all text and folds common Latin diacritics to ASCII.
//! - Emits alphanumeric word runs for non-CJK scripts (splitting punctuation).
//! - Emits CJK bigrams (plus unigrams on index for 1-character queries).
//! - Quotes every query token safely so raw punctuation or FTS5 operators
//!   (`AND`, `OR`, `NOT`, `NEAR`, `*`, `:`, `"`) never cause syntax errors.

use std::collections::BTreeSet;

const MAX_QUERY_TERMS: usize = 64;

pub fn normalize_index_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + input.len() / 2);
    let mut word = String::with_capacity(32);
    let mut cjk = Vec::<char>::new();

    let push_word = |word: &mut String, out: &mut String| {
        let trimmed = word.trim();
        if !trimmed.is_empty() {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(trimmed);
        }
        word.clear();
    };
    let push_cjk = |run: &mut Vec<char>, out: &mut String| {
        if run.is_empty() {
            return;
        }
        if run.len() == 1 {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push(run[0]);
        } else {
            for pair in run.windows(2) {
                if !out.is_empty() {
                    out.push(' ');
                }
                out.push(pair[0]);
                out.push(pair[1]);
            }
            for &ch in run.iter() {
                if !out.is_empty() {
                    out.push(' ');
                }
                out.push(ch);
            }
        }
        run.clear();
    };

    for ch in input.chars() {
        if is_cjk(ch) {
            push_word(&mut word, &mut out);
            cjk.push(ch);
        } else {
            push_cjk(&mut cjk, &mut out);
            for folded in fold_char(ch) {
                if folded.is_alphanumeric() {
                    word.push(folded);
                } else {
                    push_word(&mut word, &mut out);
                }
            }
        }
    }
    push_word(&mut word, &mut out);
    push_cjk(&mut cjk, &mut out);
    out
}

/// Build a safe SQLite FTS5 `MATCH` expression from a user/system lexical query.
/// Returns `None` when the query contains no indexable terms.
pub fn build_match_query(query: &str) -> Option<String> {
    let mut raw = Vec::new();
    collect_terms(query, false, true, &mut raw);
    let mut seen = BTreeSet::new();
    let mut clauses = Vec::new();
    for term in raw {
        if clauses.len() >= MAX_QUERY_TERMS {
            break;
        }
        if seen.insert(term.clone()) {
            let escaped = term.replace('"', "\"\"");
            clauses.push(format!("\"{escaped}\""));
        }
    }
    (!clauses.is_empty()).then(|| clauses.join(" OR "))
}

fn collect_terms(
    input: &str,
    include_cjk_unigrams: bool,
    group_underscores: bool,
    out: &mut Vec<String>,
) {
    let mut word = String::new();
    let mut cjk = Vec::<char>::new();

    for ch in input.chars() {
        if is_cjk(ch) {
            flush_word(&mut word, out);
            cjk.push(ch);
        } else {
            flush_cjk(&mut cjk, include_cjk_unigrams, out);
            for folded in fold_char(ch) {
                if folded.is_alphanumeric() {
                    word.push(folded);
                } else if group_underscores && folded == '_' {
                    if !word.is_empty() && !word.ends_with(' ') {
                        word.push(' ');
                    }
                } else {
                    flush_word(&mut word, out);
                }
            }
        }
    }
    flush_word(&mut word, out);
    flush_cjk(&mut cjk, include_cjk_unigrams, out);
}

fn flush_word(word: &mut String, out: &mut Vec<String>) {
    let trimmed = word.trim();
    if !trimmed.is_empty() {
        out.push(trimmed.to_owned());
    }
    word.clear();
}

fn flush_cjk(run: &mut Vec<char>, include_unigrams: bool, out: &mut Vec<String>) {
    if run.is_empty() {
        return;
    }
    if run.len() == 1 {
        out.push(run[0].to_string());
    } else {
        for pair in run.windows(2) {
            let mut bigram = String::with_capacity(8);
            bigram.push(pair[0]);
            bigram.push(pair[1]);
            out.push(bigram);
        }
        if include_unigrams {
            for &ch in run.iter() {
                out.push(ch.to_string());
            }
        }
    }
    run.clear();
}

fn is_cjk(ch: char) -> bool {
    matches!(
        ch as u32,
        0x3400..=0x4DBF
            | 0x4E00..=0x9FFF
            | 0xF900..=0xFAFF
            | 0x3040..=0x30FF
            | 0xAC00..=0xD7AF
            | 0x20000..=0x2A6DF
    )
}

fn fold_char(ch: char) -> impl Iterator<Item = char> {
    let folded: Option<char> = match ch {
        'À'..='Å' | 'à'..='å' | 'Ā'..='ą' => Some('a'),
        'Ç' | 'ç' | 'Ć'..='č' => Some('c'),
        'Ď' | 'ď' | 'Đ' | 'đ' => Some('d'),
        'È'..='Ë' | 'è'..='ë' | 'Ē'..='ě' => Some('e'),
        'Ĝ'..='ģ' => Some('g'),
        'Ĥ'..='ħ' => Some('h'),
        'Ì'..='Ï' | 'ì'..='ï' | 'Ĩ'..='ı' => Some('i'),
        'Ĵ' | 'ĵ' => Some('j'),
        'Ķ' | 'ķ' => Some('k'),
        'Ĺ'..='ł' => Some('l'),
        'Ñ' | 'ñ' | 'Ń'..='ň' => Some('n'),
        'Ò'..='Ö' | 'Ø' | 'ò'..='ö' | 'ø' | 'Ō'..='ő' => Some('o'),
        'Ŕ'..='ř' => Some('r'),
        'Ś'..='š' => Some('s'),
        'Ţ'..='ŧ' => Some('t'),
        'Ù'..='Ü' | 'ù'..='ü' | 'Ũ'..='ų' => Some('u'),
        'Ŵ' | 'ŵ' => Some('w'),
        'Ý' | 'ý' | 'ÿ' | 'Ŷ'..='Ÿ' => Some('y'),
        'Ź'..='ž' => Some('z'),
        _ => None,
    };
    let lower = folded.unwrap_or(ch);
    lower.to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;

    #[test]
    fn normalizer_handles_mixed_cjk_english_ascii_folding_and_code() {
        let idx = normalize_index_text("中文记忆检索 Rust café snake_case_token ERR_42");
        assert!(idx.contains("中文"));
        assert!(idx.contains("记忆"));
        assert!(idx.contains("检索"));
        assert!(idx.contains("rust"));
        assert!(idx.contains("cafe"));
        assert!(idx.contains("snake"));
        assert!(idx.contains("token"));
        assert!(idx.contains("err"));
        assert!(idx.contains("42"));
    }

    #[test]
    fn match_query_quotes_operators_and_punctuation_safely() {
        let q = build_match_query("NOT foo:bar \"quoted\" a-b * 检索").unwrap();
        assert_eq!(
            q,
            "\"not\" OR \"foo\" OR \"bar\" OR \"quoted\" OR \"a\" OR \"b\" OR \"检索\""
        );
        assert_eq!(build_match_query("   --- :::   "), None);
    }

    #[test]
    fn sqlite_fts5_ranks_mixed_language_and_stronger_term_frequency_higher() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE VIRTUAL TABLE t USING fts5(row_id UNINDEXED, text_fts, tokenize='unicode61');",
        )
        .unwrap();
        let insert = |id: &str, text: &str| {
            conn.execute(
                "INSERT INTO t(row_id, text_fts) VALUES (?1, ?2)",
                rusqlite::params![id, normalize_index_text(text)],
            )
            .unwrap();
        };
        insert("weak", &format!("needle {}", "background ".repeat(24)));
        insert("strong", &"needle ".repeat(18));
        insert("zh", "中文记忆检索 café retrieval");

        let query = |q: &str| -> Vec<(String, f64)> {
            let expr = build_match_query(q).unwrap();
            let mut stmt = conn
                .prepare("SELECT row_id, -bm25(t) AS score FROM t WHERE t MATCH ?1 ORDER BY bm25(t) ASC, row_id ASC")
                .unwrap();
            stmt.query_map([expr], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap()
                .map(|r| r.unwrap())
                .collect()
        };

        let hits = query("needle");
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].0, "strong");
        assert!(hits[0].1 > hits[1].1 && hits[0].1.is_finite());

        assert_eq!(query("检索")[0].0, "zh");
        assert_eq!(query("记忆检索")[0].0, "zh");
        assert_eq!(query("cafe")[0].0, "zh");
        assert_eq!(query("RETRIEVAL")[0].0, "zh");
        assert_eq!(query("检")[0].0, "zh");

        insert("id", "S19_SECRET_CANARY_external_reference");
        insert("other", "s19 unrelated note");
        let canary_hits = query("S19_SECRET_CANARY_external_reference");
        assert_eq!(canary_hits.len(), 1);
        assert_eq!(canary_hits[0].0, "id");
        assert!(query("S19_ABSENT_CANARY_token").is_empty());
    }

    #[test]
    fn normalizer_matches_golden_cjk_and_folding_cases() {
        let cases = [
            ("", ""),
            ("   \t\n  ", ""),
            (
                "Hello, EverTrace! v1.2_3: café naïve",
                "hello evertrace v1 2 3 cafe naive",
            ),
            ("中文记忆检索", "中文 文记 记忆 忆检 检索 中 文 记 忆 检 索"),
            ("单", "单"),
            (
                "中文A混合token_123日本語カナ",
                "中文 中 文 a 混合 混 合 token 123 日本 本語 語カ カナ 日 本 語 カ ナ",
            ),
            (
                "S19_SECRET_CANARY_external_reference / path/to/file.rs:42",
                "s19 secret canary external reference path to file rs 42",
            ),
        ];
        for (sample, expected) in cases {
            assert_eq!(
                normalize_index_text(sample),
                expected,
                "mismatch on {sample:?}"
            );
        }
    }
}
