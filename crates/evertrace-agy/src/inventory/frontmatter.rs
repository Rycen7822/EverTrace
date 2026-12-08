use std::collections::BTreeSet;

use evertrace_codex::inventory::InventoryAssetError;

const MAX_FRONTMATTER_BYTES: usize = 64 * 1024;
const MAX_FRONTMATTER_LINES: usize = 512;
const MAX_YAML_NESTING_DEPTH: usize = 8;
const MAX_YAML_FLOW_DEPTH: usize = 16;

pub fn authored_agy_skill_fields(
    bytes: &[u8],
    fallback_name: &str,
) -> Result<(String, String), InventoryAssetError> {
    use InventoryAssetError::{Invalid, Unsupported};

    let text = std::str::from_utf8(bytes).map_err(|_| Unsupported)?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let all_lines: Vec<&str> = text.lines().collect();
    if all_lines
        .first()
        .is_none_or(|line| line.starts_with([' ', '\t']) || line.trim_end() != "---")
    {
        return Err(Invalid);
    }

    let mut fm_lines = Vec::new();
    let mut fm_bytes = 0usize;
    let mut closed = false;
    for &line in &all_lines[1..] {
        if !line.starts_with([' ', '\t']) && matches!(line.trim_end(), "---" | "...") {
            closed = true;
            break;
        }
        fm_bytes = fm_bytes.saturating_add(line.len() + 1);
        if fm_bytes > MAX_FRONTMATTER_BYTES
            || fm_lines.len() >= MAX_FRONTMATTER_LINES
            || line.bytes().any(|b| b == 0)
        {
            return Err(Unsupported);
        }
        fm_lines.push(line);
    }
    if !closed {
        return Err(Unsupported);
    }
    if fm_lines.is_empty() {
        return Err(Invalid);
    }

    let mut seen_keys = BTreeSet::new();
    let mut name_val: Option<Option<String>> = None;
    let mut desc_val: Option<Option<String>> = None;
    let mut idx = 0usize;

    while idx < fm_lines.len() {
        let line = fm_lines[idx];
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            idx += 1;
            continue;
        }
        if line.starts_with(char::is_whitespace) {
            return Err(Unsupported);
        }
        let (key, rest) = line.split_once(':').ok_or(Unsupported)?;
        if !valid_yaml_key(key)
            || (!rest.is_empty() && !rest.starts_with([' ', '\t']))
            || !seen_keys.insert(key)
        {
            return Err(Unsupported);
        }
        idx += 1;

        if matches!(key, "name" | "description") {
            let parsed = parse_yaml_scalar_value(rest.trim(), &fm_lines, &mut idx, 0, true)?;
            if key == "name" {
                name_val = Some(parsed);
            } else {
                desc_val = Some(parsed);
            }
        } else {
            validate_yaml_aux_value(rest, &fm_lines, &mut idx, 0, 0)?;
        }
    }

    let clean = |value: &str| value.split_whitespace().collect::<Vec<_>>().join(" ");
    let name = name_val
        .flatten()
        .map(|v| clean(&v))
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| fallback_name.to_owned());
    let description = desc_val
        .flatten()
        .map(|v| clean(&v))
        .filter(|v| !v.is_empty())
        .ok_or(Invalid)?;
    if name.is_empty() || name.chars().count() > 64 {
        return Err(Invalid);
    }
    Ok((name, description))
}

fn valid_yaml_key(key: &str) -> bool {
    key.as_bytes()
        .first()
        .is_some_and(|byte| byte.is_ascii_alphabetic() || *byte == b'_')
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
}

fn valid_yaml_aux_key(key: &str) -> bool {
    key.as_bytes()
        .first()
        .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
}

fn parse_yaml_block_scalar_header(value: &str) -> Option<Option<usize>> {
    if !matches!(value.bytes().next()?, b'|' | b'>') {
        return None;
    }
    let header = strip_yaml_plain_comment(value);
    match &header.as_bytes()[1..] {
        [] | [b'-' | b'+'] => Some(None),
        [d] | [b'-' | b'+', d] | [d, b'-' | b'+'] if (b'1'..=b'9').contains(d) => {
            Some(Some(usize::from(*d - b'0')))
        }
        _ => None,
    }
}

fn valid_yaml_trailing_comment(trailing: &str) -> bool {
    if trailing.is_empty() {
        return true;
    }
    if !trailing.starts_with([' ', '\t']) {
        return false;
    }
    let trimmed = trailing.trim_start_matches([' ', '\t']);
    trimmed.is_empty() || trimmed.starts_with('#')
}

fn strip_yaml_plain_comment(value: &str) -> &str {
    let bytes = value.as_bytes();
    for (idx, &byte) in bytes.iter().enumerate() {
        if byte == b'#' && (idx == 0 || matches!(bytes[idx - 1], b' ' | b'\t')) {
            return value[..idx].trim_end_matches([' ', '\t']);
        }
    }
    value.trim_end_matches([' ', '\t'])
}

fn parse_yaml_double_quoted(raw: &str) -> Result<String, InventoryAssetError> {
    use InventoryAssetError::Unsupported;
    let bytes = raw.as_bytes();
    if bytes.first() != Some(&b'"') {
        return Err(Unsupported);
    }
    let mut escaped = false;
    let mut close_idx = None;
    for (idx, &byte) in bytes.iter().enumerate().skip(1) {
        if escaped {
            escaped = false;
        } else if byte == b'\\' {
            escaped = true;
        } else if byte == b'"' {
            close_idx = Some(idx);
            break;
        }
    }
    let end = close_idx.ok_or(Unsupported)?;
    if !valid_yaml_trailing_comment(&raw[end + 1..]) {
        return Err(Unsupported);
    }
    serde_json::from_str::<String>(&raw[..=end]).map_err(|_| Unsupported)
}

fn parse_yaml_single_quoted(raw: &str) -> Result<String, InventoryAssetError> {
    use InventoryAssetError::Unsupported;
    if !raw.starts_with('\'') {
        return Err(Unsupported);
    }
    let mut out = String::new();
    let mut chars = raw[1..].char_indices().peekable();
    while let Some((offset, ch)) = chars.next() {
        if ch == '\'' {
            if chars.peek().is_some_and(|&(_, next)| next == '\'') {
                chars.next();
                out.push('\'');
            } else {
                if !valid_yaml_trailing_comment(&raw[1 + offset + 1..]) {
                    return Err(Unsupported);
                }
                return Ok(out);
            }
        } else {
            out.push(ch);
        }
    }
    Err(Unsupported)
}

fn parse_yaml_block_scalar(
    lines: &[&str],
    idx: &mut usize,
    parent_indent: usize,
    explicit_indent: Option<usize>,
) -> Result<Option<String>, InventoryAssetError> {
    use InventoryAssetError::Unsupported;
    let mut block = Vec::new();
    let mut base_indent: Option<usize> = explicit_indent.map(|n| parent_indent + n);
    while *idx < lines.len() {
        let next = lines[*idx];
        if next.trim().is_empty() {
            block.push("");
            *idx += 1;
            continue;
        }
        let indent = yaml_line_indent(next)?;
        if indent <= parent_indent {
            break;
        }
        match base_indent {
            None => base_indent = Some(indent),
            Some(min_indent) if indent < min_indent => return Err(Unsupported),
            Some(_) => {}
        }
        block.push(&next[base_indent.unwrap_or(indent)..]);
        *idx += 1;
    }
    let joined = block.join("\n");
    let trimmed = joined.trim();
    Ok((!trimmed.is_empty()).then(|| trimmed.to_owned()))
}

fn is_yaml_non_string_scalar(value: &str) -> bool {
    if matches!(
        value,
        "true" | "True" | "TRUE" | "false" | "False" | "FALSE"
    ) {
        return true;
    }
    let unsigned = value.strip_prefix(['+', '-']).unwrap_or(value);
    if matches!(unsigned, ".inf" | ".Inf" | ".INF") || matches!(value, ".nan" | ".NaN" | ".NAN") {
        return true;
    }
    if let Some(oct) = value.strip_prefix("0o") {
        return !oct.is_empty() && oct.bytes().all(|b| (b'0'..=b'7').contains(&b));
    }
    if let Some(hex) = value.strip_prefix("0x") {
        return !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    if unsigned.is_empty() {
        return false;
    }
    if unsigned.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    let (mantissa, exp) = match unsigned.find(['e', 'E']) {
        Some(pos) => (&unsigned[..pos], Some(&unsigned[pos + 1..])),
        None => (unsigned, None),
    };
    if let Some(exp) = exp {
        let exp_digits = exp.strip_prefix(['+', '-']).unwrap_or(exp);
        if exp_digits.is_empty() || !exp_digits.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    if let Some((int_part, frac_part)) = mantissa.split_once('.') {
        (!int_part.is_empty() || !frac_part.is_empty())
            && int_part.bytes().all(|b| b.is_ascii_digit())
            && frac_part.bytes().all(|b| b.is_ascii_digit())
    } else {
        exp.is_some() && !mantissa.is_empty() && mantissa.bytes().all(|b| b.is_ascii_digit())
    }
}

fn parse_yaml_scalar_value(
    trimmed: &str,
    lines: &[&str],
    idx: &mut usize,
    parent_indent: usize,
    require_string: bool,
) -> Result<Option<String>, InventoryAssetError> {
    use InventoryAssetError::Unsupported;

    if trimmed.is_empty() || trimmed.starts_with('#') {
        reject_unexpected_indented_continuation(lines, *idx, parent_indent)?;
        return Ok(None);
    }
    if trimmed.starts_with(['&', '*', '!', '%', '@', '`']) {
        return Err(Unsupported);
    }
    if let Some(explicit_indent) = parse_yaml_block_scalar_header(trimmed) {
        return parse_yaml_block_scalar(lines, idx, parent_indent, explicit_indent);
    }
    if trimmed.starts_with(['|', '>']) {
        return Err(Unsupported);
    }
    if trimmed.starts_with(['[', '{']) {
        if require_string {
            return Err(Unsupported);
        }
        validate_yaml_single_line_flow(trimmed)?;
        reject_unexpected_indented_continuation(lines, *idx, parent_indent)?;
        return Ok(None);
    }
    if trimmed.starts_with('"') {
        let parsed = parse_yaml_double_quoted(trimmed)?;
        reject_unexpected_indented_continuation(lines, *idx, parent_indent)?;
        return Ok(Some(parsed));
    }
    if trimmed.starts_with('\'') {
        let parsed = parse_yaml_single_quoted(trimmed)?;
        reject_unexpected_indented_continuation(lines, *idx, parent_indent)?;
        return Ok(Some(parsed));
    }

    let cleaned = strip_yaml_plain_comment(trimmed);
    if require_string && matches!(cleaned, "" | "null" | "Null" | "NULL" | "~") {
        reject_unexpected_indented_continuation(lines, *idx, parent_indent)?;
        return Ok(None);
    }
    if cleaned.contains(": ") || cleaned.ends_with(':') {
        return Err(Unsupported);
    }

    let mut parts = vec![cleaned];
    while *idx < lines.len() {
        let next = lines[*idx];
        if next.trim().is_empty() || next.trim_start().starts_with('#') {
            *idx += 1;
            continue;
        }
        if yaml_line_indent(next)? <= parent_indent {
            break;
        }
        let cont = strip_yaml_plain_comment(next.trim());
        if cont.contains(": ") || cont.ends_with(':') {
            return Err(Unsupported);
        }
        if !cont.is_empty() {
            parts.push(cont);
        }
        *idx += 1;
    }
    if require_string && parts.len() == 1 && is_yaml_non_string_scalar(parts[0]) {
        return Err(Unsupported);
    }
    Ok(Some(parts.join(" ")))
}

fn is_yaml_flow_sep(next_byte: Option<u8>) -> bool {
    matches!(
        next_byte,
        None | Some(b' ' | b'\t' | b',' | b']' | b'}' | b'#')
    )
}

fn validate_yaml_single_line_flow(raw: &str) -> Result<(), InventoryAssetError> {
    let trailing = parse_flow_collection(raw, 0)?;
    if valid_yaml_trailing_comment(trailing) {
        Ok(())
    } else {
        Err(InventoryAssetError::Unsupported)
    }
}

fn parse_flow_collection(raw: &str, depth: usize) -> Result<&str, InventoryAssetError> {
    use InventoryAssetError::Unsupported;
    if depth >= MAX_YAML_FLOW_DEPTH {
        return Err(Unsupported);
    }
    let close = match raw.as_bytes().first() {
        Some(b'[') => b']',
        Some(b'{') => b'}',
        _ => return Err(Unsupported),
    };
    let mut rest = &raw[1..];
    loop {
        rest = rest.trim_start_matches([' ', '\t']);
        if rest.as_bytes().first() == Some(&close) {
            return Ok(&rest[1..]);
        }
        let (after_first, was_quoted) = parse_flow_atom(rest, depth)?;
        rest = after_first.trim_start_matches([' ', '\t']);
        let is_colon = rest.starts_with(':')
            && (was_quoted || is_yaml_flow_sep(rest.as_bytes().get(1).copied()));
        if is_colon {
            rest = rest[1..].trim_start_matches([' ', '\t']);
            if !matches!(rest.as_bytes().first(), Some(b',' | b']' | b'}')) {
                let (after_val, _) = parse_flow_atom(rest, depth)?;
                rest = after_val.trim_start_matches([' ', '\t']);
            }
        }
        match rest.as_bytes().first() {
            Some(&b) if b == close => return Ok(&rest[1..]),
            Some(b',') => rest = &rest[1..],
            _ => return Err(Unsupported),
        }
    }
}

fn parse_flow_atom(raw: &str, depth: usize) -> Result<(&str, bool), InventoryAssetError> {
    use InventoryAssetError::Unsupported;
    let bytes = raw.as_bytes();
    let Some(&first) = bytes.first() else {
        return Err(Unsupported);
    };
    match first {
        b'[' | b'{' => Ok((parse_flow_collection(raw, depth + 1)?, true)),
        b'"' => {
            let mut escaped = false;
            for (idx, &byte) in bytes.iter().enumerate().skip(1) {
                if escaped {
                    escaped = false;
                } else if byte == b'\\' {
                    escaped = true;
                } else if byte == b'"' {
                    serde_json::from_str::<String>(&raw[..=idx]).map_err(|_| Unsupported)?;
                    return Ok((&raw[idx + 1..], true));
                }
            }
            Err(Unsupported)
        }
        b'\'' => {
            let mut idx = 1;
            while idx < bytes.len() {
                if bytes[idx] == b'\'' {
                    if bytes.get(idx + 1) == Some(&b'\'') {
                        idx += 2;
                        continue;
                    }
                    return Ok((&raw[idx + 1..], true));
                }
                idx += 1;
            }
            Err(Unsupported)
        }
        b',' | b']' | b'}' | b':' | b'&' | b'*' | b'!' | b'%' | b'@' | b'`' | b'|' | b'>'
        | b'#' => Err(Unsupported),
        b'?' if is_yaml_flow_sep(bytes.get(1).copied()) => Err(Unsupported),
        _ => {
            let mut idx = 0;
            while idx < bytes.len() {
                let byte = bytes[idx];
                if matches!(byte, b',' | b']' | b'}' | b'[' | b'{')
                    || (byte == b':' && is_yaml_flow_sep(bytes.get(idx + 1).copied()))
                    || (byte == b'#' && idx > 0 && matches!(bytes[idx - 1], b' ' | b'\t'))
                {
                    break;
                }
                idx += 1;
            }
            if raw[..idx].trim_end_matches([' ', '\t']).is_empty() {
                return Err(Unsupported);
            }
            Ok((&raw[idx..], false))
        }
    }
}

fn validate_yaml_aux_value(
    rest: &str,
    lines: &[&str],
    idx: &mut usize,
    parent_indent: usize,
    depth: usize,
) -> Result<(), InventoryAssetError> {
    if depth > MAX_YAML_NESTING_DEPTH {
        return Err(InventoryAssetError::Unsupported);
    }
    let trimmed = rest.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return validate_yaml_block(lines, idx, parent_indent, depth + 1, true);
    }
    let _ = parse_yaml_scalar_value(trimmed, lines, idx, parent_indent, false)?;
    Ok(())
}

fn skip_yaml_blank_and_comments(lines: &[&str], idx: &mut usize) {
    while *idx < lines.len()
        && (lines[*idx].trim().is_empty() || lines[*idx].trim_start().starts_with('#'))
    {
        *idx += 1;
    }
}

fn yaml_line_indent(line: &str) -> Result<usize, InventoryAssetError> {
    if line.starts_with('\t') {
        return Err(InventoryAssetError::Unsupported);
    }
    Ok(line.bytes().take_while(|b| *b == b' ').count())
}

fn reject_unexpected_indented_continuation(
    lines: &[&str],
    mut pos: usize,
    parent_indent: usize,
) -> Result<(), InventoryAssetError> {
    skip_yaml_blank_and_comments(lines, &mut pos);
    if let Some(&next) = lines.get(pos)
        && yaml_line_indent(next)? > parent_indent
    {
        return Err(InventoryAssetError::Unsupported);
    }
    Ok(())
}

fn is_yaml_sequence_line(trimmed: &str) -> bool {
    trimmed == "-" || trimmed.starts_with("- ") || trimmed.starts_with("-\t")
}

fn validate_yaml_block(
    lines: &[&str],
    idx: &mut usize,
    parent_indent: usize,
    depth: usize,
    allow_same_indent_seq: bool,
) -> Result<(), InventoryAssetError> {
    use InventoryAssetError::Unsupported;
    if depth > MAX_YAML_NESTING_DEPTH {
        return Err(Unsupported);
    }
    skip_yaml_blank_and_comments(lines, idx);
    let Some(&first) = lines.get(*idx) else {
        return Ok(());
    };
    let block_indent = yaml_line_indent(first)?;
    let first_trimmed = &first[block_indent..];
    if block_indent < parent_indent
        || (block_indent == parent_indent
            && !(allow_same_indent_seq && is_yaml_sequence_line(first_trimmed)))
    {
        return Ok(());
    }
    if is_yaml_sequence_line(first_trimmed) {
        while {
            skip_yaml_blank_and_comments(lines, idx);
            *idx < lines.len()
        } {
            let line = lines[*idx];
            let indent = yaml_line_indent(line)?;
            if indent < block_indent {
                break;
            }
            if indent > block_indent {
                return Err(Unsupported);
            }
            let content = &line[indent..];
            if !is_yaml_sequence_line(content) {
                if block_indent == parent_indent && allow_same_indent_seq {
                    break;
                }
                return Err(Unsupported);
            }
            *idx += 1;
            let after_dash = content[1..].trim_start_matches([' ', '\t']);
            if after_dash.is_empty() || after_dash.starts_with('#') {
                validate_yaml_block(lines, idx, block_indent, depth + 1, false)?;
            } else if let Some((k, r)) = after_dash.split_once(':')
                && valid_yaml_aux_key(k)
                && (r.is_empty() || r.starts_with([' ', '\t']))
            {
                let item_indent = block_indent
                    + 1
                    + content[1..]
                        .bytes()
                        .take_while(|b| matches!(b, b' ' | b'\t'))
                        .count();
                validate_yaml_aux_value(r, lines, idx, item_indent, depth + 1)?;
                validate_yaml_mapping_at_indent(lines, idx, item_indent, depth + 1, Some(k))?;
            } else {
                validate_yaml_aux_value(after_dash, lines, idx, block_indent, depth + 1)?;
            }
        }
        Ok(())
    } else {
        validate_yaml_mapping_at_indent(lines, idx, block_indent, depth, None)
    }
}

fn validate_yaml_mapping_at_indent<'a>(
    lines: &[&'a str],
    idx: &mut usize,
    map_indent: usize,
    depth: usize,
    initial_key: Option<&'a str>,
) -> Result<(), InventoryAssetError> {
    use InventoryAssetError::Unsupported;
    let mut seen_keys = BTreeSet::new();
    if let Some(key) = initial_key {
        seen_keys.insert(key);
    }
    while {
        skip_yaml_blank_and_comments(lines, idx);
        *idx < lines.len()
    } {
        let line = lines[*idx];
        let indent = yaml_line_indent(line)?;
        if indent < map_indent {
            break;
        }
        if indent > map_indent {
            return Err(Unsupported);
        }
        let content = &line[indent..];
        let (key, rest) = content.split_once(':').ok_or(Unsupported)?;
        if !valid_yaml_aux_key(key)
            || (!rest.is_empty() && !rest.starts_with([' ', '\t']))
            || !seen_keys.insert(key)
        {
            return Err(Unsupported);
        }
        *idx += 1;
        validate_yaml_aux_value(rest, lines, idx, map_indent, depth + 1)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_block_scalars_quoted_comments_nested_metadata_and_rejects_non_string_or_malformed() {
        let (name, desc) = authored_agy_skill_fields(
            b"---\nname: block-skill\ndescription: |-\n  Line one\n  Line two\nmetadata:\n  tags:\n  - a\n  - b\n---\nBody\n",
            "fallback",
        )
        .unwrap();
        assert_eq!(name, "block-skill");
        assert_eq!(desc, "Line one Line two");

        let (_, indented_delim) = authored_agy_skill_fields(
            b"---\ndescription: |\n  First line\n  ---\n  Last line\n---\n",
            "fb",
        )
        .unwrap();
        assert_eq!(indented_delim, "First line --- Last line");

        let (_, quoted_comment) = authored_agy_skill_fields(
            b"---\ndescription: \"Review #1 changes\" # rationale\n---\n",
            "fb",
        )
        .unwrap();
        assert_eq!(quoted_comment, "Review #1 changes");

        let (_, single_quoted_comment) =
            authored_agy_skill_fields(b"---\ndescription: 'It''s #2' # comment\n---\n", "fb")
                .unwrap();
        assert_eq!(single_quoted_comment, "It's #2");

        assert_eq!(
            authored_agy_skill_fields(b"---\ndescription: \"true\"\n---\n", "fb")
                .unwrap()
                .1,
            "true"
        );
        assert_eq!(
            authored_agy_skill_fields(b"---\ndescription: inf\n---\n", "fb")
                .unwrap()
                .1,
            "inf"
        );

        let (_, root_explicit) = authored_agy_skill_fields(
            b"---\ndescription: |2\n      six spaces\n    four spaces\n---\n",
            "fb",
        )
        .unwrap();
        assert_eq!(root_explicit, "six spaces four spaces");

        let (_, nested_explicit) = authored_agy_skill_fields(
            b"---\ndescription: ok\nmetadata:\n  notes: |2\n      six spaces\n    four spaces\n---\n",
            "fb",
        )
        .unwrap();
        assert_eq!(nested_explicit, "ok");

        for bad in [
            b"---\ndescription: |-\n\ttabbed\n---\n".as_slice(),
            b"---\ndescription: unclosed\n",
            b"---\ndescription: true\n---\n",
            b"---\ndescription: 42\n---\n",
            b"---\ndescription: 3.14\n---\n",
            b"---\ndescription: .inf\n---\n",
            b"---\nname: false\ndescription: ok\n---\n",
            b"---\ndescription: |2\n one space\n---\n",
            b"---\ndescription: ok\nmetadata:\n  notes: |2\n   three spaces\n---\n",
            b"---\ndescription: |0\n  zero indicator\n---\n",
            b"---\ndescription: valid skill\nmetadata: [unterminated\n---\n",
            b"---\ndescription: valid skill\nmetadata: \"unclosed\n---\n",
            b"---\ndescription: valid skill\nmetadata:\n  broken line\n---\n",
        ] {
            assert_eq!(
                authored_agy_skill_fields(bad, "fb"),
                Err(InventoryAssetError::Unsupported),
                "expected Unsupported for {}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn single_line_flow_collections_accept_real_syntax_and_fail_closed_on_exotic_or_invalid() {
        for valid_flow in [
            b"---\ndescription: ok\nmetadata:\n  hosts: [codex, pi, hermes-agent]\n---\n"
                .as_slice(),
            b"---\ndescription: ok\nmetadata: [don't, can't]\n---\n",
            b"---\ndescription: ok\nmetadata: [don\"t, foo \"bar\"]\n---\n",
            b"---\ndescription: ok\nmetadata: [https://example.com, v1:2]\n---\n",
            b"---\ndescription: ok\nmetadata: [one,]\n---\n",
            b"---\ndescription: ok\nmetadata: {a: 1, b: 2}\n---\n",
            b"---\ndescription: ok\nmetadata: {a: 1,}\n---\n",
            b"---\ndescription: ok\nmetadata: [a: 1, b: 2]\n---\n",
            b"---\ndescription: ok\nmetadata: {\"a\":1,\"b\":2}\n---\n",
            b"---\ndescription: ok\nmetadata: ['a, b', \"c\\\"d\"]\n---\n",
            b"---\ndescription: ok\nmetadata: {a: [1, 2], b: {c: 3}}\n---\n",
            b"---\ndescription: ok\nmetadata: {a: ?foo}\n---\n",
            b"---\ndescription: ok\nmetadata: {a: why? yes}\n---\n",
        ] {
            assert!(
                authored_agy_skill_fields(valid_flow, "fb").is_ok(),
                "expected Ok for {}",
                String::from_utf8_lossy(valid_flow)
            );
        }

        for unsupported_flow in [
            b"---\ndescription: ok\nmetadata: [one, , two]\n---\n".as_slice(),
            b"---\ndescription: ok\nmetadata: [, one]\n---\n",
            b"---\ndescription: ok\nmetadata: [\"a\" b]\n---\n",
            b"---\ndescription: ok\nmetadata: [\"a\" \"b\"]\n---\n",
            b"---\ndescription: ok\nmetadata: [[1] [2]]\n---\n",
            b"---\ndescription: ok\nmetadata: {a: 1, , b: 2}\n---\n",
            b"---\ndescription: ok\nmetadata: {, a: 1}\n---\n",
            b"---\ndescription: ok\nmetadata: [: 1]\n---\n",
            b"---\ndescription: ok\nmetadata: {: 1}\n---\n",
            b"---\ndescription: ok\nmetadata: {a: 1 b: 2}\n---\n",
            b"---\ndescription: ok\nmetadata: {a: \"b\" c}\n---\n",
            b"---\ndescription: ok\nmetadata: [don't, 'unclosed]\n---\n",
            b"---\ndescription: ok\nmetadata: [a, b]\n  unexpected: x\n---\n",
            b"---\ndescription: ok\nmetadata: [1, # hi\n  2]\n---\n",
            b"---\ndescription: ok\nmetadata: [1\n  2]\n---\n",
            b"---\ndescription: ok\nmetadata: {? one\n  two\n  : three}\n---\n",
            b"---\ndescription: ok\nmetadata: {? one, a: 2}\n---\n",
            b"---\ndescription: ok\nmetadata: {?}\n---\n",
            b"---\ndescription: ok\nmetadata: {a: ? b}\n---\n",
            b"---\ndescription: ok\nmetadata: {a: ?}\n---\n",
            b"---\ndescription: ok\nmetadata: {one\n  two: three}\n---\n",
        ] {
            assert_eq!(
                authored_agy_skill_fields(unsupported_flow, "fb"),
                Err(InventoryAssetError::Unsupported),
                "expected Unsupported for {}",
                String::from_utf8_lossy(unsupported_flow)
            );
        }
    }
}
