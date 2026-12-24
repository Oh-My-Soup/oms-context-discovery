//! Bounded pure-Rust YAML frontmatter parser, markdown fence closer, and paragraph-block
//! containment utilities used across context files, skills, rules, and slash commands.

use std::collections::BTreeMap;

/// Maximum frontmatter bytes parsed from a single document (`CS-37`).
pub(crate) const MAX_FRONTMATTER_BYTES: usize = 32 * 1024;

/// Maximum number of top-level keys accepted in a single frontmatter block (`CS-37`).
pub(crate) const MAX_FRONTMATTER_KEYS: usize = 128;

/// Maximum number of items accepted in any frontmatter list (`CS-37`).
pub(crate) const MAX_FRONTMATTER_LIST_ITEMS: usize = 256;

/// Typed value parsed from YAML frontmatter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrontmatterValue {
    /// Boolean scalar (`true` / `false`).
    Bool(bool),
    /// String scalar (quoted, unquoted, or block scalar).
    String(String),
    /// Sequence of strings (inline `[a, b]` or block `- item` list).
    List(Vec<String>),
}

impl FrontmatterValue {
    /// Borrow as string if this value is [`Self::String`].
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(text) => Some(text.as_str()),
            Self::Bool(_) | Self::List(_) => None,
        }
    }

    /// Parse as boolean, accepting literal booleans and `"true"`/`"false"` strings.
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(flag) => Some(*flag),
            Self::String(text) => {
                let lower = text.trim().to_ascii_lowercase();
                match lower.as_str() {
                    "true" => Some(true),
                    "false" => Some(false),
                    _ => None,
                }
            }
            Self::List(_) => None,
        }
    }

    /// Return a list of non-empty trimmed strings (wrapping a single string into a 1-element vec).
    pub fn to_string_list(&self) -> Vec<String> {
        match self {
            Self::String(text) => {
                let trimmed = text.trim();
                if trimmed.is_empty() {
                    Vec::new()
                } else {
                    vec![trimmed.to_owned()]
                }
            }
            Self::List(items) => items
                .iter()
                .map(|item| item.trim())
                .filter(|item| !item.is_empty())
                .map(ToOwned::to_owned)
                .collect(),
            Self::Bool(_) => Vec::new(),
        }
    }
}

/// Result of splitting optional YAML frontmatter from a Markdown document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDocument {
    /// Parsed frontmatter fields keyed by normalized camelCase key name.
    pub fields: BTreeMap<String, FrontmatterValue>,
    /// Markdown body after frontmatter has been stripped (trimmed).
    pub body: String,
    /// Non-fatal frontmatter parse warnings.
    pub warnings: Vec<String>,
}

/// Parse optional `---` YAML frontmatter from `content`, normalizing kebab-case keys to camelCase.
pub fn parse_frontmatter(content: &str) -> ParsedDocument {
    let normalized = content.replace("\r\n", "\n").replace('\r', "\n");
    let trimmed_input = strip_leading_html_comments(&normalized);

    let Some((raw_yaml, body_slice)) = split_frontmatter_fence(trimmed_input) else {
        return ParsedDocument {
            fields: BTreeMap::new(),
            body: normalized,
            warnings: Vec::new(),
        };
    };

    let mut warnings = Vec::new();
    if raw_yaml.len() > MAX_FRONTMATTER_BYTES {
        warnings.push(format!(
            "frontmatter exceeded max size of {MAX_FRONTMATTER_BYTES} bytes; ignoring frontmatter"
        ));
        return ParsedDocument {
            fields: BTreeMap::new(),
            body: body_slice.trim().to_owned(),
            warnings,
        };
    }

    let fields = parse_yaml_mapping(raw_yaml, &mut warnings);
    ParsedDocument {
        fields,
        body: body_slice.trim().to_owned(),
        warnings,
    }
}

/// Convert kebab-case frontmatter key (e.g. `disable-model-invocation`) to camelCase
/// (`disableModelInvocation`).
pub(crate) fn kebab_to_camel(key: &str) -> String {
    if !key.contains('-') {
        return key.to_owned();
    }
    let mut out = String::with_capacity(key.len());
    let mut capitalize_next = false;
    for ch in key.chars() {
        if ch == '-' {
            capitalize_next = true;
        } else if capitalize_next {
            out.push(ch.to_ascii_uppercase());
            capitalize_next = false;
        } else {
            out.push(ch);
        }
    }
    out
}

fn strip_leading_html_comments(input: &str) -> &str {
    let mut rest = input;
    loop {
        let trimmed = rest.trim_start();
        let Some(after_open) = trimmed.strip_prefix("<!--") else {
            break;
        };
        let Some(close_pos) = after_open.find("-->") else {
            return input;
        };
        let after_close = after_open.get(close_pos.saturating_add(3)..).unwrap_or("");
        rest = after_close;
    }
    let candidate = rest.trim_start();
    if candidate.starts_with("---") {
        candidate
    } else {
        input
    }
}

fn split_frontmatter_fence(input: &str) -> Option<(&str, &str)> {
    let after_first = input.strip_prefix("---")?;
    // Opening delimiter line must contain only optional horizontal whitespace before `\n`.
    let first_nl = after_first.find('\n')?;
    let opener_rest = after_first.get(..first_nl)?;
    if !opener_rest.chars().all(|ch| ch == ' ' || ch == '\t') {
        return None;
    }
    let yaml_start_offset = 3usize.saturating_add(first_nl).saturating_add(1);
    let after_opener = input.get(yaml_start_offset..)?;

    let mut offset: usize = 0;
    for line in after_opener.split('\n') {
        let trimmed = line.trim_end_matches([' ', '\t']);
        if trimmed == "---" || trimmed == "..." {
            let yaml_part = after_opener.get(..offset).unwrap_or("");
            let body_offset = offset.saturating_add(line.len());
            let body_rest = after_opener.get(body_offset..).unwrap_or("");
            let body = body_rest.strip_prefix('\n').unwrap_or(body_rest);
            return Some((yaml_part, body));
        }
        offset = offset.saturating_add(line.len()).saturating_add(1);
    }
    None
}

fn parse_yaml_mapping(
    yaml: &str,
    warnings: &mut Vec<String>,
) -> BTreeMap<String, FrontmatterValue> {
    let lines: Vec<&str> = yaml.split('\n').collect();
    let mut fields = BTreeMap::new();
    let mut line_index: usize = 0;

    while line_index < lines.len() {
        let Some(raw_line) = lines.get(line_index).copied() else {
            break;
        };
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            line_index = line_index.saturating_add(1);
            continue;
        }
        if raw_line.starts_with(' ') || raw_line.starts_with('\t') {
            // Indented orphan line outside a list/block scalar.
            line_index = line_index.saturating_add(1);
            continue;
        }
        let Some((raw_key, raw_rest)) = split_key_value(raw_line) else {
            warnings.push(format!(
                "ignoring unparseable frontmatter line: `{trimmed}`"
            ));
            line_index = line_index.saturating_add(1);
            continue;
        };

        if fields.len() >= MAX_FRONTMATTER_KEYS {
            warnings.push(format!(
                "frontmatter key limit ({MAX_FRONTMATTER_KEYS}) reached; truncating remaining keys"
            ));
            break;
        }

        let key = kebab_to_camel(raw_key.trim());
        let value_part = raw_rest.trim();

        if value_part.is_empty() {
            // Look ahead for a YAML block list (`  - item`) or indented continuation lines.
            let (parsed_block, next_index) =
                parse_indented_block(&lines, line_index.saturating_add(1), warnings);
            if let Some(val) = parsed_block {
                fields.insert(key, val);
            }
            line_index = next_index;
            continue;
        }

        if let Some(style) = parse_block_scalar_indicator(value_part) {
            let (text, next_index) =
                parse_block_scalar(&lines, line_index.saturating_add(1), style);
            fields.insert(key, FrontmatterValue::String(text));
            line_index = next_index;
            continue;
        }

        let value = parse_inline_value(value_part, warnings);
        fields.insert(key, value);
        line_index = line_index.saturating_add(1);
    }

    fields
}

fn split_key_value(line: &str) -> Option<(&str, &str)> {
    let colon_pos = line.find(':')?;
    let key = line.get(..colon_pos)?;
    if key.is_empty()
        || !key
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
    {
        return None;
    }
    let after_colon = line.get(colon_pos.saturating_add(1)..)?;
    if !after_colon.is_empty() && !after_colon.starts_with(' ') && !after_colon.starts_with('\t') {
        return None;
    }
    Some((key, after_colon))
}

#[derive(Clone, Copy)]
enum BlockScalarStyle {
    Literal { strip_trailing: bool },
    Folded { strip_trailing: bool },
}

fn parse_block_scalar_indicator(raw: &str) -> Option<BlockScalarStyle> {
    match raw {
        "|" | "|+" => Some(BlockScalarStyle::Literal {
            strip_trailing: false,
        }),
        "|-" => Some(BlockScalarStyle::Literal {
            strip_trailing: true,
        }),
        ">" | ">+" => Some(BlockScalarStyle::Folded {
            strip_trailing: false,
        }),
        ">-" => Some(BlockScalarStyle::Folded {
            strip_trailing: true,
        }),
        _ => None,
    }
}

fn leading_indent(line: &str) -> usize {
    line.chars()
        .take_while(|ch| *ch == ' ' || *ch == '\t')
        .map(|ch| if ch == '\t' { 2 } else { 1 })
        .sum()
}

fn strip_indent(line: &str, columns: usize) -> &str {
    let mut consumed_cols: usize = 0;
    let mut byte_idx: usize = 0;
    for (idx, ch) in line.char_indices() {
        if consumed_cols >= columns {
            break;
        }
        match ch {
            ' ' => {
                consumed_cols = consumed_cols.saturating_add(1);
                byte_idx = idx.saturating_add(1);
            }
            '\t' => {
                consumed_cols = consumed_cols.saturating_add(2);
                byte_idx = idx.saturating_add(1);
            }
            _ => break,
        }
    }
    line.get(byte_idx..).unwrap_or("")
}

fn parse_block_scalar(lines: &[&str], start: usize, style: BlockScalarStyle) -> (String, usize) {
    let mut collected = Vec::new();
    let mut base_indent: Option<usize> = None;
    let mut index = start;

    while index < lines.len() {
        let Some(raw_line) = lines.get(index).copied() else {
            break;
        };
        if raw_line.trim().is_empty() {
            collected.push(String::new());
            index = index.saturating_add(1);
            continue;
        }
        let indent = leading_indent(raw_line);
        if indent == 0 {
            break;
        }
        let effective_indent = *base_indent.get_or_insert(indent);
        if indent < effective_indent {
            break;
        }
        collected.push(strip_indent(raw_line, effective_indent).to_owned());
        index = index.saturating_add(1);
    }

    while collected.last().is_some_and(String::is_empty) {
        collected.pop();
    }

    let rendered = match style {
        BlockScalarStyle::Literal { strip_trailing } => {
            let joined = collected.join("\n");
            if strip_trailing {
                joined.trim_end_matches('\n').to_owned()
            } else {
                joined
            }
        }
        BlockScalarStyle::Folded { strip_trailing } => {
            let mut out = String::new();
            for (pos, line) in collected.iter().enumerate() {
                if pos > 0 {
                    let prev_empty = collected
                        .get(pos.saturating_sub(1))
                        .is_some_and(String::is_empty);
                    if line.is_empty() || prev_empty {
                        out.push('\n');
                    } else {
                        out.push(' ');
                    }
                }
                out.push_str(line);
            }
            if strip_trailing {
                out.trim_end_matches('\n').to_owned()
            } else {
                out
            }
        }
    };

    (rendered, index)
}

fn parse_indented_block(
    lines: &[&str],
    start: usize,
    warnings: &mut Vec<String>,
) -> (Option<FrontmatterValue>, usize) {
    let mut items = Vec::new();
    let mut saw_list = false;
    let mut index = start;

    while index < lines.len() {
        let Some(raw_line) = lines.get(index).copied() else {
            break;
        };
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            index = index.saturating_add(1);
            continue;
        }
        let indent = leading_indent(raw_line);
        let is_list_item = trimmed == "-" || trimmed.starts_with("- ");
        if indent == 0 && !is_list_item {
            break;
        }
        if is_list_item {
            saw_list = true;
            if items.len() < MAX_FRONTMATTER_LIST_ITEMS {
                let raw_item = trimmed.strip_prefix("- ").unwrap_or("").trim();
                let unquoted = parse_scalar_string(raw_item, warnings);
                if !unquoted.is_empty() {
                    items.push(unquoted);
                }
            }
            index = index.saturating_add(1);
            continue;
        }
        if saw_list {
            break;
        }
        // Indented scalar continuation line.
        items.push(parse_scalar_string(trimmed, warnings));
        index = index.saturating_add(1);
    }

    if saw_list {
        (Some(FrontmatterValue::List(items)), index)
    } else if !items.is_empty() {
        (Some(FrontmatterValue::String(items.join(" "))), index)
    } else {
        (None, index)
    }
}

fn parse_inline_value(raw: &str, warnings: &mut Vec<String>) -> FrontmatterValue {
    let stripped = strip_inline_comment(raw).trim();
    if stripped.starts_with('[') && stripped.ends_with(']') {
        let inner = stripped
            .strip_prefix('[')
            .and_then(|text| text.strip_suffix(']'))
            .unwrap_or("");
        let items = split_flow_array(inner, warnings);
        return FrontmatterValue::List(items);
    }
    if stripped.eq_ignore_ascii_case("true") {
        return FrontmatterValue::Bool(true);
    }
    if stripped.eq_ignore_ascii_case("false") {
        return FrontmatterValue::Bool(false);
    }
    FrontmatterValue::String(parse_scalar_string(stripped, warnings))
}

fn strip_inline_comment(raw: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut prev_space = true;

    for (idx, ch) in raw.char_indices() {
        if escaped {
            escaped = false;
            prev_space = false;
            continue;
        }
        if in_double {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            prev_space = false;
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            prev_space = false;
            continue;
        }
        match ch {
            '"' => {
                in_double = true;
                prev_space = false;
            }
            '\'' => {
                in_single = true;
                prev_space = false;
            }
            '#' if prev_space => {
                return raw.get(..idx).unwrap_or(raw);
            }
            ' ' | '\t' => {
                prev_space = true;
            }
            _ => {
                prev_space = false;
            }
        }
    }
    raw
}

fn split_flow_array(inner: &str, warnings: &mut Vec<String>) -> Vec<String> {
    let mut items = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut brace_depth: usize = 0;

    for ch in inner.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if let Some(active_quote) = quote {
            current.push(ch);
            if active_quote == '"' && ch == '\\' {
                escaped = true;
            } else if ch == active_quote {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => {
                quote = Some(ch);
                current.push(ch);
            }
            '{' => {
                brace_depth = brace_depth.saturating_add(1);
                current.push(ch);
            }
            '}' => {
                brace_depth = brace_depth.saturating_sub(1);
                current.push(ch);
            }
            ',' if brace_depth == 0 => {
                let piece = current.trim();
                if !piece.is_empty() && items.len() < MAX_FRONTMATTER_LIST_ITEMS {
                    items.push(parse_scalar_string(piece, warnings));
                }
                current.clear();
            }
            _ => current.push(ch),
        }
    }

    let tail = current.trim();
    if !tail.is_empty() && items.len() < MAX_FRONTMATTER_LIST_ITEMS {
        items.push(parse_scalar_string(tail, warnings));
    }
    items
}

fn parse_scalar_string(raw: &str, warnings: &mut Vec<String>) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        if let Ok(decoded) = serde_json::from_str::<String>(trimmed) {
            return decoded;
        }
        // Fallback unescape for YAML double-quoted strings with escapes outside JSON subset.
        if let Some(inner) = trimmed
            .strip_prefix('"')
            .and_then(|text| text.strip_suffix('"'))
        {
            return unescape_yaml_double_quoted(inner);
        }
    }
    if trimmed.len() >= 2 && trimmed.starts_with('\'') && trimmed.ends_with('\'') {
        if let Some(inner) = trimmed
            .strip_prefix('\'')
            .and_then(|text| text.strip_suffix('\''))
        {
            return inner.replace("''", "'");
        }
    }
    if (trimmed.starts_with('"') && !trimmed.ends_with('"'))
        || (trimmed.starts_with('\'') && !trimmed.ends_with('\''))
    {
        warnings.push(format!(
            "unterminated quoted frontmatter scalar: `{trimmed}`"
        ));
    }
    trimmed.to_owned()
}

fn unescape_yaml_double_quoted(inner: &str) -> String {
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('\\') | None => out.push('\\'),
            Some('"') => out.push('"'),
            Some('/') => out.push('/'),
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
        }
    }
    out
}

/// Close any unclosed markdown fenced code block at the end of `content` so an injected file
/// cannot corrupt downstream prompt sections.
pub(crate) fn close_unclosed_code_fence(content: &str) -> String {
    let mut active_fence: Option<(char, usize)> = None;
    for line in content.lines() {
        if let Some((fence_char, fence_len)) = match_fence_line(line) {
            match active_fence {
                None => active_fence = Some((fence_char, fence_len)),
                Some((open_char, open_len)) if fence_char == open_char && fence_len >= open_len => {
                    active_fence = None;
                }
                Some(_) => {}
            }
        }
    }
    let Some((fence_char, fence_len)) = active_fence else {
        return content.to_owned();
    };
    let mut closed = content.to_owned();
    if !closed.ends_with('\n') {
        closed.push('\n');
    }
    for _ in 0..fence_len {
        closed.push(fence_char);
    }
    closed
}

/// Match a markdown fence opener/closer line (` ``` ` or `~~~`, 3+ repeated marks after optional
/// leading spaces/tabs).
pub(crate) fn match_fence_line(line: &str) -> Option<(char, usize)> {
    let trimmed = line.trim_start_matches([' ', '\t']);
    let mut chars = trimmed.chars();
    let first = chars.next()?;
    if first != '`' && first != '~' {
        return None;
    }
    let mut count: usize = 1;
    for ch in chars {
        if ch == first {
            count = count.saturating_add(1);
        } else {
            break;
        }
    }
    (count >= 3).then_some((first, count))
}

/// Split markdown content into normalized paragraph blocks without splitting inside fenced code
/// blocks (used to deduplicate always-apply rules and ancestor context files accurately).
pub(crate) fn split_comparable_prompt_blocks(content: &str) -> Vec<String> {
    let normalized = content.replace("\r\n", "\n").replace('\r', "\n");
    let trimmed = normalized.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }

    let mut blocks = Vec::new();
    let mut current: Vec<&str> = Vec::new();
    let mut active_fence: Option<(char, usize)> = None;

    for line in trimmed.split('\n') {
        if let Some((fence_char, fence_len)) = match_fence_line(line) {
            match active_fence {
                None => active_fence = Some((fence_char, fence_len)),
                Some((open_char, open_len)) if fence_char == open_char && fence_len >= open_len => {
                    active_fence = None;
                }
                Some(_) => {}
            }
            current.push(line);
            continue;
        }

        let prev_non_empty = current.last().is_some_and(|prev| !prev.trim().is_empty());
        if active_fence.is_none() && line.trim().is_empty() && prev_non_empty {
            let block = current.join("\n").trim().to_owned();
            if !block.is_empty() {
                blocks.push(block);
            }
            current.clear();
            continue;
        }
        current.push(line);
    }

    let tail = current.join("\n").trim().to_owned();
    if !tail.is_empty() {
        blocks.push(tail);
    }
    blocks
}

/// Returns `true` when `needle_blocks` occurs as a contiguous subsequence of `haystack_blocks`.
pub(crate) fn prompt_blocks_contain(haystack_blocks: &[String], needle_blocks: &[String]) -> bool {
    if haystack_blocks.is_empty()
        || needle_blocks.is_empty()
        || needle_blocks.len() > haystack_blocks.len()
    {
        return false;
    }
    haystack_blocks
        .windows(needle_blocks.len())
        .any(|window| window == needle_blocks)
}

/// Returns `true` when `source` contains `rule_content` as a contiguous sequence of normalized
/// paragraph blocks (examples inside fenced code blocks do not match standalone prose blocks).
pub(crate) fn prompt_source_contains_content(source: &str, content: &str) -> bool {
    let haystack = split_comparable_prompt_blocks(source);
    let needle = split_comparable_prompt_blocks(content);
    prompt_blocks_contain(&haystack, &needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_block_scalars_flow_arrays_comments_and_normalizes_kebab_keys() {
        let doc = "\
<!-- leading comment -->
---
name: demo-skill
disable-model-invocation: true # comment
globs: [\"src/*.rs\", \"tests/*.rs\"]
description: >
  Multi-line folded
  skill description
---
Body text here.
";
        let parsed = parse_frontmatter(doc);
        assert_eq!(parsed.warnings, Vec::<String>::new());
        assert_eq!(
            parsed.fields.get("name").and_then(FrontmatterValue::as_str),
            Some("demo-skill")
        );
        assert_eq!(
            parsed
                .fields
                .get("disableModelInvocation")
                .and_then(FrontmatterValue::as_bool),
            Some(true)
        );
        assert_eq!(
            parsed
                .fields
                .get("globs")
                .map(FrontmatterValue::to_string_list),
            Some(vec!["src/*.rs".to_owned(), "tests/*.rs".to_owned()])
        );
        assert_eq!(
            parsed
                .fields
                .get("description")
                .and_then(FrontmatterValue::as_str),
            Some("Multi-line folded skill description")
        );
        assert_eq!(parsed.body, "Body text here.");
    }

    #[test]
    fn oversized_frontmatter_fails_closed_without_allocating_keys() {
        let huge_yaml = format!(
            "---\ndescription: {}\n---\nSafe body",
            "a".repeat(MAX_FRONTMATTER_BYTES + 128)
        );
        let parsed = parse_frontmatter(&huge_yaml);
        assert_eq!(parsed.fields.len(), 0);
        assert_eq!(parsed.body, "Safe body");
        assert_eq!(parsed.warnings.len(), 1);
    }

    #[test]
    fn closes_unclosed_code_fences_and_preserves_balanced_fences() {
        assert_eq!(
            close_unclosed_code_fence("text\n```rust\nlet x = 1;"),
            "text\n```rust\nlet x = 1;\n```"
        );
        assert_eq!(
            close_unclosed_code_fence("text\n~~~~md\nhello"),
            "text\n~~~~md\nhello\n~~~~"
        );
        let balanced = "text\n```rust\nlet x = 1;\n```\ndone";
        assert_eq!(close_unclosed_code_fence(balanced), balanced);
    }
}
