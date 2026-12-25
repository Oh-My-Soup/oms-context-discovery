//! `R13` untrusted-content framing and secret redaction helpers (`CS-37`, `CS-54`, `CS-56`, `R13`,
//! `R19`).

use oms_contracts::ContentDigest;
use serde::{Deserialize, Serialize};

use crate::{
    ecosystem::types::{ContentTrustTag, DiscoverySource},
    frontmatter::close_unclosed_code_fence,
};

/// Placeholder emitted in place of secret values in `Debug`/`Display` and redacted views (`CS-54`).
pub const REDACTED_SECRET_SENTINEL: &str = "[REDACTED]";

/// Maximum JSON recursion depth when redacting declarative settings trees (`CS-37`).
const MAX_REDACT_DEPTH: usize = 32;

/// Framed discovered content with explicit provenance, digest, and tag-breakout defense (`R13`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UntrustedContentFrame {
    /// Trust classification of the framed payload.
    pub trust: ContentTrustTag,
    /// SHA-256 digest of the original raw content prior to framing.
    pub content_digest: ContentDigest,
    /// Payload with unclosed markdown fences closed and delimiter breakouts neutralized.
    pub sanitized_payload: String,
    /// Fully wrapped XML-style frame ready for model prompt inclusion.
    pub rendered: String,
    /// `true` when embedded delimiter tag sequences were neutralized inside the payload.
    pub neutralized_tag_breakout: bool,
}

/// Safely frame discovered content with explicit provenance and `R13` untrusted-content tags.
///
/// Closes any unclosed markdown code fence and neutralizes any embedded
/// `<untrusted-content`, `</untrusted-content`, `<discovered-content`, or
/// `</discovered-content` tag sequences inside `content` so adversarial repository or plugin
/// files cannot break out of the framing boundary.
pub fn tag_untrusted_content(
    content: &str,
    source: &DiscoverySource,
    kind: &str,
) -> UntrustedContentFrame {
    let content_digest = ContentDigest::sha256_of(content.as_bytes());
    let closed = close_unclosed_code_fence(content.trim());
    let (sanitized_payload, neutralized_tag_breakout) = neutralize_boundary_tags(&closed);

    let tag_name = if source.trust.is_untrusted() {
        "untrusted-content"
    } else {
        "discovered-content"
    };

    let attr_kind = escape_xml_attr(kind);
    let attr_eco = escape_xml_attr(source.ecosystem.provider_id());
    let attr_level = escape_xml_attr(source.level.as_str());
    let attr_trust = escape_xml_attr(source.trust.as_str());
    let attr_source = escape_xml_attr(&source.display_path);
    let attr_digest = content_digest.as_hex();

    let rendered = format!(
        "<{tag_name} kind=\"{attr_kind}\" ecosystem=\"{attr_eco}\" level=\"{attr_level}\" trust=\"{attr_trust}\" source=\"{attr_source}\" sha256=\"{attr_digest}\">\n{sanitized_payload}\n</{tag_name}>"
    );

    UntrustedContentFrame {
        trust: source.trust,
        content_digest,
        sanitized_payload,
        rendered,
        neutralized_tag_breakout,
    }
}

fn neutralize_boundary_tags(input: &str) -> (String, bool) {
    const FORBIDDEN_PREFIXES: &[&str] = &[
        "<untrusted-content",
        "</untrusted-content",
        "<discovered-content",
        "</discovered-content",
    ];
    let lower = input.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut cursor: usize = 0;
    let mut neutralized = false;

    while cursor < input.len() {
        let lower_rest = lower.get(cursor..).unwrap_or("");
        let matched = FORBIDDEN_PREFIXES
            .iter()
            .any(|prefix| lower_rest.starts_with(prefix));
        if matched {
            out.push_str("&lt;");
            neutralized = true;
            cursor = cursor.saturating_add(1);
            continue;
        }
        if let Some(ch) = input.get(cursor..).and_then(|slice| slice.chars().next()) {
            out.push(ch);
            cursor = cursor.saturating_add(ch.len_utf8());
        } else {
            break;
        }
    }

    (out, neutralized)
}

fn escape_xml_attr(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\n' | '\r' | '\t' => out.push(' '),
            other if other.is_control() => {}
            other => out.push(other),
        }
    }
    out
}

/// Returns `true` when `key` looks like a secret/credential field name (`CS-54`, `R19`).
pub fn is_sensitive_key(key: &str) -> bool {
    const NEEDLES: &[&str] = &[
        "secret",
        "token",
        "password",
        "passwd",
        "apikey",
        "api_key",
        "api-key",
        "authorization",
        "credential",
        "private_key",
        "private-key",
        "privatekey",
        "access_key",
        "access-key",
        "cookie",
        "bearer",
        "auth",
    ];
    let lower = key.to_ascii_lowercase();
    NEEDLES.iter().any(|needle| lower.contains(needle))
        || lower == "key"
        || lower.ends_with("_key")
        || lower.ends_with("-key")
        || (key.len() > 3 && key.ends_with("Key"))
}

/// Redact any credentials or query parameters from `raw_url` before logging or formatting (`CS-54`).
pub fn redact_url_for_display(raw_url: &str) -> String {
    let trimmed = raw_url.trim();
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return REDACTED_SECRET_SENTINEL.to_owned();
    };
    let authority_and_path = match rest.find(['?', '#']) {
        Some(idx) => rest.get(..idx).unwrap_or(rest),
        None => rest,
    };
    if authority_and_path.contains("://") {
        if is_valid_url_scheme(scheme) {
            return redact_urls_in_text(trimmed);
        }
        return REDACTED_SECRET_SENTINEL.to_owned();
    }
    redact_single_url_for_display(trimmed)
}

fn redact_single_url_for_display(raw_url: &str) -> String {
    let trimmed = raw_url.trim();
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return REDACTED_SECRET_SENTINEL.to_owned();
    };
    let (authority_and_path, has_query_or_frag) = match rest.find(['?', '#']) {
        Some(idx) => (rest.get(..idx).unwrap_or(rest), true),
        None => (rest, false),
    };
    if authority_and_path.contains("://") {
        return REDACTED_SECRET_SENTINEL.to_owned();
    }
    let sanitized_authority = match authority_and_path.find('/') {
        Some(slash_idx) => {
            let authority = authority_and_path.get(..slash_idx).unwrap_or("");
            let path_part = authority_and_path.get(slash_idx..).unwrap_or("");
            if let Some((_, host_part)) = authority.rsplit_once('@') {
                format!("{REDACTED_SECRET_SENTINEL}@{host_part}{path_part}")
            } else {
                authority_and_path.to_owned()
            }
        }
        None => {
            if let Some((_, host_part)) = authority_and_path.rsplit_once('@') {
                format!("{REDACTED_SECRET_SENTINEL}@{host_part}")
            } else {
                authority_and_path.to_owned()
            }
        }
    };
    if has_query_or_frag {
        format!("{scheme}://{sanitized_authority}?{REDACTED_SECRET_SENTINEL}")
    } else {
        format!("{scheme}://{sanitized_authority}")
    }
}

fn is_valid_url_scheme(scheme: &str) -> bool {
    let bytes = scheme.as_bytes();
    bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(*byte, b'+' | b'-' | b'.'))
}

/// Recursively redact sensitive keys, credentialed/query URLs, MCP `env`/`headers` maps, and
/// inline token-like strings from a declarative JSON tree with bounded recursion depth
/// (`CS-37`, `CS-54`, `R19`).
pub fn redact_json_value(value: &serde_json::Value) -> serde_json::Value {
    redact_json_bounded(value, 0)
}

/// Redact inline secrets and credentialed/query URLs from a single string value (`CS-54`, `R19`).
pub(super) fn redact_string_for_display(text: &str) -> String {
    if looks_like_inline_secret(text) {
        return REDACTED_SECRET_SENTINEL.to_owned();
    }
    redact_urls_in_text(text)
}

/// Redact CLI argument lists (catching `--flag secret`, `-flag secret`, `--flag=secret`,
/// `-H "Header: val"`, `-H<header>`, inline secret tokens, and URLs with userinfo/query/fragment
/// credentials) (`CS-54`, `R19`).
pub(super) fn redact_args_for_display(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut redact_next = false;

    for arg in args {
        if redact_next {
            out.push(REDACTED_SECRET_SENTINEL.to_owned());
            redact_next = false;
            continue;
        }
        let (sanitized, next_is_secret) = redact_single_arg(arg);
        out.push(sanitized);
        redact_next = next_is_secret;
    }

    out
}

fn redact_single_arg(arg: &str) -> (String, bool) {
    if looks_like_inline_secret(arg) {
        return (REDACTED_SECRET_SENTINEL.to_owned(), false);
    }

    let trimmed = arg.trim();
    if trimmed == "-H" {
        return (arg.to_owned(), true);
    }
    if trimmed.starts_with("-H") {
        return (format!("-H{REDACTED_SECRET_SENTINEL}"), false);
    }

    if let Some((raw_lhs, raw_rhs)) = arg.split_once('=') {
        if is_flag_or_assignment_lhs(raw_lhs.trim()) {
            let lhs_name = raw_lhs.trim().trim_start_matches('-');
            if is_sensitive_key(lhs_name) || is_sensitive_arg_flag_name(lhs_name) {
                return (format!("{raw_lhs}={REDACTED_SECRET_SENTINEL}"), false);
            }
            return (
                format!("{raw_lhs}={}", redact_string_for_display(raw_rhs)),
                false,
            );
        }
    }

    if let Some(flag_name) = trimmed
        .strip_prefix("--")
        .or_else(|| trimmed.strip_prefix('-'))
    {
        if !flag_name.starts_with('-')
            && (is_sensitive_key(flag_name) || is_sensitive_arg_flag_name(flag_name))
        {
            return (arg.to_owned(), true);
        }
    }

    (redact_string_for_display(arg), false)
}

fn is_flag_or_assignment_lhs(lhs: &str) -> bool {
    !lhs.is_empty()
        && lhs
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'))
}

fn is_sensitive_arg_flag_name(flag_name: &str) -> bool {
    matches!(
        flag_name.to_ascii_lowercase().as_str(),
        "header" | "headers" | "pass" | "pwd"
    )
}

fn is_secret_map_key(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().as_str(),
        "env" | "environment" | "headers" | "http_headers" | "http-headers" | "httpheaders"
    )
}

fn is_command_args_key(key: &str) -> bool {
    matches!(key.to_ascii_lowercase().as_str(), "args" | "command")
}

fn redact_secret_map_value(item: &serde_json::Value) -> serde_json::Value {
    match item {
        serde_json::Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for key in map.keys() {
                out.insert(
                    key.clone(),
                    serde_json::Value::String(REDACTED_SECRET_SENTINEL.to_owned()),
                );
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Null => serde_json::Value::Null,
        serde_json::Value::Bool(_)
        | serde_json::Value::Number(_)
        | serde_json::Value::String(_)
        | serde_json::Value::Array(_) => {
            serde_json::Value::String(REDACTED_SECRET_SENTINEL.to_owned())
        }
    }
}

fn redact_args_json_value(item: &serde_json::Value, depth: usize) -> serde_json::Value {
    let serde_json::Value::Array(entries) = item else {
        return redact_json_bounded(item, depth);
    };
    let mut out = Vec::with_capacity(entries.len());
    let mut redact_next = false;
    for entry in entries {
        if redact_next {
            out.push(serde_json::Value::String(
                REDACTED_SECRET_SENTINEL.to_owned(),
            ));
            redact_next = false;
            continue;
        }
        if let Some(arg_str) = entry.as_str() {
            let (sanitized, next_is_secret) = redact_single_arg(arg_str);
            out.push(serde_json::Value::String(sanitized));
            redact_next = next_is_secret;
        } else {
            out.push(redact_json_bounded(entry, depth));
        }
    }
    serde_json::Value::Array(out)
}

fn redact_json_bounded(value: &serde_json::Value, depth: usize) -> serde_json::Value {
    if depth >= MAX_REDACT_DEPTH {
        return serde_json::Value::String(REDACTED_SECRET_SENTINEL.to_owned());
    }
    match value {
        serde_json::Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (key, item) in map {
                let redacted_item = if is_sensitive_key(key) {
                    serde_json::Value::String(REDACTED_SECRET_SENTINEL.to_owned())
                } else if is_secret_map_key(key) {
                    redact_secret_map_value(item)
                } else if is_command_args_key(key) {
                    redact_args_json_value(item, depth.saturating_add(1))
                } else {
                    redact_json_bounded(item, depth.saturating_add(1))
                };
                out.insert(key.clone(), redacted_item);
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(items) => serde_json::Value::Array(
            items
                .iter()
                .map(|item| redact_json_bounded(item, depth.saturating_add(1)))
                .collect(),
        ),
        serde_json::Value::String(text) => {
            serde_json::Value::String(redact_string_for_display(text))
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {
            value.clone()
        }
    }
}

fn redact_urls_in_text(text: &str) -> String {
    if !text.contains("://") {
        return text.to_owned();
    }
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut cursor: usize = 0;

    while let Some(rel_sep) = text.get(cursor..).and_then(|rest| rest.find("://")) {
        let sep_pos = cursor.saturating_add(rel_sep);
        let mut scheme_start = sep_pos;
        while scheme_start > cursor {
            let prev = scheme_start.saturating_sub(1);
            if bytes.get(prev).is_some_and(|byte| {
                byte.is_ascii_alphanumeric() || matches!(*byte, b'+' | b'-' | b'.')
            }) {
                scheme_start = prev;
            } else {
                break;
            }
        }

        let after_sep = sep_pos.saturating_add(3);
        let has_valid_scheme =
            scheme_start < sep_pos && bytes.get(scheme_start).is_some_and(u8::is_ascii_alphabetic);
        if !has_valid_scheme {
            out.push_str(text.get(cursor..after_sep).unwrap_or(""));
            cursor = after_sep;
            continue;
        }

        let tail = text.get(after_sep..).unwrap_or("");
        let url_tail_len = find_url_tail_end(tail);
        let url_end = after_sep.saturating_add(url_tail_len);
        let candidate_url = text.get(scheme_start..url_end).unwrap_or("");

        out.push_str(text.get(cursor..scheme_start).unwrap_or(""));
        if url_contains_credentials_or_query(candidate_url) {
            out.push_str(&redact_single_url_for_display(candidate_url));
        } else {
            out.push_str(candidate_url);
        }
        cursor = url_end;
    }

    out.push_str(text.get(cursor..).unwrap_or(""));
    out
}

fn find_url_tail_end(tail: &str) -> usize {
    let mut in_query_or_fragment = false;
    let mut seen_slash = false;

    for (idx, ch) in tail.char_indices() {
        if ch.is_whitespace() || matches!(ch, '"' | '\'' | '<' | '>') {
            return idx;
        }
        if matches!(ch, '?' | '#') {
            in_query_or_fragment = true;
            continue;
        }
        if ch == '/' && !in_query_or_fragment {
            seen_slash = true;
            continue;
        }
        if matches!(ch, ',' | ';' | '|') {
            let after_delim = tail.get(idx.saturating_add(ch.len_utf8())..).unwrap_or("");
            if starts_with_url_scheme(after_delim) || (seen_slash && !in_query_or_fragment) {
                return idx;
            }
        }
        if !in_query_or_fragment
            && ch.is_ascii_alphabetic()
            && starts_with_url_scheme(tail.get(idx..).unwrap_or(""))
        {
            return idx;
        }
    }
    tail.len()
}

fn starts_with_url_scheme(text: &str) -> bool {
    let bytes = text.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    if !first.is_ascii_alphabetic() {
        return false;
    }
    let mut idx: usize = 1;
    let limit = bytes.len().min(32);
    while idx < limit {
        let Some(&byte) = bytes.get(idx) else {
            return false;
        };
        if byte == b':' {
            return bytes.get(idx..idx.saturating_add(3)) == Some(b"://");
        }
        if !(byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.')) {
            return false;
        }
        idx = idx.saturating_add(1);
    }
    false
}

fn url_contains_credentials_or_query(url: &str) -> bool {
    let Some((_, rest)) = url.split_once("://") else {
        return false;
    };
    if rest.contains('?') || rest.contains('#') || rest.contains("://") {
        return true;
    }
    let authority = rest.split('/').next().unwrap_or("");
    authority.contains('@')
}

fn looks_like_inline_secret(text: &str) -> bool {
    let trimmed = text.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("bearer ") && trimmed.len() > "bearer ".len() {
        return true;
    }
    if lower.starts_with("authorization:") && trimmed.len() > "authorization:".len() {
        return true;
    }
    if trimmed.len() < 12 {
        return false;
    }
    lower.starts_with("basic ")
        || trimmed.starts_with("sk-")
        || trimmed.starts_with("ghp_")
        || trimmed.starts_with("gho_")
        || trimmed.starts_with("ghs_")
        || trimmed.starts_with("ghu_")
        || trimmed.starts_with("ghr_")
        || trimmed.starts_with("github_pat_")
        || trimmed.starts_with("glpat-")
        || trimmed.starts_with("npm_")
        || trimmed.starts_with("xoxb-")
        || trimmed.starts_with("xoxp-")
        || trimmed.starts_with("xoxa-")
        || trimmed.starts_with("xoxr-")
        || trimmed.starts_with("AKIA")
        || trimmed.starts_with("ASIA")
        || trimmed.starts_with("AIza")
        || trimmed.contains("-----BEGIN ")
}
