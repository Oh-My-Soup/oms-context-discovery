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
}

/// Redact any credentials or query parameters from `raw_url` before logging or formatting (`CS-54`).
pub fn redact_url_for_display(raw_url: &str) -> String {
    let Some((scheme, rest)) = raw_url.split_once("://") else {
        return REDACTED_SECRET_SENTINEL.to_owned();
    };
    let (authority_and_path, has_query_or_frag) = match rest.find(['?', '#']) {
        Some(idx) => (rest.get(..idx).unwrap_or(rest), true),
        None => (rest, false),
    };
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

/// Recursively redact sensitive keys and inline token-like strings from a declarative JSON tree
/// with bounded recursion depth (`CS-37`, `CS-54`, `R19`).
pub fn redact_json_value(value: &serde_json::Value) -> serde_json::Value {
    redact_json_bounded(value, 0)
}

fn redact_json_bounded(value: &serde_json::Value, depth: usize) -> serde_json::Value {
    if depth >= MAX_REDACT_DEPTH {
        return serde_json::Value::String(REDACTED_SECRET_SENTINEL.to_owned());
    }
    match value {
        serde_json::Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (key, item) in map {
                if is_sensitive_key(key) {
                    out.insert(
                        key.clone(),
                        serde_json::Value::String(REDACTED_SECRET_SENTINEL.to_owned()),
                    );
                } else {
                    out.insert(
                        key.clone(),
                        redact_json_bounded(item, depth.saturating_add(1)),
                    );
                }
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
            if looks_like_inline_secret(text) {
                serde_json::Value::String(REDACTED_SECRET_SENTINEL.to_owned())
            } else {
                serde_json::Value::String(text.clone())
            }
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {
            value.clone()
        }
    }
}

fn looks_like_inline_secret(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.len() < 12 {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with("bearer ")
        || trimmed.starts_with("sk-")
        || trimmed.starts_with("ghp_")
        || trimmed.starts_with("gho_")
        || trimmed.starts_with("github_pat_")
        || trimmed.starts_with("xoxb-")
        || trimmed.starts_with("xoxp-")
        || trimmed.starts_with("AKIA")
        || trimmed.contains("-----BEGIN ")
}
