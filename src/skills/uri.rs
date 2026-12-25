//! Confined `skill://<name>[/relpath]` URI resolution (`[P0-11]`).
//!
//! Strictly validates skill names and relative subpaths, rejects `..` traversal, NUL bytes,
//! backslashes, absolute paths, and blocks symlinks escaping the skill root at open time via
//! [`oms_platform_fs_safe::SafeDir`] and [`oms_platform_fs_safe::WorkspaceBoundary`].

use std::path::PathBuf;

use oms_contracts::ContentDigest;
use oms_platform_fs_safe::{
    BoundedRead, FsSafeError, SafeDir, WorkspaceBoundary, slash_text, validate_relative_path,
};
use oms_platform_user::canonicalize;
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};

use crate::{
    context::RestrictedPathMatcher,
    error::ContextDiscoveryError,
    fs_utils::{DEFAULT_MAX_FILE_BYTES, join_fs_rel, join_rel_path},
    skills::Skill,
};

/// Canonical URI scheme prefix for skills.
pub const SKILL_URI_SCHEME: &str = "skill://";

/// Resolved content from a confined `skill://<name>[/relpath]` URI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedSkillResource {
    /// Original `skill://` URI.
    pub uri: String,
    /// Registered name of the skill that satisfied the URI (bare or `<ns>/<name>`).
    pub skill_name: String,
    /// Relative path inside the skill's `base_dir` (e.g. `"SKILL.md"` or `"templates/a.md"`).
    pub rel_path: String,
    /// Canonical filesystem path of the opened resource.
    pub source_path: PathBuf,
    /// UTF-8 file content read under bounded confinement.
    pub content: String,
    /// Inferred MIME content type (e.g. `"text/markdown"`, `"text/plain"`).
    pub content_type: String,
    /// SHA-256 digest of [`Self::content`].
    pub content_digest: ContentDigest,
    /// `true` if the file exceeded `max_bytes` and was truncated.
    pub truncated: bool,
}

/// Resolve and read a `skill://<name>[/relpath]` URI strictly confined to the matched skill's
/// root directory (and `contain_root` when set).
///
/// Rejects:
/// - non-`skill://` URIs, empty names, queries (`?`), fragments (`#`), NUL bytes, backslashes
/// - unknown skill names
/// - `..` / `.` traversal segments (raw or percent-encoded)
/// - any symlink inside the skill root or escaping `contain_root`
/// - files that `restricted` matches, also inside a skill that is not restricted (`R13`, `CS-48`)
pub fn resolve_skill_uri(
    uri: &str,
    skills: &[Skill],
    restricted: &RestrictedPathMatcher,
    max_bytes: usize,
) -> Result<ResolvedSkillResource, ContextDiscoveryError> {
    let trimmed = uri.trim();
    let rest = trimmed.strip_prefix(SKILL_URI_SCHEME).ok_or_else(|| {
        ContextDiscoveryError::InvalidUri {
            uri: trimmed.to_owned(),
            reason: "URI must start with `skill://`".to_owned(),
        }
    })?;

    if rest.is_empty()
        || rest.contains('\0')
        || rest.contains('\\')
        || rest.contains('?')
        || rest.contains('#')
    {
        return Err(ContextDiscoveryError::InvalidUri {
            uri: trimmed.to_owned(),
            reason: "URI must not be empty or contain NUL, backslashes, queries, or fragments"
                .to_owned(),
        });
    }

    let (skill, rel_path) = match_skill_and_relpath(trimmed, rest, skills)?;
    let target_rel = if rel_path.is_empty() {
        "SKILL.md".to_owned()
    } else {
        validate_relative_path(&rel_path).map_err(|error| match error {
            FsSafeError::PathTraversal { .. }
            | FsSafeError::AbsolutePathNotAllowed { .. }
            | FsSafeError::PathEscape { .. } => ContextDiscoveryError::PathConfinementViolation {
                target: trimmed.to_owned(),
                reason: error.to_string(),
            },
            other => ContextDiscoveryError::InvalidUri {
                uri: trimmed.to_owned(),
                reason: other.to_string(),
            },
        })?;
        rel_path
    };

    if restricted.is_restricted_path(&join_fs_rel(&skill.base_dir, &target_rel)) {
        return Err(ContextDiscoveryError::PathConfinementViolation {
            target: trimmed.to_owned(),
            reason: "matches `restricted_paths`".to_owned(),
        });
    }

    let effective_limit = if max_bytes == 0 {
        DEFAULT_MAX_FILE_BYTES
    } else {
        max_bytes
    };

    let (bounded, source_path) = if let Some(ref contain_root) = skill.contain_root {
        let boundary = WorkspaceBoundary::new(contain_root)?;
        let contained_base = boundary.resolve(&skill.base_dir).map_err(|error| {
            ContextDiscoveryError::PathConfinementViolation {
                target: trimmed.to_owned(),
                reason: error.to_string(),
            }
        })?;
        // Open `skill.base_dir` directly without pre-canonicalizing so a symlink on `base_dir`
        // itself is rejected fail-closed (`O_NOFOLLOW` / `FILE_OPEN_REPARSE_POINT`).
        let _safe_base = SafeDir::open(&skill.base_dir).map_err(|error| {
            ContextDiscoveryError::PathConfinementViolation {
                target: trimmed.to_owned(),
                reason: error.to_string(),
            }
        })?;
        let base_rel = slash_text(&contained_base.relative).ok_or_else(|| {
            ContextDiscoveryError::PathConfinementViolation {
                target: trimmed.to_owned(),
                reason: "skill base directory path is not valid UTF-8".to_owned(),
            }
        })?;
        let rel_from_contain = join_rel_path(&base_rel, &target_rel);
        // Traverse from `contain_root` down to `target_rel` via `SafeDir` so any symlinked
        // intermediate config directory (e.g. `.oms`, `skills`, or the skill dir) is blocked.
        let safe_contain = SafeDir::open(contain_root).map_err(|error| {
            ContextDiscoveryError::PathConfinementViolation {
                target: trimmed.to_owned(),
                reason: error.to_string(),
            }
        })?;
        let read =
            read_confined_skill_file(&safe_contain, &rel_from_contain, effective_limit, trimmed)?;
        let canonical_base =
            canonicalize(&skill.base_dir).unwrap_or_else(|_| skill.base_dir.clone());
        (read, join_fs_rel(&canonical_base, &target_rel))
    } else {
        // Open `skill.base_dir` directly without pre-canonicalizing so a symlink on `base_dir`
        // itself is rejected fail-closed (`O_NOFOLLOW` / `FILE_OPEN_REPARSE_POINT`).
        let safe_base = SafeDir::open(&skill.base_dir).map_err(|error| {
            ContextDiscoveryError::PathConfinementViolation {
                target: trimmed.to_owned(),
                reason: error.to_string(),
            }
        })?;
        let read = read_confined_skill_file(&safe_base, &target_rel, effective_limit, trimmed)?;
        let canonical_base =
            canonicalize(&skill.base_dir).unwrap_or_else(|_| skill.base_dir.clone());
        (read, join_fs_rel(&canonical_base, &target_rel))
    };

    let content = String::from_utf8(bounded.bytes).map_err(|error| {
        ContextDiscoveryError::UnreadableResource {
            target: trimmed.to_owned(),
            reason: format!("resource is not valid UTF-8: {error}"),
        }
    })?;
    let content_digest = ContentDigest::sha256_of(content.as_bytes());

    Ok(ResolvedSkillResource {
        uri: trimmed.to_owned(),
        skill_name: skill.name.clone(),
        rel_path: target_rel.clone(),
        source_path,
        content,
        content_type: infer_content_type(&target_rel).to_owned(),
        content_digest,
        truncated: bounded.truncated,
    })
}

fn read_confined_skill_file(
    safe_dir: &SafeDir,
    rel_path: &str,
    effective_limit: usize,
    uri: &str,
) -> Result<BoundedRead, ContextDiscoveryError> {
    safe_dir
        .read_file_bounded(rel_path, effective_limit)
        .map_err(|error| match error {
            FsSafeError::NotFound { .. } => ContextDiscoveryError::NotFound {
                target: uri.to_owned(),
            },
            FsSafeError::SymlinkBlocked { .. }
            | FsSafeError::PathEscape { .. }
            | FsSafeError::PathTraversal { .. }
            | FsSafeError::AbsolutePathNotAllowed { .. } => {
                ContextDiscoveryError::PathConfinementViolation {
                    target: uri.to_owned(),
                    reason: error.to_string(),
                }
            }
            other => ContextDiscoveryError::UnreadableResource {
                target: uri.to_owned(),
                reason: other.to_string(),
            },
        })
}

fn match_skill_and_relpath<'skills>(
    full_uri: &str,
    rest: &str,
    skills: &'skills [Skill],
) -> Result<(&'skills Skill, String), ContextDiscoveryError> {
    let raw_segments: Vec<&str> = rest.split('/').collect();
    let Some(first_raw) = raw_segments.first().copied() else {
        return Err(ContextDiscoveryError::InvalidUri {
            uri: full_uri.to_owned(),
            reason: "missing skill name".to_owned(),
        });
    };
    if first_raw.is_empty() {
        return Err(ContextDiscoveryError::InvalidUri {
            uri: full_uri.to_owned(),
            reason: "skill name must not be empty".to_owned(),
        });
    }

    let first_decoded = decode_segment(full_uri, first_raw)?;

    // Check collision-namespaced `<ns>/<name>` first when a second segment is present.
    if let Some(second_raw) = raw_segments.get(1).copied() {
        if !second_raw.is_empty() {
            let second_decoded = decode_segment(full_uri, second_raw)?;
            let namespaced = format!("{first_decoded}/{second_decoded}");
            if let Some(matched) = skills.iter().find(|skill| skill.name == namespaced) {
                let tail = decode_tail_segments(full_uri, raw_segments.get(2..).unwrap_or(&[]))?;
                return Ok((matched, tail));
            }
        }
    }

    if let Some(matched) = skills.iter().find(|skill| skill.name == first_decoded) {
        let tail = decode_tail_segments(full_uri, raw_segments.get(1..).unwrap_or(&[]))?;
        return Ok((matched, tail));
    }

    Err(ContextDiscoveryError::UnknownSkill {
        name: first_decoded,
    })
}

fn decode_segment(full_uri: &str, raw: &str) -> Result<String, ContextDiscoveryError> {
    let decoded = percent_decode_str(raw)
        .decode_utf8()
        .map_err(|error| ContextDiscoveryError::InvalidUri {
            uri: full_uri.to_owned(),
            reason: format!("invalid percent encoding in segment `{raw}`: {error}"),
        })?
        .into_owned();

    if decoded.contains('/') || decoded.contains('\\') || decoded.contains('\0') {
        return Err(ContextDiscoveryError::PathConfinementViolation {
            target: full_uri.to_owned(),
            reason: format!("decoded segment `{raw}` contains forbidden path separator or NUL"),
        });
    }
    if decoded == ".." || decoded == "." {
        return Err(ContextDiscoveryError::PathConfinementViolation {
            target: full_uri.to_owned(),
            reason: format!("traversal segment `{decoded}` is forbidden"),
        });
    }
    Ok(decoded)
}

fn decode_tail_segments(
    full_uri: &str,
    segments: &[&str],
) -> Result<String, ContextDiscoveryError> {
    if segments.is_empty() {
        return Ok(String::new());
    }
    // Tolerate a single trailing slash on `skill://<name>/` (addresses SKILL.md).
    if segments == [""] {
        return Ok(String::new());
    }
    let mut decoded_parts = Vec::with_capacity(segments.len());
    for segment in segments {
        if segment.is_empty() {
            return Err(ContextDiscoveryError::InvalidUri {
                uri: full_uri.to_owned(),
                reason: "empty path segment (`//` or trailing `/`) is forbidden".to_owned(),
            });
        }
        decoded_parts.push(decode_segment(full_uri, segment)?);
    }
    Ok(decoded_parts.join("/"))
}

fn infer_content_type(rel_path: &str) -> &'static str {
    let ext = std::path::Path::new(rel_path)
        .extension()
        .and_then(|value| value.to_str());
    match ext {
        Some(value)
            if value.eq_ignore_ascii_case("md") || value.eq_ignore_ascii_case("markdown") =>
        {
            "text/markdown"
        }
        Some(value) if value.eq_ignore_ascii_case("json") => "application/json",
        Some(value) if value.eq_ignore_ascii_case("yaml") || value.eq_ignore_ascii_case("yml") => {
            "text/yaml"
        }
        Some(value) if value.eq_ignore_ascii_case("toml") => "application/toml",
        _ => "text/plain",
    }
}
