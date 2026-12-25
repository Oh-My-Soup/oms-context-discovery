//! Confined recursive `@path/to/file` import expansion for Markdown context files (`[P0-10]`, `CS-37`).
//!
//! Semantics:
//! - `@` must sit at start of line or after ASCII space/tab (so `user@example.com` and
//!   `git@github.com:org/repo` are ignored).
//! - Relative paths resolve against the importing file's parent directory and MUST remain strictly
//!   confined within `workspace_root`.
//! - `\ ` inside a token represents a literal space; trailing sentence punctuation
//!   (`[.,;:!?)\]}"']+`) is stripped before resolution.
//! - Imports inside fenced code blocks (`` ``` `` / `~~~`) and inline backtick spans are preserved
//!   verbatim.
//! - Recursion stops at `max_depth` (default [`DEFAULT_MAX_AT_IMPORT_DEPTH`] = `5`), silently skips
//!   active cycles, caps total expansions and total emitted bytes (`CS-37`), and reads strictly via
//!   [`oms_platform_fs_safe::SafeDir`] so symlinks escaping or bypassing confinement are blocked.

use std::path::Path;

use oms_platform_fs_safe::{FsSafeError, SafeDir, WorkspaceBoundary, validate_relative_path};
use oms_platform_user::canonicalize;
use serde::{Deserialize, Serialize};

use super::restricted_paths::RestrictedPathMatcher;
use crate::{error::ContextDiscoveryError, fs_utils::forward_slash_display};

/// Default maximum recursive `@import` hop depth.
pub const DEFAULT_MAX_AT_IMPORT_DEPTH: usize = 5;

/// Default maximum number of successful `@import` expansions per top-level document.
pub const DEFAULT_MAX_AT_IMPORT_EXPANSIONS: usize = 256;

/// Default maximum total UTF-8 byte budget for an expanded document (`CS-37`).
pub const DEFAULT_MAX_AT_IMPORT_TOTAL_BYTES: usize = 512 * 1024;

/// Maximum number of imports per top-level document that may fail. A failed import still costs a
/// file read, and every one of them adds a warning (`CS-37`).
const MAX_FAILED_AT_IMPORTS: usize = 256;

/// Configuration bounds for [`expand_at_imports`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AtImportConfig {
    /// Maximum recursive hop depth (default: `5`).
    pub max_depth: usize,
    /// Maximum number of expanded imports across the document (default: `256`).
    pub max_expansions: usize,
    /// Maximum total bytes permitted in the expanded output (default: `512 KiB`).
    pub max_total_bytes: usize,
}

impl Default for AtImportConfig {
    fn default() -> Self {
        Self {
            max_depth: DEFAULT_MAX_AT_IMPORT_DEPTH,
            max_expansions: DEFAULT_MAX_AT_IMPORT_EXPANSIONS,
            max_total_bytes: DEFAULT_MAX_AT_IMPORT_TOTAL_BYTES,
        }
    }
}

/// Non-fatal diagnostic emitted when a candidate `@import` cannot be expanded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AtImportWarning {
    /// Import target escaped `workspace_root` (e.g., `..` climb, absolute external path, or `~`).
    OutsideWorkspace { token: String },
    /// Import target was blocked by symlink/confinement protection.
    SymlinkOrConfinementBlocked { token: String, reason: String },
    /// Import target matched user-configured `restricted_paths` and was skipped unread (`R13`, `CS-48`).
    RestrictedPath { token: String, rel_path: String },
    /// Import target pointed back to an ancestor currently on the active import chain.
    CycleDetected { token: String, rel_path: String },
    /// Import encountered at or beyond [`AtImportConfig::max_depth`].
    MaxDepthReached { token: String, max_depth: usize },
    /// Total expansion count budget exhausted, or too many imports of the document failed.
    ExpansionLimitExceeded {
        token: String,
        max_expansions: usize,
    },
    /// Expanding target would exceed [`AtImportConfig::max_total_bytes`].
    TotalBytesLimitExceeded {
        token: String,
        max_total_bytes: usize,
    },
    /// Referenced file was not found inside the workspace.
    NotFound { token: String, rel_path: String },
    /// Referenced file could not be decoded as UTF-8 or read safely.
    Unreadable { token: String, reason: String },
}

/// Result of expanding `@import` references in a context file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AtImportResult {
    /// Document text with all permitted `@import` targets expanded inline.
    pub content: String,
    /// Number of imports that were expanded.
    pub expansions: usize,
    /// Non-fatal diagnostics for skipped or blocked import tokens.
    pub warnings: Vec<AtImportWarning>,
}

/// Expand recursive `@path/to/file` references in `content` for `source_file`, strictly confined
/// within `workspace_root`.
pub fn expand_at_imports(
    content: &str,
    source_file: &Path,
    workspace_root: &Path,
    config: AtImportConfig,
) -> Result<AtImportResult, ContextDiscoveryError> {
    expand_at_imports_with_restricted_paths(content, source_file, workspace_root, config, &[])
}

/// Expand recursive `@path/to/file` references in `content` for `source_file`, strictly confined
/// within `workspace_root`, skipping unread any direct or transitive target matching
/// `restricted_paths` (`R13`, `CS-48`).
pub fn expand_at_imports_with_restricted_paths(
    content: &str,
    source_file: &Path,
    workspace_root: &Path,
    config: AtImportConfig,
    restricted_paths: &[String],
) -> Result<AtImportResult, ContextDiscoveryError> {
    let restricted = RestrictedPathMatcher::new(workspace_root, restricted_paths);
    expand_unrestricted_at_imports(content, source_file, workspace_root, config, &restricted)
}

/// Like [`expand_at_imports_with_restricted_paths`] with a matcher that exists already.
pub(crate) fn expand_unrestricted_at_imports(
    content: &str,
    source_file: &Path,
    workspace_root: &Path,
    config: AtImportConfig,
    restricted: &RestrictedPathMatcher,
) -> Result<AtImportResult, ContextDiscoveryError> {
    let canonical_root =
        canonicalize(workspace_root).map_err(|source| ContextDiscoveryError::InvalidDirectory {
            path: workspace_root.to_path_buf(),
            reason: format!("failed to canonicalize workspace root: {source}"),
        })?;
    let safe_root = SafeDir::open(&canonical_root)?;
    let boundary = WorkspaceBoundary::new(&canonical_root)?;

    let source_rel =
        resolve_initial_rel_path(source_file, workspace_root, &canonical_root, &boundary);
    let mut state = ExpansionState {
        safe_root: &safe_root,
        boundary: &boundary,
        restricted,
        config,
        expansions: 0,
        used_bytes: content.len(),
        warnings: Vec::new(),
    };
    let mut active_chain = vec![source_rel.clone()];
    let base_dir_components = parent_components(&source_rel);
    let expanded = expand_document(content, &base_dir_components, &mut active_chain, &mut state);

    Ok(AtImportResult {
        content: expanded,
        expansions: state.expansions,
        warnings: state.warnings,
    })
}

pub(crate) fn format_at_import_warning(source_label: &str, warning: &AtImportWarning) -> String {
    match warning {
        AtImportWarning::RestrictedPath { token, rel_path } => format!(
            "{source_label} @import `{token}` (`{rel_path}`) skipped: matches `restricted_paths`"
        ),
        other => format!("{source_label} @import warning: {other:?}"),
    }
}

struct ExpansionState<'scope> {
    safe_root: &'scope SafeDir,
    boundary: &'scope WorkspaceBoundary,
    restricted: &'scope RestrictedPathMatcher,
    config: AtImportConfig,
    expansions: usize,
    used_bytes: usize,
    warnings: Vec<AtImportWarning>,
}

fn resolve_initial_rel_path(
    source_file: &Path,
    workspace_root: &Path,
    canonical_root: &Path,
    boundary: &WorkspaceBoundary,
) -> String {
    let candidate = canonicalize(source_file).unwrap_or_else(|_| source_file.to_path_buf());
    if let Ok(rel) = candidate.strip_prefix(canonical_root) {
        return forward_slash_display(rel);
    }
    if let Ok(rel) = source_file.strip_prefix(workspace_root) {
        return forward_slash_display(rel);
    }
    if let Ok(rel) = boundary.relative_without_io(&candidate) {
        return forward_slash_display(&rel);
    }
    source_file
        .file_name()
        .map_or_default(|name| name.to_string_lossy().into_owned())
}

fn parent_components(rel_file: &str) -> Vec<String> {
    let mut parts: Vec<String> = rel_file
        .split('/')
        .filter(|segment| !segment.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    parts.pop();
    parts
}

fn expand_document(
    content: &str,
    base_dir_components: &[String],
    active_chain: &mut Vec<String>,
    state: &mut ExpansionState<'_>,
) -> String {
    let segments = split_markdown_segments(content);
    let mut output = String::with_capacity(content.len());
    for segment in segments {
        match segment {
            MarkdownSegment::Code(raw) => output.push_str(raw),
            MarkdownSegment::Text(raw) => {
                let expanded_segment =
                    expand_text_segment(raw, base_dir_components, active_chain, state);
                output.push_str(&expanded_segment);
            }
        }
    }
    output
}

fn expand_text_segment(
    text: &str,
    base_dir_components: &[String],
    active_chain: &mut Vec<String>,
    state: &mut ExpansionState<'_>,
) -> String {
    if !text.contains('@') {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    for line_with_ending in text.split_inclusive('\n') {
        let (line, ending) = match line_with_ending.strip_suffix('\n') {
            Some(stripped) => (stripped, "\n"),
            None => (line_with_ending, ""),
        };
        if line.contains('@') {
            let expanded_line = expand_line(line, base_dir_components, active_chain, state);
            out.push_str(&expanded_line);
        } else {
            out.push_str(line);
        }
        out.push_str(ending);
    }
    out
}

#[derive(Debug)]
struct ImportMatch {
    at_byte: usize,
    end_byte: usize,
    raw_token: String,
    unescaped_path: String,
}

fn expand_line(
    line: &str,
    base_dir_components: &[String],
    active_chain: &mut Vec<String>,
    state: &mut ExpansionState<'_>,
) -> String {
    let code_spans = find_inline_code_spans(line);
    let matches = find_line_imports(line, &code_spans);
    if matches.is_empty() {
        return line.to_owned();
    }

    let mut out = String::with_capacity(line.len());
    let mut cursor: usize = 0;
    for found in matches {
        if let Some(prefix) = line.get(cursor..found.at_byte) {
            out.push_str(prefix);
        }
        let replacement = resolve_and_expand(&found, base_dir_components, active_chain, state);
        match replacement {
            Some(expanded_body) => out.push_str(&expanded_body),
            None => {
                if let Some(original) = line.get(found.at_byte..found.end_byte) {
                    out.push_str(original);
                }
            }
        }
        cursor = found.end_byte;
    }
    if let Some(suffix) = line.get(cursor..) {
        out.push_str(suffix);
    }
    out
}

fn resolve_and_expand(
    found: &ImportMatch,
    base_dir_components: &[String],
    active_chain: &mut Vec<String>,
    state: &mut ExpansionState<'_>,
) -> Option<String> {
    // Every failed import adds exactly one warning, so their number counts the failures.
    let failures = state.warnings.len();
    if failures > MAX_FAILED_AT_IMPORTS {
        return None;
    }

    let current_depth = active_chain.len().saturating_sub(1);
    if current_depth >= state.config.max_depth {
        state.warnings.push(AtImportWarning::MaxDepthReached {
            token: found.raw_token.clone(),
            max_depth: state.config.max_depth,
        });
        return None;
    }

    if state.expansions >= state.config.max_expansions || failures == MAX_FAILED_AT_IMPORTS {
        state
            .warnings
            .push(AtImportWarning::ExpansionLimitExceeded {
                token: found.raw_token.clone(),
                max_expansions: state.config.max_expansions,
            });
        return None;
    }

    let rel_path = match resolve_confined_import_rel(
        &found.unescaped_path,
        base_dir_components,
        state.boundary,
    ) {
        Ok(rel) => rel,
        Err(ResolveRelError::OutsideWorkspace) => {
            state.warnings.push(AtImportWarning::OutsideWorkspace {
                token: found.raw_token.clone(),
            });
            return None;
        }
        Err(ResolveRelError::Invalid(reason)) => {
            state
                .warnings
                .push(AtImportWarning::SymlinkOrConfinementBlocked {
                    token: found.raw_token.clone(),
                    reason,
                });
            return None;
        }
    };

    if state.restricted.is_restricted_relative(&rel_path) {
        state.warnings.push(AtImportWarning::RestrictedPath {
            token: found.raw_token.clone(),
            rel_path,
        });
        return None;
    }

    if active_chain.iter().any(|existing| existing == &rel_path) {
        state.warnings.push(AtImportWarning::CycleDetected {
            token: found.raw_token.clone(),
            rel_path,
        });
        return None;
    }

    // Reserve byte budget accounting for removing the raw token bytes and inserting imported bytes.
    let token_bytes = found.end_byte.saturating_sub(found.at_byte);
    let base_without_token = state.used_bytes.saturating_sub(token_bytes);
    let Some(remaining_budget) = state.config.max_total_bytes.checked_sub(base_without_token)
    else {
        state
            .warnings
            .push(AtImportWarning::TotalBytesLimitExceeded {
                token: found.raw_token.clone(),
                max_total_bytes: state.config.max_total_bytes,
            });
        return None;
    };

    let bounded = match state
        .safe_root
        .read_file_bounded(&rel_path, remaining_budget)
    {
        Ok(read) => read,
        Err(FsSafeError::NotFound { .. } | FsSafeError::NotADirectory { .. }) => {
            state.warnings.push(AtImportWarning::NotFound {
                token: found.raw_token.clone(),
                rel_path,
            });
            return None;
        }
        Err(
            error @ (FsSafeError::SymlinkBlocked { .. }
            | FsSafeError::PathEscape { .. }
            | FsSafeError::PathTraversal { .. }
            | FsSafeError::AbsolutePathNotAllowed { .. }),
        ) => {
            state
                .warnings
                .push(AtImportWarning::SymlinkOrConfinementBlocked {
                    token: found.raw_token.clone(),
                    reason: error.to_string(),
                });
            return None;
        }
        Err(error) => {
            state.warnings.push(AtImportWarning::Unreadable {
                token: found.raw_token.clone(),
                reason: error.to_string(),
            });
            return None;
        }
    };

    if bounded.truncated {
        state
            .warnings
            .push(AtImportWarning::TotalBytesLimitExceeded {
                token: found.raw_token.clone(),
                max_total_bytes: state.config.max_total_bytes,
            });
        return None;
    }

    let raw_content = match String::from_utf8(bounded.bytes) {
        Ok(text) => text,
        Err(error) => {
            state.warnings.push(AtImportWarning::Unreadable {
                token: found.raw_token.clone(),
                reason: format!("file is not valid UTF-8: {error}"),
            });
            return None;
        }
    };

    let normalized_content = raw_content.replace("\r\n", "\n").replace('\r', "\n");
    let new_total = base_without_token.saturating_add(normalized_content.len());
    if new_total > state.config.max_total_bytes {
        state
            .warnings
            .push(AtImportWarning::TotalBytesLimitExceeded {
                token: found.raw_token.clone(),
                max_total_bytes: state.config.max_total_bytes,
            });
        return None;
    }

    state.used_bytes = new_total;
    state.expansions = state.expansions.saturating_add(1);

    let child_base_dir = parent_components(&rel_path);
    active_chain.push(rel_path);
    let expanded = expand_document(&normalized_content, &child_base_dir, active_chain, state);
    active_chain.pop();

    Some(expanded)
}

enum ResolveRelError {
    OutsideWorkspace,
    Invalid(String),
}

fn resolve_confined_import_rel(
    import_path: &str,
    base_dir_components: &[String],
    boundary: &WorkspaceBoundary,
) -> Result<String, ResolveRelError> {
    if import_path.is_empty() {
        return Err(ResolveRelError::Invalid("empty import path".to_owned()));
    }
    if import_path == "~" || import_path.starts_with("~/") || import_path.starts_with('~') {
        return Err(ResolveRelError::OutsideWorkspace);
    }
    if import_path.contains('\0') || import_path.contains('\\') {
        return Err(ResolveRelError::Invalid(
            "import path contains NUL or backslash".to_owned(),
        ));
    }

    let candidate_path = Path::new(import_path);
    if candidate_path.is_absolute()
        || matches!(import_path.as_bytes(), [drive, b':', ..] if drive.is_ascii_alphabetic())
    {
        let contained = boundary
            .resolve(candidate_path)
            .map_err(|error| match error {
                oms_platform_fs_safe::WorkspacePathError::OutsideRoot { .. }
                | oms_platform_fs_safe::WorkspacePathError::ParentTraversal
                | oms_platform_fs_safe::WorkspacePathError::HomeDirectory => {
                    ResolveRelError::OutsideWorkspace
                }
                other => ResolveRelError::Invalid(other.to_string()),
            })?;
        let rel = forward_slash_display(&contained.relative);
        validate_relative_path(&rel)
            .map_err(|error| ResolveRelError::Invalid(error.to_string()))?;
        return Ok(rel);
    }

    let mut resolved = base_dir_components.to_vec();
    for segment in import_path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                if resolved.pop().is_none() {
                    return Err(ResolveRelError::OutsideWorkspace);
                }
            }
            normal => resolved.push(normal.to_owned()),
        }
    }

    if resolved.is_empty() {
        return Err(ResolveRelError::Invalid(
            "import path resolves to workspace root directory".to_owned(),
        ));
    }

    let joined = resolved.join("/");
    validate_relative_path(&joined).map_err(|error| ResolveRelError::Invalid(error.to_string()))?;
    Ok(joined)
}

enum MarkdownSegment<'src> {
    Text(&'src str),
    Code(&'src str),
}

/// Split markdown into alternating text and fenced-code segments so `@import` never expands inside
/// `` ``` `` or `~~~` fenced code blocks.
fn split_markdown_segments(content: &str) -> Vec<MarkdownSegment<'_>> {
    let mut segments = Vec::new();
    let mut seg_start: usize = 0;
    let mut cursor: usize = 0;
    let mut active_fence: Option<(char, usize)> = None;

    for line_with_ending in content.split_inclusive('\n') {
        let line = line_with_ending
            .strip_suffix('\n')
            .unwrap_or(line_with_ending);
        let fence = crate::frontmatter::match_fence_line(line);

        match (active_fence, fence) {
            (None, Some((fence_char, fence_len))) => {
                if cursor > seg_start {
                    if let Some(slice) = content.get(seg_start..cursor) {
                        segments.push(MarkdownSegment::Text(slice));
                    }
                }
                seg_start = cursor;
                active_fence = Some((fence_char, fence_len));
            }
            (Some((open_char, open_len)), Some((fence_char, fence_len)))
                if fence_char == open_char && fence_len >= open_len =>
            {
                let end = cursor.saturating_add(line_with_ending.len());
                if let Some(slice) = content.get(seg_start..end) {
                    segments.push(MarkdownSegment::Code(slice));
                }
                seg_start = end;
                active_fence = None;
            }
            _ => {}
        }

        cursor = cursor.saturating_add(line_with_ending.len());
    }

    if seg_start < content.len() {
        if let Some(tail) = content.get(seg_start..) {
            if active_fence.is_some() {
                segments.push(MarkdownSegment::Code(tail));
            } else {
                segments.push(MarkdownSegment::Text(tail));
            }
        }
    }

    segments
}

/// Locate `CommonMark` inline backtick code spans `(start_byte, end_byte)` within a single line.
fn find_inline_code_spans(line: &str) -> Vec<(usize, usize)> {
    let bytes = line.as_bytes();
    let mut spans = Vec::new();
    let mut index: usize = 0;

    while index < bytes.len() {
        if bytes.get(index) != Some(&b'`') {
            index = index.saturating_add(1);
            continue;
        }
        let open_start = index;
        while bytes.get(index) == Some(&b'`') {
            index = index.saturating_add(1);
        }
        let tick_len = index.saturating_sub(open_start);

        let mut scan = index;
        let mut closed_end: Option<usize> = None;
        while scan < bytes.len() {
            if bytes.get(scan) != Some(&b'`') {
                scan = scan.saturating_add(1);
                continue;
            }
            let close_start = scan;
            while bytes.get(scan) == Some(&b'`') {
                scan = scan.saturating_add(1);
            }
            if scan.saturating_sub(close_start) == tick_len {
                closed_end = Some(scan);
                break;
            }
        }

        if let Some(end) = closed_end {
            spans.push((open_start, end));
            index = end;
        }
    }

    spans
}

fn is_inside_span(byte_pos: usize, spans: &[(usize, usize)]) -> bool {
    spans
        .iter()
        .any(|(start, end)| byte_pos >= *start && byte_pos < *end)
}

fn is_path_start(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '.' | '/' | '~' | '_' | '-')
}

fn is_trailing_punct(ch: char) -> bool {
    matches!(
        ch,
        '.' | ',' | ';' | ':' | '!' | '?' | ')' | ']' | '}' | '"' | '\''
    )
}

fn find_line_imports(line: &str, code_spans: &[(usize, usize)]) -> Vec<ImportMatch> {
    let mut matches = Vec::new();
    let mut iter = line.char_indices().peekable();
    let mut prev_is_boundary = true;

    while let Some((byte_idx, ch)) = iter.next() {
        if ch != '@' {
            prev_is_boundary = ch == ' ' || ch == '\t';
            continue;
        }
        let at_boundary = prev_is_boundary;
        prev_is_boundary = false;

        if !at_boundary || is_inside_span(byte_idx, code_spans) {
            continue;
        }

        let Some(&(_, first_char)) = iter.peek() else {
            break;
        };
        if !is_path_start(first_char) {
            continue;
        }

        let token_start = byte_idx.saturating_add(1);
        let mut token_end = token_start;
        while let Some(&(next_idx, next_ch)) = iter.peek() {
            if next_ch == '\\' {
                // Allow backslash-escaped space (`\ `) inside paths.
                let after_backslash = next_idx.saturating_add(1);
                if line.as_bytes().get(after_backslash) == Some(&b' ') {
                    iter.next();
                    iter.next();
                    token_end = after_backslash.saturating_add(1);
                    continue;
                }
            }
            if next_ch.is_whitespace() {
                break;
            }
            iter.next();
            token_end = next_idx.saturating_add(next_ch.len_utf8());
        }

        let Some(raw_path_slice) = line.get(token_start..token_end) else {
            continue;
        };
        let trimmed_path = raw_path_slice.trim_end_matches(is_trailing_punct);
        if trimmed_path.is_empty() {
            continue;
        }

        let end_byte = token_start.saturating_add(trimmed_path.len());
        let raw_token = line.get(byte_idx..end_byte).unwrap_or_default().to_owned();
        let unescaped_path = trimmed_path.replace("\\ ", " ");

        matches.push(ImportMatch {
            at_byte: byte_idx,
            end_byte,
            raw_token,
            unescaped_path,
        });
    }

    matches
}
