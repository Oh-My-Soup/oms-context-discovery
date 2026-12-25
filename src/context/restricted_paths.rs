//! Case- and spelling-aware restricted path matching for project context discovery, prompt
//! overrides, and recursive `@import` expansion (`R13`, `CS-48`).
//!
//! Compares path components with [`oms_platform_fs_safe::names::may_be_same_name`] so case
//! variants, Unicode normalization variants, and platform-specific path aliases (such as macOS
//! `/private/{etc,tmp,var}` links and Windows 8.3 short names or trailing dots/spaces) cannot
//! bypass user-configured `restricted_paths`. Unparseable or ambiguous entries fail closed.

use std::path::{Component, Path, PathBuf, is_separator};

use oms_platform_fs_safe::names::may_be_same_name;
use oms_platform_user::{canonicalize, home_dir};

#[derive(Debug, Clone, PartialEq, Eq)]
struct NormalizedAbsPath {
    root_key: String,
    segments: Vec<String>,
}

/// Workspace-scoped matcher for user-configured `restricted_paths` entries (`R13`, `CS-48`).
///
/// Entries may be workspace-relative (e.g. `"secrets"`, `"Private/keys"`), absolute (e.g.
/// `"/repo/secrets"`), or home-prefixed (`"~/.ssh"`). Path components are compared with
/// [`oms_platform_fs_safe::names::may_be_same_name`]. Entries containing `..`, NUL bytes,
/// unexpandable `~` prefixes, ambiguous platform prefixes, or empty/root paths fail closed by
/// restricting all paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestrictedPathMatcher {
    restrict_all: bool,
    relative_prefixes: Vec<Vec<String>>,
    absolute_prefixes: Vec<NormalizedAbsPath>,
    root_variants: Vec<NormalizedAbsPath>,
}

impl RestrictedPathMatcher {
    /// Build a matcher anchored at `workspace_root` from raw `restricted_paths` configuration
    /// strings.
    pub fn new(workspace_root: &Path, restricted_paths: &[String]) -> Self {
        let canonical_root =
            canonicalize(workspace_root).unwrap_or_else(|_| workspace_root.to_path_buf());
        let mut root_variants = Vec::new();
        for root in [workspace_root, canonical_root.as_path()] {
            if let Some(normalized) = normalize_absolute_path(root) {
                if !root_variants.contains(&normalized) {
                    root_variants.push(normalized);
                }
            }
        }

        let home = home_dir();
        let mut restrict_all = false;
        let mut relative_prefixes = Vec::new();
        let mut absolute_prefixes = Vec::new();

        for raw in restricted_paths {
            let entry = raw.trim();
            if entry.is_empty() {
                continue;
            }
            if entry.contains('\0') {
                restrict_all = true;
                continue;
            }
            if cfg!(unix) && (entry.contains('\\') || has_windows_drive(entry)) {
                restrict_all = true;
                continue;
            }

            let expanded = if entry == "~" {
                let Some(home_path) = home.as_deref() else {
                    restrict_all = true;
                    continue;
                };
                home_path.to_path_buf()
            } else if let Some(rest) = entry.strip_prefix('~') {
                if rest.starts_with(is_separator) {
                    let Some(home_path) = home.as_deref() else {
                        restrict_all = true;
                        continue;
                    };
                    home_path.join(rest.trim_start_matches(is_separator))
                } else {
                    // `~user/...` home expansion is unknown; fail closed.
                    restrict_all = true;
                    continue;
                }
            } else {
                PathBuf::from(entry)
            };

            if has_ambiguous_parent_segment(&expanded) {
                restrict_all = true;
                continue;
            }

            let looks_absolute = expanded.is_absolute()
                || has_windows_drive(entry)
                || entry.starts_with('/')
                || (cfg!(windows) && entry.starts_with('\\'));

            if looks_absolute {
                let Some(norm_raw) = normalize_absolute_path(&expanded) else {
                    restrict_all = true;
                    continue;
                };
                if !absolute_prefixes.contains(&norm_raw) {
                    absolute_prefixes.push(norm_raw);
                }
                if let Ok(real_entry) = canonicalize(&expanded) {
                    if let Some(norm_real) = normalize_absolute_path(&real_entry) {
                        if !absolute_prefixes.contains(&norm_real) {
                            absolute_prefixes.push(norm_real);
                        }
                    }
                }
            } else {
                let Some(segments) = normalize_relative_segments(&expanded) else {
                    restrict_all = true;
                    continue;
                };
                if segments.is_empty() {
                    // `.` / `./` restricts the entire workspace.
                    restrict_all = true;
                    continue;
                }
                if !relative_prefixes.contains(&segments) {
                    relative_prefixes.push(segments);
                }
            }
        }

        Self {
            restrict_all,
            relative_prefixes,
            absolute_prefixes,
            root_variants,
        }
    }

    /// Returns `true` when no restricted-path rules are active.
    pub fn is_empty(&self) -> bool {
        !self.restrict_all && self.relative_prefixes.is_empty() && self.absolute_prefixes.is_empty()
    }

    /// Returns `true` if a workspace-relative forward-slash path (such as `"private/key.md"`)
    /// matches any configured restricted path.
    pub fn is_restricted_relative(&self, rel_slash_path: &str) -> bool {
        if self.is_empty() {
            return false;
        }
        if self.restrict_all {
            return true;
        }

        let target_segments: Vec<&str> = rel_slash_path
            .split('/')
            .filter(|segment| !segment.is_empty() && *segment != ".")
            .collect();
        if target_segments.is_empty() {
            return false;
        }

        if self
            .relative_prefixes
            .iter()
            .any(|prefix| segments_start_with(&target_segments, prefix))
        {
            return true;
        }

        if !self.absolute_prefixes.is_empty() {
            for root in &self.root_variants {
                let mut full_segments: Vec<&str> =
                    Vec::with_capacity(root.segments.len().saturating_add(target_segments.len()));
                full_segments.extend(root.segments.iter().map(String::as_str));
                full_segments.extend(target_segments.iter().copied());
                if self.absolute_prefixes.iter().any(|prefix| {
                    prefix.root_key == root.root_key
                        && segments_start_with(&full_segments, &prefix.segments)
                }) {
                    return true;
                }
            }
        }

        false
    }

    /// Returns `true` if `path` (absolute or workspace-relative) matches any configured restricted
    /// path. Fails closed (`true`) if rules are active and `path` cannot be normalized safely.
    pub fn is_restricted_path(&self, path: &Path) -> bool {
        if self.is_empty() {
            return false;
        }
        if self.restrict_all {
            return true;
        }

        if !path.is_absolute() {
            let Some(segments) = normalize_relative_segments(path) else {
                return true;
            };
            let joined = segments.join("/");
            return self.is_restricted_relative(&joined);
        }

        let mut candidates = Vec::with_capacity(2);
        let Some(norm_raw) = normalize_absolute_path(path) else {
            return true;
        };
        candidates.push(norm_raw);
        if let Ok(real_path) = canonicalize(path) {
            if let Some(norm_real) = normalize_absolute_path(&real_path) {
                if !candidates.contains(&norm_real) {
                    candidates.push(norm_real);
                }
            }
        }

        for candidate in &candidates {
            let cand_refs: Vec<&str> = candidate.segments.iter().map(String::as_str).collect();
            if self.absolute_prefixes.iter().any(|prefix| {
                prefix.root_key == candidate.root_key
                    && segments_start_with(&cand_refs, &prefix.segments)
            }) {
                return true;
            }
            for root in &self.root_variants {
                if root.root_key == candidate.root_key
                    && segments_start_with(&cand_refs, &root.segments)
                {
                    if let Some(rel_slice) = cand_refs.get(root.segments.len()..) {
                        if !rel_slice.is_empty()
                            && self
                                .relative_prefixes
                                .iter()
                                .any(|prefix| segments_start_with(rel_slice, prefix))
                        {
                            return true;
                        }
                    }
                }
            }
        }

        false
    }
}

fn has_windows_drive(raw: &str) -> bool {
    matches!(raw.as_bytes(), [drive, b':', ..] if drive.is_ascii_alphabetic())
}

fn has_ambiguous_parent_segment(path: &Path) -> bool {
    for component in path.components() {
        match component {
            Component::ParentDir => return true,
            Component::Normal(seg) if cfg!(windows) => {
                // Windows drops trailing dots and spaces, so `.. ` can resolve to `..`.
                if let Some(text) = seg.to_str() {
                    if !matches!(text, "" | ".") && text.trim_end_matches(['.', ' ']).is_empty() {
                        return true;
                    }
                }
            }
            _ => {}
        }
    }
    false
}

fn normalize_relative_segments(path: &Path) -> Option<Vec<String>> {
    let mut segments = Vec::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(seg) => {
                let text = seg.to_str()?;
                if !text.is_empty() {
                    segments.push(text.to_owned());
                }
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(segments)
}

fn normalize_absolute_path(path: &Path) -> Option<NormalizedAbsPath> {
    let mut root_key = String::from("/");
    let mut has_root = false;
    let mut segments = Vec::new();

    for component in path.components() {
        match component {
            Component::Prefix(prefix) => {
                let raw = prefix.as_os_str().to_str()?;
                let stripped = raw.strip_prefix(r"\\?\").unwrap_or(raw);
                if stripped.len() == 2 && has_windows_drive(stripped) {
                    root_key = stripped.to_ascii_lowercase();
                } else {
                    // Reject UNC, device (`\\.\`), and verbatim non-drive prefixes fail-closed.
                    return None;
                }
            }
            Component::RootDir => {
                has_root = true;
            }
            Component::CurDir => {}
            Component::ParentDir => return None,
            Component::Normal(seg) => {
                let text = seg.to_str()?;
                if !text.is_empty() {
                    segments.push(text.to_owned());
                }
            }
        }
    }

    if !has_root {
        return None;
    }

    #[cfg(target_os = "macos")]
    let segments = strip_macos_system_links(&segments);

    Some(NormalizedAbsPath { root_key, segments })
}

#[cfg(any(target_os = "macos", test))]
fn strip_macos_system_links(segments: &[String]) -> Vec<String> {
    const DATA_VOLUME: [&str; 3] = ["System", "Volumes", "Data"];
    const PRIVATE_FOLDERS: [&str; 3] = ["etc", "tmp", "var"];

    let after_data = match segments.split_at_checked(DATA_VOLUME.len()) {
        Some((head, tail))
            if head
                .iter()
                .zip(DATA_VOLUME)
                .all(|(seg, expected)| seg.eq_ignore_ascii_case(expected)) =>
        {
            tail
        }
        _ => segments,
    };
    let after_private = match after_data {
        [first, rest @ ..]
            if first.eq_ignore_ascii_case("private")
                && rest.first().is_some_and(|next| {
                    PRIVATE_FOLDERS
                        .iter()
                        .any(|folder| next.eq_ignore_ascii_case(folder))
                }) =>
        {
            rest
        }
        _ => after_data,
    };
    after_private.to_vec()
}

fn segments_start_with(target: &[&str], prefix: &[String]) -> bool {
    if prefix.len() > target.len() {
        return false;
    }
    prefix
        .iter()
        .zip(target.iter())
        .all(|(restricted_seg, target_seg)| segment_matches(restricted_seg, target_seg))
}

fn segment_matches(restricted_seg: &str, target_seg: &str) -> bool {
    may_be_same_name(restricted_seg, target_seg)
        || (!restricted_seg.is_empty()
            && !target_seg.is_empty()
            && restricted_seg.contains(['*', '?', '[', '{']))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relative_matcher_compares_names_case_and_unicode_insensitively() {
        let root = std::env::temp_dir().join("oms-restricted-matcher-unit");
        let matcher = RestrictedPathMatcher::new(
            &root,
            &[
                "Private".to_owned(),
                "Café".to_owned(),
                "secrets".to_owned(),
            ],
        );

        assert!(matcher.is_restricted_relative("private/four.md"));
        assert!(matcher.is_restricted_relative("PRIVATE/nested/key.txt"));
        assert!(matcher.is_restricted_relative("cafe\u{0301}/token.md"));
        assert!(matcher.is_restricted_relative("Secrets/one.md"));
        assert!(!matcher.is_restricted_relative("secrets2/one.md"));
        assert!(!matcher.is_restricted_relative("public/private.md"));
    }

    #[test]
    fn ambiguous_entries_fail_closed_across_all_paths() {
        let root = std::env::temp_dir().join("oms-restricted-matcher-fail-closed");
        for bad in ["../outside", ".", "./", "~other/secrets", "bad\0name"] {
            let matcher = RestrictedPathMatcher::new(&root, &[bad.to_owned()]);
            assert!(
                matcher.is_restricted_relative("public/readme.md"),
                "expected `{bad}` to fail closed"
            );
        }
    }

    #[test]
    fn macos_system_links_strip_data_volume_and_private_prefixes() {
        let input: Vec<String> = ["System", "Volumes", "Data", "private", "var", "repo"]
            .into_iter()
            .map(ToOwned::to_owned)
            .collect();
        assert_eq!(strip_macos_system_links(&input), vec!["var", "repo"]);

        let plain: Vec<String> = ["private", "other", "repo"]
            .into_iter()
            .map(ToOwned::to_owned)
            .collect();
        assert_eq!(
            strip_macos_system_links(&plain),
            vec!["private", "other", "repo"]
        );
    }
}
