//! Case- and spelling-aware restricted path matching for project context discovery, prompt
//! overrides, and recursive `@import` expansion (`R13`, `CS-48`).
//!
//! Compares path components with [`oms_platform_fs_safe::names::may_be_same_name`] so case
//! variants, Unicode normalization variants, and platform-specific path aliases (such as macOS
//! `/private/{etc,tmp,var}` links and Windows 8.3 short names or trailing dots/spaces) cannot
//! bypass user-configured `restricted_paths`. Unparseable or ambiguous entries fail closed.

use std::{
    collections::BTreeSet,
    ffi::OsStr,
    path::{Component, Path, PathBuf, PrefixComponent, is_separator},
};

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
/// `"/repo/secrets"`), or home-prefixed (`"~/.ssh"`). An entry that is a link restricts its target
/// too. Path components are compared with [`oms_platform_fs_safe::names::may_be_same_name`].
///
/// Entries are paths, not glob patterns. An entry with `*`, `?` or `[` restricts the whole folder
/// above the first such component, so `"**/secrets"` restricts the workspace. That is more than the
/// pattern means, but never less. A blank entry names nothing and is ignored.
///
/// Entries containing `..`, `{`, NUL bytes, unexpandable `~` prefixes, or ambiguous platform
/// prefixes fail closed by restricting all paths. So does any entry if the workspace root itself
/// cannot be compared, such as a Windows network share.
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
        let canonical_variant = normalize_absolute_path(&canonical_root);
        let is_root_comparable = canonical_variant.is_some();
        let mut root_variants: Vec<NormalizedAbsPath> = canonical_variant.into_iter().collect();
        if let Some(raw_variant) = normalize_absolute_path(workspace_root) {
            push_unique(&mut root_variants, raw_variant);
        }

        let mut matcher = Self {
            restrict_all: false,
            relative_prefixes: Vec::new(),
            absolute_prefixes: Vec::new(),
            root_variants,
        };
        let home = home_dir();
        for raw in restricted_paths {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }

            // A file name can start or end with a space, so the entry counts in both spellings.
            for entry in BTreeSet::from([trimmed, raw.as_str()]) {
                let added = matcher.add_entry(entry, &canonical_root, home.as_deref());
                matcher.restrict_all |= added.is_none() || !is_root_comparable;
            }
        }
        matcher
    }

    /// Returns `None` if `entry` cannot be compared with other paths.
    fn add_entry(&mut self, entry: &str, root: &Path, home: Option<&Path>) -> Option<()> {
        let path = expand_entry(entry, home)?;
        let on_disk = if path.is_absolute() {
            let absolute = normalize_absolute_path(&path)?;
            if cfg!(target_os = "macos") && is_above_macos_system_links(&absolute.segments) {
                return None;
            }
            push_unique(&mut self.absolute_prefixes, absolute);
            path
        } else {
            let segments = normalize_relative_segments(&path)?;
            push_unique(&mut self.relative_prefixes, segments);
            root.join(path)
        };

        if let Ok(real) = canonicalize(&on_disk) {
            push_unique(&mut self.absolute_prefixes, normalize_absolute_path(&real)?);
        }
        Some(())
    }

    /// Returns `true` when no restricted-path rules are active.
    pub fn is_empty(&self) -> bool {
        !self.restrict_all && self.relative_prefixes.is_empty() && self.absolute_prefixes.is_empty()
    }

    /// Returns `true` if a workspace-relative forward-slash path (such as `"private/key.md"`)
    /// matches any configured restricted path. Looks at the text alone, without resolving links.
    /// Fails closed (`true`) if rules are active and the path is not a plain relative path.
    pub fn is_restricted_relative(&self, rel_slash_path: &str) -> bool {
        if self.is_empty() {
            return false;
        }
        // A backslash separates names on Windows only, so its meaning is not certain.
        if self.restrict_all || rel_slash_path.contains(['\0', '\\']) {
            return true;
        }
        self.is_restricted_below_root(Path::new(rel_slash_path))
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
            return self.is_restricted_below_root(path);
        }
        if self.is_restricted_absolute(path) {
            return true;
        }
        canonicalize(path).is_ok_and(|real| self.is_restricted_absolute(&real))
    }

    /// Whether discovery must leave out `path`, checked before it is read. Adds a warning if the
    /// file exists.
    pub(crate) fn skips(&self, path: &Path, warnings: &mut Vec<String>) -> bool {
        if !self.is_restricted_path(path) {
            return false;
        }
        if path.symlink_metadata().is_ok() {
            warnings.push(format!(
                "skipping `{}`: matches `restricted_paths`",
                path.display()
            ));
        }
        true
    }

    fn is_restricted_below_root(&self, path: &Path) -> bool {
        let Some(target) = normalize_relative_segments(path) else {
            return true;
        };
        self.matches_relative(&target)
            || self.root_variants.iter().any(|root| {
                self.matches_absolute(&root.root_key, &root.segments.iter().chain(&target))
            })
    }

    fn is_restricted_absolute(&self, path: &Path) -> bool {
        let Some(target) = normalize_absolute_path(path) else {
            return true;
        };
        if self.matches_absolute(&target.root_key, &target.segments.iter()) {
            return true;
        }
        self.root_variants.iter().any(|root| {
            root.root_key == target.root_key
                && starts_with(target.segments.iter(), &root.segments)
                && target
                    .segments
                    .get(root.segments.len()..)
                    .is_some_and(|below_root| self.matches_relative(below_root))
        })
    }

    fn matches_relative(&self, target: &[String]) -> bool {
        self.relative_prefixes
            .iter()
            .any(|prefix| starts_with(target.iter(), prefix))
    }

    fn matches_absolute<'path>(
        &self,
        root_key: &str,
        target: &(impl Iterator<Item = &'path String> + Clone),
    ) -> bool {
        self.absolute_prefixes.iter().any(|prefix| {
            prefix.root_key == root_key && starts_with(target.clone(), &prefix.segments)
        })
    }
}

fn push_unique<Item: PartialEq>(items: &mut Vec<Item>, item: Item) {
    if !items.contains(&item) {
        items.push(item);
    }
}

/// The path that `entry` stands for, up to its first wildcard. `None` if the text does not say
/// where it leads.
fn expand_entry(entry: &str, home: Option<&Path>) -> Option<PathBuf> {
    // Braces can hold `..` and separators (`{a,../b}`), so no part of such a path is certain.
    if entry.contains(['\0', '{']) {
        return None;
    }
    if cfg!(unix) && (entry.contains('\\') || has_windows_drive(entry)) {
        return None;
    }

    let expanded = match entry.strip_prefix('~') {
        None => PathBuf::from(entry),
        Some(rest) => {
            let below_home = rest.trim_start_matches(is_separator);
            let names_other_home = !rest.is_empty() && !rest.starts_with(is_separator);
            // Joining a path with a drive would silently drop the home folder.
            if names_other_home || has_windows_drive(below_home) {
                return None;
            }
            home?.join(below_home)
        }
    };
    let has_parent = expanded.components().any(|component| match component {
        Component::ParentDir => true,
        Component::Normal(name) => name.to_str().is_some_and(is_parent_alias),
        _ => false,
    });
    if has_parent {
        return None;
    }

    let before_wildcard = expanded
        .components()
        .take_while(|component| !has_wildcard(component));
    Some(before_wildcard.collect())
}

fn has_wildcard(component: &Component<'_>) -> bool {
    let Component::Normal(name) = component else {
        return false;
    };
    name.to_str()
        .is_some_and(|text| text.contains(['*', '?', '[']))
}

fn has_windows_drive(raw: &str) -> bool {
    matches!(raw.as_bytes(), [drive, b':', ..] if drive.is_ascii_alphabetic())
}

/// Windows drops trailing dots and spaces, so a name like `.. ` can resolve to `..`.
fn is_parent_alias(name: &str) -> bool {
    cfg!(windows) && name.trim_end_matches(['.', ' ']).is_empty()
}

fn comparable_name(name: &OsStr) -> Option<String> {
    name.to_str()
        .filter(|text| !is_parent_alias(text))
        .map(ToOwned::to_owned)
}

fn normalize_relative_segments(path: &Path) -> Option<Vec<String>> {
    let mut segments = Vec::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(name) => segments.push(comparable_name(name)?),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(segments)
}

/// `None` for a UNC, device (`\\.\`) or other prefix that is not a plain drive.
fn drive_key(prefix: PrefixComponent<'_>) -> Option<String> {
    let raw = prefix.as_os_str().to_str()?;
    let drive = raw.strip_prefix(r"\\?\").unwrap_or(raw);
    (drive.len() == 2 && has_windows_drive(drive)).then(|| drive.to_ascii_lowercase())
}

fn normalize_absolute_path(path: &Path) -> Option<NormalizedAbsPath> {
    // On Windows this also refuses `/secrets`, which does not name its drive.
    if !path.is_absolute() {
        return None;
    }

    let mut root_key = String::from("/");
    let mut segments = Vec::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => root_key = drive_key(prefix)?,
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => return None,
            Component::Normal(name) => segments.push(comparable_name(name)?),
        }
    }

    #[cfg(target_os = "macos")]
    let segments = strip_macos_system_links(&segments);

    Some(NormalizedAbsPath { root_key, segments })
}

/// Whether macOS shows other folders below this one that [`strip_macos_system_links`] moves away
/// from it: `/private`, `/System` and `/System/Volumes`.
fn is_above_macos_system_links(segments: &[String]) -> bool {
    let is_path = |expected: &[&str]| {
        segments.len() == expected.len()
            && segments
                .iter()
                .zip(expected)
                .all(|(segment, name)| segment.eq_ignore_ascii_case(name))
    };
    is_path(&["private"]) || is_path(&["System"]) || is_path(&["System", "Volumes"])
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

fn starts_with<'path>(mut target: impl Iterator<Item = &'path String>, prefix: &[String]) -> bool {
    prefix.iter().all(|restricted| {
        target
            .next()
            .is_some_and(|name| may_be_same_name(restricted, name))
    })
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

    #[test]
    fn folders_above_the_macos_system_links_are_found() {
        let segments =
            |path: &str| -> Vec<String> { path.split('/').map(ToOwned::to_owned).collect() };
        for path in ["private", "System", "system/volumes"] {
            assert!(is_above_macos_system_links(&segments(path)), "{path}");
        }
        for path in ["private/notes", "Users", "System/Library"] {
            assert!(!is_above_macos_system_links(&segments(path)), "{path}");
        }
    }
}
