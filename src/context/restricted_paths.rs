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
    fs::DirEntry,
    path::{Component, Path, PathBuf, PrefixComponent, is_separator},
};

use oms_platform_fs_safe::{
    glob_match,
    names::{may_be_same_name, name_key},
};
use oms_platform_user::{canonicalize, home_dir};

use crate::fs_utils::DiscoveryContext;

/// A segment that stands for any number of folders, also none.
const ANY_FOLDERS: &str = "**";

/// Maximum paths that the braces of one entry may stand for (`CS-37`).
const MAX_BRACE_ALTERNATIVES: usize = 256;

/// Maximum directory entries read to find the links that one entry names (`CS-37`).
const MAX_SCANNED_NAMES: usize = 100_000;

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
/// An entry with wildcards counts as the literal path and as a pattern: `*`, `?` and `[a-z]` match
/// within one name, `**` matches any number of folders, `{a,b}` stands for both. Everything below a
/// match is restricted too. A pattern without a separator, such as `"*.env"`, matches at any depth
/// of the workspace. Links are not searched for behind a `**`. A blank entry names nothing and is
/// ignored.
///
/// Entries containing `..`, NUL bytes, unexpandable `~` prefixes, or ambiguous platform prefixes
/// fail closed by restricting all paths. So does any entry if the workspace root itself cannot be
/// compared, such as a Windows network share.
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
        Self::with_homes(workspace_root, restricted_paths, home_dir().as_slice())
    }

    /// Like [`Self::new`] for the workspace of `ctx`. `~` also stands for the home folder of `ctx`,
    /// which can be another one than that of the system.
    pub fn for_context(ctx: &DiscoveryContext, restricted_paths: &[String]) -> Self {
        let homes: Vec<PathBuf> = home_dir().into_iter().chain(ctx.home.clone()).collect();
        Self::with_homes(ctx.workspace_root(), restricted_paths, &homes)
    }

    fn with_homes(workspace_root: &Path, restricted_paths: &[String], homes: &[PathBuf]) -> Self {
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
        for raw in restricted_paths {
            for entry in entry_spellings(raw) {
                let added = matcher.add_entry(entry, &canonical_root, homes);
                matcher.restrict_all |= added.is_none() || !is_root_comparable;
            }
        }
        matcher
    }

    /// Returns `None` if `entry` cannot be compared with other paths.
    fn add_entry(&mut self, entry: &str, root: &Path, homes: &[PathBuf]) -> Option<()> {
        if entry.contains('\0') || (cfg!(unix) && entry.contains('\\')) {
            return None;
        }

        for alternative in expand_braces(entry)? {
            for path in expand_home(&alternative, homes)? {
                self.add_path(&path, root)?;
            }
        }
        Some(())
    }

    fn add_path(&mut self, path: &Path, root: &Path) -> Option<()> {
        let (start, on_disk) = if path.is_absolute() {
            let absolute = normalize_absolute_path(path)?;
            if cfg!(target_os = "macos") && can_reach_macos_system_links(&absolute.segments) {
                return None;
            }
            push_unique(
                &mut self.absolute_prefixes,
                NormalizedAbsPath {
                    segments: split_any_folders(absolute.segments),
                    ..absolute
                },
            );
            (path.ancestors().last()?, path.to_path_buf())
        } else {
            let mut segments = split_any_folders(normalize_relative_segments(path)?);
            if matches!(segments.as_slice(), [only] if has_wildcard(only)) {
                segments.insert(0, ANY_FOLDERS.to_owned());
            }
            push_unique(&mut self.relative_prefixes, segments);
            (root, root.join(path))
        };

        // The path can be a link, or lead through one: the target is then restricted too.
        if let Ok(real) = canonicalize(&on_disk) {
            push_unique(&mut self.absolute_prefixes, normalize_absolute_path(&real)?);
        }
        self.add_link_targets(start, &normal_names(path)?)
    }

    /// Restrict the targets of all links below `start` that `names` can mean. The text of an entry
    /// can differ from the name on disk, so the names are compared and not only opened.
    fn add_link_targets(&mut self, start: &Path, names: &[String]) -> Option<()> {
        let names = split_any_folders(names.to_vec());
        let mut scanned: usize = 0;
        let mut open = vec![(start.to_path_buf(), names.as_slice())];
        while let Some((folder, names)) = open.pop() {
            let Some((name, rest)) = names.split_first().filter(|(name, _)| *name != ANY_FOLDERS)
            else {
                continue;
            };
            let Ok(entries) = std::fs::read_dir(&folder) else {
                continue;
            };

            for entry in entries.flatten() {
                scanned = scanned.saturating_add(1);
                if scanned > MAX_SCANNED_NAMES {
                    return None;
                }
                let is_named = entry
                    .file_name()
                    .to_str()
                    .is_some_and(|on_disk| segment_matches(name, on_disk));
                if !is_named {
                    continue;
                }

                let path = self.follow_link(&entry, rest)?;
                open.push((path, rest));
            }
        }
        Some(())
    }

    /// The real path of `entry`. If it is a link, `rest` below its target is restricted.
    fn follow_link(&mut self, entry: &DirEntry, rest: &[String]) -> Option<PathBuf> {
        let path = entry.path();
        if !entry.file_type().is_ok_and(|kind| kind.is_symlink()) {
            return Some(path);
        }
        // A link that leads nowhere brings no file into the prompt.
        let Ok(real) = canonicalize(&path) else {
            return Some(path);
        };

        let mut target = normalize_absolute_path(&real)?;
        target.segments.extend_from_slice(rest);
        push_unique(&mut self.absolute_prefixes, target);
        Some(real)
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

/// The texts that `raw` can mean, none if it is blank. A file name can start or end with a space, so
/// an entry counts with and without them.
pub(crate) fn entry_spellings(raw: &str) -> BTreeSet<&str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return BTreeSet::new();
    }
    BTreeSet::from([trimmed, raw])
}

/// `entry` as it is, and every path that its braces stand for. `None` if there are too many.
fn expand_braces(entry: &str) -> Option<BTreeSet<String>> {
    let mut expanded = BTreeSet::from([entry.to_owned()]);
    let mut open = vec![entry.to_owned()];
    while let Some(text) = open.pop() {
        let Some((before, alternatives, after)) = innermost_braces(&text) else {
            expanded.insert(text);
            continue;
        };
        for alternative in alternatives.split(',') {
            open.push(format!("{before}{alternative}{after}"));
        }
        if open.len().saturating_add(expanded.len()) > MAX_BRACE_ALTERNATIVES {
            return None;
        }
    }
    Some(expanded)
}

/// The text before, in and behind the first pair of braces that has no braces in it.
fn innermost_braces(text: &str) -> Option<(&str, &str, &str)> {
    text.match_indices('}').find_map(|(end, _)| {
        let (head, tail) = text.split_at_checked(end)?;
        let (before, alternatives) = head.rsplit_once('{')?;
        Some((before, alternatives, tail.strip_prefix('}')?))
    })
}

/// The paths that `entry` stands for, one for each home folder if it starts with `~`. `None` if the
/// text does not say where it leads.
fn expand_home(entry: &str, homes: &[PathBuf]) -> Option<Vec<PathBuf>> {
    if cfg!(unix) && has_windows_drive(entry) {
        return None;
    }

    let paths = match entry.strip_prefix('~') {
        None => vec![PathBuf::from(entry)],
        Some(rest) => {
            let below_home = rest.trim_start_matches(is_separator);
            let names_other_home = !rest.is_empty() && !rest.starts_with(is_separator);
            // Joining a path with a drive would silently drop the home folder.
            if names_other_home || has_windows_drive(below_home) || homes.is_empty() {
                return None;
            }
            homes.iter().map(|home| home.join(below_home)).collect()
        }
    };
    Some(paths)
}

/// Whether `name` is a pattern. A `[` that is never closed is an ordinary character.
fn has_wildcard(name: &str) -> bool {
    name.contains(['*', '?'])
        || name
            .split_once('[')
            .is_some_and(|(_, behind)| behind.contains(']'))
}

/// Put every `**` into a segment of its own. Behind a `**` inside a name, such as `a**b`, the
/// pattern can go on in another folder, so the result ends there and restricts at least as much.
fn split_any_folders(names: Vec<String>) -> Vec<String> {
    let mut segments = Vec::with_capacity(names.len());
    for name in names {
        let Some(behind) = name.strip_prefix(ANY_FOLDERS) else {
            if let Some((before, _)) = name.split_once(ANY_FOLDERS) {
                segments.push(format!("{before}*"));
                return segments;
            }
            segments.push(name);
            continue;
        };

        segments.push(ANY_FOLDERS.to_owned());
        let behind = behind.trim_start_matches('*');
        if let Some((before, _)) = behind.split_once(ANY_FOLDERS) {
            segments.push(format!("*{before}*"));
            return segments;
        }
        if !behind.is_empty() {
            segments.push(format!("*{behind}"));
        }
    }
    segments
}

/// Whether the restricted `segment` can mean `name`, also in another spelling.
fn segment_matches(segment: &str, name: &str) -> bool {
    if may_be_same_name(segment, name) {
        return true;
    }
    if !has_wildcard(segment) {
        return false;
    }
    // Only a Windows short name can be the same as a name that no file has.
    if may_be_same_name(name, "*") {
        return true;
    }

    // Windows opens `a.env` for `a.env.` and for the stream name `a.env::$DATA` too.
    let name = if cfg!(windows) {
        let without_stream = name.split_once(':').map_or(name, |(file, _)| file);
        without_stream.trim_end_matches(['.', ' '])
    } else {
        name
    };

    // The key joins upper and lower case, but `[!a]` matches `A` only in the original text.
    let (segment_key, key) = (name_key(segment), name_key(name));
    if segment_key.is_ascii() && key.is_ascii() {
        return pattern_may_match(segment, name) || pattern_may_match(&segment_key, &key);
    }
    pattern_may_match(segment, name) || pattern_may_match(&widened(&segment_key), &key)
}

/// `true` also for a pattern that is malformed: [`glob_match`] then returns `false` for the pattern
/// and for its negation.
fn pattern_may_match(pattern: &str, name: &str) -> bool {
    !glob_match(&format!("!{pattern}"), name)
}

/// A pattern that matches at least as much and does not count characters. One letter with an accent
/// can be one character or two.
fn widened(pattern: &str) -> String {
    let (before_class, has_class) = match pattern.split_once('[') {
        Some((before, _)) => (before, true),
        None => (pattern, false),
    };
    before_class
        .chars()
        .map(|character| match character {
            '?' => '*',
            other if !other.is_ascii() => '*',
            other => other,
        })
        .chain(has_class.then_some('*'))
        .collect()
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

/// The names in `path`, without a drive or root folder.
fn normal_names(path: &Path) -> Option<Vec<String>> {
    path.components()
        .filter_map(|component| match component {
            Component::Normal(name) => Some(comparable_name(name)),
            _ => None,
        })
        .collect()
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

/// Whether an entry is such a folder, or a pattern that can match one or what it hides.
fn can_reach_macos_system_links(segments: &[String]) -> bool {
    let fixed_len = segments
        .iter()
        .take_while(|segment| !has_wildcard(segment))
        .count();
    let fixed = segments.get(..fixed_len).unwrap_or(segments);
    is_above_macos_system_links(fixed) || (fixed.is_empty() && !segments.is_empty())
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

/// Whether `target` is the restricted `prefix` or lies below it.
fn starts_with<'path>(
    mut target: impl Iterator<Item = &'path String> + Clone,
    prefix: &[String],
) -> bool {
    let mut groups = prefix.split(|segment| segment == ANY_FOLDERS);
    let first = groups.next().unwrap_or_default();
    if !skip_segments(&mut target, first) {
        return false;
    }

    // The first place where a group fits leaves the most names for the groups behind it.
    groups.all(|group| {
        loop {
            let mut behind = target.clone();
            if skip_segments(&mut behind, group) {
                target = behind;
                return true;
            }
            if target.next().is_none() {
                return false;
            }
        }
    })
}

/// Move `target` behind `segments`. `false` if they do not match.
fn skip_segments<'path>(
    target: &mut impl Iterator<Item = &'path String>,
    segments: &[String],
) -> bool {
    segments.iter().all(|segment| {
        target
            .next()
            .is_some_and(|name| segment_matches(segment, name))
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
        for path in ["private", "private/*/x", "Sys*/x", "**/x"] {
            assert!(can_reach_macos_system_links(&segments(path)), "{path}");
        }
        assert!(!can_reach_macos_system_links(&segments("Users/*/x")));
        for path in ["private/notes", "Users", "System/Library"] {
            assert!(!is_above_macos_system_links(&segments(path)), "{path}");
        }
    }
}
