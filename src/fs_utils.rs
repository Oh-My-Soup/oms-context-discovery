//! Symlink-safe filesystem helpers, VCS root detection, discovery ceilings, and
//! path normalization (`CS-48`, `CS-49`, `CS-37`).

use std::{
    collections::{BTreeSet, VecDeque},
    path::{Component, Path, PathBuf},
    sync::Arc,
};

use oms_platform_fs_safe::{
    ConfinedRoot, DirEntryInfo, EntryKind, FsSafeError, MAX_PATH_DEPTH, SafeDir, WalkConfig,
    WalkEntry, WalkLimitReason, WalkReport, glob_match, validate_relative_path, walk_confined,
};
use oms_platform_user::{canonicalize, home_dir};
use serde::{Deserialize, Serialize};

use crate::error::ContextDiscoveryError;

/// Maximum number of parent directory hops walked during ancestor discovery (`CS-37`).
pub const MAX_WALK_UP_DEPTH: usize = 64;

/// Default maximum bytes read from a single context, skill, rule, command, or override file.
pub const DEFAULT_MAX_FILE_BYTES: usize = 256 * 1024;

/// Default maximum directory entries read from a single config/rules/skills/commands directory.
pub const DEFAULT_MAX_DIR_ENTRIES: usize = 512;

/// Normalized discovery context anchoring `cwd`, optional VCS repository root, user `home`,
/// `agent_dir`, and hard stop ceilings (`$HOME` and temporary roots).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryContext {
    /// Canonical working directory from which project discovery starts.
    pub cwd: PathBuf,
    /// Nearest VCS repository root (`.git` or `.jj`) at or above `cwd` below all ceilings, if any.
    pub repo_root: Option<PathBuf>,
    /// User home directory (used for user-level discovery and as a project walk-up ceiling).
    pub home: Option<PathBuf>,
    /// User agent config directory (defaults to `<home>/.oms/agent`).
    pub agent_dir: Option<PathBuf>,
    /// Normalized paths that project walk-up discovery MUST NEVER inspect or cross (`CS-48`, `CS-49`).
    ceilings: BTreeSet<PathBuf>,
}

/// Optional overrides for constructing a [`DiscoveryContext`] (useful in tests and isolated sessions).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiscoveryContextOptions {
    /// Override `$HOME` instead of querying `oms_platform_user::home_dir`.
    pub home_dir: Option<PathBuf>,
    /// Override `<agent_dir>` instead of `<home>/.oms/agent`.
    pub agent_dir: Option<PathBuf>,
    /// Additional hard ceiling directories project walk-up must never inspect or cross.
    pub extra_ceilings: Vec<PathBuf>,
    /// Whether to include system temp roots (`std::env::temp_dir()`, `/tmp`, `/var/tmp`) as ceilings.
    /// Defaults to `true` (`CS-49`).
    pub include_temp_ceilings: Option<bool>,
}

/// One ancestor directory encountered while walking up from `cwd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AncestorDir {
    /// Absolute canonical directory path.
    pub dir: PathBuf,
    /// Number of hops above `cwd` (`0` = `cwd`, `1` = parent, ...).
    pub depth: usize,
}

/// Scope level of a discovered resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscoveryLevel {
    /// Discovered within the active project/repository walk-up.
    Project,
    /// Discovered within user-level configuration directories.
    User,
    /// Bundled directly into `oms-context-discovery`.
    Bundled,
}

impl DiscoveryLevel {
    /// Canonical lowercase label for display and diagnostics.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Project => "project",
            Self::User => "user",
            Self::Bundled => "bundled",
        }
    }
}

impl DiscoveryContext {
    /// Construct a [`DiscoveryContext`] for `cwd` using host defaults for `$HOME` and temp ceilings.
    pub fn new(cwd: impl AsRef<Path>) -> Result<Self, ContextDiscoveryError> {
        Self::with_options(cwd, DiscoveryContextOptions::default())
    }

    /// Construct a [`DiscoveryContext`] with explicit home/agent/ceiling overrides.
    pub fn with_options(
        cwd: impl AsRef<Path>,
        options: DiscoveryContextOptions,
    ) -> Result<Self, ContextDiscoveryError> {
        let raw_cwd = cwd.as_ref();
        if !raw_cwd.is_absolute() {
            return Err(ContextDiscoveryError::InvalidDirectory {
                path: raw_cwd.to_path_buf(),
                reason: "working directory must be an absolute path".to_owned(),
            });
        }
        let canonical_cwd =
            canonicalize(raw_cwd).map_err(|source| ContextDiscoveryError::InvalidDirectory {
                path: raw_cwd.to_path_buf(),
                reason: format!("failed to canonicalize working directory: {source}"),
            })?;
        // Verify cwd is a real directory via ConfinedRoot::open.
        let _root_check = ConfinedRoot::open(&canonical_cwd).map_err(|error| {
            ContextDiscoveryError::InvalidDirectory {
                path: canonical_cwd.clone(),
                reason: error.to_string(),
            }
        })?;

        let home = options
            .home_dir
            .or_else(home_dir)
            .map(|dir| canonicalize(&dir).unwrap_or(dir));
        let agent_dir = options
            .agent_dir
            .map(|dir| canonicalize(&dir).unwrap_or(dir))
            .or_else(|| home.as_ref().map(|dir| dir.join(".oms").join("agent")));

        let mut ceilings = BTreeSet::new();
        if let Some(ref home_path) = home {
            insert_ceiling(&mut ceilings, home_path);
        }
        if options.include_temp_ceilings.unwrap_or(true) {
            insert_ceiling(&mut ceilings, &std::env::temp_dir());
            #[cfg(unix)]
            {
                insert_ceiling(&mut ceilings, Path::new("/tmp"));
                insert_ceiling(&mut ceilings, Path::new("/var/tmp"));
            }
        }
        for ceiling in &options.extra_ceilings {
            insert_ceiling(&mut ceilings, ceiling);
        }

        let repo_root = find_vcs_root(&canonical_cwd, &ceilings);

        Ok(Self {
            cwd: canonical_cwd,
            repo_root,
            home,
            agent_dir,
            ceilings,
        })
    }

    /// Effective workspace boundary root: `repo_root` when inside a VCS repo, otherwise `cwd`.
    pub fn workspace_root(&self) -> &Path {
        self.repo_root.as_deref().unwrap_or(self.cwd.as_path())
    }

    /// Derive a [`DiscoveryContext`] for an additional workspace root while preserving the exact
    /// home directory, agent directory, and hard discovery ceilings of `self`.
    pub(crate) fn for_additional_root(&self, root: &Path) -> Result<Self, ContextDiscoveryError> {
        if !root.is_absolute() {
            return Err(ContextDiscoveryError::InvalidDirectory {
                path: root.to_path_buf(),
                reason: "additional workspace root must be an absolute path".to_owned(),
            });
        }
        // Open directly before canonicalizing so a symlink on `root` itself is rejected fail-closed
        // (`O_NOFOLLOW` / `FILE_OPEN_REPARSE_POINT`) while non-canonical OS parent prefixes
        // (macOS `/var`, Windows 8.3 short paths) still resolve cleanly.
        let _root_check =
            ConfinedRoot::open(root).map_err(|error| ContextDiscoveryError::InvalidDirectory {
                path: root.to_path_buf(),
                reason: error.to_string(),
            })?;
        let canonical_root =
            canonicalize(root).map_err(|source| ContextDiscoveryError::InvalidDirectory {
                path: root.to_path_buf(),
                reason: format!("failed to canonicalize additional workspace root: {source}"),
            })?;
        let repo_root = find_vcs_root(&canonical_root, &self.ceilings);
        Ok(Self {
            cwd: canonical_root,
            repo_root,
            home: self.home.clone(),
            agent_dir: self.agent_dir.clone(),
            ceilings: self.ceilings.clone(),
        })
    }

    /// Returns `true` if `path` matches any hard discovery ceiling (`$HOME`, temp roots, etc.).
    pub fn is_ceiling(&self, path: &Path) -> bool {
        let key = normalize_comparison_path(path);
        self.ceilings.contains(&key)
    }

    /// Project ancestor directories starting at `cwd` and walking upward strictly until:
    /// - `repo_root` (inclusive) when inside a `.git` / `.jj` repository, OR
    /// - immediately BEFORE any hard ceiling (`$HOME`, temp root), OR
    /// - filesystem root / [`MAX_WALK_UP_DEPTH`].
    ///
    /// Never includes `$HOME`, shared temp roots, or anything above `repo_root` (`CS-48`, `CS-49`).
    pub fn project_ancestors(&self) -> Vec<AncestorDir> {
        let mut ancestors = Vec::new();
        let stop_at = self.repo_root.as_deref().map(normalize_comparison_path);
        let mut current = self.cwd.clone();
        let mut depth: usize = 0;

        while depth <= MAX_WALK_UP_DEPTH {
            let normalized = normalize_comparison_path(&current);
            if self.ceilings.contains(&normalized) {
                break;
            }
            let reached_repo = stop_at.as_ref().is_some_and(|repo| repo == &normalized);
            ancestors.push(AncestorDir {
                dir: current.clone(),
                depth,
            });
            if reached_repo {
                break;
            }
            let Some(parent) = current.parent() else {
                break;
            };
            if parent == current {
                break;
            }
            current = parent.to_path_buf();
            depth = depth.saturating_add(1);
        }

        ancestors
    }
}

/// Detect the nearest VCS repository root (`.git` directory/file or `.jj` directory) at or above
/// `start`, stopping strictly BEFORE any path in `ceilings` (`CS-48`, `CS-49`).
fn find_vcs_root(start: &Path, ceilings: &BTreeSet<PathBuf>) -> Option<PathBuf> {
    let mut current = start.to_path_buf();
    let mut depth: usize = 0;

    while depth <= MAX_WALK_UP_DEPTH {
        let normalized = normalize_comparison_path(&current);
        if ceilings.contains(&normalized) {
            return None;
        }
        if has_vcs_marker(&current) {
            return Some(current);
        }
        let parent = current.parent()?;
        if parent == current {
            return None;
        }
        current = parent.to_path_buf();
        depth = depth.saturating_add(1);
    }

    None
}

/// Check for `.git` (directory or regular file for worktrees/submodules) or `.jj` (directory)
/// without following symlinks (`oms-platform-fs-safe`).
fn has_vcs_marker(dir: &Path) -> bool {
    let Ok(safe_dir) = SafeDir::open(dir) else {
        return false;
    };
    if let Ok(git_info) = safe_dir.stat_entry(".git") {
        if matches!(git_info.kind, EntryKind::Directory | EntryKind::File) {
            return true;
        }
    }
    if let Ok(jj_info) = safe_dir.stat_entry(".jj") {
        if jj_info.kind == EntryKind::Directory {
            return true;
        }
    }
    false
}

fn insert_ceiling(ceilings: &mut BTreeSet<PathBuf>, path: &Path) {
    ceilings.insert(normalize_comparison_path(path));
    if let Ok(canon) = canonicalize(path) {
        ceilings.insert(normalize_comparison_path(&canon));
    }
}

/// Normalize a path for cross-platform equality comparisons (lowercasing on Windows, resolving
/// `.` segments lexically).
pub(crate) fn normalize_comparison_path(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        if component != Component::CurDir {
            normalized.push(component);
        }
    }
    #[cfg(windows)]
    {
        PathBuf::from(normalized.to_string_lossy().to_lowercase())
    }
    #[cfg(not(windows))]
    {
        normalized
    }
}

/// Canonical deduplication key for an existing file path.
pub(crate) fn canonical_dedupe_key(path: &Path) -> PathBuf {
    canonicalize(path).map_or_else(
        |_| normalize_comparison_path(path),
        |resolved| normalize_comparison_path(&resolved),
    )
}

/// Outcome of reading a UTF-8 text file safely beneath an opened [`SafeDir`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SafeTextRead {
    /// File was opened and read without crossing symlinks.
    Loaded { content: String, truncated: bool },
    /// File or one of its parent directories did not exist.
    Missing,
    /// A symlink, path escape, non-regular file, or invalid UTF-8 blocked the read.
    Blocked { reason: String },
}

/// Read a relative UTF-8 text file strictly beneath `safe_dir` without following symlinks.
pub(crate) fn read_confined_utf8(
    safe_dir: &SafeDir,
    rel_path: &str,
    max_bytes: usize,
) -> SafeTextRead {
    match safe_dir.read_file_bounded(rel_path, max_bytes) {
        Ok(bounded) => match String::from_utf8(bounded.bytes) {
            Ok(content) => SafeTextRead::Loaded {
                content,
                truncated: bounded.truncated,
            },
            Err(error) => SafeTextRead::Blocked {
                reason: format!("file is not valid UTF-8: {error}"),
            },
        },
        Err(FsSafeError::NotFound { .. } | FsSafeError::NotADirectory { .. }) => {
            SafeTextRead::Missing
        }
        Err(error) => SafeTextRead::Blocked {
            reason: error.to_string(),
        },
    }
}

/// Read a single UTF-8 text file at `dir/rel_path` strictly through `SafeDir::open(dir)`.
pub(crate) fn read_confined_file_in_dir(
    dir: &Path,
    rel_path: &str,
    max_bytes: usize,
) -> SafeTextRead {
    let safe_dir = match SafeDir::open(dir) {
        Ok(opened) => opened,
        Err(FsSafeError::NotFound { .. } | FsSafeError::NotADirectory { .. }) => {
            return SafeTextRead::Missing;
        }
        Err(error) => {
            return SafeTextRead::Blocked {
                reason: error.to_string(),
            };
        }
    };
    read_confined_utf8(&safe_dir, rel_path, max_bytes)
}

/// Open `anchor` safely via [`SafeDir`], returning `Ok(None)` if it does not exist or is not a
/// directory, or `Err(reason)` if blocked (e.g. symlinked root).
pub(crate) fn open_confined_anchor(anchor: &Path) -> Result<Option<SafeDir>, String> {
    match SafeDir::open(anchor) {
        Ok(opened) => Ok(Some(opened)),
        Err(FsSafeError::NotFound { .. } | FsSafeError::NotADirectory { .. }) => Ok(None),
        Err(error) => Err(error.to_string()),
    }
}

/// List immediate entries of relative subdirectory `rel_dir` strictly beneath `safe_anchor`
/// (resolving every intermediate component without following symlinks), returning `Ok(None)` if
/// absent or `Err(reason)` if blocked (e.g. symlinked intermediate or leaf directory).
pub(crate) fn list_confined_subdir(
    safe_anchor: &SafeDir,
    rel_dir: &str,
    max_entries: usize,
) -> Result<Option<(Vec<DirEntryInfo>, bool)>, String> {
    match safe_anchor.list_dir_page_bounded(rel_dir, max_entries) {
        Ok(page) => Ok(Some((page.entries, page.truncated))),
        Err(FsSafeError::NotFound { .. } | FsSafeError::NotADirectory { .. }) => Ok(None),
        Err(error) => Err(error.to_string()),
    }
}

/// Maximum raw entries listed per directory during handle-relative subdirectory walks (`CS-37`).
const MAX_SUBDIR_WALK_ENTRIES_PER_DIR: usize = 100_000;

/// Maximum scanned entries budget during handle-relative subdirectory walks (`CS-37`).
const MAX_SUBDIR_WALK_SCAN_BUDGET: usize = 200_000;

/// A pinned confined directory represented by an open [`SafeDir`] handle plus an optional
/// verified relative subdirectory prefix beneath that handle (`CS-48`, `CS-85`).
///
/// Every read, stat, directory listing, and recursive walk resolves strictly through the pinned
/// handle using the relative prefix so intermediate path components are re-verified atomically by
/// the OS kernel without ever reopening a subpath by pathname via [`SafeDir::open`].
pub(crate) struct ConfinedDir {
    anchor: Arc<SafeDir>,
    prefix: String,
}

/// Borrowed view of a confined directory handle plus an optional relative subdirectory prefix.
#[derive(Clone, Copy)]
pub(crate) struct ConfinedDirRef<'a> {
    anchor: &'a SafeDir,
    prefix: &'a str,
}

impl<'a> From<&'a SafeDir> for ConfinedDirRef<'a> {
    fn from(anchor: &'a SafeDir) -> Self {
        Self { anchor, prefix: "" }
    }
}

impl ConfinedDir {
    pub(crate) fn from_safe_dir(anchor: SafeDir) -> Self {
        Self {
            anchor: Arc::new(anchor),
            prefix: String::new(),
        }
    }

    pub(crate) fn from_anchor_subdir(anchor: SafeDir, prefix: String) -> Self {
        Self {
            anchor: Arc::new(anchor),
            prefix,
        }
    }

    pub(crate) fn from_shared_anchor_subdir(anchor: Arc<SafeDir>, prefix: String) -> Self {
        Self { anchor, prefix }
    }

    pub(crate) fn as_ref(&self) -> ConfinedDirRef<'_> {
        ConfinedDirRef {
            anchor: self.anchor.as_ref(),
            prefix: self.prefix.as_str(),
        }
    }
}

impl ConfinedDirRef<'_> {
    fn resolve(&self, rel: &str) -> String {
        join_rel_path(self.prefix, rel)
    }

    pub(crate) fn read_utf8(self, rel_path: &str, max_bytes: usize) -> SafeTextRead {
        let resolved = self.resolve(rel_path);
        read_confined_utf8(self.anchor, &resolved, max_bytes)
    }

    pub(crate) fn list_subdir(
        self,
        rel_dir: &str,
        max_entries: usize,
    ) -> Result<Option<(Vec<DirEntryInfo>, bool)>, String> {
        let resolved = self.resolve(rel_dir);
        list_confined_subdir(self.anchor, &resolved, max_entries)
    }

    pub(crate) fn stat_entry(self, rel_path: &str) -> Result<DirEntryInfo, FsSafeError> {
        let resolved = self.resolve(rel_path);
        self.anchor.stat_entry(&resolved)
    }

    pub(crate) fn walk_subdir(
        self,
        rel_dir: &str,
        walk_config: &WalkConfig,
    ) -> Result<Option<WalkReport>, String> {
        let resolved = self.resolve(rel_dir);
        walk_confined_subdir(self.anchor, &resolved, walk_config)
    }
}

struct SubdirWalkFrame {
    sub_rel: String,
    depth: usize,
    pending: VecDeque<DirEntryInfo>,
    dir_truncated: bool,
}

/// Recursively walk relative subdirectory `rel_dir` strictly beneath `safe_anchor` without ever
/// reopening `rel_dir` by pathname.
///
/// Every intermediate and nested directory listing runs through `safe_anchor`'s open directory
/// handle via [`SafeDir::list_dir_page_bounded`] so intermediate components are atomically
/// re-verified without following symlinks (`CS-48`, `CS-85`). Returns `Ok(None)` if `rel_dir`
/// does not exist or is not a directory, or `Err(reason)` if a symlink or confinement violation
/// blocks traversal.
pub(crate) fn walk_confined_subdir(
    safe_anchor: &SafeDir,
    rel_dir: &str,
    walk_config: &WalkConfig,
) -> Result<Option<WalkReport>, String> {
    if rel_dir.is_empty() {
        return walk_confined(safe_anchor, walk_config)
            .map(Some)
            .map_err(|error| error.to_string());
    }
    if walk_config.follow_symlinks {
        return Err(FsSafeError::SymlinkBlocked {
            path: rel_dir.to_owned(),
        }
        .to_string());
    }

    let base_parts = validate_relative_path(rel_dir).map_err(|error| error.to_string())?;
    let base_rel = base_parts.join("/");
    let effective_max_depth = walk_config.max_depth.min(MAX_PATH_DEPTH);
    let scan_budget = walk_config
        .max_entries
        .saturating_mul(16)
        .clamp(1_024, MAX_SUBDIR_WALK_SCAN_BUDGET);

    if effective_max_depth == 0 {
        return match safe_anchor.list_dir_page_bounded(&base_rel, 1) {
            Ok(page) => {
                let has_children = page.truncated || !page.entries.is_empty();
                Ok(Some(WalkReport {
                    entries: Vec::new(),
                    truncated: has_children,
                    limit_reason: has_children.then_some(WalkLimitReason::MaxDepth),
                    problems: Vec::new(),
                    omitted_problems: 0,
                }))
            }
            Err(FsSafeError::NotFound { .. } | FsSafeError::NotADirectory { .. }) => Ok(None),
            Err(error) => Err(error.to_string()),
        };
    }

    let initial_limit = scan_budget.min(MAX_SUBDIR_WALK_ENTRIES_PER_DIR);
    let root_page = match safe_anchor.list_dir_page_bounded(&base_rel, initial_limit) {
        Ok(page) => page,
        Err(FsSafeError::NotFound { .. } | FsSafeError::NotADirectory { .. }) => return Ok(None),
        Err(error) => return Err(error.to_string()),
    };

    let mut stack = vec![SubdirWalkFrame {
        sub_rel: String::new(),
        depth: 0,
        pending: VecDeque::from(root_page.entries),
        dir_truncated: root_page.truncated,
    }];
    let mut entries = Vec::with_capacity(walk_config.max_entries.min(256));
    let mut scanned_count: usize = 0;
    let mut truncated = false;
    let mut limit_reason: Option<WalkLimitReason> = None;

    'walk: while let Some(frame) = stack.last_mut() {
        let Some(raw) = frame.pending.pop_front() else {
            if let Some(popped) = stack.pop() {
                if popped.dir_truncated {
                    truncated = true;
                    if scanned_count >= scan_budget {
                        limit_reason = Some(WalkLimitReason::MaxScannedEntries);
                        break 'walk;
                    }
                    limit_reason.get_or_insert(WalkLimitReason::MaxScannedEntries);
                }
            }
            continue;
        };

        scanned_count = scanned_count.saturating_add(1);
        if scanned_count > scan_budget {
            truncated = true;
            limit_reason = Some(WalkLimitReason::MaxScannedEntries);
            break 'walk;
        }

        if !walk_config.include_hidden && raw.name.starts_with('.') {
            continue;
        }
        if walk_config.respect_gitignore_names && raw.name == ".git" {
            continue;
        }

        let rel_path = join_rel_path(&frame.sub_rel, &raw.name);
        if !walk_config.exclude_patterns.is_empty()
            && walk_config
                .exclude_patterns
                .iter()
                .any(|pattern| glob_match(pattern, &rel_path) || glob_match(pattern, &raw.name))
        {
            continue;
        }

        if entries.len() >= walk_config.max_entries {
            truncated = true;
            limit_reason = Some(WalkLimitReason::MaxEntries);
            break 'walk;
        }

        let is_dir = raw.kind == EntryKind::Directory;
        let child_depth = frame.depth.saturating_add(1);
        entries.push(WalkEntry {
            rel_path: rel_path.clone(),
            file_type: raw.kind,
            byte_len: if raw.kind == EntryKind::File {
                raw.size_bytes.unwrap_or(0)
            } else {
                0
            },
            modified_unix_secs: None,
        });

        if is_dir {
            if child_depth >= effective_max_depth {
                truncated = true;
                limit_reason.get_or_insert(WalkLimitReason::MaxDepth);
                continue;
            }
            let remaining_budget = scan_budget.saturating_sub(scanned_count);
            let child_limit = remaining_budget.clamp(1, MAX_SUBDIR_WALK_ENTRIES_PER_DIR);
            let anchor_child_rel = join_rel_path(&base_rel, &rel_path);
            match safe_anchor.list_dir_page_bounded(&anchor_child_rel, child_limit) {
                Ok(child_page) => {
                    stack.push(SubdirWalkFrame {
                        sub_rel: rel_path,
                        depth: child_depth,
                        pending: VecDeque::from(child_page.entries),
                        dir_truncated: child_page.truncated,
                    });
                }
                Err(FsSafeError::NotFound { .. } | FsSafeError::NotADirectory { .. }) => {}
                Err(error) => return Err(error.to_string()),
            }
        }
    }

    Ok(Some(WalkReport {
        entries,
        truncated,
        limit_reason,
        problems: Vec::new(),
        omitted_problems: 0,
    }))
}

/// Join two forward-slash relative path segments cleanly without leading or double slashes.
pub(crate) fn join_rel_path(prefix: &str, leaf: &str) -> String {
    if prefix.is_empty() {
        leaf.to_owned()
    } else if leaf.is_empty() {
        prefix.to_owned()
    } else {
        format!("{prefix}/{leaf}")
    }
}

/// Append a forward-slash relative path onto an OS [`Path`] using native path separators.
pub(crate) fn join_fs_rel(base: &Path, rel: &str) -> PathBuf {
    let mut out = base.to_path_buf();
    for segment in rel.split('/').filter(|part| !part.is_empty()) {
        out.push(segment);
    }
    out
}

/// Validate that `name` is a single safe filename component (no `/`, `\`, `..`, NUL, or empty).
pub(crate) fn validate_single_filename(
    field: &'static str,
    name: &str,
) -> Result<String, ContextDiscoveryError> {
    let trimmed = name.trim();
    let components = validate_relative_path(trimmed).map_err(|error| {
        ContextDiscoveryError::InvalidConfiguration {
            field,
            reason: error.to_string(),
        }
    })?;
    if components.len() != 1 {
        return Err(ContextDiscoveryError::InvalidConfiguration {
            field,
            reason: format!(
                "expected a single filename without directory separators, got `{trimmed}`"
            ),
        });
    }
    Ok(trimmed.to_owned())
}

/// Render a path using forward slashes for deterministic cross-platform prompt output.
pub(crate) fn forward_slash_display(path: &Path) -> String {
    let raw = path.to_string_lossy();
    if cfg!(windows) {
        raw.replace('\\', "/")
    } else {
        raw.into_owned()
    }
}

#[cfg(all(test, unix))]
mod confined_subdir_tests {
    use std::os::unix::fs::symlink;

    use tempfile::TempDir;

    use super::*;

    #[test]
    fn walk_confined_subdir_blocks_intermediate_and_nested_symlink_swaps() {
        let workspace = TempDir::new().expect("workspace tempdir");
        let outside = TempDir::new().expect("outside tempdir");
        std::fs::write(outside.path().join("escaped.md"), "# escaped").expect("write outside");

        let nested_dir = workspace.path().join("sub").join("nested");
        std::fs::create_dir_all(&nested_dir).expect("create nested");
        std::fs::write(nested_dir.join("ok.md"), "# ok").expect("write ok");

        let safe_root = SafeDir::open(workspace.path()).expect("open workspace");
        let walk_cfg = WalkConfig {
            max_depth: 4,
            max_entries: 64,
            follow_symlinks: false,
            include_hidden: false,
            exclude_patterns: Vec::new(),
            respect_gitignore_names: false,
        };

        let initial = walk_confined_subdir(&safe_root, "sub", &walk_cfg)
            .expect("walk real subdir")
            .expect("subdir exists");
        assert!(
            initial
                .entries
                .iter()
                .any(|entry| entry.rel_path == "nested/ok.md"
                    && entry.file_type == EntryKind::File)
        );

        // Swap nested directory to a symlink outside workspace: traversal must not descend.
        std::fs::remove_dir_all(&nested_dir).expect("remove nested");
        symlink(outside.path(), &nested_dir).expect("symlink nested");
        let after_nested = walk_confined_subdir(&safe_root, "sub", &walk_cfg)
            .expect("walk with symlinked leaf")
            .expect("subdir exists");
        assert!(
            after_nested
                .entries
                .iter()
                .any(|entry| entry.rel_path == "nested" && entry.file_type == EntryKind::Symlink)
        );
        assert!(
            !after_nested
                .entries
                .iter()
                .any(|entry| entry.rel_path.contains("escaped.md"))
        );

        // Swap the intermediate `sub` directory itself to a symlink while holding `safe_root`.
        let sub_dir = workspace.path().join("sub");
        std::fs::remove_dir_all(&sub_dir).expect("remove sub");
        symlink(outside.path(), &sub_dir).expect("symlink sub");
        let err = walk_confined_subdir(&safe_root, "sub", &walk_cfg)
            .expect_err("symlinked intermediate subdir must be rejected");
        assert_ne!(err, "");
    }

    #[test]
    fn confined_dir_pinned_handle_blocks_post_validation_intermediate_symlink_swap() {
        let workspace = TempDir::new().expect("workspace tempdir");
        let outside = TempDir::new().expect("outside tempdir");

        let real_plugin = workspace.path().join("plugins").join("acme");
        std::fs::create_dir_all(real_plugin.join("commands")).expect("create real plugin");
        std::fs::write(real_plugin.join("commands").join("safe.md"), "# safe")
            .expect("write safe command");

        let evil_plugin = outside.path().join("acme");
        std::fs::create_dir_all(evil_plugin.join("commands")).expect("create evil plugin");
        std::fs::write(evil_plugin.join("commands").join("evil.md"), "# evil")
            .expect("write evil command");

        let safe_root = SafeDir::open(workspace.path()).expect("open workspace");
        let confined = ConfinedDir::from_anchor_subdir(safe_root, "plugins/acme".to_owned());

        assert!(matches!(
            confined.as_ref().read_utf8("commands/safe.md", 1024),
            SafeTextRead::Loaded { .. }
        ));

        // Simulate a TOCTOU swap of the intermediate `plugins` component after validation.
        let plugins_dir = workspace.path().join("plugins");
        std::fs::remove_dir_all(&plugins_dir).expect("remove real plugins dir");
        symlink(outside.path(), &plugins_dir).expect("symlink plugins to outside");

        // Reopening by pathname via `SafeDir::open` would follow the swapped intermediate symlink,
        // whereas operations through the pinned `ConfinedDir` fail closed.
        assert!(matches!(
            confined.as_ref().read_utf8("commands/evil.md", 1024),
            SafeTextRead::Blocked { .. }
        ));
        assert!(confined.as_ref().list_subdir("commands", 16).is_err());
        assert!(confined.as_ref().stat_entry("commands").is_err());
        let walk_cfg = WalkConfig {
            max_depth: 4,
            max_entries: 32,
            follow_symlinks: false,
            include_hidden: false,
            exclude_patterns: Vec::new(),
            respect_gitignore_names: false,
        };
        assert!(
            confined
                .as_ref()
                .walk_subdir("commands", &walk_cfg)
                .is_err()
        );
    }
}
