//! Symlink-safe filesystem helpers, VCS root detection, discovery ceilings, and
//! path normalization (`CS-48`, `CS-49`, `CS-37`).

use std::{
    collections::BTreeSet,
    path::{Component, Path, PathBuf},
};

use oms_platform_fs_safe::{
    ConfinedRoot, DirEntryInfo, EntryKind, FsSafeError, SafeDir, WalkConfig, WalkReport,
    validate_relative_path, walk_confined,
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

/// Recursively walk relative subdirectory `rel_dir` strictly beneath `safe_anchor` using
/// [`walk_confined`], verifying every intermediate directory component without following symlinks.
///
/// Returns `Ok(None)` if `rel_dir` does not exist or is not a directory, or `Err(reason)` if a
/// symlink or confinement violation blocks traversal. Callers should subsequently read discovered
/// files through `safe_anchor` via [`read_confined_utf8`] so the full relative component chain is
/// re-verified atomically at open time.
pub(crate) fn walk_confined_subdir(
    safe_anchor: &SafeDir,
    anchor_dir: &Path,
    rel_dir: &str,
    walk_config: &WalkConfig,
) -> Result<Option<WalkReport>, String> {
    if rel_dir.is_empty() {
        return walk_confined(safe_anchor, walk_config)
            .map(Some)
            .map_err(|error| error.to_string());
    }
    // Verify every intermediate component of `rel_dir` without following symlinks first.
    if list_confined_subdir(safe_anchor, rel_dir, 1)?.is_none() {
        return Ok(None);
    }
    let sub_path = join_fs_rel(anchor_dir, rel_dir);
    let sub_dir = match SafeDir::open(&sub_path) {
        Ok(opened) => opened,
        Err(FsSafeError::NotFound { .. } | FsSafeError::NotADirectory { .. }) => return Ok(None),
        Err(error) => return Err(error.to_string()),
    };
    walk_confined(&sub_dir, walk_config)
        .map(Some)
        .map_err(|error| error.to_string())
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
