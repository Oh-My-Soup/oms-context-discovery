//! Project context file discovery and recursive `@import` expansion (`[P0-10]`).
//!
//! Walks upward from `cwd` stopping strictly at the nearest VCS root (`.git` or `.jj`),
//! never escaping into `$HOME` or temporary roots (`CS-48`, `CS-49`). Reads all files strictly
//! through `oms-platform-fs-safe` symlink-safe handles, deduplicates canonical paths and
//! contained paragraph sequences, expands confined `@path/to/file` imports, and lists nested
//! subdirectory `AGENTS.md` files via [`oms_platform_fs_safe::walk_confined`].

pub mod at_import;
pub mod restricted_paths;

use std::{
    cmp::Reverse,
    collections::BTreeSet,
    path::{Path, PathBuf},
};

use oms_contracts::ContentDigest;
use oms_platform_fs_safe::{EntryKind, SafeDir, WalkConfig, walk_confined};
use serde::{Deserialize, Serialize};

use self::at_import::{expand_unrestricted_at_imports, format_at_import_warning};
pub use self::{
    at_import::{
        AtImportConfig, AtImportResult, AtImportWarning, DEFAULT_MAX_AT_IMPORT_DEPTH,
        DEFAULT_MAX_AT_IMPORT_EXPANSIONS, DEFAULT_MAX_AT_IMPORT_TOTAL_BYTES, expand_at_imports,
        expand_at_imports_with_restricted_paths,
    },
    restricted_paths::RestrictedPathMatcher,
};
use crate::{
    error::ContextDiscoveryError,
    frontmatter::{prompt_blocks_contain, split_comparable_prompt_blocks},
    fs_utils::{
        DEFAULT_MAX_FILE_BYTES, DiscoveryContext, DiscoveryLevel, SafeTextRead,
        canonical_dedupe_key, forward_slash_display, read_confined_utf8, validate_single_filename,
    },
};

/// Maximum nested subdirectory `AGENTS.md` paths surfaced for `<dir-context>` (`CS-37`).
pub const MAX_NESTED_AGENTS_MD: usize = 200;

/// Default maximum depth for nested subdirectory `AGENTS.md` scanning.
pub const DEFAULT_NESTED_AGENTS_MAX_DEPTH: usize = 8;

/// Default maximum filesystem entries scanned while locating nested `AGENTS.md` files.
pub const DEFAULT_NESTED_AGENTS_MAX_ENTRIES: usize = 4_096;

/// Source provider that supplied a discovered [`ContextFile`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContextSourceKind {
    /// `.oms/AGENTS.md` or `.oms/CLAUDE.md`
    OmsConfigDir,
    /// `.claude/CLAUDE.md`
    ClaudeConfigDir,
    /// `.agents/AGENTS.md` or `.agent/AGENTS.md`
    AgentsConfigDir,
    /// Standalone `AGENTS.md`
    StandaloneAgentsMd,
    /// Standalone `CLAUDE.md`
    StandaloneClaudeMd,
    /// Additive extra context file (e.g., `AGENTS.local.md`)
    ExtraContextFile,
}

impl ContextSourceKind {
    /// Deterministic tie-breaking priority (higher = more authoritative at equal depth).
    const fn priority(self) -> u8 {
        match self {
            Self::OmsConfigDir => 100,
            Self::ClaudeConfigDir => 80,
            Self::AgentsConfigDir => 70,
            Self::StandaloneAgentsMd | Self::StandaloneClaudeMd => 50,
            Self::ExtraContextFile => 40,
        }
    }
}

/// Configuration for [`discover_project_context`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextDiscoveryConfig {
    /// Additive extra context filenames (e.g. `AGENTS.local.md`), loaded alongside built-in files
    /// without shadowing `AGENTS.md` or `CLAUDE.md`.
    pub extra_files: Vec<String>,
    /// Whether to expand `@path/to/file` imports inside loaded context files. Default: `true`.
    pub expand_at_imports: bool,
    /// Bounds for recursive `@import` expansion.
    pub at_import_config: AtImportConfig,
    /// Whether to scan subdirectories beneath `cwd` for nested `AGENTS.md` files. Default: `true`.
    pub scan_nested_agents_md: bool,
    /// Maximum directory depth when scanning for nested `AGENTS.md` files.
    pub nested_max_depth: usize,
    /// Maximum walk entries examined when scanning for nested `AGENTS.md` files.
    pub nested_max_entries: usize,
    /// Maximum bytes read from any single context file (`CS-37`).
    pub max_file_bytes: usize,
    /// When `true`, omit any file named `AGENTS.md` (used for subagent sessions).
    pub exclude_agents_md: bool,
    /// Workspace-relative, absolute, or `~`-prefixed paths whose files and `@import` targets
    /// must be skipped unread with a warning (`R13`, `CS-48`).
    pub restricted_paths: Vec<String>,
}

impl Default for ContextDiscoveryConfig {
    fn default() -> Self {
        Self {
            extra_files: Vec::new(),
            expand_at_imports: true,
            at_import_config: AtImportConfig::default(),
            scan_nested_agents_md: true,
            nested_max_depth: DEFAULT_NESTED_AGENTS_MAX_DEPTH,
            nested_max_entries: DEFAULT_NESTED_AGENTS_MAX_ENTRIES,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            exclude_agents_md: false,
            restricted_paths: Vec::new(),
        }
    }
}

/// A single discovered and expanded project context file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextFile {
    /// Absolute path to the discovered file.
    pub path: PathBuf,
    /// Path rendered with forward slashes for prompt display.
    pub display_path: String,
    /// Expanded UTF-8 text content of the file.
    pub content: String,
    /// Cryptographic SHA-256 digest of [`Self::content`].
    pub content_digest: ContentDigest,
    /// Ancestor depth above `cwd` (`0` = `cwd`, `1` = parent, ...).
    pub depth: usize,
    /// Scope level (always [`DiscoveryLevel::Project`] for walk-up discovery).
    pub level: DiscoveryLevel,
    /// Which provider/convention surfaced this file.
    pub source_kind: ContextSourceKind,
    /// `true` for additive extra files (e.g., `AGENTS.local.md`).
    pub additive: bool,
}

/// Complete output of [`discover_project_context`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectContextDiscovery {
    /// Effective workspace root used for confinement (`repo_root` or `cwd`).
    pub workspace_root: PathBuf,
    /// Detected VCS root (`.git` or `.jj`), if any.
    pub repo_root: Option<PathBuf>,
    /// Loaded, expanded, deduplicated context files ordered farthest-ancestor-first (depth desc)
    /// so files closer to `cwd` appear last and take prominence.
    pub files: Vec<ContextFile>,
    /// Relative paths (sorted, bounded to [`MAX_NESTED_AGENTS_MD`]) of nested `AGENTS.md` files
    /// beneath `cwd`.
    pub nested_agents_md: Vec<String>,
    /// Non-fatal warnings (blocked symlinks, truncated reads, skipped `@import`s).
    pub warnings: Vec<String>,
}

/// Candidate relative files inspected inside each ancestor directory.
const BUILTIN_CONTEXT_CANDIDATES: &[(&str, ContextSourceKind)] = &[
    (".oms/AGENTS.md", ContextSourceKind::OmsConfigDir),
    (".oms/CLAUDE.md", ContextSourceKind::OmsConfigDir),
    (".claude/CLAUDE.md", ContextSourceKind::ClaudeConfigDir),
    (".agents/AGENTS.md", ContextSourceKind::AgentsConfigDir),
    (".agent/AGENTS.md", ContextSourceKind::AgentsConfigDir),
    ("AGENTS.md", ContextSourceKind::StandaloneAgentsMd),
    ("CLAUDE.md", ContextSourceKind::StandaloneClaudeMd),
];

/// Discover project context files by walking up from `ctx.cwd` to `ctx.repo_root` (never crossing
/// `$HOME` or temp roots), expanding confined `@import`s, deduplicating canonical paths and
/// contained blocks, and optionally listing nested subdirectory `AGENTS.md` files.
pub fn discover_project_context(
    ctx: &DiscoveryContext,
    config: &ContextDiscoveryConfig,
) -> Result<ProjectContextDiscovery, ContextDiscoveryError> {
    let mut validated_extras = Vec::with_capacity(config.extra_files.len());
    let mut seen_extra_names = BTreeSet::new();
    for raw_name in &config.extra_files {
        let valid = validate_single_filename("extra_files", raw_name)?;
        if seen_extra_names.insert(valid.clone()) {
            validated_extras.push(valid);
        }
    }

    let ancestors = ctx.project_ancestors();
    let workspace_root = ctx.workspace_root().to_path_buf();
    let restricted = RestrictedPathMatcher::for_context(ctx, &config.restricted_paths);

    let mut raw_files = Vec::new();
    let mut seen_canonical = BTreeSet::new();
    let mut warnings = Vec::new();

    for ancestor in &ancestors {
        let safe_dir = match SafeDir::open(&ancestor.dir) {
            Ok(opened) => opened,
            Err(error) => {
                warnings.push(format!(
                    "skipping ancestor `{}`: {error}",
                    ancestor.dir.display()
                ));
                continue;
            }
        };

        for &(rel_path, source_kind) in BUILTIN_CONTEXT_CANDIDATES {
            load_candidate_file(
                CandidateFileParams {
                    safe_dir: &safe_dir,
                    ancestor_dir: &ancestor.dir,
                    rel_path,
                    depth: ancestor.depth,
                    source_kind,
                    additive: false,
                    workspace_root: &workspace_root,
                    restricted: &restricted,
                    config,
                },
                &mut seen_canonical,
                &mut raw_files,
                &mut warnings,
            )?;
        }

        for extra_name in &validated_extras {
            load_candidate_file(
                CandidateFileParams {
                    safe_dir: &safe_dir,
                    ancestor_dir: &ancestor.dir,
                    rel_path: extra_name.as_str(),
                    depth: ancestor.depth,
                    source_kind: ContextSourceKind::ExtraContextFile,
                    additive: true,
                    workspace_root: &workspace_root,
                    restricted: &restricted,
                    config,
                },
                &mut seen_canonical,
                &mut raw_files,
                &mut warnings,
            )?;
        }
    }

    // Filter excluded `AGENTS.md` files BEFORE containment deduplication so a closer `AGENTS.md`
    // that contains an ancestor `CLAUDE.md` does not deduplicate away `CLAUDE.md` before
    // `AGENTS.md` itself is dropped for subagents.
    if config.exclude_agents_md {
        raw_files.retain(|file| !is_agents_md_filename(&file.path));
    }

    // Order farthest-ancestor-first (depth descending); at equal depth, deterministic source/path order.
    raw_files.sort_by(|left, right| {
        right
            .depth
            .cmp(&left.depth)
            .then_with(|| left.additive.cmp(&right.additive))
            .then_with(|| {
                left.source_kind
                    .priority()
                    .cmp(&right.source_kind.priority())
            })
            .then_with(|| left.display_path.cmp(&right.display_path))
    });

    let files = dedupe_contained_context_files(raw_files);

    let nested_agents_md = if config.scan_nested_agents_md && !config.exclude_agents_md {
        discover_unrestricted_nested_agents_md(
            &ctx.cwd,
            config.nested_max_depth,
            config.nested_max_entries,
            |rel_path| !restricted.is_restricted_path(&ctx.cwd.join(rel_path)),
            &mut warnings,
        )
    } else {
        Vec::new()
    };

    Ok(ProjectContextDiscovery {
        workspace_root,
        repo_root: ctx.repo_root.clone(),
        files,
        nested_agents_md,
        warnings,
    })
}

#[derive(Clone, Copy)]
struct CandidateFileParams<'scope> {
    safe_dir: &'scope SafeDir,
    ancestor_dir: &'scope Path,
    rel_path: &'scope str,
    depth: usize,
    source_kind: ContextSourceKind,
    additive: bool,
    workspace_root: &'scope Path,
    restricted: &'scope RestrictedPathMatcher,
    config: &'scope ContextDiscoveryConfig,
}

fn load_candidate_file(
    params: CandidateFileParams<'_>,
    seen_canonical: &mut BTreeSet<PathBuf>,
    out_files: &mut Vec<ContextFile>,
    warnings: &mut Vec<String>,
) -> Result<(), ContextDiscoveryError> {
    let full_path = params.ancestor_dir.join(params.rel_path);
    if !params.restricted.is_empty() && params.restricted.is_restricted_path(&full_path) {
        if std::fs::symlink_metadata(&full_path).is_ok() {
            warnings.push(format!(
                "skipping context file `{}`: matches `restricted_paths`",
                full_path.display()
            ));
        }
        return Ok(());
    }
    match read_confined_utf8(
        params.safe_dir,
        params.rel_path,
        params.config.max_file_bytes,
    ) {
        SafeTextRead::Missing => Ok(()),
        SafeTextRead::Blocked { reason } => {
            warnings.push(format!(
                "blocked context file `{}`: {reason}",
                full_path.display()
            ));
            Ok(())
        }
        SafeTextRead::Loaded { content, truncated } => {
            if truncated {
                warnings.push(format!(
                    "context file `{}` exceeded {} byte limit and was truncated",
                    full_path.display(),
                    params.config.max_file_bytes
                ));
            }
            if content.trim().is_empty() {
                return Ok(());
            }
            let dedupe_key = canonical_dedupe_key(&full_path);
            if !seen_canonical.insert(dedupe_key) {
                return Ok(());
            }

            let expanded_content = if params.config.expand_at_imports {
                let expanded = expand_unrestricted_at_imports(
                    &content,
                    &full_path,
                    params.workspace_root,
                    params.config.at_import_config,
                    params.restricted,
                )?;
                let label = format!("in `{}`", full_path.display());
                for warning in &expanded.warnings {
                    warnings.push(format_at_import_warning(&label, warning));
                }
                expanded.content
            } else {
                content
            };

            let content_digest = ContentDigest::sha256_of(expanded_content.as_bytes());
            out_files.push(ContextFile {
                display_path: forward_slash_display(&full_path),
                path: full_path,
                content: expanded_content,
                content_digest,
                depth: params.depth,
                level: DiscoveryLevel::Project,
                source_kind: params.source_kind,
                additive: params.additive,
            });
            Ok(())
        }
    }
}

/// Deduplicate context files by normalized paragraph-block containment: a less-authoritative
/// (farther-from-cwd) file is omitted only when a closer-to-cwd file contains its entire
/// normalized paragraph block sequence as a contiguous run.
pub fn dedupe_contained_context_files(mut files: Vec<ContextFile>) -> Vec<ContextFile> {
    files.sort_by_key(|file| Reverse(file.depth));
    let block_lists: Vec<Vec<String>> = files
        .iter()
        .map(|file| split_comparable_prompt_blocks(&file.content))
        .collect();

    let mut kept = Vec::with_capacity(files.len());
    for (index, file) in files.into_iter().enumerate() {
        let Some(current_blocks) = block_lists.get(index) else {
            continue;
        };
        let contained_in_later = block_lists
            .get(index.saturating_add(1)..)
            .unwrap_or(&[])
            .iter()
            .any(|later_blocks| prompt_blocks_contain(later_blocks, current_blocks));
        if !contained_in_later {
            kept.push(file);
        }
    }
    kept
}

/// Discover nested subdirectory `AGENTS.md` files beneath `cwd` strictly using
/// [`oms_platform_fs_safe::walk_confined`] (never following symlinks, respecting `.gitignore`).
pub fn discover_nested_agents_md(
    cwd: &Path,
    max_depth: usize,
    max_entries: usize,
    warnings: &mut Vec<String>,
) -> Vec<String> {
    discover_unrestricted_nested_agents_md(cwd, max_depth, max_entries, |_| true, warnings)
}

/// Like [`discover_nested_agents_md`], but only files that `is_allowed` accepts count towards
/// [`MAX_NESTED_AGENTS_MD`].
fn discover_unrestricted_nested_agents_md(
    cwd: &Path,
    max_depth: usize,
    max_entries: usize,
    is_allowed: impl Fn(&str) -> bool,
    warnings: &mut Vec<String>,
) -> Vec<String> {
    let safe_root = match SafeDir::open(cwd) {
        Ok(opened) => opened,
        Err(error) => {
            warnings.push(format!(
                "failed to open `{}` for nested AGENTS.md scan: {error}",
                cwd.display()
            ));
            return Vec::new();
        }
    };

    let walk_config = WalkConfig {
        max_depth,
        max_entries,
        follow_symlinks: false,
        include_hidden: false,
        exclude_patterns: Vec::new(),
        respect_gitignore_names: true,
    };

    let report = match walk_confined(&safe_root, &walk_config) {
        Ok(walk_report) => walk_report,
        Err(error) => {
            warnings.push(format!(
                "nested AGENTS.md walk failed in `{}`: {error}",
                cwd.display()
            ));
            return Vec::new();
        }
    };

    let mut nested = BTreeSet::new();
    for entry in report.entries {
        if entry.file_type != EntryKind::File {
            continue;
        }
        // Only subdirectory AGENTS.md files (root AGENTS.md is already loaded directly).
        if let Some((_, file_name)) = entry.rel_path.rsplit_once('/') {
            if file_name == "AGENTS.md" {
                nested.insert(entry.rel_path);
            }
        }
    }

    nested
        .into_iter()
        .filter(|rel_path| is_allowed(rel_path))
        .take(MAX_NESTED_AGENTS_MD)
        .collect()
}

fn is_agents_md_filename(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case("agents.md"))
}
