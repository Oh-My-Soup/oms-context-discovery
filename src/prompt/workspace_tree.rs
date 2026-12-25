//! Optional bounded workspace tree summary built via `oms_platform_fs_safe::walk_confined`
//! (`[P0-13]`, `CS-37`).
//!
//! Renders deterministic UTC `YYYY-MM-DD HH:MM` timestamps derived solely from file mtimes so
//! repeated prompt builds remain byte-identical when files have not changed.

use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use oms_platform_fs_safe::{EntryKind, SafeDir, WalkConfig, WalkEntry, WalkReport, walk_confined};
use serde::{Deserialize, Serialize};

use crate::{
    context::RestrictedPathMatcher,
    error::ContextDiscoveryError,
    fs_utils::{DiscoveryContext, forward_slash_display, join_rel_path},
    prompt::environment::format_bytes,
};

/// Default tree traversal depth beneath root (`3`).
pub const DEFAULT_TREE_MAX_DEPTH: usize = 3;

/// Default maximum children displayed per directory before eliding (`12`).
pub const DEFAULT_TREE_PER_DIR_LIMIT: usize = 12;

/// Default maximum rendered lines in the tree summary (`120`).
pub const DEFAULT_TREE_LINE_CAP: usize = 120;

/// Default maximum filesystem entries inspected by `walk_confined` (`2_000`).
pub const DEFAULT_TREE_MAX_WALK_ENTRIES: usize = 2_000;

/// Configuration bounds for [`build_workspace_tree`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceTreeConfig {
    /// Maximum directory depth beneath root (default: `3`).
    pub max_depth: usize,
    /// Maximum children retained per directory (default: `12`).
    pub per_dir_limit: usize,
    /// Hard line cap on the rendered output (default: `120`).
    pub line_cap: usize,
    /// Maximum entries collected during `walk_confined` (default: `2_000`).
    pub max_walk_entries: usize,
}

impl Default for WorkspaceTreeConfig {
    fn default() -> Self {
        Self {
            max_depth: DEFAULT_TREE_MAX_DEPTH,
            per_dir_limit: DEFAULT_TREE_PER_DIR_LIMIT,
            line_cap: DEFAULT_TREE_LINE_CAP,
            max_walk_entries: DEFAULT_TREE_MAX_WALK_ENTRIES,
        }
    }
}

/// Rendered bounded workspace tree summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceTreeSummary {
    /// Root path that was scanned.
    pub root_path: PathBuf,
    /// Formatted multi-line tree text ready for `<workspace-tree>`.
    pub rendered: String,
    /// `true` if entries were elided by walk bounds, per-dir limit, or line cap.
    pub truncated: bool,
    /// Total rendered line count.
    pub total_lines: usize,
}

/// Build a bounded, symlink-safe, cache-stable workspace tree summary rooted at `root`.
pub fn build_workspace_tree(
    root: &Path,
    config: WorkspaceTreeConfig,
) -> Result<WorkspaceTreeSummary, ContextDiscoveryError> {
    let report = walk_tree(root, config)?;
    Ok(assemble_tree(
        root,
        &report.entries,
        report.truncated,
        config,
    ))
}

/// Like [`build_workspace_tree`] for the working directory of `ctx`, without the entries that
/// `restricted` matches.
pub(super) fn build_unrestricted_workspace_tree(
    ctx: &DiscoveryContext,
    config: WorkspaceTreeConfig,
    restricted: &RestrictedPathMatcher,
) -> Result<WorkspaceTreeSummary, ContextDiscoveryError> {
    let mut report = walk_tree(&ctx.cwd, config)?;
    // The walk follows no links and both folders are canonical, so comparing the text is enough
    // and saves resolving every entry on disk.
    let cwd_in_workspace = ctx
        .cwd
        .strip_prefix(ctx.workspace_root())
        .map(forward_slash_display);
    report.entries.retain(|entry| {
        if restricted.is_empty() {
            return true;
        }
        cwd_in_workspace.as_ref().is_ok_and(|cwd| {
            !restricted.is_restricted_relative(&join_rel_path(cwd, &entry.rel_path))
        })
    });
    Ok(assemble_tree(
        &ctx.cwd,
        &report.entries,
        report.truncated,
        config,
    ))
}

fn walk_tree(
    root: &Path,
    config: WorkspaceTreeConfig,
) -> Result<WalkReport, ContextDiscoveryError> {
    let safe_root = SafeDir::open(root)?;
    let walk_config = WalkConfig {
        max_depth: config.max_depth,
        max_entries: config.max_walk_entries,
        follow_symlinks: false,
        include_hidden: false,
        exclude_patterns: Vec::new(),
        respect_gitignore_names: true,
    };
    Ok(walk_confined(&safe_root, &walk_config)?)
}

#[derive(Debug, Clone)]
struct TreeNode {
    name: String,
    is_dir: bool,
    mtime_secs: Option<u64>,
    size_bytes: u64,
    depth: usize,
    children: Vec<TreeNode>,
    dropped_count: usize,
}

#[derive(Debug, Clone)]
struct RenderedLine {
    label: String,
    depth: usize,
    is_root: bool,
    size: Option<String>,
    timestamp: Option<String>,
}

fn assemble_tree(
    root_path: &Path,
    entries: &[WalkEntry],
    walk_truncated: bool,
    config: WorkspaceTreeConfig,
) -> WorkspaceTreeSummary {
    let mut by_parent: BTreeMap<String, Vec<TreeNode>> = BTreeMap::new();
    for entry in entries {
        let (parent_path, name) = match entry.rel_path.rsplit_once('/') {
            Some((parent, leaf)) => (parent.to_owned(), leaf.to_owned()),
            None => (String::new(), entry.rel_path.clone()),
        };
        let depth = if parent_path.is_empty() {
            1
        } else {
            parent_path.split('/').count().saturating_add(1)
        };
        let node = TreeNode {
            name,
            is_dir: entry.file_type == EntryKind::Directory,
            mtime_secs: entry.modified_unix_secs,
            size_bytes: entry.byte_len,
            depth,
            children: Vec::new(),
            dropped_count: 0,
        };
        by_parent.entry(parent_path).or_default().push(node);
    }

    let mut truncated = walk_truncated;
    let root = build_subtree(
        TreeNode {
            name: ".".to_owned(),
            is_dir: true,
            mtime_secs: None,
            size_bytes: 0,
            depth: 0,
            children: Vec::new(),
            dropped_count: 0,
        },
        "",
        &by_parent,
        config.per_dir_limit,
        &mut truncated,
    );

    let mut raw_lines = Vec::new();
    render_node(&root, &mut raw_lines);
    let (capped_lines, elided_count) = apply_line_cap(raw_lines, config.line_cap);
    let total_lines = capped_lines.len();
    let rendered = format_rendered_lines(&capped_lines);

    WorkspaceTreeSummary {
        root_path: root_path.to_path_buf(),
        rendered,
        truncated: truncated || elided_count > 0,
        total_lines,
    }
}

fn build_subtree(
    mut node: TreeNode,
    rel_path: &str,
    by_parent: &BTreeMap<String, Vec<TreeNode>>,
    per_dir_limit: usize,
    truncated: &mut bool,
) -> TreeNode {
    let mut children = by_parent.get(rel_path).cloned().unwrap_or_default();
    children.sort_by(compare_recency);

    let effective_limit = per_dir_limit.max(1);
    if children.len() > effective_limit {
        let dropped = children.len().saturating_sub(effective_limit);
        let mut kept = Vec::with_capacity(effective_limit);
        if effective_limit == 1 {
            if let Some(first) = children.first().cloned() {
                kept.push(first);
            }
        } else {
            for item in children
                .iter()
                .take(effective_limit.saturating_sub(1))
                .cloned()
            {
                kept.push(item);
            }
            if let Some(oldest) = children.last().cloned() {
                kept.push(oldest);
            }
        }
        node.dropped_count = dropped;
        *truncated = true;
        children = kept;
    }

    node.children = children
        .into_iter()
        .map(|child| {
            if child.is_dir {
                let child_rel = if rel_path.is_empty() {
                    child.name.clone()
                } else {
                    format!("{rel_path}/{}", child.name)
                };
                build_subtree(child, &child_rel, by_parent, per_dir_limit, truncated)
            } else {
                child
            }
        })
        .collect();

    node
}

fn compare_recency(left: &TreeNode, right: &TreeNode) -> Ordering {
    match (left.mtime_secs, right.mtime_secs) {
        (Some(left_ts), Some(right_ts)) => right_ts
            .cmp(&left_ts)
            .then_with(|| left.name.cmp(&right.name)),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => left.name.cmp(&right.name),
    }
}

fn render_node(node: &TreeNode, out: &mut Vec<RenderedLine>) {
    if node.depth == 0 {
        out.push(RenderedLine {
            label: node.name.clone(),
            depth: 0,
            is_root: true,
            size: None,
            timestamp: None,
        });
    } else {
        let indent = "  ".repeat(node.depth);
        let suffix = if node.is_dir { "/" } else { "" };
        out.push(RenderedLine {
            label: format!("{indent}- {}{suffix}", node.name),
            depth: node.depth,
            is_root: false,
            size: (!node.is_dir).then(|| format_bytes(node.size_bytes)),
            timestamp: node.mtime_secs.map(format_unix_secs_utc),
        });
    }

    if node.dropped_count == 0 {
        for child in &node.children {
            render_node(child, out);
        }
        return;
    }

    let recent_count = node.children.len().saturating_sub(1);
    for child in node.children.iter().take(recent_count) {
        render_node(child, out);
    }
    let child_depth = node.depth.saturating_add(1);
    out.push(RenderedLine {
        label: format!(
            "{}- … {} more",
            "  ".repeat(child_depth),
            node.dropped_count
        ),
        depth: child_depth,
        is_root: false,
        size: None,
        timestamp: None,
    });
    if let Some(oldest) = node.children.last() {
        if node.children.len() > 1 {
            render_node(oldest, out);
        }
    }
}

fn apply_line_cap(lines: Vec<RenderedLine>, line_cap: usize) -> (Vec<RenderedLine>, usize) {
    if line_cap == 0 || lines.len() <= line_cap {
        return (lines, 0);
    }
    let target = line_cap.saturating_sub(1).max(1);
    let mut removable: Vec<(usize, usize)> = lines
        .iter()
        .enumerate()
        .filter(|(_, line)| !line.is_root && line.depth > 1)
        .map(|(index, line)| (line.depth, index))
        .collect();
    // Elide deepest trailing entries first so root and depth-1 structure remain intact.
    removable.sort_by(|left, right| right.0.cmp(&left.0).then_with(|| right.1.cmp(&left.1)));
    let drop_count = lines.len().saturating_sub(target).min(removable.len());
    if drop_count == 0 {
        return (lines, 0);
    }

    let dropped_indices: BTreeSet<usize> = removable
        .into_iter()
        .take(drop_count)
        .map(|(_, index)| index)
        .collect();

    let mut kept: Vec<RenderedLine> = lines
        .into_iter()
        .enumerate()
        .filter(|(index, _)| !dropped_indices.contains(index))
        .map(|(_, line)| line)
        .collect();
    kept.push(RenderedLine {
        label: format!("[…{drop_count}ln elided…]"),
        depth: 0,
        is_root: false,
        size: None,
        timestamp: None,
    });

    (kept, drop_count)
}

fn format_rendered_lines(lines: &[RenderedLine]) -> String {
    let max_label_len = lines
        .iter()
        .map(|line| line.label.chars().count())
        .max()
        .unwrap_or(0);
    let padded_width = max_label_len.saturating_add(2);

    lines
        .iter()
        .map(|line| {
            let Some(ref timestamp) = line.timestamp else {
                return line.label.clone();
            };
            let pad_spaces = padded_width.saturating_sub(line.label.chars().count());
            let size_text = line.size.as_deref().unwrap_or("");
            format!(
                "{}{}{size_text:<8}  {timestamp}",
                line.label,
                " ".repeat(pad_spaces)
            )
            .trim_end()
            .to_owned()
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Deterministic UTC `YYYY-MM-DD HH:MM` formatting from Unix seconds (Howard Hinnant's civil
/// calendar algorithm, pure checked integer arithmetic).
pub fn format_unix_secs_utc(unix_secs: u64) -> String {
    const SECS_PER_DAY: u64 = 86_400;
    const SECS_PER_HOUR: u64 = 3_600;
    const SECS_PER_MIN: u64 = 60;

    let days_since_epoch = unix_secs.checked_div(SECS_PER_DAY).unwrap_or(0);
    let secs_of_day = unix_secs.checked_rem(SECS_PER_DAY).unwrap_or(0);
    let hour = secs_of_day.checked_div(SECS_PER_HOUR).unwrap_or(0);
    let minute = secs_of_day
        .checked_rem(SECS_PER_HOUR)
        .unwrap_or(0)
        .checked_div(SECS_PER_MIN)
        .unwrap_or(0);

    let (year, month, day) = civil_from_days(days_since_epoch);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}")
}

fn civil_from_days(days_since_unix_epoch: u64) -> (i64, u32, u32) {
    let z_days = i64::try_from(days_since_unix_epoch)
        .unwrap_or(0)
        .saturating_add(719_468);
    let era = z_days.div_euclid(146_097);
    let day_of_era = z_days.rem_euclid(146_097);
    let year_of_era = day_of_era
        .saturating_sub(day_of_era.div_euclid(1_460))
        .saturating_add(day_of_era.div_euclid(36_524))
        .saturating_sub(day_of_era.div_euclid(146_096))
        .div_euclid(365);
    let raw_year = year_of_era.saturating_add(era.saturating_mul(400));
    let day_of_year = day_of_era.saturating_sub(
        year_of_era
            .saturating_mul(365)
            .saturating_add(year_of_era.div_euclid(4))
            .saturating_sub(year_of_era.div_euclid(100)),
    );
    let month_prime = day_of_year
        .saturating_mul(5)
        .saturating_add(2)
        .div_euclid(153);
    let day = day_of_year
        .saturating_sub(
            month_prime
                .saturating_mul(153)
                .saturating_add(2)
                .div_euclid(5),
        )
        .saturating_add(1);
    let month = if month_prime < 10 {
        month_prime.saturating_add(3)
    } else {
        month_prime.saturating_sub(9)
    };
    let year = if month <= 2 {
        raw_year.saturating_add(1)
    } else {
        raw_year
    };

    (
        year,
        u32::try_from(month).unwrap_or(1),
        u32::try_from(day).unwrap_or(1),
    )
}
