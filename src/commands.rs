//! Declarative Markdown slash command discovery and rendering (`[P0-11]`, `R16`).
//!
//! Strictly declarative Markdown ONLY:
//! - Only `.md` files are loaded; executable scripts (`.sh`, `.ts`, `.js`, `.py`, etc.) are
//!   never discovered, parsed, or executed (`R16`).
//! - All filesystem reads go through `oms-platform-fs-safe` symlink-safe directory handles.
//! - User/project commands override bundled templates (`/review`, `/annotate`, `/ci-green`) of
//!   the same name.

pub mod builtins;

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

use oms_contracts::ContentDigest;
use oms_platform_fs_safe::EntryKind;
use serde::{Deserialize, Serialize};

pub use self::builtins::{
    ANNOTATE_COMMAND_MD, BUNDLED_SLASH_COMMANDS, BundledSlashCommand, CI_GREEN_COMMAND_MD,
    REVIEW_COMMAND_MD,
};
use crate::{
    context::RestrictedPathMatcher,
    frontmatter::{FrontmatterValue, parse_frontmatter},
    fs_utils::{
        DEFAULT_MAX_DIR_ENTRIES, DEFAULT_MAX_FILE_BYTES, DiscoveryContext, DiscoveryLevel,
        SafeTextRead, join_fs_rel, join_rel_path, list_confined_subdir, open_confined_anchor,
        read_confined_utf8,
    },
};

/// Maximum slash command definitions discovered in a single pass (`CS-37`).
pub const MAX_DISCOVERED_COMMANDS: usize = 512;

/// Maximum depth scanned for nested `.claude/commands/**/*.md` namespaces.
const MAX_NESTED_COMMAND_DEPTH: usize = 6;

/// Source provider that supplied a declarative [`SlashCommand`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlashCommandProvider {
    /// `.oms/commands` and `~/.oms/agent/commands`
    Native,
    /// `.claude/commands`
    Claude,
    /// `.agents/commands` and `.agent/commands` (project + user)
    Agents,
    /// `.opencode/commands`
    Opencode,
    /// Bundled declarative templates (`/review`, `/annotate`, `/ci-green`)
    Bundled,
}

impl SlashCommandProvider {
    /// Canonical lowercase label for display and diagnostics.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Claude => "claude",
            Self::Agents => "agents",
            Self::Opencode => "opencode",
            Self::Bundled => "bundled",
        }
    }
}

/// A declarative Markdown slash command template (zero executable code, `R16`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlashCommand {
    /// Invocation name without leading `/` (e.g. `"review"`, `"ci-green"`, `"docs:check"`).
    pub name: String,
    /// Concise description from frontmatter or the first non-empty line of the template body.
    pub description: String,
    /// Optional inline argument hint from `argument-hint` / `argumentHint` frontmatter.
    pub argument_hint: Option<String>,
    /// Markdown template body with frontmatter stripped.
    pub body: String,
    /// When `true`, marks a side-question command (`side: true` frontmatter).
    pub side: bool,
    /// Provider that supplied this command.
    pub provider: SlashCommandProvider,
    /// Project, user, or bundled scope level.
    pub level: DiscoveryLevel,
    /// Backing filesystem path for disk-loaded commands, or `None` for bundled commands.
    pub source_path: Option<PathBuf>,
    /// SHA-256 digest of [`Self::body`].
    pub content_digest: ContentDigest,
}

/// Discovery source toggle for [`SlashCommandDiscoveryConfig`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlashCommandSource {
    /// Project `.oms/commands/*.md`.
    OmsProject,
    /// User `<agent_dir>/commands/*.md`.
    OmsUser,
    /// Project `.claude/commands/**/*.md`.
    ClaudeProject,
    /// Project `.agents/commands/*.md` & `.agent/commands/*.md`.
    AgentsProject,
    /// User `~/.agents/commands/*.md` & `~/.agent/commands/*.md`.
    AgentsUser,
    /// Project `.opencode/commands/*.md`.
    OpencodeProject,
    /// Bundled declarative templates (`/review`, `/annotate`, `/ci-green`).
    Bundled,
}

impl SlashCommandSource {
    /// Return the full default set of all slash command discovery sources.
    pub fn all() -> BTreeSet<Self> {
        BTreeSet::from([
            Self::OmsProject,
            Self::OmsUser,
            Self::ClaudeProject,
            Self::AgentsProject,
            Self::AgentsUser,
            Self::OpencodeProject,
            Self::Bundled,
        ])
    }
}

/// Configuration for [`discover_slash_commands`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlashCommandDiscoveryConfig {
    /// Enabled command discovery sources. Default: [`SlashCommandSource::all`].
    pub sources: BTreeSet<SlashCommandSource>,
    /// Maximum bytes read from a single command Markdown file (`CS-37`).
    pub max_file_bytes: usize,
    /// Maximum entries inspected per commands directory (`CS-37`).
    pub max_entries_per_dir: usize,
    /// Workspace-relative, absolute, or `~`-prefixed paths whose commands must be skipped unread
    /// with a warning (`R13`, `CS-48`).
    pub restricted_paths: Vec<String>,
}

impl Default for SlashCommandDiscoveryConfig {
    fn default() -> Self {
        Self {
            sources: SlashCommandSource::all(),
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_entries_per_dir: DEFAULT_MAX_DIR_ENTRIES,
            restricted_paths: Vec::new(),
        }
    }
}

/// Output of [`discover_slash_commands`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlashCommandDiscoveryResult {
    /// Discovered slash commands sorted deterministically by name.
    pub commands: Vec<SlashCommand>,
    /// Non-fatal warnings (blocked symlinks, skipped non-Markdown files, parse warnings).
    pub warnings: Vec<String>,
}

/// Parsed `/name args` slash invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSlashInvocation<'src> {
    /// Command name without the leading `/`.
    pub name: &'src str,
    /// Raw argument tail after the first space (or empty).
    pub raw_args: &'src str,
}

/// Discover declarative Markdown slash commands across project, user, and bundled sources.
///
/// Precedence (first-wins on command name):
/// 1. Project `.oms/commands` (walk-up closest first)
/// 2. User `<agent_dir>/commands`
/// 3. Project `.claude/commands` (including `subdir:name` aliases)
/// 4. Project `.agent(s)/commands` -> User `~/.agent(s)/commands`
/// 5. Project `.opencode/commands`
/// 6. Bundled templates (`/annotate`, `/ci-green`, `/review`)
pub fn discover_slash_commands(
    ctx: &DiscoveryContext,
    config: &SlashCommandDiscoveryConfig,
) -> SlashCommandDiscoveryResult {
    let ancestors = ctx.project_ancestors();
    let restricted = RestrictedPathMatcher::new(ctx.workspace_root(), &config.restricted_paths);
    let mut commands = Vec::new();
    let mut seen_names = BTreeSet::new();
    let mut warnings = Vec::new();

    if config.sources.contains(&SlashCommandSource::OmsProject) {
        for ancestor in &ancestors {
            scan_flat_markdown_commands(
                &FlatCommandScanSpec {
                    anchor_dir: &ancestor.dir,
                    rel_dir: ".oms/commands",
                    provider: SlashCommandProvider::Native,
                    level: DiscoveryLevel::Project,
                    restricted: &restricted,
                    config,
                },
                &mut seen_names,
                &mut commands,
                &mut warnings,
            );
        }
    }

    if config.sources.contains(&SlashCommandSource::OmsUser) {
        if let Some(ref agent_dir) = ctx.agent_dir {
            scan_flat_markdown_commands(
                &FlatCommandScanSpec {
                    anchor_dir: agent_dir,
                    rel_dir: "commands",
                    provider: SlashCommandProvider::Native,
                    level: DiscoveryLevel::User,
                    restricted: &restricted,
                    config,
                },
                &mut seen_names,
                &mut commands,
                &mut warnings,
            );
        }
    }

    if config.sources.contains(&SlashCommandSource::ClaudeProject) {
        for ancestor in &ancestors {
            scan_claude_markdown_commands(
                &ancestor.dir,
                ".claude/commands",
                &restricted,
                config,
                &mut seen_names,
                &mut commands,
                &mut warnings,
            );
        }
    }

    if config.sources.contains(&SlashCommandSource::AgentsProject) {
        for ancestor in &ancestors {
            for rel_dir in [".agent/commands", ".agents/commands"] {
                scan_flat_markdown_commands(
                    &FlatCommandScanSpec {
                        anchor_dir: &ancestor.dir,
                        rel_dir,
                        provider: SlashCommandProvider::Agents,
                        level: DiscoveryLevel::Project,
                        restricted: &restricted,
                        config,
                    },
                    &mut seen_names,
                    &mut commands,
                    &mut warnings,
                );
            }
        }
    }

    if config.sources.contains(&SlashCommandSource::AgentsUser) {
        if let Some(ref home_dir) = ctx.home {
            for rel_dir in [".agent/commands", ".agents/commands"] {
                scan_flat_markdown_commands(
                    &FlatCommandScanSpec {
                        anchor_dir: home_dir,
                        rel_dir,
                        provider: SlashCommandProvider::Agents,
                        level: DiscoveryLevel::User,
                        restricted: &restricted,
                        config,
                    },
                    &mut seen_names,
                    &mut commands,
                    &mut warnings,
                );
            }
        }
    }

    if config
        .sources
        .contains(&SlashCommandSource::OpencodeProject)
    {
        for ancestor in &ancestors {
            scan_flat_markdown_commands(
                &FlatCommandScanSpec {
                    anchor_dir: &ancestor.dir,
                    rel_dir: ".opencode/commands",
                    provider: SlashCommandProvider::Opencode,
                    level: DiscoveryLevel::Project,
                    restricted: &restricted,
                    config,
                },
                &mut seen_names,
                &mut commands,
                &mut warnings,
            );
        }
    }

    if config.sources.contains(&SlashCommandSource::Bundled) {
        for bundled in BUNDLED_SLASH_COMMANDS {
            if commands.len() >= MAX_DISCOVERED_COMMANDS {
                break;
            }
            if seen_names.contains(bundled.name) {
                continue;
            }
            let command = build_slash_command(
                bundled.name,
                bundled.content,
                SlashCommandProvider::Bundled,
                DiscoveryLevel::Bundled,
                None,
                &mut warnings,
            );
            if seen_names.insert(command.name.clone()) {
                commands.push(command);
            }
        }
    }

    commands.sort_by(|left, right| left.name.cmp(&right.name));

    SlashCommandDiscoveryResult { commands, warnings }
}

struct FlatCommandScanSpec<'scope> {
    anchor_dir: &'scope Path,
    rel_dir: &'scope str,
    provider: SlashCommandProvider,
    level: DiscoveryLevel,
    restricted: &'scope RestrictedPathMatcher,
    config: &'scope SlashCommandDiscoveryConfig,
}

fn scan_flat_markdown_commands(
    spec: &FlatCommandScanSpec<'_>,
    seen_names: &mut BTreeSet<String>,
    commands: &mut Vec<SlashCommand>,
    warnings: &mut Vec<String>,
) {
    let display_dir = join_fs_rel(spec.anchor_dir, spec.rel_dir);
    let safe_anchor = match open_confined_anchor(spec.anchor_dir) {
        Ok(Some(opened)) => opened,
        Ok(None) => return,
        Err(reason) => {
            warnings.push(format!(
                "blocked commands directory `{}`: {reason}",
                display_dir.display()
            ));
            return;
        }
    };
    let entries =
        match list_confined_subdir(&safe_anchor, spec.rel_dir, spec.config.max_entries_per_dir) {
            Ok(Some((entries, truncated))) => {
                if truncated {
                    warnings.push(format!(
                        "commands directory `{}` exceeded {} entries; truncating listing",
                        display_dir.display(),
                        spec.config.max_entries_per_dir
                    ));
                }
                entries
            }
            Ok(None) => return,
            Err(reason) => {
                warnings.push(format!(
                    "blocked commands directory `{}`: {reason}",
                    display_dir.display()
                ));
                return;
            }
        };

    for entry in entries {
        if commands.len() >= MAX_DISCOVERED_COMMANDS {
            break;
        }
        if entry.name.starts_with('.') {
            continue;
        }
        // Strictly declarative Markdown ONLY (R16): skip non-regular files and non-`.md` files.
        if entry.kind != EntryKind::File {
            continue;
        }
        let Some(stem) = entry.name.strip_suffix(".md") else {
            continue;
        };
        if stem.is_empty() {
            continue;
        }

        let entry_rel = join_rel_path(spec.rel_dir, &entry.name);
        let file_path = join_fs_rel(spec.anchor_dir, &entry_rel);
        if spec.restricted.skips(&file_path, warnings) {
            continue;
        }

        match read_confined_utf8(&safe_anchor, &entry_rel, spec.config.max_file_bytes) {
            SafeTextRead::Missing => {}
            SafeTextRead::Blocked { reason } => {
                warnings.push(format!(
                    "blocked slash command `{}`: {reason}",
                    file_path.display()
                ));
            }
            SafeTextRead::Loaded { content, truncated } => {
                if truncated {
                    warnings.push(format!(
                        "slash command `{}` exceeded {} byte limit and was truncated",
                        file_path.display(),
                        spec.config.max_file_bytes
                    ));
                }
                let command = build_slash_command(
                    stem,
                    &content,
                    spec.provider,
                    spec.level,
                    Some(file_path),
                    warnings,
                );
                if seen_names.insert(command.name.clone()) {
                    commands.push(command);
                }
            }
        }
    }
}

fn scan_claude_markdown_commands(
    anchor_dir: &Path,
    rel_dir: &str,
    restricted: &RestrictedPathMatcher,
    config: &SlashCommandDiscoveryConfig,
    seen_names: &mut BTreeSet<String>,
    commands: &mut Vec<SlashCommand>,
    warnings: &mut Vec<String>,
) {
    let display_dir = join_fs_rel(anchor_dir, rel_dir);
    let safe_anchor = match open_confined_anchor(anchor_dir) {
        Ok(Some(opened)) => opened,
        Ok(None) => return,
        Err(reason) => {
            warnings.push(format!(
                "blocked commands directory `{}`: {reason}",
                display_dir.display()
            ));
            return;
        }
    };

    let mut discovered_files: Vec<String> = Vec::new();
    let mut scanned_entries: usize = 0;
    let mut stack: Vec<(String, usize)> = vec![(String::new(), 0)];

    while let Some((sub_rel, depth)) = stack.pop() {
        let current_rel = join_rel_path(rel_dir, &sub_rel);
        let remaining = config.max_entries_per_dir.saturating_sub(scanned_entries);
        if remaining == 0 {
            warnings.push(format!(
                "commands directory `{}` exceeded {} entries; truncating listing",
                display_dir.display(),
                config.max_entries_per_dir
            ));
            break;
        }
        let entries = match list_confined_subdir(&safe_anchor, &current_rel, remaining) {
            Ok(Some((entries, truncated))) => {
                if truncated {
                    warnings.push(format!(
                        "commands directory `{}` exceeded {} entries; truncating listing",
                        display_dir.display(),
                        config.max_entries_per_dir
                    ));
                }
                entries
            }
            Ok(None) => continue,
            Err(reason) => {
                warnings.push(format!(
                    "blocked commands directory `{}`: {reason}",
                    join_fs_rel(anchor_dir, &current_rel).display()
                ));
                continue;
            }
        };

        let mut subdirs = Vec::new();
        for entry in entries {
            if scanned_entries >= config.max_entries_per_dir {
                break;
            }
            scanned_entries = scanned_entries.saturating_add(1);
            if entry.name.starts_with('.') {
                continue;
            }
            let entry_sub_rel = join_rel_path(&sub_rel, &entry.name);
            match entry.kind {
                EntryKind::File => {
                    if entry_sub_rel.strip_suffix(".md").is_some() {
                        discovered_files.push(entry_sub_rel);
                    }
                }
                EntryKind::Directory => {
                    let next_depth = depth.saturating_add(1);
                    if next_depth < MAX_NESTED_COMMAND_DEPTH {
                        subdirs.push((entry_sub_rel, next_depth));
                    }
                }
                EntryKind::Symlink => {
                    warnings.push(format!(
                        "skipping symlinked command entry `{}` under `{}`",
                        entry_sub_rel,
                        display_dir.display()
                    ));
                }
                EntryKind::Other => {}
            }
        }
        for subdir in subdirs.into_iter().rev() {
            stack.push(subdir);
        }
    }

    discovered_files.sort();

    let mut root_cmds = Vec::new();
    let mut nested_cmds = Vec::new();
    for entry_sub_rel in discovered_files {
        let Some(without_ext) = entry_sub_rel.strip_suffix(".md") else {
            continue;
        };
        let full_rel = join_rel_path(rel_dir, &entry_sub_rel);
        let file_path = join_fs_rel(anchor_dir, &full_rel);
        if restricted.skips(&file_path, warnings) {
            continue;
        }

        match read_confined_utf8(&safe_anchor, &full_rel, config.max_file_bytes) {
            SafeTextRead::Loaded { content, truncated } => {
                if truncated {
                    warnings.push(format!(
                        "slash command `{}` exceeded {} byte limit and was truncated",
                        file_path.display(),
                        config.max_file_bytes
                    ));
                }
                if without_ext.contains('/') {
                    let alias = without_ext.replace('/', ":");
                    let leaf_name = without_ext
                        .rsplit_once('/')
                        .map_or(without_ext, |(_, leaf)| leaf);
                    nested_cmds.push((leaf_name.to_owned(), alias, content, file_path));
                } else {
                    root_cmds.push((without_ext.to_owned(), content, file_path));
                }
            }
            SafeTextRead::Missing => {}
            SafeTextRead::Blocked { reason } => {
                warnings.push(format!(
                    "blocked slash command `{}`: {reason}",
                    file_path.display()
                ));
            }
        }
    }

    for (name, content, file_path) in root_cmds {
        if commands.len() >= MAX_DISCOVERED_COMMANDS {
            break;
        }
        let command = build_slash_command(
            &name,
            &content,
            SlashCommandProvider::Claude,
            DiscoveryLevel::Project,
            Some(file_path),
            warnings,
        );
        if seen_names.insert(command.name.clone()) {
            commands.push(command);
        }
    }

    for (leaf_name, alias, content, file_path) in nested_cmds {
        if commands.len() >= MAX_DISCOVERED_COMMANDS {
            break;
        }
        let leaf_cmd = build_slash_command(
            &leaf_name,
            &content,
            SlashCommandProvider::Claude,
            DiscoveryLevel::Project,
            Some(file_path.clone()),
            warnings,
        );
        if seen_names.insert(leaf_cmd.name.clone()) {
            commands.push(leaf_cmd);
        }
        if commands.len() >= MAX_DISCOVERED_COMMANDS {
            break;
        }
        let mut alias_cmd = build_slash_command(
            &alias,
            &content,
            SlashCommandProvider::Claude,
            DiscoveryLevel::Project,
            Some(file_path),
            warnings,
        );
        alias_cmd.name.clone_from(&alias);
        if seen_names.insert(alias_cmd.name.clone()) {
            commands.push(alias_cmd);
        }
    }
}

fn build_slash_command(
    fallback_name: &str,
    raw_content: &str,
    provider: SlashCommandProvider,
    level: DiscoveryLevel,
    source_path: Option<PathBuf>,
    warnings: &mut Vec<String>,
) -> SlashCommand {
    let parsed = parse_frontmatter(raw_content);
    for fm_warning in parsed.warnings {
        warnings.push(format!("slash command `{fallback_name}`: {fm_warning}"));
    }

    let name = parsed
        .fields
        .get("name")
        .and_then(FrontmatterValue::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty() && !value.chars().any(char::is_whitespace))
        .unwrap_or(fallback_name)
        .to_owned();

    let frontmatter_desc = parsed
        .fields
        .get("description")
        .and_then(FrontmatterValue::as_str)
        .map_or("", str::trim);
    let description = derive_template_description(frontmatter_desc, &parsed.body);

    let argument_hint = parsed
        .fields
        .get("argumentHint")
        .and_then(FrontmatterValue::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned);

    let side = parsed
        .fields
        .get("side")
        .and_then(FrontmatterValue::as_bool)
        .unwrap_or(false);

    let content_digest = ContentDigest::sha256_of(parsed.body.as_bytes());

    SlashCommand {
        name,
        description,
        argument_hint,
        body: parsed.body,
        side,
        provider,
        level,
        source_path,
        content_digest,
    }
}

fn derive_template_description(frontmatter_desc: &str, body: &str) -> String {
    if !frontmatter_desc.is_empty() {
        return frontmatter_desc.to_owned();
    }
    let Some(first_line) = body.lines().map(str::trim).find(|line| !line.is_empty()) else {
        return String::new();
    };
    let char_count = first_line.chars().count();
    if char_count <= 60 {
        first_line.to_owned()
    } else {
        let clipped: String = first_line.chars().take(60).collect();
        format!("{clipped}...")
    }
}

/// Parse a `/name [args]` slash command invocation.
pub fn parse_slash_invocation(text: &str) -> Option<ParsedSlashInvocation<'_>> {
    let trimmed = text.trim();
    let after_slash = trimmed.strip_prefix('/')?;
    if after_slash.is_empty() {
        return None;
    }
    match after_slash.find([' ', '\t']) {
        Some(space_idx) => {
            let name = after_slash.get(..space_idx)?;
            let raw_args = after_slash.get(space_idx.saturating_add(1)..).unwrap_or("");
            if name.is_empty() {
                None
            } else {
                Some(ParsedSlashInvocation { name, raw_args })
            }
        }
        None => Some(ParsedSlashInvocation {
            name: after_slash,
            raw_args: "",
        }),
    }
}

/// Split command arguments on spaces/tabs, honoring quoted strings (`"..."`, `'...'`) while
/// preserving prose apostrophes such as `don't`.
pub fn parse_command_args(args_str: &str) -> Vec<String> {
    let chars: Vec<char> = args_str.chars().collect();
    let mut args = Vec::new();
    let mut current = String::new();
    let mut started = false;
    let mut index: usize = 0;

    while index < chars.len() {
        let Some(&ch) = chars.get(index) else {
            break;
        };
        if (ch == '"' || ch == '\'') && (!started || current.ends_with('=')) {
            if let Some(close_idx) = find_closing_quote(&chars, index) {
                for quoted in chars.get(index.saturating_add(1)..close_idx).unwrap_or(&[]) {
                    current.push(*quoted);
                }
                started = true;
                index = close_idx.saturating_add(1);
                continue;
            }
            current.push(ch);
            started = true;
            index = index.saturating_add(1);
            continue;
        }
        if ch == ' ' || ch == '\t' {
            if !current.is_empty() {
                args.push(std::mem::take(&mut current));
            }
            started = false;
        } else {
            current.push(ch);
            started = true;
        }
        index = index.saturating_add(1);
    }

    if !current.is_empty() {
        args.push(current);
    }
    args
}

fn find_closing_quote(chars: &[char], open_idx: usize) -> Option<usize> {
    let quote = *chars.get(open_idx)?;
    let mut scan = open_idx.saturating_add(1);
    while scan < chars.len() {
        if chars.get(scan) == Some(&quote) {
            let next = chars.get(scan.saturating_add(1)).copied();
            if next.is_none() || next == Some(' ') || next == Some('\t') {
                return Some(scan);
            }
        }
        scan = scan.saturating_add(1);
    }
    None
}

/// Render a declarative [`SlashCommand`] template with parsed arguments in a single pass.
///
/// Supports `$1`, `$2`, ..., `$@`, `$ARGUMENTS`, `$@[start]`, `$@[start:len]`, `{{ARGUMENTS}}`,
/// and `{{arguments}}`. Values inserted from `args` are NEVER recursively re-substituted. If the
/// template contains no argument placeholder and `args` is non-empty, arguments are appended after
/// a blank line.
pub fn render_slash_command(command: &SlashCommand, raw_args: &str) -> String {
    let args = parse_command_args(raw_args);
    let all_args = args.join(" ");
    let (rendered, used_placeholder) = substitute_template_args(&command.body, &args, &all_args);

    if !used_placeholder && !all_args.is_empty() {
        if rendered.is_empty() {
            all_args
        } else {
            format!("{rendered}\n\n{all_args}")
        }
    } else {
        rendered
    }
}

/// Expand a `/name args` invocation if a matching declarative command exists in `commands`.
///
/// Returns `None` when `text` is not a slash invocation or matches no command in `commands`.
pub fn expand_slash_command(text: &str, commands: &[SlashCommand]) -> Option<String> {
    let invocation = parse_slash_invocation(text)?;
    let matched = commands
        .iter()
        .find(|command| command.name == invocation.name)?;
    Some(render_slash_command(matched, invocation.raw_args))
}

fn substitute_template_args(template: &str, args: &[String], all_args: &str) -> (String, bool) {
    let mut out = String::with_capacity(template.len());
    let mut used_placeholder = false;
    let bytes = template.as_bytes();
    let mut cursor: usize = 0;

    while cursor < bytes.len() {
        let rest = template.get(cursor..).unwrap_or("");

        if let Some(after_open) = rest.strip_prefix("{{") {
            if let Some(close_rel) = after_open.find("}}") {
                let inner = after_open.get(..close_rel).unwrap_or("").trim();
                if inner == "ARGUMENTS" || inner == "arguments" {
                    out.push_str(all_args);
                    used_placeholder = true;
                    cursor = cursor
                        .saturating_add(2)
                        .saturating_add(close_rel)
                        .saturating_add(2);
                    continue;
                }
            }
        }

        if rest.starts_with("$ARGUMENTS") {
            out.push_str(all_args);
            used_placeholder = true;
            cursor = cursor.saturating_add("$ARGUMENTS".len());
            continue;
        }

        if let Some(after_slice) = rest.strip_prefix("$@[") {
            if let Some(close_rel) = after_slice.find(']') {
                let spec = after_slice.get(..close_rel).unwrap_or("");
                if let Some(replacement) = eval_slice_placeholder(spec, args) {
                    out.push_str(&replacement);
                    used_placeholder = true;
                    cursor = cursor
                        .saturating_add(3)
                        .saturating_add(close_rel)
                        .saturating_add(1);
                    continue;
                }
            }
        }

        if rest.starts_with("$@") {
            out.push_str(all_args);
            used_placeholder = true;
            cursor = cursor.saturating_add(2);
            continue;
        }

        if let Some(after_dollar) = rest.strip_prefix('$') {
            let digits_len = after_dollar.bytes().take_while(u8::is_ascii_digit).count();
            if digits_len > 0 {
                let digit_str = after_dollar.get(..digits_len).unwrap_or("");
                if let Ok(one_based) = digit_str.parse::<usize>() {
                    if let Some(zero_based) = one_based.checked_sub(1) {
                        if let Some(value) = args.get(zero_based) {
                            out.push_str(value);
                        }
                    }
                    used_placeholder = true;
                    cursor = cursor.saturating_add(1).saturating_add(digits_len);
                    continue;
                }
            }
        }

        if let Some(ch) = rest.chars().next() {
            out.push(ch);
            cursor = cursor.saturating_add(ch.len_utf8());
        } else {
            break;
        }
    }

    (out, used_placeholder)
}

fn eval_slice_placeholder(spec: &str, args: &[String]) -> Option<String> {
    let (start_raw, len_raw) = match spec.split_once(':') {
        Some((start, len)) => (start, Some(len)),
        None => (spec, None),
    };
    if start_raw.is_empty() || !start_raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let start_one_based = start_raw.parse::<usize>().ok()?;
    let Some(start_idx) = start_one_based.checked_sub(1) else {
        return Some(String::new());
    };
    let tail = args.get(start_idx..).unwrap_or(&[]);
    match len_raw {
        None | Some("") => Some(tail.join(" ")),
        Some(len_str) => {
            if !len_str.bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            let count = len_str.parse::<usize>().ok()?;
            let slice = tail.get(..count.min(tail.len())).unwrap_or(&[]);
            Some(slice.join(" "))
        }
    }
}
