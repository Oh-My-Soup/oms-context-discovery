//! Shared confined filesystem scanners for instructions, skills, declarative Markdown commands,
//! and declarative Markdown agent definitions across ecosystems (`CS-37`, `CS-48`, `CS-85`, `R16`).

use std::path::{Path, PathBuf};

use oms_contracts::ContentDigest;
use oms_platform_fs_safe::{EntryKind, SafeDir, WalkConfig};

use crate::{
    ecosystem::types::{
        DeclarativeSettingsDescriptor, DiscoveredAgentDescriptor, DiscoveredCommandEntry,
        DiscoveredInstruction, DiscoveredSkillEntry, DiscoveryEcosystem, DiscoverySource,
        MAX_ECOSYSTEM_AGENTS, MAX_ECOSYSTEM_INSTRUCTIONS, redact_json_value,
    },
    frontmatter::{FrontmatterValue, parse_frontmatter},
    fs_utils::{
        DiscoveryLevel, SafeTextRead, join_fs_rel, join_rel_path, list_confined_subdir,
        open_confined_anchor, read_confined_utf8, walk_confined_subdir,
    },
};

/// Maximum nested directory depth when scanning recursive command directories.
pub(crate) const MAX_COMMAND_WALK_DEPTH: usize = 6;

/// Maximum nested directory depth when scanning instruction or agent directories.
pub(crate) const MAX_DESCRIPTOR_WALK_DEPTH: usize = 4;

/// Common bounds passed to confined ecosystem scanners.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ScanLimits {
    pub max_file_bytes: usize,
    pub max_entries_per_dir: usize,
}

/// Anchor metadata describing an ecosystem root being scanned.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SourceSpec<'scope> {
    pub anchor_dir: &'scope Path,
    pub ecosystem: DiscoveryEcosystem,
    pub level: DiscoveryLevel,
    pub origin: Option<&'scope str>,
    pub plugin_name: Option<&'scope str>,
    pub plugin_root: Option<&'scope Path>,
    pub limits: ScanLimits,
}

impl SourceSpec<'_> {
    pub(crate) fn build_source(&self, file_path: PathBuf) -> DiscoverySource {
        let mut source = DiscoverySource::new(self.ecosystem, self.level, file_path);
        if let Some(origin) = self.origin {
            source = source.with_origin(origin);
        }
        if let (Some(name), Some(root)) = (self.plugin_name, self.plugin_root) {
            source = source.with_plugin(name, root.to_path_buf());
        }
        source
    }
}

/// Read a single instruction file (`rel_path`) strictly beneath `safe_anchor`.
pub(crate) fn scan_single_instruction_file(
    safe_anchor: &SafeDir,
    spec: &SourceSpec<'_>,
    rel_path: &str,
    default_name: &str,
    out: &mut Vec<DiscoveredInstruction>,
    warnings: &mut Vec<String>,
) {
    if out.len() >= MAX_ECOSYSTEM_INSTRUCTIONS {
        return;
    }
    let full_path = join_fs_rel(spec.anchor_dir, rel_path);
    match read_confined_utf8(safe_anchor, rel_path, spec.limits.max_file_bytes) {
        SafeTextRead::Missing => {}
        SafeTextRead::Blocked { reason } => {
            warnings.push(format!(
                "blocked instruction file `{}`: {reason}",
                full_path.display()
            ));
        }
        SafeTextRead::Loaded { content, truncated } => {
            if truncated {
                warnings.push(format!(
                    "instruction file `{}` exceeded {} byte limit and was truncated",
                    full_path.display(),
                    spec.limits.max_file_bytes
                ));
            }
            if content.trim().is_empty() {
                return;
            }
            let parsed = parse_frontmatter(&content);
            for fm_warning in parsed.warnings {
                warnings.push(format!(
                    "instruction `{}`: {fm_warning}",
                    full_path.display()
                ));
            }
            let body = if parsed.body.trim().is_empty() {
                return;
            } else {
                parsed.body
            };
            let name = parsed
                .fields
                .get("name")
                .and_then(FrontmatterValue::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .unwrap_or(default_name)
                .to_owned();
            let apply_to = parsed
                .fields
                .get("applyTo")
                .or_else(|| parsed.fields.get("apply_to"))
                .and_then(FrontmatterValue::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(ToOwned::to_owned);
            let content_digest = ContentDigest::sha256_of(body.as_bytes());
            out.push(DiscoveredInstruction {
                name,
                content: body,
                content_digest,
                apply_to,
                source: spec.build_source(full_path),
            });
        }
    }
}

/// Scan all declarative Markdown instruction files inside `rel_dir` using `walk_confined`.
pub(crate) fn scan_instructions_dir(
    safe_anchor: &SafeDir,
    spec: &SourceSpec<'_>,
    rel_dir: &str,
    out: &mut Vec<DiscoveredInstruction>,
    warnings: &mut Vec<String>,
) {
    let display_dir = join_fs_rel(spec.anchor_dir, rel_dir);
    let walk_cfg = WalkConfig {
        max_depth: MAX_DESCRIPTOR_WALK_DEPTH,
        max_entries: spec.limits.max_entries_per_dir,
        follow_symlinks: false,
        include_hidden: false,
        exclude_patterns: Vec::new(),
        respect_gitignore_names: false,
    };
    let report = match walk_confined_subdir(safe_anchor, spec.anchor_dir, rel_dir, &walk_cfg) {
        Ok(Some(walk_report)) => walk_report,
        Ok(None) => return,
        Err(reason) => {
            warnings.push(format!(
                "blocked instructions directory `{}`: {reason}",
                display_dir.display()
            ));
            return;
        }
    };
    if report.truncated {
        warnings.push(format!(
            "instructions directory `{}` exceeded scan limit; truncating listing",
            display_dir.display()
        ));
    }

    let mut md_paths = Vec::new();
    for entry in report.entries {
        match entry.file_type {
            EntryKind::File if has_markdown_extension(&entry.rel_path) => {
                md_paths.push(entry.rel_path);
            }
            EntryKind::Symlink => {
                warnings.push(format!(
                    "skipping symlinked instruction `{}` under `{}`",
                    entry.rel_path,
                    display_dir.display()
                ));
            }
            EntryKind::File | EntryKind::Directory | EntryKind::Other => {}
        }
    }
    md_paths.sort();

    for entry_rel in md_paths {
        if out.len() >= MAX_ECOSYSTEM_INSTRUCTIONS {
            break;
        }
        let stem = entry_rel
            .strip_suffix(".instructions.md")
            .or_else(|| strip_markdown_extension(&entry_rel))
            .unwrap_or(&entry_rel)
            .replace('/', ":");
        let full_rel = join_rel_path(rel_dir, &entry_rel);
        scan_single_instruction_file(safe_anchor, spec, &full_rel, &stem, out, warnings);
    }
}

/// Options controlling [`scan_ecosystem_skills_dir`].
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct SkillScanOptions<'scope> {
    pub require_description: bool,
    pub include_self: bool,
    pub plugin_root_sub: Option<&'scope str>,
}

/// Scan `SKILL.md` subdirectories strictly inside `rel_dir` beneath `safe_anchor`.
pub(crate) fn scan_ecosystem_skills_dir(
    safe_anchor: &SafeDir,
    spec: &SourceSpec<'_>,
    rel_dir: &str,
    opts: SkillScanOptions<'_>,
    out: &mut Vec<DiscoveredSkillEntry>,
    warnings: &mut Vec<String>,
) {
    let display_dir = join_fs_rel(spec.anchor_dir, rel_dir);
    let entries = match list_confined_subdir(safe_anchor, rel_dir, spec.limits.max_entries_per_dir)
    {
        Ok(Some((list, truncated))) => {
            if truncated {
                warnings.push(format!(
                    "skills directory `{}` exceeded {} entries; truncating listing",
                    display_dir.display(),
                    spec.limits.max_entries_per_dir
                ));
            }
            list
        }
        Ok(None) => return,
        Err(reason) => {
            warnings.push(format!(
                "blocked skills directory `{}`: {reason}",
                display_dir.display()
            ));
            return;
        }
    };

    if opts.include_self {
        load_ecosystem_skill_entry(
            safe_anchor,
            spec,
            rel_dir,
            opts.require_description,
            opts.plugin_root_sub,
            out,
            warnings,
        );
    }

    for entry in entries {
        if entry.name.starts_with('.') {
            continue;
        }
        if entry.kind != EntryKind::Directory {
            if entry.kind == EntryKind::Symlink {
                warnings.push(format!(
                    "skipping symlinked skill entry `{}` under `{}`",
                    entry.name,
                    display_dir.display()
                ));
            }
            continue;
        }
        let skill_rel_dir = join_rel_path(rel_dir, &entry.name);
        load_ecosystem_skill_entry(
            safe_anchor,
            spec,
            &skill_rel_dir,
            opts.require_description,
            opts.plugin_root_sub,
            out,
            warnings,
        );
    }
}

fn load_ecosystem_skill_entry(
    safe_anchor: &SafeDir,
    spec: &SourceSpec<'_>,
    skill_rel_dir: &str,
    require_description: bool,
    plugin_root_sub: Option<&str>,
    out: &mut Vec<DiscoveredSkillEntry>,
    warnings: &mut Vec<String>,
) {
    let skill_dir = join_fs_rel(spec.anchor_dir, skill_rel_dir);
    let skill_file_rel = join_rel_path(skill_rel_dir, "SKILL.md");
    let skill_file = skill_dir.join("SKILL.md");

    let content = match read_confined_utf8(safe_anchor, &skill_file_rel, spec.limits.max_file_bytes)
    {
        SafeTextRead::Missing => return,
        SafeTextRead::Blocked { reason } => {
            warnings.push(format!(
                "blocked skill file `{}`: {reason}",
                skill_file.display()
            ));
            return;
        }
        SafeTextRead::Loaded { content, truncated } => {
            if truncated {
                warnings.push(format!(
                    "skill file `{}` exceeded {} bytes and was truncated",
                    skill_file.display(),
                    spec.limits.max_file_bytes
                ));
            }
            content
        }
    };

    let parsed = parse_frontmatter(&content);
    for fm_warning in parsed.warnings {
        warnings.push(format!("skill `{}`: {fm_warning}", skill_file.display()));
    }
    if parsed
        .fields
        .get("enabled")
        .and_then(FrontmatterValue::as_bool)
        == Some(false)
    {
        return;
    }

    let description = parsed
        .fields
        .get("description")
        .and_then(FrontmatterValue::as_str)
        .map_or("", str::trim)
        .to_owned();
    if require_description && description.is_empty() {
        warnings.push(format!(
            "skipping skill `{}`: missing required `description` frontmatter",
            skill_file.display()
        ));
        return;
    }

    let dir_fallback = skill_dir
        .file_name()
        .map_or_default(|name| name.to_string_lossy().into_owned());
    let name = parsed
        .fields
        .get("name")
        .and_then(FrontmatterValue::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map_or(dir_fallback, ToOwned::to_owned);

    if !is_valid_descriptor_name(&name) {
        warnings.push(format!(
            "skipping skill with invalid name `{name}` at `{}`",
            skill_file.display()
        ));
        return;
    }

    let hide = parsed
        .fields
        .get("hide")
        .and_then(FrontmatterValue::as_bool)
        .unwrap_or(false)
        || parsed
            .fields
            .get("disableModelInvocation")
            .and_then(FrontmatterValue::as_bool)
            .unwrap_or(false);

    let body = match plugin_root_sub {
        Some(root_str) => substitute_plugin_root_vars(&parsed.body, root_str),
        None => parsed.body,
    };
    let body_digest = ContentDigest::sha256_of(body.as_bytes());
    let contain_root = spec
        .plugin_root
        .map_or_else(|| spec.anchor_dir.to_path_buf(), Path::to_path_buf);

    out.push(DiscoveredSkillEntry {
        name,
        description,
        base_dir: skill_dir,
        contain_root,
        body,
        body_digest,
        hide,
        source: spec.build_source(skill_file),
    });
}

/// Options controlling [`scan_ecosystem_commands_dir`].
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct CommandScanOptions<'scope> {
    pub recursive: bool,
    pub name_prefix: Option<&'scope str>,
    pub plugin_root_sub: Option<&'scope str>,
}

/// Scan declarative Markdown slash commands inside `rel_dir` using `walk_confined` (zero
/// executable JS/TS/shell files, `R16`).
pub(crate) fn scan_ecosystem_commands_dir(
    safe_anchor: &SafeDir,
    spec: &SourceSpec<'_>,
    rel_dir: &str,
    opts: CommandScanOptions<'_>,
    out: &mut Vec<DiscoveredCommandEntry>,
    warnings: &mut Vec<String>,
) {
    let display_dir = join_fs_rel(spec.anchor_dir, rel_dir);
    let walk_cfg = WalkConfig {
        max_depth: if opts.recursive {
            MAX_COMMAND_WALK_DEPTH
        } else {
            1
        },
        max_entries: spec.limits.max_entries_per_dir,
        follow_symlinks: false,
        include_hidden: false,
        exclude_patterns: Vec::new(),
        respect_gitignore_names: false,
    };
    let report = match walk_confined_subdir(safe_anchor, spec.anchor_dir, rel_dir, &walk_cfg) {
        Ok(Some(walk_report)) => walk_report,
        Ok(None) => return,
        Err(reason) => {
            warnings.push(format!(
                "blocked commands directory `{}`: {reason}",
                display_dir.display()
            ));
            return;
        }
    };
    if report.truncated {
        warnings.push(format!(
            "commands directory `{}` exceeded scan limit; truncating listing",
            display_dir.display()
        ));
    }

    let mut md_paths = Vec::new();
    for entry in report.entries {
        match entry.file_type {
            EntryKind::File if has_markdown_extension(&entry.rel_path) => {
                md_paths.push(entry.rel_path);
            }
            EntryKind::Symlink => {
                warnings.push(format!(
                    "skipping symlinked command `{}` under `{}`",
                    entry.rel_path,
                    display_dir.display()
                ));
            }
            EntryKind::File | EntryKind::Directory | EntryKind::Other => {}
        }
    }
    md_paths.sort();

    let mut root_entries = Vec::new();
    let mut nested_entries = Vec::new();
    for entry_rel in md_paths {
        let Some(without_ext) = strip_markdown_extension(&entry_rel) else {
            continue;
        };
        let full_rel = join_rel_path(rel_dir, &entry_rel);
        let file_path = join_fs_rel(spec.anchor_dir, &full_rel);
        match read_confined_utf8(safe_anchor, &full_rel, spec.limits.max_file_bytes) {
            SafeTextRead::Missing => {}
            SafeTextRead::Blocked { reason } => {
                warnings.push(format!(
                    "blocked command file `{}`: {reason}",
                    file_path.display()
                ));
            }
            SafeTextRead::Loaded { content, truncated } => {
                if truncated {
                    warnings.push(format!(
                        "command file `{}` exceeded {} bytes and was truncated",
                        file_path.display(),
                        spec.limits.max_file_bytes
                    ));
                }
                if without_ext.contains('/') {
                    let alias = without_ext.replace('/', ":");
                    let leaf = without_ext
                        .rsplit_once('/')
                        .map_or(without_ext, |(_, tail)| tail);
                    nested_entries.push((leaf.to_owned(), alias, content, file_path));
                } else {
                    root_entries.push((without_ext.to_owned(), content, file_path));
                }
            }
        }
    }

    for (raw_name, content, file_path) in root_entries {
        let final_name = match opts.name_prefix {
            Some(prefix) => format!("{prefix}:{raw_name}"),
            None => raw_name,
        };
        out.push(build_command_entry(
            &final_name,
            &content,
            spec.build_source(file_path),
            opts.plugin_root_sub,
            warnings,
        ));
    }

    for (leaf, alias, content, file_path) in nested_entries {
        let leaf_name = match opts.name_prefix {
            Some(prefix) => format!("{prefix}:{leaf}"),
            None => leaf,
        };
        let alias_name = match opts.name_prefix {
            Some(prefix) => format!("{prefix}:{alias}"),
            None => alias,
        };
        out.push(build_command_entry(
            &leaf_name,
            &content,
            spec.build_source(file_path.clone()),
            opts.plugin_root_sub,
            warnings,
        ));
        let mut aliased = build_command_entry(
            &alias_name,
            &content,
            spec.build_source(file_path),
            opts.plugin_root_sub,
            warnings,
        );
        aliased.name = alias_name;
        out.push(aliased);
    }
}

pub(crate) fn build_command_entry(
    fallback_name: &str,
    raw_content: &str,
    source: DiscoverySource,
    plugin_root_sub: Option<&str>,
    warnings: &mut Vec<String>,
) -> DiscoveredCommandEntry {
    let parsed = parse_frontmatter(raw_content);
    for fm_warning in parsed.warnings {
        warnings.push(format!("command `{fallback_name}`: {fm_warning}"));
    }
    let name = parsed
        .fields
        .get("name")
        .and_then(FrontmatterValue::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty() && !value.chars().any(char::is_whitespace))
        .unwrap_or(fallback_name)
        .to_owned();
    let body = match plugin_root_sub {
        Some(root_str) => substitute_plugin_root_vars(&parsed.body, root_str),
        None => parsed.body,
    };
    let fm_desc = parsed
        .fields
        .get("description")
        .and_then(FrontmatterValue::as_str)
        .map_or("", str::trim);
    let description = derive_concise_description(fm_desc, &body);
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
    let content_digest = ContentDigest::sha256_of(body.as_bytes());
    DiscoveredCommandEntry {
        name,
        description,
        argument_hint,
        body,
        side,
        content_digest,
        source,
    }
}

/// Scan declarative Markdown agent definitions inside `rel_dir` beneath `safe_anchor`.
pub(crate) fn scan_agents_dir(
    safe_anchor: &SafeDir,
    spec: &SourceSpec<'_>,
    rel_dir: &str,
    strip_claude_model_dialect: bool,
    plugin_root_sub: Option<&str>,
    out: &mut Vec<DiscoveredAgentDescriptor>,
    warnings: &mut Vec<String>,
) {
    let display_dir = join_fs_rel(spec.anchor_dir, rel_dir);
    let walk_cfg = WalkConfig {
        max_depth: MAX_DESCRIPTOR_WALK_DEPTH,
        max_entries: spec.limits.max_entries_per_dir,
        follow_symlinks: false,
        include_hidden: false,
        exclude_patterns: Vec::new(),
        respect_gitignore_names: false,
    };
    let report = match walk_confined_subdir(safe_anchor, spec.anchor_dir, rel_dir, &walk_cfg) {
        Ok(Some(walk_report)) => walk_report,
        Ok(None) => return,
        Err(reason) => {
            warnings.push(format!(
                "blocked agents directory `{}`: {reason}",
                display_dir.display()
            ));
            return;
        }
    };
    if report.truncated {
        warnings.push(format!(
            "agents directory `{}` exceeded scan limit; truncating listing",
            display_dir.display()
        ));
    }

    let mut md_paths = Vec::new();
    for entry in report.entries {
        match entry.file_type {
            EntryKind::File if has_markdown_extension(&entry.rel_path) => {
                md_paths.push(entry.rel_path);
            }
            EntryKind::Symlink => {
                warnings.push(format!(
                    "skipping symlinked agent definition `{}` under `{}`",
                    entry.rel_path,
                    display_dir.display()
                ));
            }
            EntryKind::File | EntryKind::Directory | EntryKind::Other => {}
        }
    }
    md_paths.sort();

    for entry_rel in md_paths {
        if out.len() >= MAX_ECOSYSTEM_AGENTS {
            break;
        }
        let Some(without_ext) = strip_markdown_extension(&entry_rel) else {
            continue;
        };
        let fallback_name = without_ext.replace('/', ":");
        let full_rel = join_rel_path(rel_dir, &entry_rel);
        let file_path = join_fs_rel(spec.anchor_dir, &full_rel);
        match read_confined_utf8(safe_anchor, &full_rel, spec.limits.max_file_bytes) {
            SafeTextRead::Missing => {}
            SafeTextRead::Blocked { reason } => {
                warnings.push(format!(
                    "blocked agent definition `{}`: {reason}",
                    file_path.display()
                ));
            }
            SafeTextRead::Loaded { content, truncated } => {
                if truncated {
                    warnings.push(format!(
                        "agent definition `{}` exceeded {} bytes and was truncated",
                        file_path.display(),
                        spec.limits.max_file_bytes
                    ));
                }
                if let Some(agent) = parse_agent_markdown(
                    &fallback_name,
                    &content,
                    spec.build_source(file_path),
                    strip_claude_model_dialect,
                    plugin_root_sub,
                    warnings,
                ) {
                    out.push(agent);
                }
            }
        }
    }
}

fn parse_agent_markdown(
    fallback_name: &str,
    raw_content: &str,
    source: DiscoverySource,
    strip_claude_model_dialect: bool,
    plugin_root_sub: Option<&str>,
    warnings: &mut Vec<String>,
) -> Option<DiscoveredAgentDescriptor> {
    let parsed = parse_frontmatter(raw_content);
    for fm_warning in parsed.warnings {
        warnings.push(format!("agent `{fallback_name}`: {fm_warning}"));
    }
    if parsed
        .fields
        .get("enabled")
        .and_then(FrontmatterValue::as_bool)
        == Some(false)
    {
        return None;
    }

    let name = parsed
        .fields
        .get("name")
        .and_then(FrontmatterValue::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty() && !value.chars().any(char::is_whitespace))
        .unwrap_or(fallback_name)
        .to_owned();

    let system_prompt = match plugin_root_sub {
        Some(root_str) => substitute_plugin_root_vars(&parsed.body, root_str),
        None => parsed.body,
    };
    if system_prompt.trim().is_empty() {
        return None;
    }

    let fm_desc = parsed
        .fields
        .get("description")
        .and_then(FrontmatterValue::as_str)
        .map_or("", str::trim);
    let description = derive_concise_description(fm_desc, &system_prompt);

    let raw_models = parse_csv_or_list(parsed.fields.get("model"));
    let (models, claude_model_dialect_stripped) =
        if strip_claude_model_dialect && !raw_models.is_empty() {
            (Vec::new(), true)
        } else {
            (raw_models, false)
        };

    let tools = parse_csv_or_list(parsed.fields.get("tools"));
    let skills = parse_optional_allowlist(parsed.fields.get("skills"));
    let mcp_servers = parse_optional_mcp_allowlist(parsed.fields.get("mcp"));
    let thinking_level = parsed
        .fields
        .get("thinkingLevel")
        .or_else(|| parsed.fields.get("thinking_level"))
        .or_else(|| parsed.fields.get("effort"))
        .and_then(FrontmatterValue::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned);
    let spawns = parsed
        .fields
        .get("spawns")
        .and_then(FrontmatterValue::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned);

    let content_digest = ContentDigest::sha256_of(system_prompt.as_bytes());
    Some(DiscoveredAgentDescriptor {
        name,
        description,
        models,
        tools,
        skills,
        mcp_servers,
        thinking_level,
        spawns,
        claude_model_dialect_stripped,
        system_prompt,
        content_digest,
        source,
    })
}

/// Build a redacted [`DeclarativeSettingsDescriptor`] from a parsed JSON object value.
pub(crate) fn build_declarative_settings(
    format: &str,
    raw_content: &str,
    parsed_json: &serde_json::Value,
    source: DiscoverySource,
) -> Option<DeclarativeSettingsDescriptor> {
    let map = parsed_json.as_object()?;
    let mut top_level_keys: Vec<String> = map.keys().cloned().collect();
    top_level_keys.sort();
    let redacted_data = redact_json_value(parsed_json);
    let content_digest = ContentDigest::sha256_of(raw_content.as_bytes());
    Some(DeclarativeSettingsDescriptor {
        format: format.to_owned(),
        top_level_keys,
        redacted_data,
        content_digest,
        source,
    })
}

/// Open `anchor_dir` via [`open_confined_anchor`], logging a warning if blocked.
pub(crate) fn open_anchor_or_warn(
    anchor_dir: &Path,
    label: &str,
    warnings: &mut Vec<String>,
) -> Option<SafeDir> {
    match open_confined_anchor(anchor_dir) {
        Ok(Some(opened)) => Some(opened),
        Ok(None) => None,
        Err(reason) => {
            warnings.push(format!(
                "blocked {label} directory `{}`: {reason}",
                anchor_dir.display()
            ));
            None
        }
    }
}

/// Single-pass non-recursive substitution for `${CLAUDE_PLUGIN_ROOT}` and `${OMS_PLUGIN_ROOT}`.
pub(crate) fn substitute_plugin_root_vars(input: &str, plugin_root: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut cursor: usize = 0;

    while cursor < input.len() {
        let rest = input.get(cursor..).unwrap_or("");
        if rest.starts_with("${CLAUDE_PLUGIN_ROOT}") {
            out.push_str(plugin_root);
            cursor = cursor.saturating_add("${CLAUDE_PLUGIN_ROOT}".len());
            continue;
        }
        if rest.starts_with("${OMS_PLUGIN_ROOT}") {
            out.push_str(plugin_root);
            cursor = cursor.saturating_add("${OMS_PLUGIN_ROOT}".len());
            continue;
        }
        if let Some(ch) = rest.chars().next() {
            out.push(ch);
            cursor = cursor.saturating_add(ch.len_utf8());
        } else {
            break;
        }
    }
    out
}

/// Derive a concise single-line description from frontmatter or first non-empty body line.
pub(crate) fn derive_concise_description(frontmatter_desc: &str, body: &str) -> String {
    if !frontmatter_desc.is_empty() {
        return frontmatter_desc.to_owned();
    }
    let Some(first_line) = body.lines().map(str::trim).find(|line| !line.is_empty()) else {
        return String::new();
    };
    if first_line.chars().count() <= 60 {
        first_line.to_owned()
    } else {
        let clipped: String = first_line.chars().take(60).collect();
        format!("{clipped}...")
    }
}

fn parse_csv_or_list(value: Option<&FrontmatterValue>) -> Vec<String> {
    let Some(val) = value else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in val.to_string_list() {
        for piece in item.split(',') {
            let trimmed = piece.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.to_owned());
            }
        }
    }
    out
}

fn parse_optional_allowlist(value: Option<&FrontmatterValue>) -> Option<Vec<String>> {
    let val = value?;
    match val {
        FrontmatterValue::Bool(true) => None,
        FrontmatterValue::Bool(false) => Some(Vec::new()),
        FrontmatterValue::String(text) => {
            let trimmed = text.trim();
            if trimmed == "*" {
                None
            } else if trimmed.eq_ignore_ascii_case("none") || trimmed.is_empty() {
                Some(Vec::new())
            } else {
                Some(parse_csv_or_list(Some(val)))
            }
        }
        FrontmatterValue::List(_) => Some(parse_csv_or_list(Some(val))),
    }
}

fn parse_optional_mcp_allowlist(value: Option<&FrontmatterValue>) -> Option<Vec<String>> {
    parse_optional_allowlist(value)
}

pub(crate) fn has_markdown_extension(rel_path: &str) -> bool {
    Path::new(rel_path)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("md"))
}

pub(crate) fn strip_markdown_extension(rel_path: &str) -> Option<&str> {
    if !has_markdown_extension(rel_path) {
        return None;
    }
    let stem_len = rel_path.len().checked_sub(3)?;
    rel_path.get(..stem_len)
}

pub(crate) fn is_valid_descriptor_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
        && name != "."
        && name != ".."
        && !name.contains("..")
}
