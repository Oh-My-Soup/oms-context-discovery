//! Confined scanner and Markdown frontmatter parser for declarative agent definitions
//! (`agents/*.md`) across ecosystems (`CS-37`, `CS-48`, `R16`).

use oms_contracts::ContentDigest;
use oms_platform_fs_safe::{EntryKind, SafeDir, WalkConfig};

use crate::{
    ecosystem::{
        scan::{
            MAX_DESCRIPTOR_WALK_DEPTH, SourceSpec, derive_concise_description,
            has_markdown_extension, is_valid_command_or_agent_name, strip_markdown_extension,
            substitute_plugin_root_vars,
        },
        types::{DiscoveredAgentDescriptor, DiscoverySource, MAX_ECOSYSTEM_AGENTS},
    },
    frontmatter::{FrontmatterValue, parse_frontmatter},
    fs_utils::{
        SafeTextRead, join_fs_rel, join_rel_path, read_confined_utf8, walk_confined_subdir,
    },
};

/// Scan declarative Markdown agent definitions inside `rel_dir` beneath `safe_anchor`.
pub(in crate::ecosystem) fn scan_agents_dir(
    safe_anchor: &SafeDir,
    spec: &SourceSpec<'_>,
    rel_dir: &str,
    strip_claude_model_dialect: bool,
    plugin_root_sub: Option<&str>,
    out: &mut Vec<DiscoveredAgentDescriptor>,
    warnings: &mut Vec<String>,
) {
    if out.len() >= MAX_ECOSYSTEM_AGENTS {
        return;
    }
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

    let name = match parsed
        .fields
        .get("name")
        .and_then(FrontmatterValue::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        Some(fm_name) if is_valid_command_or_agent_name(fm_name) => fm_name.to_owned(),
        Some(fm_name) => {
            warnings.push(format!(
                "agent `{fallback_name}`: ignoring invalid frontmatter `name` `{fm_name}`"
            ));
            fallback_name.to_owned()
        }
        None => fallback_name.to_owned(),
    };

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
