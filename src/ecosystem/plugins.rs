//! Declarative plugin & extension-package discovery (`agent-plugins`, `claude-plugins`, and
//! `oms-plugins`) (`CS-34`, `CS-37`, `CS-48`, `R13`, `R16`).
//!
//! Purely declarative: NEVER loads or executes `.js`, `.ts`, `.sh`, or binary hooks/tools.
//! Every plugin directory and manifest-declared path is strictly confined through `SafeDir` and
//! `validate_relative_path`.

mod roots;

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

use oms_platform_fs_safe::{EntryKind, SafeDir, validate_relative_path};

use self::roots::{CandidatePluginRoot, collect_candidate_roots};
use crate::{
    ecosystem::{
        agent_plugins::{
            AgentPluginLoadContext, AgentPluginRootStatus, classify_agent_plugin_root,
            compute_agent_plugin_data_dir, load_agent_plugin_components,
        },
        mcp_json::{McpParseOptions, load_mcp_json_file, parse_mcp_server_map},
        scan::{
            CommandScanOptions, ScanLimits, SkillScanOptions, SourceSpec, is_valid_descriptor_name,
            open_anchor_or_warn, scan_agents_dir, scan_ecosystem_commands_dir,
            scan_ecosystem_skills_dir,
        },
        types::{
            DiscoveredAgentDescriptor, DiscoveredCommandEntry, DiscoveredSkillEntry,
            DiscoveryEcosystem, MAX_ECOSYSTEM_PLUGINS, McpServerDescriptor, PluginComponentKind,
            PluginManifestDescriptor, PluginManifestFormat,
        },
    },
    fs_utils::{DiscoveryContext, SafeTextRead, forward_slash_display, read_confined_utf8},
    prompts::{PromptTemplate, scan_prompt_templates_dir},
};

/// Maximum number of plugin roots inspected across registries, `--plugin-dir`, and extensions.
pub const MAX_PLUGIN_ROOTS: usize = 128;

/// Collected declarative artifacts from `oms-plugins`, `agent-plugins`, and `claude-plugins`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginsEcosystemOutput {
    /// Discovered plugin & extension package manifests.
    pub manifests: Vec<PluginManifestDescriptor>,
    /// Discovered plugin skills.
    pub skills: Vec<DiscoveredSkillEntry>,
    /// Discovered declarative Markdown slash commands.
    pub commands: Vec<DiscoveredCommandEntry>,
    /// Discovered reusable prompt templates (`oms-plugins` `prompts/`).
    pub prompts: Vec<PromptTemplate>,
    /// Discovered declarative Markdown agent definitions (`agents/`).
    pub agents: Vec<DiscoveredAgentDescriptor>,
    /// Discovered declarative MCP server descriptors.
    pub mcp_servers: Vec<McpServerDescriptor>,
    /// Non-fatal warnings (invalid Agent Plugins, symlink escapes, malformed JSON).
    pub warnings: Vec<String>,
}

/// Input options selecting which plugin roots and ecosystems to discover.
#[derive(Debug, Clone)]
pub(super) struct PluginDiscoveryOptions<'scope> {
    pub(super) ecosystems: &'scope BTreeSet<DiscoveryEcosystem>,
    pub(super) include_user_scopes: bool,
    pub(super) plugin_dirs: &'scope [PathBuf],
    pub(super) extension_roots: &'scope [PathBuf],
    pub(super) limits: ScanLimits,
}

/// Discover declarative plugin manifests, skills, commands, prompts, agents, and MCP servers
/// across `oms-plugins`, `agent-plugins`, and `claude-plugins`.
pub(super) fn discover_plugins_provider(
    ctx: &DiscoveryContext,
    opts: &PluginDiscoveryOptions<'_>,
) -> PluginsEcosystemOutput {
    let mut output = PluginsEcosystemOutput::default();
    let candidates = collect_candidate_roots(ctx, opts, &mut output.warnings);

    let plugins_base_dir = ctx.home.as_ref().map_or_else(
        || ctx.cwd.join(".oms").join("plugins"),
        |home| home.join(".oms").join("plugins"),
    );

    let enable_oms_plugins = opts.ecosystems.contains(&DiscoveryEcosystem::OmsPlugins);
    let enable_agent_plugins = opts.ecosystems.contains(&DiscoveryEcosystem::AgentPlugins);
    let enable_claude_plugins = opts.ecosystems.contains(&DiscoveryEcosystem::ClaudePlugins);

    for candidate in candidates {
        if output.manifests.len() >= MAX_ECOSYSTEM_PLUGINS {
            output.warnings.push(format!(
                "plugin manifest limit ({MAX_ECOSYSTEM_PLUGINS}) reached; skipping remaining roots"
            ));
            break;
        }
        let Some(safe_root) =
            open_anchor_or_warn(&candidate.path, "plugin root", &mut output.warnings)
        else {
            continue;
        };

        let status = classify_agent_plugin_root(&safe_root, opts.limits.max_file_bytes);
        let legacy_portable_allowed = match &status {
            AgentPluginRootStatus::None => true,
            AgentPluginRootStatus::Invalid { reason } => {
                if enable_agent_plugins {
                    output.warnings.push(format!(
                        "[agent-plugins] rejected plugin at `{}`: {reason}",
                        candidate.path.display()
                    ));
                }
                // Fatally invalid Agent Plugins are rejected across ALL providers (Agent Plugins 1.0.0 §11.3).
                continue;
            }
            AgentPluginRootStatus::Standard { manifest, warnings } => {
                if enable_agent_plugins {
                    for warn in warnings {
                        output
                            .warnings
                            .push(format!("[agent-plugins] `{}`: {warn}", manifest.name));
                    }
                    let instance_key = candidate.plugin_id.as_ref().map_or_else(
                        || format!("dir:{}", forward_slash_display(&candidate.path)),
                        |id| format!("{id}#{}", candidate.level.as_str()),
                    );
                    let data_dir = compute_agent_plugin_data_dir(
                        &plugins_base_dir,
                        &manifest.name,
                        &instance_key,
                    );
                    let load_ctx = AgentPluginLoadContext {
                        safe_root: &safe_root,
                        root_dir: &candidate.path,
                        plugin_data_dir: &data_dir,
                        level: candidate.level,
                        origin: Some(&candidate.origin),
                        plugin_id: candidate.plugin_id.as_deref(),
                        manifest,
                        limits: opts.limits,
                    };
                    load_agent_plugin_components(
                        &load_ctx,
                        &mut output.skills,
                        &mut output.mcp_servers,
                        &mut output.manifests,
                        &mut output.warnings,
                    );
                }
                false
            }
        };

        if candidate.from_extension && enable_oms_plugins {
            load_oms_extension_package(
                &safe_root,
                &candidate,
                legacy_portable_allowed,
                opts.limits,
                &mut output,
            );
        }

        if candidate.from_marketplace && enable_claude_plugins {
            load_claude_marketplace_plugin(
                &safe_root,
                &candidate,
                legacy_portable_allowed,
                opts.limits,
                &mut output,
            );
        }
    }

    output
}

fn load_oms_extension_package(
    safe_root: &SafeDir,
    candidate: &CandidatePluginRoot,
    portable_allowed: bool,
    limits: ScanLimits,
    output: &mut PluginsEcosystemOutput,
) {
    let root_str = forward_slash_display(&candidate.path);
    let spec = SourceSpec {
        anchor_dir: &candidate.path,
        ecosystem: DiscoveryEcosystem::OmsPlugins,
        level: candidate.level,
        origin: Some(&candidate.origin),
        plugin_name: Some(&candidate.plugin_name),
        plugin_root: Some(&candidate.path),
        limits,
    };

    let mut components = BTreeSet::new();

    if portable_allowed {
        let before = output.skills.len();
        scan_ecosystem_skills_dir(
            safe_root,
            &spec,
            "skills",
            SkillScanOptions {
                require_description: true,
                include_self: false,
                plugin_root_sub: Some(&root_str),
            },
            &mut output.skills,
            &mut output.warnings,
        );
        if output.skills.len() > before {
            components.insert(PluginComponentKind::Skills);
        }

        let mcp_before = output.mcp_servers.len();
        for mcp_file in [".mcp.json", "mcp.json"] {
            load_mcp_json_file(
                safe_root,
                &spec,
                mcp_file,
                false,
                McpParseOptions {
                    name_prefix: None,
                    plugin_root_sub: Some(&root_str),
                    stdio_base_dir: Some(&candidate.path),
                    min_timeout_ms: None,
                },
                &mut output.mcp_servers,
                &mut output.warnings,
            );
        }
        if output.mcp_servers.len() > mcp_before {
            components.insert(PluginComponentKind::McpServers);
        }
    }

    let cmd_before = output.commands.len();
    scan_ecosystem_commands_dir(
        safe_root,
        &spec,
        "commands",
        CommandScanOptions {
            recursive: false,
            name_prefix: None,
            plugin_root_sub: Some(&root_str),
        },
        &mut output.commands,
        &mut output.warnings,
    );
    if output.commands.len() > cmd_before {
        components.insert(PluginComponentKind::Commands);
    }

    let prompt_before = output.prompts.len();
    scan_prompt_templates_dir(
        safe_root,
        &spec,
        "prompts",
        &mut output.prompts,
        &mut output.warnings,
    );
    if output.prompts.len() > prompt_before {
        components.insert(PluginComponentKind::Prompts);
    }

    let agent_before = output.agents.len();
    scan_agents_dir(
        safe_root,
        &spec,
        "agents",
        false,
        Some(&root_str),
        &mut output.agents,
        &mut output.warnings,
    );
    if output.agents.len() > agent_before {
        components.insert(PluginComponentKind::Agents);
    }

    if safe_root
        .stat_entry("rules")
        .is_ok_and(|info| info.kind == EntryKind::Directory)
    {
        components.insert(PluginComponentKind::Rules);
    }

    // Read declarative package.json metadata if present (NEVER executing JS/TS entrypoints!).
    let pkg_meta = read_declarative_package_json(
        safe_root,
        &candidate.path,
        limits.max_file_bytes,
        &mut output.warnings,
    )
    .unwrap_or_else(|| PackageJsonMeta {
        name: candidate.plugin_name.clone(),
        version: candidate.version.clone(),
        description: None,
        license: None,
        manifest_path: candidate.path.clone(),
    });

    if portable_allowed || !components.is_empty() {
        output.manifests.push(PluginManifestDescriptor {
            name: pkg_meta.name,
            plugin_id: candidate.plugin_id.clone(),
            version: pkg_meta.version,
            description: pkg_meta.description,
            license: pkg_meta.license,
            homepage: None,
            repository: None,
            keywords: Vec::new(),
            schema_url: None,
            format: PluginManifestFormat::OmsExtensionPackage,
            plugin_root: candidate.path.clone(),
            components,
            source: spec.build_source(pkg_meta.manifest_path),
        });
    }
}

struct PackageJsonMeta {
    name: String,
    version: Option<String>,
    description: Option<String>,
    license: Option<String>,
    manifest_path: PathBuf,
}

fn read_declarative_package_json(
    safe_root: &SafeDir,
    root_dir: &Path,
    max_file_bytes: usize,
    warnings: &mut Vec<String>,
) -> Option<PackageJsonMeta> {
    let SafeTextRead::Loaded { content, truncated } =
        read_confined_utf8(safe_root, "package.json", max_file_bytes)
    else {
        return None;
    };
    if truncated {
        return None;
    }
    let parsed: serde_json::Value = serde_json::from_str(&content).ok()?;
    let obj = parsed.as_object()?;
    let manifest_path = root_dir.join("package.json");
    let raw_name = obj
        .get("name")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|val| !val.is_empty())?;
    if !is_valid_package_json_name(raw_name) {
        warnings.push(format!(
            "[oms-plugins] ignoring invalid package.json `name` {raw_name:?} in `{}`",
            manifest_path.display()
        ));
        return None;
    }
    let name = raw_name.to_owned();
    let version = obj
        .get("version")
        .and_then(serde_json::Value::as_str)
        .map(ToOwned::to_owned);
    let description = obj
        .get("description")
        .and_then(serde_json::Value::as_str)
        .map(ToOwned::to_owned);
    let license = obj
        .get("license")
        .and_then(serde_json::Value::as_str)
        .map(ToOwned::to_owned);
    Some(PackageJsonMeta {
        name,
        version,
        description,
        license,
        manifest_path,
    })
}

fn is_valid_package_json_name(name: &str) -> bool {
    if name.is_empty()
        || name.len() > 214
        || name.contains('\0')
        || name.contains('\\')
        || name.contains("..")
        || name.chars().any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return false;
    }
    if let Some(after_at) = name.strip_prefix('@') {
        let Some((scope, pkg)) = after_at.split_once('/') else {
            return false;
        };
        is_valid_package_segment(scope) && !scope.contains('@') && is_valid_package_segment(pkg)
    } else {
        is_valid_package_segment(name)
    }
}

fn is_valid_package_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment != "."
        && segment != ".."
        && !segment.contains('/')
        && !segment.contains('\\')
        && !segment.contains("..")
}

fn load_claude_marketplace_plugin(
    safe_root: &SafeDir,
    candidate: &CandidatePluginRoot,
    portable_allowed: bool,
    limits: ScanLimits,
    output: &mut PluginsEcosystemOutput,
) {
    let root_str = forward_slash_display(&candidate.path);
    let spec = SourceSpec {
        anchor_dir: &candidate.path,
        ecosystem: DiscoveryEcosystem::ClaudePlugins,
        level: candidate.level,
        origin: Some(&candidate.origin),
        plugin_name: Some(&candidate.plugin_name),
        plugin_root: Some(&candidate.path),
        limits,
    };

    let oms_manifest =
        read_json_object_confined(safe_root, ".oms-plugin/plugin.json", limits.max_file_bytes);
    let claude_manifest = read_json_object_confined(
        safe_root,
        ".claude-plugin/plugin.json",
        limits.max_file_bytes,
    );
    let marketplace_manifest =
        read_marketplace_root_manifest(safe_root, &candidate.plugin_name, limits.max_file_bytes);
    let active_manifest = oms_manifest.as_ref().or(claude_manifest.as_ref());
    let uses_claude_dialect =
        oms_manifest.is_none() && portable_allowed && claude_manifest.is_some();

    let format = if oms_manifest.is_some() {
        PluginManifestFormat::OmsPlugin
    } else {
        PluginManifestFormat::ClaudePlugin
    };
    let manifest_file_path = if oms_manifest.is_some() {
        candidate.path.join(".oms-plugin").join("plugin.json")
    } else if claude_manifest.is_some() {
        candidate.path.join(".claude-plugin").join("plugin.json")
    } else {
        candidate.path.clone()
    };

    let mut components = BTreeSet::new();

    if portable_allowed {
        let skill_dirs = resolve_manifest_rel_dirs(
            active_manifest,
            marketplace_manifest.as_ref(),
            &["skills"],
            "skills",
            marketplace_manifest.is_none(),
            &candidate.plugin_name,
            &mut output.warnings,
        );
        let skills_before = output.skills.len();
        let has_default_skills_dir = safe_root
            .stat_entry("skills")
            .is_ok_and(|info| info.kind == EntryKind::Directory);
        let has_root_skill_md = safe_root
            .stat_entry("SKILL.md")
            .is_ok_and(|info| info.kind == EntryKind::File);

        let skill_scan_opts = SkillScanOptions {
            require_description: false,
            include_self: true,
            plugin_root_sub: Some(&root_str),
        };
        if skill_dirs.declared {
            for rel_dir in &skill_dirs.dirs {
                scan_ecosystem_skills_dir(
                    safe_root,
                    &spec,
                    rel_dir,
                    skill_scan_opts,
                    &mut output.skills,
                    &mut output.warnings,
                );
            }
        } else if !has_default_skills_dir && has_root_skill_md {
            scan_ecosystem_skills_dir(
                safe_root,
                &spec,
                "",
                skill_scan_opts,
                &mut output.skills,
                &mut output.warnings,
            );
        } else {
            scan_ecosystem_skills_dir(
                safe_root,
                &spec,
                "skills",
                skill_scan_opts,
                &mut output.skills,
                &mut output.warnings,
            );
        }
        if output.skills.len() > skills_before {
            components.insert(PluginComponentKind::Skills);
        }

        let mcps_before = output.mcp_servers.len();
        load_claude_plugin_mcp(
            &ClaudePluginMcpCtx {
                safe_root,
                spec: &spec,
                active_manifest,
                manifest_file_path: &manifest_file_path,
                plugin_name: &candidate.plugin_name,
                root_str: &root_str,
            },
            &mut output.mcp_servers,
            &mut output.warnings,
        );
        if output.mcp_servers.len() > mcps_before {
            components.insert(PluginComponentKind::McpServers);
        }
    }

    let cmd_dirs = resolve_manifest_rel_dirs(
        active_manifest,
        None,
        &["commands", "slash-commands"],
        "commands",
        false,
        &candidate.plugin_name,
        &mut output.warnings,
    );
    let cmds_before = output.commands.len();
    for rel_dir in &cmd_dirs.dirs {
        scan_ecosystem_commands_dir(
            safe_root,
            &spec,
            rel_dir,
            CommandScanOptions {
                recursive: false,
                name_prefix: Some(&candidate.plugin_name),
                plugin_root_sub: Some(&root_str),
            },
            &mut output.commands,
            &mut output.warnings,
        );
    }
    if output.commands.len() > cmds_before {
        components.insert(PluginComponentKind::Commands);
    }

    let agents_before = output.agents.len();
    scan_agents_dir(
        safe_root,
        &spec,
        "agents",
        uses_claude_dialect,
        Some(&root_str),
        &mut output.agents,
        &mut output.warnings,
    );
    if output.agents.len() > agents_before {
        components.insert(PluginComponentKind::Agents);
    }

    if safe_root
        .stat_entry("rules")
        .is_ok_and(|info| info.kind == EntryKind::Directory)
    {
        components.insert(PluginComponentKind::Rules);
    }

    if portable_allowed || !components.is_empty() {
        let name = match active_manifest
            .and_then(|obj| obj.get("name"))
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|val| !val.is_empty())
        {
            Some(manifest_name) if is_valid_descriptor_name(manifest_name) => {
                manifest_name.to_owned()
            }
            Some(manifest_name) => {
                output.warnings.push(format!(
                    "[claude-plugins] ignoring invalid manifest `name` `{manifest_name}` for `{}`",
                    candidate.plugin_name
                ));
                candidate.plugin_name.clone()
            }
            None => candidate.plugin_name.clone(),
        };
        let version = active_manifest
            .and_then(|obj| obj.get("version"))
            .and_then(serde_json::Value::as_str)
            .map(ToOwned::to_owned)
            .or_else(|| candidate.version.clone());

        output.manifests.push(PluginManifestDescriptor {
            name,
            plugin_id: candidate.plugin_id.clone(),
            version,
            description: active_manifest
                .and_then(|obj| obj.get("description"))
                .and_then(serde_json::Value::as_str)
                .map(ToOwned::to_owned),
            license: active_manifest
                .and_then(|obj| obj.get("license"))
                .and_then(serde_json::Value::as_str)
                .map(ToOwned::to_owned),
            homepage: active_manifest
                .and_then(|obj| obj.get("homepage"))
                .and_then(serde_json::Value::as_str)
                .map(ToOwned::to_owned),
            repository: active_manifest
                .and_then(|obj| obj.get("repository"))
                .and_then(serde_json::Value::as_str)
                .map(ToOwned::to_owned),
            keywords: active_manifest
                .and_then(|obj| obj.get("keywords"))
                .and_then(serde_json::Value::as_array)
                .map_or_default(|arr| {
                    arr.iter()
                        .filter_map(serde_json::Value::as_str)
                        .map(ToOwned::to_owned)
                        .collect()
                }),
            schema_url: None,
            format,
            plugin_root: candidate.path.clone(),
            components,
            source: spec.build_source(manifest_file_path),
        });
    }
}

fn read_marketplace_root_manifest(
    safe_root: &SafeDir,
    plugin_name: &str,
    max_file_bytes: usize,
) -> Option<serde_json::Map<String, serde_json::Value>> {
    for rel in [
        "marketplace.json",
        ".oms-plugin/marketplace.json",
        ".claude-plugin/marketplace.json",
    ] {
        let Some(catalog) = read_json_object_confined(safe_root, rel, max_file_bytes) else {
            continue;
        };
        let Some(entries) = catalog.get("plugins").and_then(serde_json::Value::as_array) else {
            continue;
        };
        for entry in entries {
            let Some(obj) = entry.as_object() else {
                continue;
            };
            if obj.get("name").and_then(serde_json::Value::as_str) == Some(plugin_name)
                && obj.get("source").and_then(serde_json::Value::as_str) == Some("./")
            {
                return Some(obj.clone());
            }
        }
    }
    None
}

struct ClaudePluginMcpCtx<'scope> {
    safe_root: &'scope SafeDir,
    spec: &'scope SourceSpec<'scope>,
    active_manifest: Option<&'scope serde_json::Map<String, serde_json::Value>>,
    manifest_file_path: &'scope Path,
    plugin_name: &'scope str,
    root_str: &'scope str,
}

fn load_claude_plugin_mcp(
    mcp_ctx: &ClaudePluginMcpCtx<'_>,
    out_mcps: &mut Vec<McpServerDescriptor>,
    warnings: &mut Vec<String>,
) {
    let parse_opts = McpParseOptions {
        name_prefix: Some(mcp_ctx.plugin_name),
        plugin_root_sub: Some(mcp_ctx.root_str),
        stdio_base_dir: Some(mcp_ctx.spec.anchor_dir),
        min_timeout_ms: Some(1_000),
    };

    if let Some(pointer) = mcp_ctx
        .active_manifest
        .and_then(|obj| obj.get("mcpServers"))
    {
        if let Some(inline_map) = pointer.as_object() {
            let source = mcp_ctx
                .spec
                .build_source(mcp_ctx.manifest_file_path.to_path_buf());
            parse_mcp_server_map(inline_map, &source, parse_opts, out_mcps, warnings);
            return;
        }
        if let Some(raw_rel) = pointer
            .as_str()
            .map(str::trim)
            .filter(|val| !val.is_empty())
        {
            let clean = raw_rel.trim_start_matches("./");
            match validate_relative_path(clean) {
                Ok(parts) => {
                    let rel = parts.join("/");
                    let _ = load_mcp_json_file(
                        mcp_ctx.safe_root,
                        mcp_ctx.spec,
                        &rel,
                        true,
                        parse_opts,
                        out_mcps,
                        warnings,
                    );
                }
                Err(_) => {
                    warnings.push(format!(
                        "[claude-plugins] ignoring `mcpServers` path outside plugin root for `{}`: `{raw_rel}`",
                        mcp_ctx.plugin_name
                    ));
                }
            }
            return;
        }
    }

    let _ = load_mcp_json_file(
        mcp_ctx.safe_root,
        mcp_ctx.spec,
        ".mcp.json",
        true,
        parse_opts,
        out_mcps,
        warnings,
    );
}

struct ResolvedManifestDirs {
    dirs: Vec<String>,
    declared: bool,
}

fn resolve_manifest_rel_dirs(
    manifest: Option<&serde_json::Map<String, serde_json::Value>>,
    marketplace_manifest: Option<&serde_json::Map<String, serde_json::Value>>,
    keys: &[&str],
    fallback: &str,
    include_fallback: bool,
    plugin_name: &str,
    warnings: &mut Vec<String>,
) -> ResolvedManifestDirs {
    let mut configured = Vec::new();
    for source_manifest in [manifest, marketplace_manifest].into_iter().flatten() {
        for &key in keys {
            if let Some(val) = source_manifest.get(key) {
                if let Some(single) = val.as_str().map(str::trim).filter(|item| !item.is_empty()) {
                    configured.push((key, single.to_owned()));
                    break;
                }
                if let Some(arr) = val.as_array() {
                    let before = configured.len();
                    for entry in arr {
                        if let Some(item) = entry
                            .as_str()
                            .map(str::trim)
                            .filter(|text| !text.is_empty())
                        {
                            configured.push((key, item.to_owned()));
                        }
                    }
                    if configured.len() > before {
                        break;
                    }
                }
            }
        }
    }

    if configured.is_empty() {
        return ResolvedManifestDirs {
            dirs: vec![fallback.to_owned()],
            declared: false,
        };
    }

    let mut seen = BTreeSet::new();
    let mut dirs = Vec::new();
    if include_fallback {
        seen.insert(fallback.to_owned());
        dirs.push(fallback.to_owned());
    }
    for (key, raw_path) in configured {
        match normalize_plugin_rel_dir(&raw_path) {
            Ok(rel) => {
                if seen.insert(rel.clone()) {
                    dirs.push(rel);
                }
            }
            Err(()) => {
                warnings.push(format!(
                    "[claude-plugins] ignoring `{key}` path outside plugin root for `{plugin_name}`: `{raw_path}`"
                ));
            }
        }
    }

    ResolvedManifestDirs {
        dirs,
        declared: true,
    }
}

fn normalize_plugin_rel_dir(raw_path: &str) -> Result<String, ()> {
    let mut current = raw_path.trim();
    if current == "." || current == "./" {
        return Ok(String::new());
    }
    while let Some(rest) = current.strip_prefix("./") {
        current = rest;
    }
    if current.is_empty() || current == "." {
        return Ok(String::new());
    }
    if current.starts_with('/') {
        return Err(());
    }
    let trimmed_trailing = current.trim_end_matches('/');
    if trimmed_trailing.is_empty() {
        return Err(());
    }
    let parts = validate_relative_path(trimmed_trailing).map_err(|_| ())?;
    Ok(parts.join("/"))
}

fn read_json_object_confined(
    safe_root: &SafeDir,
    rel_path: &str,
    max_file_bytes: usize,
) -> Option<serde_json::Map<String, serde_json::Value>> {
    let SafeTextRead::Loaded { content, truncated } =
        read_confined_utf8(safe_root, rel_path, max_file_bytes)
    else {
        return None;
    };
    if truncated {
        return None;
    }
    serde_json::from_str::<serde_json::Value>(&content)
        .ok()
        .and_then(|val| val.as_object().cloned())
}
