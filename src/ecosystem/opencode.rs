//! Declarative `OpenCode` discovery provider for `.opencode/`, `opencode.json[c]`, and
//! `~/.config/opencode/` (`[P1-08]`, `CS-34`, `CS-37`, `CS-54`, `R16`, `R19`).
//!
//! Includes a bounded pure-Rust JSONC comment/trailing-comma preprocessor, deep-merged
//! multi-layer MCP config resolution (`opencode.json` -> `opencode.jsonc` ->
//! `.opencode/opencode.json` -> `.opencode/opencode.jsonc`), and strictly confined scanning of
//! instructions, prompts, skills, commands, and agents. Never expands live host environment
//! secrets or reads arbitrary `{file:...}` paths outside confinement.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use oms_platform_fs_safe::SafeDir;

use crate::{
    ecosystem::{
        mcp_json::{collect_env_var_refs, parse_oauth_descriptor, parse_string_map},
        scan::{
            CommandScanOptions, ScanLimits, SkillScanOptions, SourceSpec,
            build_declarative_settings, open_anchor_or_warn, scan_agents_dir,
            scan_ecosystem_commands_dir, scan_ecosystem_skills_dir, scan_instructions_dir,
            scan_single_instruction_file,
        },
        types::{
            DeclarativeSettingsDescriptor, DiscoveredAgentDescriptor, DiscoveredCommandEntry,
            DiscoveredInstruction, DiscoveredSkillEntry, DiscoveryEcosystem, DiscoverySource,
            MAX_ECOSYSTEM_MCP_SERVERS, MAX_ECOSYSTEM_SETTINGS, McpEnvPolicy, McpHeaderPolicy,
            McpServerDescriptor, McpTransportKind,
        },
    },
    fs_utils::{
        DiscoveryContext, DiscoveryLevel, SafeTextRead, join_fs_rel, list_confined_subdir,
        read_confined_utf8,
    },
    prompts::{PromptTemplate, scan_prompt_templates_dir},
};

/// Maximum recursion depth when deep-merging layered `OpenCode` MCP JSON objects (`CS-37`).
const MAX_MERGE_DEPTH: usize = 24;

/// Collected declarative artifacts from `.opencode/`, `opencode.json[c]`, and
/// `~/.config/opencode/`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OpencodeEcosystemOutput {
    /// Discovered instructions (`AGENTS.md`, `instructions/*.md`).
    pub instructions: Vec<DiscoveredInstruction>,
    /// Discovered reusable prompt templates (`prompts/**/*.md`).
    pub prompts: Vec<PromptTemplate>,
    /// Discovered `SKILL.md` skills (`skills/*/SKILL.md`).
    pub skills: Vec<DiscoveredSkillEntry>,
    /// Discovered declarative Markdown slash commands (`commands/**/*.md`).
    pub commands: Vec<DiscoveredCommandEntry>,
    /// Discovered Markdown agent definitions (`agents/*.md`, `agent/*.md`).
    pub agents: Vec<DiscoveredAgentDescriptor>,
    /// Discovered redacted `opencode.json[c]` declarative settings.
    pub settings: Vec<DeclarativeSettingsDescriptor>,
    /// Discovered deep-merged MCP server descriptors.
    pub mcp_servers: Vec<McpServerDescriptor>,
    /// Non-fatal discovery warnings.
    pub warnings: Vec<String>,
}

/// Discover declarative `OpenCode` configuration across project ancestors and optionally
/// user `~/.config/opencode/` (or an explicit `opencode_user_dir` override).
pub(crate) fn discover_opencode_provider(
    ctx: &DiscoveryContext,
    include_user_scopes: bool,
    opencode_user_dir: Option<&Path>,
    limits: ScanLimits,
    include_prompts: bool,
) -> OpencodeEcosystemOutput {
    let mut output = OpencodeEcosystemOutput::default();

    for ancestor in ctx.project_ancestors() {
        scan_opencode_project_anchor(&ancestor.dir, limits, include_prompts, &mut output);
    }

    if include_user_scopes {
        if let Some(custom_user_dir) = opencode_user_dir {
            scan_opencode_direct_dir(
                custom_user_dir,
                "",
                DiscoveryLevel::User,
                limits,
                include_prompts,
                &mut output,
            );
        } else if let Some(ref home_dir) = ctx.home {
            scan_opencode_direct_dir(
                home_dir,
                ".config/opencode",
                DiscoveryLevel::User,
                limits,
                include_prompts,
                &mut output,
            );
        }
    }

    output
}

fn scan_opencode_project_anchor(
    anchor_dir: &Path,
    limits: ScanLimits,
    include_prompts: bool,
    output: &mut OpencodeEcosystemOutput,
) {
    let Some(safe_anchor) = open_anchor_or_warn(anchor_dir, "opencode", &mut output.warnings)
    else {
        return;
    };

    let spec = SourceSpec {
        anchor_dir,
        ecosystem: DiscoveryEcosystem::Opencode,
        level: DiscoveryLevel::Project,
        origin: None,
        plugin_name: None,
        plugin_root: None,
        limits,
    };

    // Deep-merge MCP configs in OpenCode's ascending precedence order:
    // `opencode.json` -> `opencode.jsonc` -> `.opencode/opencode.json` -> `.opencode/opencode.jsonc`.
    let config_layers = [
        ("opencode.json", "json"),
        ("opencode.jsonc", "jsonc"),
        (".opencode/opencode.json", "json"),
        (".opencode/opencode.jsonc", "jsonc"),
    ];
    load_opencode_config_layers(&safe_anchor, &spec, &config_layers, output);

    // Verify `.opencode` directory safely before scanning subdirectories.
    match list_confined_subdir(&safe_anchor, ".opencode", 1) {
        Ok(Some(_)) => {}
        Ok(None) => return,
        Err(reason) => {
            output.warnings.push(format!(
                "blocked opencode config directory `{}`: {reason}",
                join_fs_rel(anchor_dir, ".opencode").display()
            ));
            return;
        }
    }

    scan_opencode_subtrees(&safe_anchor, &spec, ".opencode", include_prompts, output);
}

fn scan_opencode_direct_dir(
    anchor_dir: &Path,
    rel_base: &str,
    level: DiscoveryLevel,
    limits: ScanLimits,
    include_prompts: bool,
    output: &mut OpencodeEcosystemOutput,
) {
    let Some(safe_anchor) = open_anchor_or_warn(anchor_dir, "opencode", &mut output.warnings)
    else {
        return;
    };

    if !rel_base.is_empty() {
        match list_confined_subdir(&safe_anchor, rel_base, 1) {
            Ok(Some(_)) => {}
            Ok(None) => return,
            Err(reason) => {
                output.warnings.push(format!(
                    "blocked opencode config directory `{}`: {reason}",
                    join_fs_rel(anchor_dir, rel_base).display()
                ));
                return;
            }
        }
    }

    let spec = SourceSpec {
        anchor_dir,
        ecosystem: DiscoveryEcosystem::Opencode,
        level,
        origin: None,
        plugin_name: None,
        plugin_root: None,
        limits,
    };

    let plain_json_rel = join_optional_rel(rel_base, "opencode.json");
    let commented_json_rel = join_optional_rel(rel_base, "opencode.jsonc");
    let layers = [
        (plain_json_rel.as_str(), "json"),
        (commented_json_rel.as_str(), "jsonc"),
    ];
    load_opencode_config_layers(&safe_anchor, &spec, &layers, output);
    scan_opencode_subtrees(&safe_anchor, &spec, rel_base, include_prompts, output);
}

fn scan_opencode_subtrees(
    safe_anchor: &SafeDir,
    spec: &SourceSpec<'_>,
    rel_base: &str,
    include_prompts: bool,
    output: &mut OpencodeEcosystemOutput,
) {
    // Instructions.
    scan_single_instruction_file(
        safe_anchor,
        spec,
        &join_optional_rel(rel_base, "AGENTS.md"),
        "AGENTS",
        &mut output.instructions,
        &mut output.warnings,
    );
    scan_instructions_dir(
        safe_anchor,
        spec,
        &join_optional_rel(rel_base, "instructions"),
        &mut output.instructions,
        &mut output.warnings,
    );

    // Prompts.
    if include_prompts {
        scan_prompt_templates_dir(
            safe_anchor,
            spec,
            &join_optional_rel(rel_base, "prompts"),
            &mut output.prompts,
            &mut output.warnings,
        );
    }

    // Skills.
    scan_ecosystem_skills_dir(
        safe_anchor,
        spec,
        &join_optional_rel(rel_base, "skills"),
        SkillScanOptions::default(),
        &mut output.skills,
        &mut output.warnings,
    );

    // Commands.
    scan_ecosystem_commands_dir(
        safe_anchor,
        spec,
        &join_optional_rel(rel_base, "commands"),
        CommandScanOptions {
            recursive: true,
            ..CommandScanOptions::default()
        },
        &mut output.commands,
        &mut output.warnings,
    );

    // Agents (`agents/` and legacy singular `agent/`).
    scan_agents_dir(
        safe_anchor,
        spec,
        &join_optional_rel(rel_base, "agents"),
        false,
        None,
        &mut output.agents,
        &mut output.warnings,
    );
    scan_agents_dir(
        safe_anchor,
        spec,
        &join_optional_rel(rel_base, "agent"),
        false,
        None,
        &mut output.agents,
        &mut output.warnings,
    );
}

fn load_opencode_config_layers(
    safe_anchor: &SafeDir,
    spec: &SourceSpec<'_>,
    layers: &[(&str, &str)],
    output: &mut OpencodeEcosystemOutput,
) {
    let mut merged_mcp: BTreeMap<String, serde_json::Map<String, serde_json::Value>> =
        BTreeMap::new();
    let mut source_by_server: BTreeMap<String, DiscoverySource> = BTreeMap::new();

    for &(rel_file, format_label) in layers {
        let full_path = join_fs_rel(spec.anchor_dir, rel_file);
        let content = match read_confined_utf8(safe_anchor, rel_file, spec.limits.max_file_bytes) {
            SafeTextRead::Missing => continue,
            SafeTextRead::Blocked { reason } => {
                output.warnings.push(format!(
                    "blocked opencode config `{}`: {reason}",
                    full_path.display()
                ));
                continue;
            }
            SafeTextRead::Loaded { content, truncated } => {
                if truncated {
                    output.warnings.push(format!(
                        "skipping truncated opencode config `{}` (exceeded {} byte limit)",
                        full_path.display(),
                        spec.limits.max_file_bytes
                    ));
                    continue;
                }
                content
            }
        };

        let (parsed, has_active_file_ref) = match parse_jsonc_document(&content) {
            Ok(value) => value,
            Err(reason) => {
                output.warnings.push(format!(
                    "invalid {format_label} in opencode config `{}`: {reason}",
                    full_path.display()
                ));
                continue;
            }
        };
        let Some(root_obj) = parsed.as_object() else {
            output.warnings.push(format!(
                "opencode config `{}` must be a JSON object",
                full_path.display()
            ));
            continue;
        };

        if has_active_file_ref {
            output.warnings.push(format!(
                "opencode config `{}` contains `{{file:...}}` references; leaving literal without reading external files",
                full_path.display()
            ));
        }

        let source = spec.build_source(full_path);

        if output.settings.len() < MAX_ECOSYSTEM_SETTINGS {
            if let Some(descriptor) =
                build_declarative_settings(format_label, &content, &parsed, source.clone())
            {
                output.settings.push(descriptor);
            }
        }

        if let Some(mcp_map) = root_obj.get("mcp").and_then(serde_json::Value::as_object) {
            let server_entries = unwrap_opencode_mcp_map(mcp_map);
            for (server_name, raw_cfg) in server_entries {
                let Some(cfg_obj) = raw_cfg.as_object() else {
                    output.warnings.push(format!(
                        "invalid opencode MCP config for `{server_name}` in `{}`",
                        source.display_path
                    ));
                    continue;
                };
                if let Some(existing) = merged_mcp.get_mut(server_name) {
                    deep_merge_json_maps(existing, cfg_obj, 0);
                } else {
                    merged_mcp.insert(server_name.clone(), cfg_obj.clone());
                }
                source_by_server.insert(server_name.clone(), source.clone());
            }
        }
    }

    for (server_name, cfg_obj) in merged_mcp {
        if output.mcp_servers.len() >= MAX_ECOSYSTEM_MCP_SERVERS {
            output.warnings.push(format!(
                "MCP server limit ({MAX_ECOSYSTEM_MCP_SERVERS}) reached; skipping remaining opencode entries"
            ));
            break;
        }
        let Some(source) = source_by_server.get(&server_name) else {
            continue;
        };
        if let Some(descriptor) =
            build_opencode_mcp_server(&server_name, &cfg_obj, source, &mut output.warnings)
        {
            output.mcp_servers.push(descriptor);
        }
    }
}

/// Unwrap `OpenCode` v2 `mcp.servers` wrapper unless `"servers"` is itself a server definition.
fn unwrap_opencode_mcp_map(
    mcp_map: &serde_json::Map<String, serde_json::Value>,
) -> &serde_json::Map<String, serde_json::Value> {
    if let Some(servers_obj) = mcp_map
        .get("servers")
        .and_then(serde_json::Value::as_object)
    {
        let is_direct_server = servers_obj
            .get("command")
            .is_some_and(|val| val.is_string() || val.is_array())
            || servers_obj
                .get("url")
                .is_some_and(serde_json::Value::is_string);
        if !is_direct_server {
            return servers_obj;
        }
    }
    mcp_map
}

fn deep_merge_json_maps(
    base: &mut serde_json::Map<String, serde_json::Value>,
    override_map: &serde_json::Map<String, serde_json::Value>,
    depth: usize,
) {
    if depth >= MAX_MERGE_DEPTH {
        return;
    }
    for (key, value) in override_map {
        match (base.get_mut(key), value) {
            (
                Some(serde_json::Value::Object(base_nested)),
                serde_json::Value::Object(over_nested),
            ) => {
                deep_merge_json_maps(base_nested, over_nested, depth.saturating_add(1));
            }
            _ => {
                base.insert(key.clone(), value.clone());
            }
        }
    }
}

fn build_opencode_mcp_server(
    server_name: &str,
    cfg: &serde_json::Map<String, serde_json::Value>,
    source: &DiscoverySource,
    warnings: &mut Vec<String>,
) -> Option<McpServerDescriptor> {
    let (command, args) = normalize_opencode_command(cfg.get("command"), cfg.get("args"));
    let url = cfg
        .get("url")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|val| !val.is_empty())
        .map(ToOwned::to_owned);

    let explicit_type = cfg
        .get("type")
        .and_then(serde_json::Value::as_str)
        .map(str::trim);

    let transport = match explicit_type {
        Some("local" | "stdio") => McpTransportKind::Stdio,
        Some("remote" | "http" | "streamable-http") => McpTransportKind::Http,
        Some("sse") => McpTransportKind::Sse,
        _ if url.is_some() => McpTransportKind::Http,
        _ if command.is_some() => McpTransportKind::Stdio,
        _ => {
            warnings.push(format!(
                "skipping opencode MCP server `{server_name}` in `{}`: missing `command` or `url`",
                source.display_path
            ));
            return None;
        }
    };

    match transport {
        McpTransportKind::Stdio if command.is_none() => {
            warnings.push(format!(
                "skipping opencode MCP server `{server_name}` in `{}`: local transport requires `command`",
                source.display_path
            ));
            return None;
        }
        McpTransportKind::Http | McpTransportKind::Sse if url.is_none() => {
            warnings.push(format!(
                "skipping opencode MCP server `{server_name}` in `{}`: remote transport requires `url`",
                source.display_path
            ));
            return None;
        }
        McpTransportKind::Stdio | McpTransportKind::Http | McpTransportKind::Sse => {}
    }

    let env = if cfg.contains_key("environment") {
        parse_string_map(cfg.get("environment"), None)
    } else {
        parse_string_map(cfg.get("env"), None)
    };
    let headers = parse_string_map(cfg.get("headers"), None);
    let enabled = cfg.get("enabled").and_then(serde_json::Value::as_bool);
    let timeout_ms = cfg.get("timeout").and_then(serde_json::Value::as_u64);
    let oauth = parse_oauth_descriptor(cfg.get("oauth"));

    let mut env_refs = BTreeSet::new();
    if let Some(ref cmd) = command {
        collect_env_var_refs(cmd, &mut env_refs);
    }
    for arg in &args {
        collect_env_var_refs(arg, &mut env_refs);
    }
    for value in env.values() {
        collect_env_var_refs(value, &mut env_refs);
    }
    if let Some(ref endpoint) = url {
        collect_env_var_refs(endpoint, &mut env_refs);
    }
    let mut header_env_refs = BTreeMap::new();
    for (header_name, header_val) in &headers {
        let mut per_header_refs = BTreeSet::new();
        collect_env_var_refs(header_val, &mut per_header_refs);
        if let Some(first_ref) = per_header_refs.iter().next() {
            header_env_refs.insert(header_name.clone(), first_ref.clone());
        }
        env_refs.extend(per_header_refs);
    }

    Some(McpServerDescriptor {
        name: server_name.to_owned(),
        enabled,
        timeout_ms,
        request_id_format: None,
        instructions: None,
        platforms: Vec::new(),
        transport,
        command,
        args,
        cwd: None,
        env,
        env_var_refs: env_refs.into_iter().collect(),
        env_policy: McpEnvPolicy::Declarative,
        env_literal_keys: Vec::new(),
        url,
        headers,
        header_env_refs,
        header_policy: McpHeaderPolicy::Declarative,
        auth: None,
        oauth,
        source: source.clone(),
    })
}

fn normalize_opencode_command(
    command_value: Option<&serde_json::Value>,
    args_value: Option<&serde_json::Value>,
) -> (Option<String>, Vec<String>) {
    let extra_args: Vec<String> = args_value
        .and_then(serde_json::Value::as_array)
        .map_or_default(|items| {
            items
                .iter()
                .filter_map(serde_json::Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        });

    match command_value {
        Some(serde_json::Value::Array(parts)) => {
            let mut strings = parts
                .iter()
                .filter_map(serde_json::Value::as_str)
                .map(ToOwned::to_owned);
            let Some(head) = strings.next().filter(|val| !val.trim().is_empty()) else {
                return (None, Vec::new());
            };
            let mut combined: Vec<String> = strings.collect();
            combined.extend(extra_args);
            (Some(head), combined)
        }
        Some(serde_json::Value::String(text)) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                (None, Vec::new())
            } else {
                (Some(trimmed.to_owned()), extra_args)
            }
        }
        _ => (None, extra_args),
    }
}

fn join_optional_rel(prefix: &str, leaf: &str) -> String {
    if prefix.is_empty() {
        leaf.to_owned()
    } else {
        format!("{prefix}/{leaf}")
    }
}

/// Parse a JSON or JSONC document (supporting `//` line comments, `/* ... */` block comments,
/// and trailing commas) strictly in pure Rust, also reporting whether active (non-commented)
/// `{file:...}` tokens appear in the document.
pub(crate) fn parse_jsonc_document(raw: &str) -> Result<(serde_json::Value, bool), String> {
    let stripped = strip_jsonc_comments(raw)?;
    let has_active_file_ref = stripped.contains("{file:");
    let normalized = strip_trailing_commas(&stripped);
    let parsed = serde_json::from_str(&normalized).map_err(|error| error.to_string())?;
    Ok((parsed, has_active_file_ref))
}

fn strip_jsonc_comments(raw: &str) -> Result<String, String> {
    let chars: Vec<char> = raw.chars().collect();
    let mut out = String::with_capacity(raw.len());
    let mut index: usize = 0;
    let mut in_string = false;
    let mut escaped = false;

    while index < chars.len() {
        let Some(&ch) = chars.get(index) else {
            break;
        };
        if in_string {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            index = index.saturating_add(1);
            continue;
        }

        if ch == '"' {
            in_string = true;
            out.push(ch);
            index = index.saturating_add(1);
            continue;
        }

        if ch == '/' && chars.get(index.saturating_add(1)) == Some(&'/') {
            index = index.saturating_add(2);
            while index < chars.len() {
                if chars.get(index) == Some(&'\n') {
                    out.push('\n');
                    index = index.saturating_add(1);
                    break;
                }
                index = index.saturating_add(1);
            }
            continue;
        }

        if ch == '/' && chars.get(index.saturating_add(1)) == Some(&'*') {
            index = index.saturating_add(2);
            let mut closed = false;
            while index < chars.len() {
                if chars.get(index) == Some(&'*')
                    && chars.get(index.saturating_add(1)) == Some(&'/')
                {
                    index = index.saturating_add(2);
                    closed = true;
                    break;
                }
                if chars.get(index) == Some(&'\n') {
                    out.push('\n');
                }
                index = index.saturating_add(1);
            }
            if !closed {
                return Err("unterminated `/*` block comment in JSONC".to_owned());
            }
            continue;
        }

        out.push(ch);
        index = index.saturating_add(1);
    }

    Ok(out)
}

fn strip_trailing_commas(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    let mut index: usize = 0;
    let mut in_string = false;
    let mut escaped = false;

    while index < chars.len() {
        let Some(&ch) = chars.get(index) else {
            break;
        };
        if in_string {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            index = index.saturating_add(1);
            continue;
        }

        if ch == '"' {
            in_string = true;
            out.push(ch);
            index = index.saturating_add(1);
            continue;
        }

        if ch == ',' {
            let mut lookahead = index.saturating_add(1);
            while let Some(&next_ch) = chars.get(lookahead) {
                if next_ch.is_whitespace() {
                    lookahead = lookahead.saturating_add(1);
                } else {
                    break;
                }
            }
            if matches!(chars.get(lookahead), Some('}' | ']')) {
                index = index.saturating_add(1);
                continue;
            }
        }

        out.push(ch);
        index = index.saturating_add(1);
    }

    out
}
