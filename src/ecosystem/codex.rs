//! Declarative `OpenAI` Codex discovery provider for `.codex/` and `~/.codex/` (`R16`).
//!
//! Purely declarative: discovers instructions (`AGENTS.md`, `instructions.md`,
//! `instructions/*.md`), prompt templates (`prompts/**/*.md`), skills (`skills/*/SKILL.md`),
//! agent definitions (`agents/*.md`), and `config.toml` declarative settings & `[mcp_servers.*]`
//! descriptors strictly through `SafeDir` and `walk_confined` without harvesting live host
//! environment secrets (`CS-54`, `R19`).

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use oms_platform_fs_safe::SafeDir;

use crate::{
    ecosystem::{
        mcp_json::{
            collect_env_var_refs, resolve_relative_stdio_command, resolve_relative_stdio_cwd,
        },
        redaction::redact_string_for_display,
        scan::{
            ScanLimits, SkillScanOptions, SourceSpec, build_declarative_settings,
            open_anchor_or_warn, scan_agents_dir, scan_ecosystem_skills_dir, scan_instructions_dir,
            scan_single_instruction_file,
        },
        types::{
            DeclarativeSettingsDescriptor, DiscoveredAgentDescriptor, DiscoveredInstruction,
            DiscoveredSkillEntry, DiscoveryEcosystem, DiscoverySource, MAX_ECOSYSTEM_MCP_SERVERS,
            MAX_ECOSYSTEM_SETTINGS, McpEnvPolicy, McpHeaderPolicy, McpServerDescriptor,
            McpTransportKind,
        },
    },
    fs_utils::{
        DiscoveryContext, DiscoveryLevel, SafeTextRead, join_fs_rel, list_confined_subdir,
        read_confined_utf8,
    },
    prompts::{PromptTemplate, scan_prompt_templates_dir},
};

/// Collected declarative artifacts from `.codex/` and `~/.codex/`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CodexEcosystemOutput {
    /// Discovered instructions (`AGENTS.md`, `instructions.md`, `instructions/*.md`).
    pub instructions: Vec<DiscoveredInstruction>,
    /// Discovered reusable prompt templates (`prompts/**/*.md`).
    pub prompts: Vec<PromptTemplate>,
    /// Discovered `SKILL.md` skills (`skills/*/SKILL.md`).
    pub skills: Vec<DiscoveredSkillEntry>,
    /// Discovered Markdown agent definitions (`agents/*.md`).
    pub agents: Vec<DiscoveredAgentDescriptor>,
    /// Discovered redacted `config.toml` declarative settings.
    pub settings: Vec<DeclarativeSettingsDescriptor>,
    /// Discovered `[mcp_servers.*]` descriptors from `config.toml`.
    pub mcp_servers: Vec<McpServerDescriptor>,
    /// Non-fatal discovery warnings.
    pub warnings: Vec<String>,
}

/// Discover declarative Codex configuration from project `.codex/` ancestors and optionally
/// user `~/.codex/`.
pub(super) fn discover_codex_provider(
    ctx: &DiscoveryContext,
    include_user_scopes: bool,
    limits: ScanLimits,
    include_prompts: bool,
) -> CodexEcosystemOutput {
    let mut output = CodexEcosystemOutput::default();

    for ancestor in ctx.project_ancestors() {
        scan_codex_anchor(
            &ancestor.dir,
            DiscoveryLevel::Project,
            limits,
            include_prompts,
            &mut output,
        );
    }

    if include_user_scopes {
        if let Some(ref home_dir) = ctx.home {
            scan_codex_anchor(
                home_dir,
                DiscoveryLevel::User,
                limits,
                include_prompts,
                &mut output,
            );
        }
    }

    output
}

fn scan_codex_anchor(
    anchor_dir: &Path,
    level: DiscoveryLevel,
    limits: ScanLimits,
    include_prompts: bool,
    output: &mut CodexEcosystemOutput,
) {
    let Some(safe_anchor) = open_anchor_or_warn(anchor_dir, "codex", &mut output.warnings) else {
        return;
    };

    match list_confined_subdir(&safe_anchor, ".codex", 1) {
        Ok(Some(_)) => {}
        Ok(None) => return,
        Err(reason) => {
            output.warnings.push(format!(
                "blocked codex config directory `{}`: {reason}",
                join_fs_rel(anchor_dir, ".codex").display()
            ));
            return;
        }
    }

    let spec = SourceSpec {
        anchor_dir,
        ecosystem: DiscoveryEcosystem::Codex,
        level,
        origin: None,
        plugin_name: None,
        plugin_root: None,
        limits,
    };

    // 1. Instructions: `.codex/AGENTS.md`, `.codex/instructions.md`, `.codex/instructions/*.md`.
    scan_single_instruction_file(
        &safe_anchor,
        &spec,
        ".codex/AGENTS.md",
        "AGENTS",
        &mut output.instructions,
        &mut output.warnings,
    );
    scan_single_instruction_file(
        &safe_anchor,
        &spec,
        ".codex/instructions.md",
        "instructions",
        &mut output.instructions,
        &mut output.warnings,
    );
    scan_instructions_dir(
        &safe_anchor,
        &spec,
        ".codex/instructions",
        &mut output.instructions,
        &mut output.warnings,
    );

    // 2. Prompts: `.codex/prompts/**/*.md`.
    if include_prompts {
        scan_prompt_templates_dir(
            &safe_anchor,
            &spec,
            ".codex/prompts",
            &mut output.prompts,
            &mut output.warnings,
        );
    }

    // 3. Skills: `.codex/skills/*/SKILL.md`.
    scan_ecosystem_skills_dir(
        &safe_anchor,
        &spec,
        ".codex/skills",
        SkillScanOptions::default(),
        &mut output.skills,
        &mut output.warnings,
    );

    // 4. Agents: `.codex/agents/*.md`.
    scan_agents_dir(
        &safe_anchor,
        &spec,
        ".codex/agents",
        false,
        None,
        &mut output.agents,
        &mut output.warnings,
    );

    // 5. Declarative `config.toml` settings and `[mcp_servers.*]`.
    load_codex_config_toml(&safe_anchor, &spec, output);
}

fn load_codex_config_toml(
    safe_anchor: &SafeDir,
    spec: &SourceSpec<'_>,
    output: &mut CodexEcosystemOutput,
) {
    let rel_file = ".codex/config.toml";
    let full_path = join_fs_rel(spec.anchor_dir, rel_file);
    let content = match read_confined_utf8(safe_anchor, rel_file, spec.limits.max_file_bytes) {
        SafeTextRead::Missing => return,
        SafeTextRead::Blocked { reason } => {
            output.warnings.push(format!(
                "blocked codex config `{}`: {reason}",
                full_path.display()
            ));
            return;
        }
        SafeTextRead::Loaded { content, truncated } => {
            if truncated {
                output.warnings.push(format!(
                    "skipping truncated codex config `{}` (exceeded {} byte limit)",
                    full_path.display(),
                    spec.limits.max_file_bytes
                ));
                return;
            }
            content
        }
    };

    let parsed_toml: toml::Value = match toml::from_str(&content) {
        Ok(value) => value,
        Err(error) => {
            let reason = redact_string_for_display(error.message());
            output.warnings.push(format!(
                "invalid TOML in codex config `{}`: {reason}",
                full_path.display()
            ));
            return;
        }
    };

    let source = spec.build_source(full_path);
    let config_dir = join_fs_rel(spec.anchor_dir, ".codex");

    if let Some(table) = parsed_toml.as_table() {
        if let Some(servers_table) = table.get("mcp_servers").and_then(toml::Value::as_table) {
            extract_codex_mcp_servers(
                servers_table,
                &config_dir,
                &source,
                &mut output.mcp_servers,
                &mut output.warnings,
            );
        }
    }

    if output.settings.len() < MAX_ECOSYSTEM_SETTINGS {
        if let Ok(as_json) = serde_json::to_value(&parsed_toml) {
            if let Some(descriptor) = build_declarative_settings("toml", &content, &as_json, source)
            {
                output.settings.push(descriptor);
            }
        }
    }
}

fn extract_codex_mcp_servers(
    servers_table: &toml::map::Map<String, toml::Value>,
    config_dir: &Path,
    source: &DiscoverySource,
    out: &mut Vec<McpServerDescriptor>,
    warnings: &mut Vec<String>,
) {
    for (raw_name, raw_val) in servers_table {
        if out.len() >= MAX_ECOSYSTEM_MCP_SERVERS {
            warnings.push(format!(
                "MCP server limit ({MAX_ECOSYSTEM_MCP_SERVERS}) reached; skipping remaining codex entries"
            ));
            break;
        }
        let server_name = raw_name.trim();
        if server_name.is_empty() {
            continue;
        }
        let Some(cfg) = raw_val.as_table() else {
            warnings.push(format!(
                "skipping codex MCP server `{server_name}` in `{}`: entry must be a TOML table",
                source.display_path
            ));
            continue;
        };

        let enabled = cfg.get("enabled").and_then(toml::Value::as_bool);
        let raw_command = cfg
            .get("command")
            .and_then(toml::Value::as_str)
            .map(str::trim)
            .filter(|val| !val.is_empty());
        let raw_cwd = cfg
            .get("cwd")
            .and_then(toml::Value::as_str)
            .map(str::trim)
            .filter(|val| !val.is_empty());
        let url = cfg
            .get("url")
            .and_then(toml::Value::as_str)
            .map(str::trim)
            .filter(|val| !val.is_empty())
            .map(ToOwned::to_owned);

        let transport = if url.is_some() {
            McpTransportKind::Http
        } else if raw_command.is_some() {
            McpTransportKind::Stdio
        } else {
            warnings.push(format!(
                "skipping codex MCP server `{server_name}` in `{}`: missing `command` or `url`",
                source.display_path
            ));
            continue;
        };

        let resolved_cwd = raw_cwd.map(|dir| resolve_relative_stdio_cwd(dir, config_dir));
        let command_base = resolved_cwd.as_deref().map_or(config_dir, Path::new);
        let command = raw_command.map(|cmd| resolve_relative_stdio_command(cmd, command_base));

        let args = cfg
            .get("args")
            .and_then(toml::Value::as_array)
            .map_or_default(|items| {
                items
                    .iter()
                    .filter_map(toml::Value::as_str)
                    .map(ToOwned::to_owned)
                    .collect::<Vec<_>>()
            });

        let env = extract_toml_string_map(cfg.get("env"));
        let mut env_refs = BTreeSet::new();
        if let Some(vars) = cfg.get("env_vars").and_then(toml::Value::as_array) {
            for item in vars {
                if let Some(var_name) = item.as_str().map(str::trim).filter(|val| !val.is_empty()) {
                    env_refs.insert(var_name.to_owned());
                }
            }
        }
        for value in env.values() {
            collect_env_var_refs(value, &mut env_refs);
        }

        let headers = extract_toml_string_map(cfg.get("http_headers"));
        let mut header_env_refs = extract_toml_string_map(cfg.get("env_http_headers"));
        if let Some(bearer_var) = cfg
            .get("bearer_token_env_var")
            .and_then(toml::Value::as_str)
            .map(str::trim)
            .filter(|val| !val.is_empty())
        {
            header_env_refs.insert("Authorization".to_owned(), bearer_var.to_owned());
            env_refs.insert(bearer_var.to_owned());
        }
        for var_name in header_env_refs.values() {
            env_refs.insert(var_name.clone());
        }

        let timeout_ms = cfg
            .get("tool_timeout_sec")
            .and_then(toml::Value::as_integer)
            .and_then(|secs| u64::try_from(secs).ok())
            .filter(|secs| *secs > 0)
            .and_then(|secs| secs.checked_mul(1_000));

        out.push(McpServerDescriptor {
            name: server_name.to_owned(),
            enabled,
            timeout_ms,
            request_id_format: None,
            instructions: None,
            platforms: Vec::new(),
            transport,
            command,
            args,
            cwd: resolved_cwd,
            env,
            env_var_refs: env_refs.into_iter().collect(),
            env_policy: McpEnvPolicy::Declarative,
            env_literal_keys: Vec::new(),
            url,
            headers,
            header_env_refs,
            header_policy: McpHeaderPolicy::Declarative,
            auth: None,
            oauth: None,
            source: source.clone(),
        });
    }
}

fn extract_toml_string_map(value: Option<&toml::Value>) -> BTreeMap<String, String> {
    let Some(table) = value.and_then(toml::Value::as_table) else {
        return BTreeMap::new();
    };
    let mut out = BTreeMap::new();
    for (key, item) in table {
        if let Some(text) = item.as_str() {
            out.insert(key.clone(), text.to_owned());
        }
    }
    out
}
