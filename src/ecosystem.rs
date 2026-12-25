//! `[P1-08]` Phase 2 — Declarative Multi-Ecosystem Discovery, Precedence/Deduplication
//! Resolution, Explicit `DiscoverySource` Provenance, and `R13` Untrusted-Content Tagging.
//!
//! Pure-Rust, strictly declarative discovery across:
//! - `.claude/` & `~/.claude/` (instructions, commands, skills, agents, redacted settings, MCP)
//! - `.codex/` & `~/.codex/` (instructions, prompts, skills, agents, `config.toml` MCP/settings)
//! - `.opencode/`, `opencode.json[c]`, & `~/.config/opencode/` (instructions, prompts, skills,
//!   commands, agents, deep-merged MCP & redacted JSONC settings)
//! - Declarative plugins (`oms-plugins`, `agent-plugins` 1.0.0 standard, `claude-plugins`)
//! - Standalone & native `.mcp.json` / `mcp.json` server descriptors
//! - Read-only `~/.ssh/config` host inventory metadata
//!
//! # Security Guarantees
//! - Every filesystem operation goes through `oms-platform-fs-safe::SafeDir` / `walk_confined`.
//! - NEVER executes untrusted JavaScript, TypeScript, shell scripts, hooks, or `ProxyCommand`s.
//! - NEVER harvests live host process environment secrets into discovered descriptors (`CS-54`).
//! - Redacts sensitive fields in `Debug`/`Display` and declarative settings output (`R19`).
//! - Attaches explicit [`DiscoverySource`] provenance and [`ContentTrustTag`] (`R13`) to every item.

pub mod agent_plugins;
pub mod claude;
pub mod codex;
mod mcp_json;
mod mcp_types;
pub mod opencode;
pub mod plugins;
mod redaction;
pub(crate) mod scan;
pub mod ssh_config;
pub mod types;

use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
};

pub use self::{
    agent_plugins::{AGENT_PLUGIN_MANIFEST_SCHEMA, AGENT_PLUGIN_MCP_SCHEMA},
    claude::ClaudeEcosystemOutput,
    codex::CodexEcosystemOutput,
    opencode::OpencodeEcosystemOutput,
    plugins::{MAX_PLUGIN_ROOTS, PluginsEcosystemOutput},
    ssh_config::{MAX_SSH_INCLUDE_DEPTH, MAX_SSH_INCLUDE_FILES, SshInventoryResult},
    types::{
        ContentTrustTag, DeclarativeSettingsDescriptor, DiscoveredAgentDescriptor,
        DiscoveredCommandEntry, DiscoveredInstruction, DiscoveredSkillEntry, DiscoveryEcosystem,
        DiscoverySource, MAX_ECOSYSTEM_AGENTS, MAX_ECOSYSTEM_COMMANDS, MAX_ECOSYSTEM_INSTRUCTIONS,
        MAX_ECOSYSTEM_MCP_SERVERS, MAX_ECOSYSTEM_PLUGINS, MAX_ECOSYSTEM_SETTINGS,
        MAX_ECOSYSTEM_SKILLS, MAX_SSH_HOSTS, McpAuthDescriptor, McpAuthKind, McpEnvPolicy,
        McpHeaderPolicy, McpOAuthDescriptor, McpServerDescriptor, McpTransportKind,
        PluginComponentKind, PluginManifestDescriptor, PluginManifestFormat, PrecedenceOrder,
        PrecedenceResolution, REDACTED_SECRET_SENTINEL, ShadowedItem, SshHostInventoryEntry,
        UntrustedContentFrame, is_same_mcp_connection, is_sensitive_key, redact_json_value,
        redact_url_for_display, tag_untrusted_content,
    },
};
use self::{
    claude::discover_claude_provider,
    codex::discover_codex_provider,
    mcp_json::discover_native_and_standalone_mcp_json,
    opencode::discover_opencode_provider,
    plugins::{PluginDiscoveryOptions, discover_plugins_provider},
    scan::{
        CommandScanOptions, ScanLimits, SkillScanOptions, SourceSpec, open_anchor_or_warn,
        scan_agents_dir, scan_ecosystem_commands_dir, scan_ecosystem_skills_dir,
        scan_instructions_dir, scan_single_instruction_file,
    },
    ssh_config::discover_ssh_inventory,
};
use crate::{
    fs_utils::{DEFAULT_MAX_DIR_ENTRIES, DEFAULT_MAX_FILE_BYTES, DiscoveryContext, DiscoveryLevel},
    prompts::{
        PromptTemplate, PromptTemplateDiscoveryConfig, PromptTemplateSource,
        compare_source_precedence, discover_prompt_templates_with_extra_items,
    },
};

/// Configuration for [`discover_ecosystem`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EcosystemDiscoveryConfig {
    /// Enabled discovery ecosystems. Default: [`DiscoveryEcosystem::all`].
    pub ecosystems: BTreeSet<DiscoveryEcosystem>,
    /// Precedence ordering applied during cross-ecosystem deduplication.
    pub precedence: PrecedenceOrder,
    /// Whether user-level directories (`~/.claude`, `~/.codex`, `~/.config/opencode`,
    /// `~/.oms`, `~/.ssh/config`) are inspected in addition to project walk-up. Default: `true`.
    pub include_user_scopes: bool,
    /// Optional explicit plugin root directories (`--plugin-dir`, highest plugin precedence).
    pub plugin_dirs: Vec<PathBuf>,
    /// Optional explicit OMS extension package root directories (`oms-plugins` / `agent-plugins`).
    pub extension_roots: Vec<PathBuf>,
    /// Optional override for `~/.config/opencode` (for XDG or test isolation).
    pub opencode_user_dir: Option<PathBuf>,
    /// Optional system SSH config directory (e.g. `/etc/ssh`) scanned after `~/.ssh/config`.
    /// Defaults to `None` so isolated runs never read ambient host `/etc/ssh/ssh_config`.
    pub system_ssh_config_dir: Option<PathBuf>,
    /// Maximum bytes read from any single discovered file (`CS-37`).
    pub max_file_bytes: usize,
    /// Maximum filesystem entries scanned per directory (`CS-37`).
    pub max_entries_per_dir: usize,
}

impl Default for EcosystemDiscoveryConfig {
    fn default() -> Self {
        Self {
            ecosystems: DiscoveryEcosystem::all(),
            precedence: PrecedenceOrder::EcosystemPriority,
            include_user_scopes: true,
            plugin_dirs: Vec::new(),
            extension_roots: Vec::new(),
            opencode_user_dir: None,
            system_ssh_config_dir: None,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_entries_per_dir: DEFAULT_MAX_DIR_ENTRIES,
        }
    }
}

/// Complete deduplicated result of Phase 2 declarative multi-ecosystem discovery (`[P1-08]`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EcosystemDiscoveryResult {
    /// Deduplicated declarative instructions across enabled ecosystems.
    pub instructions: PrecedenceResolution<DiscoveredInstruction>,
    /// Deduplicated declarative Markdown slash commands across enabled ecosystems.
    pub commands: PrecedenceResolution<DiscoveredCommandEntry>,
    /// Deduplicated `SKILL.md` skills across enabled ecosystems.
    pub skills: PrecedenceResolution<DiscoveredSkillEntry>,
    /// Deduplicated reusable `/prompts:<name>` prompt templates.
    pub prompts: PrecedenceResolution<PromptTemplate>,
    /// Deduplicated declarative Markdown agent definitions.
    pub agents: PrecedenceResolution<DiscoveredAgentDescriptor>,
    /// Deduplicated declarative MCP server descriptors (name + connection-equivalence dedup).
    pub mcp_servers: PrecedenceResolution<McpServerDescriptor>,
    /// Discovered redacted declarative settings files across ecosystems.
    pub settings: Vec<DeclarativeSettingsDescriptor>,
    /// Discovered declarative plugin & extension package manifests.
    pub plugins: Vec<PluginManifestDescriptor>,
    /// Read-only SSH host inventory entries from `~/.ssh/config` (and optional system config).
    pub ssh_hosts: Vec<SshHostInventoryEntry>,
    /// Non-fatal warnings emitted across all providers.
    pub warnings: Vec<String>,
}

/// Run Phase 2 declarative multi-ecosystem discovery anchored at `ctx`, resolving cross-ecosystem
/// precedence and deduplication with explicit [`DiscoverySource`] provenance and `R13` trust tags.
pub fn discover_ecosystem(
    ctx: &DiscoveryContext,
    config: &EcosystemDiscoveryConfig,
) -> EcosystemDiscoveryResult {
    let limits = ScanLimits {
        max_file_bytes: config.max_file_bytes,
        max_entries_per_dir: config.max_entries_per_dir,
    };

    let mut raw_instructions = Vec::new();
    let mut raw_commands = Vec::new();
    let mut raw_skills = Vec::new();
    let mut raw_prompts = Vec::new();
    let mut raw_agents = Vec::new();
    let mut raw_mcps = Vec::new();
    let mut settings = Vec::new();
    let mut plugins = Vec::new();
    let mut ssh_hosts = Vec::new();
    let mut warnings = Vec::new();

    // 1. Native OMS instructions, agents, and MCP configs.
    if config.ecosystems.contains(&DiscoveryEcosystem::Oms) {
        discover_native_oms_extensions(
            ctx,
            config.include_user_scopes,
            limits,
            &mut raw_instructions,
            &mut raw_agents,
            &mut warnings,
        );
    }

    // 2. Native `.oms/[.]mcp.json` and standalone project `.mcp.json` / `mcp.json`.
    let include_oms = config.ecosystems.contains(&DiscoveryEcosystem::Oms);
    let include_standalone_mcp = config.ecosystems.contains(&DiscoveryEcosystem::McpJson);
    if include_oms || include_standalone_mcp {
        discover_native_and_standalone_mcp_json(
            ctx,
            include_oms,
            include_standalone_mcp,
            config.include_user_scopes,
            limits,
            &mut raw_mcps,
            &mut warnings,
        );
    }

    // 3. Claude Code (`.claude/` & `~/.claude/`).
    if config.ecosystems.contains(&DiscoveryEcosystem::Claude) {
        let claude_out = discover_claude_provider(ctx, config.include_user_scopes, limits);
        raw_instructions.extend(claude_out.instructions);
        raw_commands.extend(claude_out.commands);
        raw_skills.extend(claude_out.skills);
        raw_agents.extend(claude_out.agents);
        settings.extend(claude_out.settings);
        raw_mcps.extend(claude_out.mcp_servers);
        warnings.extend(claude_out.warnings);
    }

    // 4. Codex (`.codex/` & `~/.codex/`). Prompt templates are scanned once in step 7.
    if config.ecosystems.contains(&DiscoveryEcosystem::Codex) {
        let codex_out = discover_codex_provider(ctx, config.include_user_scopes, limits, false);
        raw_instructions.extend(codex_out.instructions);
        raw_skills.extend(codex_out.skills);
        raw_agents.extend(codex_out.agents);
        settings.extend(codex_out.settings);
        raw_mcps.extend(codex_out.mcp_servers);
        warnings.extend(codex_out.warnings);
    }

    // 4b. Shared `.agent/` & `.agents/` directories (project walk-up & user home).
    if config.ecosystems.contains(&DiscoveryEcosystem::Agents) {
        let mut shared_out = SharedAgentsOutputs {
            instructions: &mut raw_instructions,
            commands: &mut raw_commands,
            skills: &mut raw_skills,
            agents: &mut raw_agents,
            warnings: &mut warnings,
        };
        discover_shared_agents_dirs(ctx, config.include_user_scopes, limits, &mut shared_out);
    }

    // 5. OpenCode (`opencode.json[c]`, `.opencode/`, `~/.config/opencode/`).
    // Prompt templates are scanned once in step 7.
    if config.ecosystems.contains(&DiscoveryEcosystem::Opencode) {
        let oc_out = discover_opencode_provider(
            ctx,
            config.include_user_scopes,
            config.opencode_user_dir.as_deref(),
            limits,
            false,
        );
        raw_instructions.extend(oc_out.instructions);
        raw_skills.extend(oc_out.skills);
        raw_commands.extend(oc_out.commands);
        raw_agents.extend(oc_out.agents);
        settings.extend(oc_out.settings);
        raw_mcps.extend(oc_out.mcp_servers);
        warnings.extend(oc_out.warnings);
    }

    // 6. Declarative plugins (`oms-plugins`, `agent-plugins`, `claude-plugins`).
    if config.ecosystems.contains(&DiscoveryEcosystem::OmsPlugins)
        || config
            .ecosystems
            .contains(&DiscoveryEcosystem::AgentPlugins)
        || config
            .ecosystems
            .contains(&DiscoveryEcosystem::ClaudePlugins)
    {
        let plugin_opts = PluginDiscoveryOptions {
            ecosystems: &config.ecosystems,
            include_user_scopes: config.include_user_scopes,
            plugin_dirs: &config.plugin_dirs,
            extension_roots: &config.extension_roots,
            limits,
        };
        let plugin_out = discover_plugins_provider(ctx, &plugin_opts);
        plugins.extend(plugin_out.manifests);
        raw_skills.extend(plugin_out.skills);
        raw_commands.extend(plugin_out.commands);
        raw_prompts.extend(plugin_out.prompts);
        raw_agents.extend(plugin_out.agents);
        raw_mcps.extend(plugin_out.mcp_servers);
        warnings.extend(plugin_out.warnings);
    }

    // 7. Unified prompt template discovery across all enabled ecosystems + plugin prompts so
    // higher-precedence `enabled: false` templates consistently suppress lower-priority sources.
    let prompt_sources =
        prompt_sources_for_ecosystems(&config.ecosystems, config.include_user_scopes);
    let prompts = if !prompt_sources.is_empty() || !raw_prompts.is_empty() {
        let prompt_cfg = PromptTemplateDiscoveryConfig {
            sources: prompt_sources,
            precedence: config.precedence,
            opencode_user_dir: config.opencode_user_dir.clone(),
            extra_directories: Vec::new(),
            max_file_bytes: config.max_file_bytes,
            max_entries_per_dir: config.max_entries_per_dir,
        };
        let prompt_res = discover_prompt_templates_with_extra_items(ctx, &prompt_cfg, raw_prompts);
        warnings.extend(prompt_res.warnings);
        PrecedenceResolution {
            items: prompt_res.templates,
            shadowed: prompt_res.shadowed,
        }
    } else {
        PrecedenceResolution::default()
    };

    // 8. Read-only SSH host inventory (`~/.ssh/config` + optional system ssh config).
    if config.ecosystems.contains(&DiscoveryEcosystem::SshConfig) {
        let ssh_out = discover_ssh_inventory(
            ctx,
            config.include_user_scopes,
            config.system_ssh_config_dir.as_deref(),
            limits,
        );
        ssh_hosts.extend(ssh_out.hosts);
        warnings.extend(ssh_out.warnings);
    }

    let instructions = resolve_by_precedence(
        raw_instructions,
        config.precedence,
        |item| format!("{}:{}", item.source.ecosystem.provider_id(), item.name),
        |item| &item.source,
    );
    let commands = resolve_by_precedence(
        raw_commands,
        config.precedence,
        |item| item.name.clone(),
        |item| &item.source,
    );
    let skills = resolve_by_precedence(
        raw_skills,
        config.precedence,
        |item| item.name.clone(),
        |item| &item.source,
    );
    let agents = resolve_by_precedence(
        raw_agents,
        config.precedence,
        |item| item.name.clone(),
        |item| &item.source,
    );
    let mcp_servers = resolve_mcp_servers_by_precedence(raw_mcps, config.precedence);

    EcosystemDiscoveryResult {
        instructions,
        commands,
        skills,
        prompts,
        agents,
        mcp_servers,
        settings,
        plugins,
        ssh_hosts,
        warnings,
    }
}

/// Standalone entrypoint for discovering `.claude/` and `~/.claude/` resources.
pub fn discover_claude_ecosystem(
    ctx: &DiscoveryContext,
    include_user_scopes: bool,
    max_file_bytes: usize,
    max_entries_per_dir: usize,
) -> ClaudeEcosystemOutput {
    discover_claude_provider(
        ctx,
        include_user_scopes,
        ScanLimits {
            max_file_bytes,
            max_entries_per_dir,
        },
    )
}

/// Standalone entrypoint for discovering `.codex/` and `~/.codex/` resources.
pub fn discover_codex_ecosystem(
    ctx: &DiscoveryContext,
    include_user_scopes: bool,
    max_file_bytes: usize,
    max_entries_per_dir: usize,
) -> CodexEcosystemOutput {
    discover_codex_provider(
        ctx,
        include_user_scopes,
        ScanLimits {
            max_file_bytes,
            max_entries_per_dir,
        },
        true,
    )
}

/// Standalone entrypoint for discovering `.opencode/`, `opencode.json[c]`, and
/// `~/.config/opencode/` resources.
pub fn discover_opencode_ecosystem(
    ctx: &DiscoveryContext,
    include_user_scopes: bool,
    opencode_user_dir: Option<&std::path::Path>,
    max_file_bytes: usize,
    max_entries_per_dir: usize,
) -> OpencodeEcosystemOutput {
    discover_opencode_provider(
        ctx,
        include_user_scopes,
        opencode_user_dir,
        ScanLimits {
            max_file_bytes,
            max_entries_per_dir,
        },
        true,
    )
}

/// Standalone entrypoint for discovering read-only SSH host inventory metadata from
/// `~/.ssh/config` (and an optional system SSH config directory).
pub fn discover_ssh_host_inventory(
    ctx: &DiscoveryContext,
    include_user_ssh: bool,
    system_ssh_config_dir: Option<&std::path::Path>,
    max_file_bytes: usize,
    max_entries_per_dir: usize,
) -> SshInventoryResult {
    discover_ssh_inventory(
        ctx,
        include_user_ssh,
        system_ssh_config_dir,
        ScanLimits {
            max_file_bytes,
            max_entries_per_dir,
        },
    )
}

/// Standalone entrypoint for discovering declarative plugins (`oms-plugins`, `agent-plugins`,
/// `claude-plugins`).
pub fn discover_plugins_ecosystem(
    ctx: &DiscoveryContext,
    plugin_dirs: &[PathBuf],
    extension_roots: &[PathBuf],
    include_user_scopes: bool,
    max_file_bytes: usize,
    max_entries_per_dir: usize,
) -> PluginsEcosystemOutput {
    let all_plugin_ecosystems = BTreeSet::from([
        DiscoveryEcosystem::OmsPlugins,
        DiscoveryEcosystem::AgentPlugins,
        DiscoveryEcosystem::ClaudePlugins,
    ]);
    let opts = PluginDiscoveryOptions {
        ecosystems: &all_plugin_ecosystems,
        include_user_scopes,
        plugin_dirs,
        extension_roots,
        limits: ScanLimits {
            max_file_bytes,
            max_entries_per_dir,
        },
    };
    discover_plugins_provider(ctx, &opts)
}

/// Resolve precedence and deduplicate items by `key_fn`, keeping the highest-precedence item
/// per key and recording displaced lower-precedence items in [`PrecedenceResolution::shadowed`].
pub fn resolve_by_precedence<T, FKey, FSrc>(
    mut candidates: Vec<T>,
    order: PrecedenceOrder,
    key_fn: FKey,
    source_fn: FSrc,
) -> PrecedenceResolution<T>
where
    FKey: Fn(&T) -> String,
    FSrc: Fn(&T) -> &DiscoverySource,
{
    candidates
        .sort_by(|left, right| compare_source_precedence(source_fn(left), source_fn(right), order));

    let mut seen_keys: BTreeMap<String, DiscoverySource> = BTreeMap::new();
    let mut items = Vec::new();
    let mut shadowed = Vec::new();

    for item in candidates {
        let key = key_fn(&item);
        if let Some(winner_source) = seen_keys.get(&key) {
            shadowed.push(ShadowedItem {
                item,
                winner_source: winner_source.clone(),
                reason: format!("shadowed on key `{key}` by higher-precedence provider"),
            });
            continue;
        }
        seen_keys.insert(key, source_fn(&item).clone());
        items.push(item);
    }

    PrecedenceResolution { items, shadowed }
}

/// Resolve precedence and deduplicate [`McpServerDescriptor`] items by server name AND semantic
/// connection equivalence ([`is_same_mcp_connection`]).
///
/// A disabled higher-priority server (`enabled == Some(false)`) claims its own name key so a
/// lower-priority same-named server stays disabled, without equivalence-shadowing differently
/// named active aliases (matching `capability/index.ts` suppress semantics).
pub fn resolve_mcp_servers_by_precedence(
    mut candidates: Vec<McpServerDescriptor>,
    order: PrecedenceOrder,
) -> PrecedenceResolution<McpServerDescriptor> {
    candidates.sort_by(|left, right| compare_source_precedence(&left.source, &right.source, order));

    let mut seen_names: BTreeMap<String, DiscoverySource> = BTreeMap::new();
    let mut items: Vec<McpServerDescriptor> = Vec::new();
    let mut shadowed: Vec<ShadowedItem<McpServerDescriptor>> = Vec::new();

    for server in candidates {
        if let Some(winner_source) = seen_names.get(&server.name) {
            shadowed.push(ShadowedItem {
                item: server,
                winner_source: winner_source.clone(),
                reason: "shadowed by higher-precedence MCP server with the same name".to_owned(),
            });
            continue;
        }

        let is_disabled = server.enabled == Some(false);
        if is_disabled {
            // Claim name key so lower-priority same-named servers cannot override the disable,
            // while avoiding equivalence-shadowing distinct active servers.
            seen_names.insert(server.name.clone(), server.source.clone());
            shadowed.push(ShadowedItem {
                winner_source: server.source.clone(),
                item: server,
                reason: "explicitly disabled (`enabled: false`)".to_owned(),
            });
            continue;
        }

        if let Some(existing) = items
            .iter()
            .find(|active| is_same_mcp_connection(active, &server))
        {
            shadowed.push(ShadowedItem {
                item: server,
                winner_source: existing.source.clone(),
                reason: format!("shadowed by equivalent MCP connection `{}`", existing.name),
            });
            continue;
        }

        seen_names.insert(server.name.clone(), server.source.clone());
        items.push(server);
    }

    PrecedenceResolution { items, shadowed }
}

fn discover_native_oms_extensions(
    ctx: &DiscoveryContext,
    include_user_scopes: bool,
    limits: ScanLimits,
    out_instructions: &mut Vec<DiscoveredInstruction>,
    out_agents: &mut Vec<DiscoveredAgentDescriptor>,
    warnings: &mut Vec<String>,
) {
    for ancestor in ctx.project_ancestors() {
        let Some(safe_anchor) = open_anchor_or_warn(&ancestor.dir, "oms", warnings) else {
            continue;
        };
        let spec = SourceSpec {
            anchor_dir: &ancestor.dir,
            ecosystem: DiscoveryEcosystem::Oms,
            level: DiscoveryLevel::Project,
            origin: None,
            plugin_name: None,
            plugin_root: None,
            limits,
        };
        scan_instructions_dir(
            &safe_anchor,
            &spec,
            ".oms/instructions",
            out_instructions,
            warnings,
        );
        scan_agents_dir(
            &safe_anchor,
            &spec,
            ".oms/agents",
            false,
            None,
            out_agents,
            warnings,
        );
    }

    if include_user_scopes {
        if let Some(ref agent_dir) = ctx.agent_dir {
            if let Some(safe_agent) = open_anchor_or_warn(agent_dir, "oms agent", warnings) {
                let spec = SourceSpec {
                    anchor_dir: agent_dir,
                    ecosystem: DiscoveryEcosystem::Oms,
                    level: DiscoveryLevel::User,
                    origin: None,
                    plugin_name: None,
                    plugin_root: None,
                    limits,
                };
                scan_instructions_dir(
                    &safe_agent,
                    &spec,
                    "instructions",
                    out_instructions,
                    warnings,
                );
                scan_agents_dir(
                    &safe_agent,
                    &spec,
                    "agents",
                    false,
                    None,
                    out_agents,
                    warnings,
                );
            }
        }
    }
}

struct SharedAgentsOutputs<'out> {
    instructions: &'out mut Vec<DiscoveredInstruction>,
    commands: &'out mut Vec<DiscoveredCommandEntry>,
    skills: &'out mut Vec<DiscoveredSkillEntry>,
    agents: &'out mut Vec<DiscoveredAgentDescriptor>,
    warnings: &'out mut Vec<String>,
}

fn discover_shared_agents_dirs(
    ctx: &DiscoveryContext,
    include_user_scopes: bool,
    limits: ScanLimits,
    out: &mut SharedAgentsOutputs<'_>,
) {
    let mut anchors: Vec<(PathBuf, DiscoveryLevel)> = ctx
        .project_ancestors()
        .into_iter()
        .map(|ancestor| (ancestor.dir, DiscoveryLevel::Project))
        .collect();
    if include_user_scopes {
        if let Some(ref home_dir) = ctx.home {
            anchors.push((home_dir.clone(), DiscoveryLevel::User));
        }
    }

    for (anchor_dir, level) in anchors {
        let Some(safe_anchor) = open_anchor_or_warn(&anchor_dir, "agents", out.warnings) else {
            continue;
        };
        let spec = SourceSpec {
            anchor_dir: &anchor_dir,
            ecosystem: DiscoveryEcosystem::Agents,
            level,
            origin: None,
            plugin_name: None,
            plugin_root: None,
            limits,
        };
        for base in [".agent", ".agents"] {
            scan_single_instruction_file(
                &safe_anchor,
                &spec,
                &format!("{base}/AGENTS.md"),
                "AGENTS",
                out.instructions,
                out.warnings,
            );
            scan_instructions_dir(
                &safe_anchor,
                &spec,
                &format!("{base}/instructions"),
                out.instructions,
                out.warnings,
            );
            scan_ecosystem_commands_dir(
                &safe_anchor,
                &spec,
                &format!("{base}/commands"),
                CommandScanOptions::default(),
                out.commands,
                out.warnings,
            );
            scan_ecosystem_skills_dir(
                &safe_anchor,
                &spec,
                &format!("{base}/skills"),
                SkillScanOptions::default(),
                out.skills,
                out.warnings,
            );
            scan_agents_dir(
                &safe_anchor,
                &spec,
                &format!("{base}/agents"),
                false,
                None,
                out.agents,
                out.warnings,
            );
        }
    }
}

fn prompt_sources_for_ecosystems(
    ecosystems: &BTreeSet<DiscoveryEcosystem>,
    include_user_scopes: bool,
) -> BTreeSet<PromptTemplateSource> {
    let mut sources = BTreeSet::new();
    if ecosystems.contains(&DiscoveryEcosystem::Oms) {
        sources.insert(PromptTemplateSource::OmsProject);
        if include_user_scopes {
            sources.insert(PromptTemplateSource::OmsUser);
        }
    }
    if ecosystems.contains(&DiscoveryEcosystem::Claude) {
        sources.insert(PromptTemplateSource::ClaudeProject);
        if include_user_scopes {
            sources.insert(PromptTemplateSource::ClaudeUser);
        }
    }
    if ecosystems.contains(&DiscoveryEcosystem::Codex) {
        sources.insert(PromptTemplateSource::CodexProject);
        if include_user_scopes {
            sources.insert(PromptTemplateSource::CodexUser);
        }
    }
    if ecosystems.contains(&DiscoveryEcosystem::Agents) {
        sources.insert(PromptTemplateSource::AgentsProject);
        if include_user_scopes {
            sources.insert(PromptTemplateSource::AgentsUser);
        }
    }
    if ecosystems.contains(&DiscoveryEcosystem::Opencode) {
        sources.insert(PromptTemplateSource::OpencodeProject);
        if include_user_scopes {
            sources.insert(PromptTemplateSource::OpencodeUser);
        }
    }
    sources
}
