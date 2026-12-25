//! Declarative Claude Code discovery provider for `.claude/` and `~/.claude/` (`[P1-08]`, `R16`).
//!
//! Purely declarative: discovers instructions (`CLAUDE.md`, `instructions/*.md`), slash commands
//! (`commands/**/*.md`), skills (`skills/*/SKILL.md`), agent definitions (`agents/*.md`),
//! redacted settings (`settings.json`, `settings.local.json`), and MCP server descriptors
//! (`.mcp.json`, `mcp.json`, and `mcpServers` in settings) strictly through `SafeDir` and
//! `walk_confined` without executing any hooks or scripts.

use std::path::Path;

use crate::{
    ecosystem::{
        mcp_json::{McpParseOptions, load_mcp_json_file, parse_mcp_server_map},
        scan::{
            CommandScanOptions, ScanLimits, SkillScanOptions, SourceSpec,
            build_declarative_settings, open_anchor_or_warn, scan_agents_dir,
            scan_ecosystem_commands_dir, scan_ecosystem_skills_dir, scan_instructions_dir,
            scan_single_instruction_file,
        },
        types::{
            DeclarativeSettingsDescriptor, DiscoveredAgentDescriptor, DiscoveredCommandEntry,
            DiscoveredInstruction, DiscoveredSkillEntry, DiscoveryEcosystem,
            MAX_ECOSYSTEM_SETTINGS, McpServerDescriptor,
        },
    },
    fs_utils::{
        DiscoveryContext, DiscoveryLevel, SafeTextRead, join_fs_rel, list_confined_subdir,
        read_confined_utf8,
    },
};

/// Collected declarative artifacts from `.claude/` and `~/.claude/`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClaudeEcosystemOutput {
    /// Discovered instructions (`CLAUDE.md` and `instructions/*.md`).
    pub instructions: Vec<DiscoveredInstruction>,
    /// Discovered declarative Markdown slash commands (`commands/**/*.md`).
    pub commands: Vec<DiscoveredCommandEntry>,
    /// Discovered `SKILL.md` skills (`skills/*/SKILL.md`).
    pub skills: Vec<DiscoveredSkillEntry>,
    /// Discovered Markdown agent definitions (`agents/*.md`).
    pub agents: Vec<DiscoveredAgentDescriptor>,
    /// Discovered redacted settings files (`settings.json`, `settings.local.json`).
    pub settings: Vec<DeclarativeSettingsDescriptor>,
    /// Discovered MCP server descriptors (`.mcp.json`, `mcp.json`, settings `mcpServers`).
    pub mcp_servers: Vec<McpServerDescriptor>,
    /// Non-fatal discovery warnings (blocked symlinks, malformed JSON, truncation).
    pub warnings: Vec<String>,
}

/// Discover declarative Claude Code configuration from project `.claude/` ancestors and
/// optionally user `~/.claude/`.
pub(super) fn discover_claude_provider(
    ctx: &DiscoveryContext,
    include_user_scopes: bool,
    limits: ScanLimits,
) -> ClaudeEcosystemOutput {
    let mut output = ClaudeEcosystemOutput::default();

    for ancestor in ctx.project_ancestors() {
        scan_claude_anchor(&ancestor.dir, DiscoveryLevel::Project, limits, &mut output);
    }

    if include_user_scopes {
        if let Some(ref home_dir) = ctx.home {
            scan_claude_anchor(home_dir, DiscoveryLevel::User, limits, &mut output);
        }
    }

    output
}

fn scan_claude_anchor(
    anchor_dir: &Path,
    level: DiscoveryLevel,
    limits: ScanLimits,
    output: &mut ClaudeEcosystemOutput,
) {
    let Some(safe_anchor) = open_anchor_or_warn(anchor_dir, "claude", &mut output.warnings) else {
        return;
    };

    // Fail-closed symlink verification on `.claude` itself before descending.
    match list_confined_subdir(&safe_anchor, ".claude", 1) {
        Ok(Some(_)) => {}
        Ok(None) => return,
        Err(reason) => {
            output.warnings.push(format!(
                "blocked claude config directory `{}`: {reason}",
                join_fs_rel(anchor_dir, ".claude").display()
            ));
            return;
        }
    }

    let spec = SourceSpec {
        anchor_dir,
        ecosystem: DiscoveryEcosystem::Claude,
        level,
        origin: None,
        plugin_name: None,
        plugin_root: None,
        limits,
    };

    // 1. Instructions: `.claude/CLAUDE.md` and `.claude/instructions/*.md`.
    scan_single_instruction_file(
        &safe_anchor,
        &spec,
        ".claude/CLAUDE.md",
        "CLAUDE",
        &mut output.instructions,
        &mut output.warnings,
    );
    scan_instructions_dir(
        &safe_anchor,
        &spec,
        ".claude/instructions",
        &mut output.instructions,
        &mut output.warnings,
    );

    // 2. Commands: `.claude/commands/**/*.md` (recursive with `subdir:name` aliases).
    scan_ecosystem_commands_dir(
        &safe_anchor,
        &spec,
        ".claude/commands",
        CommandScanOptions {
            recursive: true,
            ..CommandScanOptions::default()
        },
        &mut output.commands,
        &mut output.warnings,
    );

    // 3. Skills: `.claude/skills/*/SKILL.md`.
    scan_ecosystem_skills_dir(
        &safe_anchor,
        &spec,
        ".claude/skills",
        SkillScanOptions::default(),
        &mut output.skills,
        &mut output.warnings,
    );

    // 4. Agents: `.claude/agents/*.md`.
    scan_agents_dir(
        &safe_anchor,
        &spec,
        ".claude/agents",
        false,
        None,
        &mut output.agents,
        &mut output.warnings,
    );

    // 5. MCP descriptors: `.claude/.mcp.json` wins over `.claude/mcp.json` if it defines servers.
    let loaded_dot_mcp = load_mcp_json_file(
        &safe_anchor,
        &spec,
        ".claude/.mcp.json",
        false,
        McpParseOptions::default(),
        &mut output.mcp_servers,
        &mut output.warnings,
    );
    if !loaded_dot_mcp {
        load_mcp_json_file(
            &safe_anchor,
            &spec,
            ".claude/mcp.json",
            false,
            McpParseOptions::default(),
            &mut output.mcp_servers,
            &mut output.warnings,
        );
    }

    // 6. Declarative settings: `.claude/settings.local.json` and `.claude/settings.json`.
    for rel_settings in [".claude/settings.local.json", ".claude/settings.json"] {
        load_claude_settings_file(&safe_anchor, &spec, rel_settings, output);
    }
}

fn load_claude_settings_file(
    safe_anchor: &oms_platform_fs_safe::SafeDir,
    spec: &SourceSpec<'_>,
    rel_file: &str,
    output: &mut ClaudeEcosystemOutput,
) {
    let full_path = join_fs_rel(spec.anchor_dir, rel_file);
    let content = match read_confined_utf8(safe_anchor, rel_file, spec.limits.max_file_bytes) {
        SafeTextRead::Missing => return,
        SafeTextRead::Blocked { reason } => {
            output.warnings.push(format!(
                "blocked claude settings `{}`: {reason}",
                full_path.display()
            ));
            return;
        }
        SafeTextRead::Loaded { content, truncated } => {
            if truncated {
                output.warnings.push(format!(
                    "skipping truncated claude settings `{}` (exceeded {} byte limit)",
                    full_path.display(),
                    spec.limits.max_file_bytes
                ));
                return;
            }
            content
        }
    };

    let parsed: serde_json::Value = match serde_json::from_str(&content) {
        Ok(value) => value,
        Err(error) => {
            output.warnings.push(format!(
                "invalid JSON in claude settings `{}`: {error}",
                full_path.display()
            ));
            return;
        }
    };

    let source = spec.build_source(full_path);

    // Also harvest declarative `mcpServers` embedded inside Claude settings JSON when present.
    if let Some(mcp_obj) = parsed
        .as_object()
        .and_then(|root| root.get("mcpServers"))
        .and_then(serde_json::Value::as_object)
    {
        parse_mcp_server_map(
            mcp_obj,
            &source,
            McpParseOptions::default(),
            &mut output.mcp_servers,
            &mut output.warnings,
        );
    }

    if output.settings.len() < MAX_ECOSYSTEM_SETTINGS {
        if let Some(descriptor) = build_declarative_settings("json", &content, &parsed, source) {
            output.settings.push(descriptor);
        }
    }
}
