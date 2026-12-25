//! Shared declarative multi-ecosystem discovery DTOs, explicit provenance (`DiscoverySource`),
//! `R13` untrusted-content framing, and precedence resolution types (`CS-37`, `CS-54`, `R13`).

use std::{collections::BTreeSet, fmt, path::PathBuf};

use oms_contracts::ContentDigest;
use serde::{Deserialize, Serialize};

pub use crate::ecosystem::{
    mcp_types::{
        McpAuthDescriptor, McpAuthKind, McpEnvPolicy, McpHeaderPolicy, McpOAuthDescriptor,
        McpServerDescriptor, McpTransportKind, is_same_mcp_connection,
    },
    redaction::{
        REDACTED_SECRET_SENTINEL, UntrustedContentFrame, is_sensitive_key, redact_json_value,
        redact_url_for_display, tag_untrusted_content,
    },
};
use crate::{
    commands::{SlashCommand, SlashCommandProvider},
    fs_utils::{DiscoveryLevel, forward_slash_display},
    skills::{Skill, SkillProvider},
};

/// Maximum declarative instructions collected in a single ecosystem discovery pass (`CS-37`).
pub const MAX_ECOSYSTEM_INSTRUCTIONS: usize = 512;

/// Maximum declarative Markdown slash commands collected in a single pass (`CS-37`).
pub const MAX_ECOSYSTEM_COMMANDS: usize = 512;

/// Maximum declarative `SKILL.md` skills collected in a single pass (`CS-37`).
pub const MAX_ECOSYSTEM_SKILLS: usize = 1_024;

/// Maximum declarative agent descriptors collected in a single pass (`CS-37`).
pub const MAX_ECOSYSTEM_AGENTS: usize = 512;

/// Maximum MCP server descriptors collected in a single pass (`CS-37`).
pub const MAX_ECOSYSTEM_MCP_SERVERS: usize = 256;

/// Maximum declarative settings files collected in a single pass (`CS-37`).
pub const MAX_ECOSYSTEM_SETTINGS: usize = 128;

/// Maximum plugin manifests collected in a single pass (`CS-37`).
pub const MAX_ECOSYSTEM_PLUGINS: usize = 256;

/// Maximum SSH host inventory entries collected in a single pass (`CS-37`).
pub const MAX_SSH_HOSTS: usize = 512;

/// Source ecosystem participating in Phase 2 declarative multi-ecosystem discovery (`[P1-08]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DiscoveryEcosystem {
    /// Native OMS configuration (`.oms/`, `~/.oms/`, `<agent_dir>/`).
    Oms,
    /// OMS extension package sibling discovery (`oms-plugins`).
    OmsPlugins,
    /// Claude Code project & user configuration (`.claude/`, `~/.claude/`).
    Claude,
    /// Portable Agent Plugins 1.0.0 standard packages (`agent-plugins`).
    AgentPlugins,
    /// Claude Code marketplace plugin packages (`claude-plugins`).
    ClaudePlugins,
    /// `OpenAI` Codex project & user configuration (`.codex/`, `~/.codex/`).
    Codex,
    /// Shared agent directories (`.agent/`, `.agents/`, `~/.agent/`, `~/.agents/`).
    Agents,
    /// `OpenCode` project & user configuration (`opencode.json[c]`, `.opencode/`, `~/.config/opencode/`).
    Opencode,
    /// Standalone `.mcp.json` / `mcp.json` files.
    McpJson,
    /// Read-only `OpenSSH` host inventory (`~/.ssh/config`, optional system config).
    SshConfig,
}

impl DiscoveryEcosystem {
    /// Canonical provider identifier string.
    pub const fn provider_id(self) -> &'static str {
        match self {
            Self::Oms => "native",
            Self::OmsPlugins => "oms-plugins",
            Self::Claude => "claude",
            Self::AgentPlugins => "agent-plugins",
            Self::ClaudePlugins => "claude-plugins",
            Self::Codex => "codex",
            Self::Agents => "agents",
            Self::Opencode => "opencode",
            Self::McpJson => "mcp-json",
            Self::SshConfig => "ssh-config",
        }
    }

    /// Human-readable ecosystem display name.
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Oms => "OMS",
            Self::OmsPlugins => "OMS Extension Packages",
            Self::Claude => "Claude Code",
            Self::AgentPlugins => "Agent Plugins",
            Self::ClaudePlugins => "Claude Code Marketplace",
            Self::Codex => "OpenAI Codex",
            Self::Agents => "Agent Dirs (.agent/.agents)",
            Self::Opencode => "OpenCode",
            Self::McpJson => "MCP Config",
            Self::SshConfig => "OpenSSH Config",
        }
    }

    /// Default precedence weight (higher wins on deduplication conflicts).
    pub const fn default_priority(self) -> u16 {
        match self {
            Self::Oms => 100,
            Self::OmsPlugins => 90,
            Self::Claude => 80,
            Self::AgentPlugins => 75,
            Self::ClaudePlugins => 70,
            Self::Codex => 68,
            Self::Agents => 65,
            Self::Opencode => 55,
            Self::McpJson => 10,
            Self::SshConfig => 5,
        }
    }

    /// Full set of every supported ecosystem.
    pub fn all() -> BTreeSet<Self> {
        BTreeSet::from([
            Self::Oms,
            Self::OmsPlugins,
            Self::Claude,
            Self::AgentPlugins,
            Self::ClaudePlugins,
            Self::Codex,
            Self::Agents,
            Self::Opencode,
            Self::McpJson,
            Self::SshConfig,
        ])
    }
}

/// Trust classification attached to discovered declarative content (`R13`).
///
/// Project files and third-party plugin packages are explicitly classified as untrusted data
/// so prompt builders and runtime callers can frame them with explicit boundaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentTrustTag {
    /// Compiled directly into `oms-context-discovery`.
    TrustedBundled,
    /// Loaded from the operator's own user-level configuration directory.
    UserConfigured,
    /// Loaded from a repository or workspace directory (untrusted project data, `R13`).
    UntrustedProject,
    /// Loaded from a third-party plugin or extension package (untrusted package data, `R13`).
    UntrustedPlugin,
}

impl ContentTrustTag {
    /// Canonical lowercase label for framing attributes and diagnostics.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TrustedBundled => "trusted_bundled",
            Self::UserConfigured => "user_configured",
            Self::UntrustedProject => "untrusted_project",
            Self::UntrustedPlugin => "untrusted_plugin",
        }
    }

    /// Returns `true` when content comes from an untrusted project or plugin source (`R13`).
    pub const fn is_untrusted(self) -> bool {
        matches!(self, Self::UntrustedProject | Self::UntrustedPlugin)
    }

    /// Derive the conservative default trust tag for `(ecosystem, level)`.
    pub const fn for_source(ecosystem: DiscoveryEcosystem, level: DiscoveryLevel) -> Self {
        if matches!(
            ecosystem,
            DiscoveryEcosystem::AgentPlugins
                | DiscoveryEcosystem::ClaudePlugins
                | DiscoveryEcosystem::OmsPlugins
        ) {
            return Self::UntrustedPlugin;
        }
        match level {
            DiscoveryLevel::Bundled => Self::TrustedBundled,
            DiscoveryLevel::User => Self::UserConfigured,
            DiscoveryLevel::Project => Self::UntrustedProject,
        }
    }
}

/// Explicit provenance metadata attached to every multi-ecosystem discovered item (`[P1-08]`, `R13`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoverySource {
    /// Ecosystem that supplied this resource.
    pub ecosystem: DiscoveryEcosystem,
    /// Canonical provider ID (e.g. `"claude"`, `"codex"`, `"opencode"`, `"agent-plugins"`).
    pub provider_id: String,
    /// Human-readable provider display name.
    pub provider_name: String,
    /// Project, user, or bundled scope level.
    pub level: DiscoveryLevel,
    /// Backing filesystem path (or synthetic bundled label when bundled).
    pub path: PathBuf,
    /// Forward-slash-normalized path string for cross-platform display.
    pub display_path: String,
    /// Effective precedence priority used during deduplication (higher wins).
    pub priority: u16,
    /// Explicit trust classification for safe untrusted-content tagging (`R13`).
    pub trust: ContentTrustTag,
    /// Optional origin tag (e.g. `"oms"` registry, `"plugin-dir"`, `"extension-root"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    /// Optional plugin or package name when supplied by a plugin provider.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin_name: Option<String>,
    /// Optional filesystem root of the owning plugin package.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin_root: Option<PathBuf>,
}

impl DiscoverySource {
    /// Construct a [`DiscoverySource`] with default priority and conservative trust tag (`R13`).
    pub fn new(ecosystem: DiscoveryEcosystem, level: DiscoveryLevel, path: PathBuf) -> Self {
        let display_path = forward_slash_display(&path);
        Self {
            ecosystem,
            provider_id: ecosystem.provider_id().to_owned(),
            provider_name: ecosystem.display_name().to_owned(),
            level,
            path,
            display_path,
            priority: ecosystem.default_priority(),
            trust: ContentTrustTag::for_source(ecosystem, level),
            origin: None,
            plugin_name: None,
            plugin_root: None,
        }
    }

    /// Attach an explicit origin label (e.g. `"plugin-dir"`, `"oms"`).
    pub fn with_origin(mut self, origin: impl Into<String>) -> Self {
        self.origin = Some(origin.into());
        self
    }

    /// Attach plugin package identity metadata.
    pub fn with_plugin(mut self, plugin_name: impl Into<String>, plugin_root: PathBuf) -> Self {
        self.plugin_name = Some(plugin_name.into());
        self.plugin_root = Some(plugin_root);
        self
    }
}

/// Precedence ordering policy used when deduplicating multi-ecosystem items.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrecedenceOrder {
    /// Higher ecosystem priority wins first; within equal priority, `Project` beats `User`.
    #[default]
    EcosystemPriority,
    /// `Project` scope across any ecosystem beats `User` scope, then ecosystem priority breaks ties.
    ScopeThenEcosystem,
}

/// An item displaced during precedence/deduplication resolution, retained for auditability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowedItem<T> {
    /// The lower-precedence item that was shadowed.
    pub item: T,
    /// Provenance of the higher-precedence item that claimed the key or equivalence class.
    pub winner_source: DiscoverySource,
    /// Concise explanation of why the item was shadowed.
    pub reason: String,
}

/// Output of precedence/deduplication resolution with active winners and shadowed diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrecedenceResolution<T> {
    /// Winning active items in precedence order.
    pub items: Vec<T>,
    /// Lower-precedence duplicates displaced during resolution.
    pub shadowed: Vec<ShadowedItem<T>>,
}

impl<T> Default for PrecedenceResolution<T> {
    fn default() -> Self {
        Self {
            items: Vec::new(),
            shadowed: Vec::new(),
        }
    }
}

/// Declarative instruction document discovered from `.claude`, `.codex`, `.opencode`, or plugins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredInstruction {
    /// Logical instruction name (filename stem or `"CLAUDE"` / `"AGENTS"`).
    pub name: String,
    /// Instruction Markdown body (frontmatter stripped when present).
    pub content: String,
    /// SHA-256 digest of [`Self::content`].
    pub content_digest: ContentDigest,
    /// Optional `applyTo` glob scope from YAML frontmatter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apply_to: Option<String>,
    /// Explicit provenance and trust classification (`R13`).
    pub source: DiscoverySource,
}

impl DiscoveredInstruction {
    /// Render this instruction wrapped in a safe `R13` provenance frame.
    pub fn to_tagged_frame(&self) -> UntrustedContentFrame {
        tag_untrusted_content(&self.content, &self.source, "instruction")
    }
}

/// Declarative Markdown agent definition discovered across ecosystems (`.claude/agents`,
/// `.codex/agents`, `.opencode/agents`, `.oms/agents`, plugins).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredAgentDescriptor {
    /// Agent name (from frontmatter `name` or filename stem).
    pub name: String,
    /// Concise agent description from frontmatter or first line of body.
    pub description: String,
    /// Prioritized model selectors declared in frontmatter (empty when omitted or dialect-stripped).
    #[serde(default)]
    pub models: Vec<String>,
    /// Declared tool names from frontmatter.
    #[serde(default)]
    pub tools: Vec<String>,
    /// Optional skill allowlist globs (`None` = inherit all, `Some([])` = none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skills: Option<Vec<String>>,
    /// Optional MCP server allowlist (`None` = inherit all, `Some([])` = none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_servers: Option<Vec<String>>,
    /// Optional thinking effort / level selector from frontmatter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thinking_level: Option<String>,
    /// Optional subagent spawn selector (`*`, agent list, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spawns: Option<String>,
    /// `true` when Claude-dialect model aliases (`sonnet`/`opus`/`haiku`) were stripped.
    #[serde(default)]
    pub claude_model_dialect_stripped: bool,
    /// Declarative system prompt body (frontmatter stripped).
    pub system_prompt: String,
    /// SHA-256 digest of [`Self::system_prompt`].
    pub content_digest: ContentDigest,
    /// Explicit provenance and trust classification (`R13`).
    pub source: DiscoverySource,
}

impl DiscoveredAgentDescriptor {
    /// Render this agent's system prompt wrapped in a safe `R13` provenance frame.
    pub fn to_tagged_frame(&self) -> UntrustedContentFrame {
        tag_untrusted_content(&self.system_prompt, &self.source, "agent")
    }
}

/// Ecosystem-discovered `SKILL.md` entry carrying full [`DiscoverySource`] provenance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredSkillEntry {
    /// Skill name (from frontmatter or directory name).
    pub name: String,
    /// Skill description from frontmatter.
    pub description: String,
    /// Absolute directory containing `SKILL.md`.
    pub base_dir: PathBuf,
    /// Confined root bounding `skill://` resource reads.
    pub contain_root: PathBuf,
    /// Markdown body (frontmatter stripped, with safe plugin-root substitution when applicable).
    pub body: String,
    /// SHA-256 digest of [`Self::body`].
    pub body_digest: ContentDigest,
    /// When `true`, excluded from `<skills>` prompt listing.
    pub hide: bool,
    /// Explicit provenance and trust classification (`R13`).
    pub source: DiscoverySource,
}

impl DiscoveredSkillEntry {
    /// Convert into a Wave 1 [`Skill`] descriptor for `SystemPromptBuilder` and `skill://` interop.
    pub fn to_skill(&self) -> Skill {
        let provider = match self.source.ecosystem {
            DiscoveryEcosystem::Oms | DiscoveryEcosystem::OmsPlugins => SkillProvider::Native,
            DiscoveryEcosystem::Claude | DiscoveryEcosystem::ClaudePlugins => SkillProvider::Claude,
            DiscoveryEcosystem::Codex => SkillProvider::Codex,
            DiscoveryEcosystem::Opencode => SkillProvider::Opencode,
            DiscoveryEcosystem::Agents => SkillProvider::Agents,
            DiscoveryEcosystem::AgentPlugins
            | DiscoveryEcosystem::McpJson
            | DiscoveryEcosystem::SshConfig => SkillProvider::Custom,
        };
        Skill {
            name: self.name.clone(),
            raw_name: self.name.clone(),
            description: self.description.clone(),
            file_path: self.source.path.clone(),
            base_dir: self.base_dir.clone(),
            contain_root: Some(self.contain_root.clone()),
            provider,
            level: self.source.level,
            hide: self.hide,
            body_digest: self.body_digest.clone(),
        }
    }
}

/// Ecosystem-discovered declarative Markdown slash command with explicit [`DiscoverySource`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredCommandEntry {
    /// Invocation name without leading `/` (may contain namespace `:`, e.g. `ops:status`).
    pub name: String,
    /// Concise description from frontmatter or first non-empty body line.
    pub description: String,
    /// Optional inline argument hint from frontmatter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argument_hint: Option<String>,
    /// Declarative Markdown body (frontmatter stripped).
    pub body: String,
    /// When `true`, marks a side-question command (`side: true`).
    pub side: bool,
    /// SHA-256 digest of [`Self::body`].
    pub content_digest: ContentDigest,
    /// Explicit provenance and trust classification (`R13`).
    pub source: DiscoverySource,
}

impl DiscoveredCommandEntry {
    /// Convert into a Wave 1 [`SlashCommand`] for existing slash-command expansion interop.
    pub fn to_slash_command(&self) -> SlashCommand {
        let provider = match self.source.ecosystem {
            DiscoveryEcosystem::Oms | DiscoveryEcosystem::OmsPlugins => {
                SlashCommandProvider::Native
            }
            DiscoveryEcosystem::Claude | DiscoveryEcosystem::ClaudePlugins => {
                SlashCommandProvider::Claude
            }
            DiscoveryEcosystem::Opencode => SlashCommandProvider::Opencode,
            DiscoveryEcosystem::Agents
            | DiscoveryEcosystem::Codex
            | DiscoveryEcosystem::AgentPlugins
            | DiscoveryEcosystem::McpJson
            | DiscoveryEcosystem::SshConfig => SlashCommandProvider::Agents,
        };
        SlashCommand {
            name: self.name.clone(),
            description: self.description.clone(),
            argument_hint: self.argument_hint.clone(),
            body: self.body.clone(),
            side: self.side,
            provider,
            level: self.source.level,
            source_path: Some(self.source.path.clone()),
            content_digest: self.content_digest.clone(),
        }
    }
}

/// Declarative settings file descriptor (JSON, JSONC, or TOML) with automatic secret redaction
/// (`CS-54`, `R19`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeclarativeSettingsDescriptor {
    /// Settings file format (`"json"`, `"jsonc"`, or `"toml"`).
    pub format: String,
    /// Sorted top-level keys present in the settings document.
    pub top_level_keys: Vec<String>,
    /// Secret-redacted JSON representation of the parsed declarative settings document.
    pub redacted_data: serde_json::Value,
    /// SHA-256 digest of the raw file bytes read from disk.
    pub content_digest: ContentDigest,
    /// Explicit provenance and trust classification (`R13`).
    pub source: DiscoverySource,
}

impl fmt::Debug for DeclarativeSettingsDescriptor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DeclarativeSettingsDescriptor")
            .field("format", &self.format)
            .field("top_level_keys", &self.top_level_keys)
            .field("redacted_data", &self.redacted_data)
            .field("content_digest", &self.content_digest)
            .field("source", &self.source)
            .finish()
    }
}

/// Declarative plugin manifest layout classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginManifestFormat {
    /// Agent Plugins 1.0.0 standard (`plugin.json` with canonical `$schema`).
    AgentPluginStandard,
    /// Claude Code plugin layout (`.claude-plugin/plugin.json`).
    ClaudePlugin,
    /// OMS native plugin layout (`.oms-plugin/plugin.json`).
    OmsPlugin,
    /// OMS extension package directory (`package.json` or conventional sibling dirs).
    OmsExtensionPackage,
}

/// Declarative component surface present in a discovered plugin root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginComponentKind {
    /// `skills/*/SKILL.md` (or single-skill root `SKILL.md`).
    Skills,
    /// Declarative Markdown slash commands (`commands/*.md`).
    Commands,
    /// Declarative Markdown rules (`rules/*.md` / `*.mdc`).
    Rules,
    /// Reusable prompt templates (`prompts/*.md`).
    Prompts,
    /// Declarative Markdown agent definitions (`agents/*.md`).
    Agents,
    /// Declarative MCP server configurations (`mcp.json` / `.mcp.json` / inline `mcpServers`).
    McpServers,
}

/// Declarative inventory record for a discovered plugin or extension package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginManifestDescriptor {
    /// Logical plugin or package name.
    pub name: String,
    /// Optional registry identifier (e.g. `"my-plugin@marketplace"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin_id: Option<String>,
    /// Optional declared version string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Optional human-readable description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Optional SPDX license identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    /// Optional homepage URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub homepage: Option<String>,
    /// Optional repository URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<String>,
    /// Optional keywords list.
    #[serde(default)]
    pub keywords: Vec<String>,
    /// Optional `$schema` URL when declared (e.g. Agent Plugins 1.0.0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_url: Option<String>,
    /// Detected plugin manifest format.
    pub format: PluginManifestFormat,
    /// Canonical filesystem root of the plugin directory.
    pub plugin_root: PathBuf,
    /// Declarative component surfaces discovered inside this plugin.
    #[serde(default)]
    pub components: BTreeSet<PluginComponentKind>,
    /// Explicit provenance and trust classification (`R13`).
    pub source: DiscoverySource,
}

/// Read-only SSH host alias inventory metadata discovered from `~/.ssh/config` (never reads
/// private keys or executes `ProxyCommand`, `CS-54`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshHostInventoryEntry {
    /// Concrete `Host` alias from `ssh_config` (wildcards, negations, and `Match` blocks excluded).
    pub alias: String,
    /// Optional static `HostName` value declared under this `Host` stanza.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// Optional static `User` value declared under this `Host` stanza.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// Optional static `Port` value declared under this `Host` stanza.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Optional static `ProxyJump` target alias (never executes `ProxyCommand`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_jump: Option<String>,
    /// `true` when one or more `IdentityFile` directives appear in this stanza (file is NOT read).
    #[serde(default)]
    pub has_identity_file: bool,
    /// Explicit provenance and trust classification (`R13`).
    pub source: DiscoverySource,
}
