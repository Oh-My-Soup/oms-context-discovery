//! `oms-context-discovery` — Project context discovery, recursive `@import` expansion,
//! `SKILL.md` skills & confined `skill://` URI resolution, declarative Markdown slash commands,
//! rules discovery/bucketing & confined `rule://` URI resolution, modular system prompt
//! construction, declarative multi-ecosystem discovery, and `/prompts:<name>` reusable prompt
//! templates.
//!
//! # Security & Engineering Guarantees
//! - `#![forbid(unsafe_code)]` across the entire crate (`CS-15`, `CS-64`).
//! - Ancestor walk-up stops strictly at VCS repository root (`.git` / `.jj`) and NEVER escapes
//!   into `$HOME` or temporary roots (`CS-48`, `CS-49`).
//! - All filesystem reads go through `oms-platform-fs-safe` symlink-safe directory handles.
//! - Declarative Markdown & manifest descriptors ONLY — zero executable JS/TS/shell (`R16`).
//! - Explicit provenance (`DiscoverySource`), `R13` untrusted-content tagging, and secret
//!   redaction in `Debug`/`Display` and declarative settings (`CS-54`, `R19`).
//! - Explicit bounds on recursion depth, expansion counts, directory listings, file sizes, and
//!   total expanded byte budgets (`CS-37`).

#![forbid(unsafe_code)]
#![warn(clippy::arithmetic_side_effects)]

pub mod commands;
pub mod context;
pub mod ecosystem;
pub mod error;
pub mod frontmatter;
pub mod fs_utils;
pub mod prompt;
pub mod prompts;
pub mod rules;
pub mod skills;

pub use commands::{
    ANNOTATE_COMMAND_MD, BUNDLED_SLASH_COMMANDS, BundledSlashCommand, CI_GREEN_COMMAND_MD,
    MAX_DISCOVERED_COMMANDS, ParsedSlashInvocation, REVIEW_COMMAND_MD, SlashCommand,
    SlashCommandDiscoveryConfig, SlashCommandDiscoveryResult, SlashCommandProvider,
    SlashCommandSource, discover_slash_commands, expand_slash_command, parse_command_args,
    parse_slash_invocation, render_slash_command,
};
pub use context::{
    AtImportConfig, AtImportResult, AtImportWarning, ContextDiscoveryConfig, ContextFile,
    ContextSourceKind, DEFAULT_MAX_AT_IMPORT_DEPTH, DEFAULT_MAX_AT_IMPORT_EXPANSIONS,
    DEFAULT_MAX_AT_IMPORT_TOTAL_BYTES, DEFAULT_NESTED_AGENTS_MAX_DEPTH,
    DEFAULT_NESTED_AGENTS_MAX_ENTRIES, MAX_NESTED_AGENTS_MD, ProjectContextDiscovery,
    RestrictedPathMatcher, dedupe_contained_context_files, discover_nested_agents_md,
    discover_project_context, expand_at_imports, expand_at_imports_with_restricted_paths,
};
pub use ecosystem::{
    AGENT_PLUGIN_MANIFEST_SCHEMA, AGENT_PLUGIN_MCP_SCHEMA, ClaudeEcosystemOutput,
    CodexEcosystemOutput, ContentTrustTag, DeclarativeSettingsDescriptor,
    DiscoveredAgentDescriptor, DiscoveredCommandEntry, DiscoveredInstruction, DiscoveredSkillEntry,
    DiscoveryEcosystem, DiscoverySource, EcosystemDiscoveryConfig, EcosystemDiscoveryResult,
    MAX_ECOSYSTEM_AGENTS, MAX_ECOSYSTEM_COMMANDS, MAX_ECOSYSTEM_INSTRUCTIONS,
    MAX_ECOSYSTEM_MCP_SERVERS, MAX_ECOSYSTEM_PLUGINS, MAX_ECOSYSTEM_SETTINGS, MAX_ECOSYSTEM_SKILLS,
    MAX_PLUGIN_ROOTS, MAX_SSH_HOSTS, MAX_SSH_INCLUDE_DEPTH, MAX_SSH_INCLUDE_FILES,
    McpAuthDescriptor, McpAuthKind, McpEnvPolicy, McpHeaderPolicy, McpOAuthDescriptor,
    McpServerDescriptor, McpTransportKind, OpencodeEcosystemOutput, PluginComponentKind,
    PluginManifestDescriptor, PluginManifestFormat, PluginsEcosystemOutput, PrecedenceOrder,
    PrecedenceResolution, REDACTED_SECRET_SENTINEL, ShadowedItem, SshHostInventoryEntry,
    SshInventoryResult, UntrustedContentFrame, discover_claude_ecosystem, discover_codex_ecosystem,
    discover_ecosystem, discover_opencode_ecosystem, discover_plugins_ecosystem,
    discover_ssh_host_inventory, is_same_mcp_connection, is_sensitive_key, redact_json_value,
    redact_url_for_display, resolve_by_precedence, resolve_mcp_servers_by_precedence,
    tag_untrusted_content,
};
pub use error::ContextDiscoveryError;
pub use frontmatter::{FrontmatterValue, ParsedDocument, parse_frontmatter};
pub use fs_utils::{
    AncestorDir, DEFAULT_MAX_DIR_ENTRIES, DEFAULT_MAX_FILE_BYTES, DiscoveryContext,
    DiscoveryContextOptions, DiscoveryLevel, MAX_WALK_UP_DEPTH,
};
pub use prompt::{
    BuiltSystemPrompt, CgroupLimits, CliPromptOverrides, DEFAULT_PERSONALITY_SPEC,
    DEFAULT_SYSTEM_PROMPT_BASE, DEFAULT_TITLE_SYSTEM_PROMPT, DEFAULT_TREE_LINE_CAP,
    DEFAULT_TREE_MAX_DEPTH, DEFAULT_TREE_MAX_WALK_ENTRIES, DEFAULT_TREE_PER_DIR_LIMIT,
    DiscoveredSystemOverride, EnvironmentEntry, EnvironmentFacts, FRIENDLY_PERSONALITY_SPEC,
    ModelPromptOverride, OverrideContent, PRAGMATIC_PERSONALITY_SPEC, PersonalityPreset,
    RenderedPromptMessage, SystemPromptBuilder, SystemPromptOverrideSource, SystemPromptPlacement,
    TitleSystemPrompt, WorkspaceTreeConfig, WorkspaceTreeSummary, build_workspace_tree,
    compose_append_prompt, discover_append_system_prompt,
    discover_append_system_prompt_with_restricted_paths, discover_system_prompt_override,
    discover_system_prompt_override_with_restricted_paths, discover_title_system_prompt,
    discover_title_system_prompt_with_restricted_paths, format_bytes, format_millicores,
    format_unix_secs_utc, match_model_override, parse_linux_meminfo_total_bytes,
    read_cgroup_limits_from_root, resolve_personality_block,
};
pub use prompts::{
    DEFAULT_MAX_EXPANDED_PROMPT_BYTES, ExpandedPromptTemplate, MAX_DISCOVERED_PROMPT_TEMPLATES,
    MAX_EXPANDED_PROMPT_BYTES, MAX_FUZZY_PROMPT_RESULTS, MAX_PROMPT_NAMED_VARS,
    MAX_PROMPT_POSITIONAL_ARGS, MAX_SINGLE_PROMPT_ARG_BYTES, PROMPT_INVOCATION_PREFIX,
    ParsedPromptInvocation, PromptCommandIntent, PromptExpandConfig, PromptExpansionArgs,
    PromptTemplate, PromptTemplateDiscoveryConfig, PromptTemplateDiscoveryResult,
    PromptTemplateFilter, PromptTemplateMatch, PromptTemplateSource, PromptTemplateVariable,
    discover_prompt_templates, expand_prompt_template_invocation, extract_template_variables,
    find_prompt_template, fuzzy_search_prompt_templates, list_prompt_templates,
    parse_prompt_arguments, parse_prompt_command_intent, parse_prompt_template_invocation,
    render_prompt_template, render_prompt_template_with_args,
};
pub use rules::{
    BUILTIN_DEFAULTS_PROVIDER_ID, BUILTIN_RULE_SOURCES, BucketRulesOptions, BuiltinRuleSource,
    MAIN_AGENT_RULE_NAME, MAX_DISCOVERED_RULES, MAX_RULE_REGEX_BYTES, RULE_URI_SCHEME,
    ResolvedRuleResource, Rule, RuleBuckets, RuleDiscoveryConfig, RuleDiscoveryResult,
    RuleInterruptMode, RuleProvider, RuleRepeatMode, RuleSource, SUB_AGENT_RULE_NAME, bucket_rules,
    discover_rules, format_domain_rules_section, format_generic_rules_section, parse_rule_markdown,
    resolve_rule_uri, rule_applies_to_agent,
};
pub use skills::{
    ExpandedSkillPrompt, MAX_DISCOVERED_SKILLS, ParsedSkillInvocation, ResolvedSkillResource,
    SKILL_URI_SCHEME, Skill, SkillDiscoveryConfig, SkillDiscoveryResult, SkillProvider,
    SkillSource, discover_skills, expand_skill_invocation, filter_skills_by_allowlist,
    format_skills_prompt_section, parse_skill_invocation, resolve_skill_uri,
};
