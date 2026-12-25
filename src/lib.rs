//! `oms-context-discovery` — Project context discovery, recursive `@import` expansion,
//! `SKILL.md` skills & confined `skill://` URI resolution, declarative Markdown slash commands,
//! rules discovery/bucketing & confined `rule://` URI resolution, and modular system prompt
//! construction for OMS (`[P0-10, P0-11, P0-12, P0-13]`).
//!
//! # Security & Engineering Guarantees
//! - `#![forbid(unsafe_code)]` across the entire crate (`CS-15`, `CS-64`).
//! - Ancestor walk-up stops strictly at VCS repository root (`.git` / `.jj`) and NEVER escapes
//!   into `$HOME` or temporary roots (`CS-48`, `CS-49`).
//! - All filesystem reads go through `oms-platform-fs-safe` symlink-safe directory handles.
//! - Declarative Markdown slash commands ONLY — zero executable code (`R16`).
//! - Explicit bounds on recursion depth, expansion counts, directory listings, file sizes, and
//!   total expanded byte budgets (`CS-37`).

#![forbid(unsafe_code)]
#![warn(clippy::arithmetic_side_effects)]

pub mod commands;
pub mod context;
pub mod error;
pub mod frontmatter;
pub mod fs_utils;
pub mod prompt;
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
