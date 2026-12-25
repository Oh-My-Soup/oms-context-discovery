//! Modular system prompt builder, overrides, environment facts, personalities, multi-root
//! workspaces, and synthetic first-turn user-message placement fallback (`[P0-13]`).
//!
//! Splits the rendered system prompt into:
//! 1. **Cacheable static prefix** (base prompt / override + personality + `<skills>` +
//!    `<generic-rules>` + `<domain-rules>` + tool inventory), hashed into a typed
//!    [`oms_contracts::PromptPrefixFingerprint`] so sessions in different directories share the
//!    exact same static prefix.
//! 2. **Trailing dynamic `<project-context>` block** (`<workstation>` environment facts +
//!    `<repo-rules>` context files + `<dir-context>` nested `AGENTS.md` + optional
//!    `<workspace-tree>` + `<workspace-roots>` multi-root workspaces + append prompt).

pub mod environment;
pub mod overrides;
pub mod personalities;
mod render;
pub mod workspace_tree;

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

use oms_contracts::{
    CanonicalMessage, ContentBlock, ContentDigest, MessageRole, ModelRole, PromptPrefixFingerprint,
    TurnId,
};
use serde::{Deserialize, Serialize};

pub use self::{
    environment::{
        CgroupLimits, EnvironmentEntry, EnvironmentFacts, format_bytes, format_millicores,
        parse_linux_meminfo_total_bytes, read_cgroup_limits_from_root,
    },
    overrides::{
        CliPromptOverrides, DEFAULT_TITLE_SYSTEM_PROMPT, DiscoveredSystemOverride,
        ModelPromptOverride, OverrideContent, SystemPromptOverrideSource, TitleSystemPrompt,
        compose_append_prompt, discover_append_system_prompt,
        discover_append_system_prompt_with_restricted_paths, discover_system_prompt_override,
        discover_system_prompt_override_with_restricted_paths, discover_title_system_prompt,
        discover_title_system_prompt_with_restricted_paths, match_model_override,
    },
    personalities::{
        DEFAULT_PERSONALITY_SPEC, FRIENDLY_PERSONALITY_SPEC, PRAGMATIC_PERSONALITY_SPEC,
        PersonalityPreset, resolve_personality_block,
    },
    workspace_tree::{
        DEFAULT_TREE_LINE_CAP, DEFAULT_TREE_MAX_DEPTH, DEFAULT_TREE_MAX_WALK_ENTRIES,
        DEFAULT_TREE_PER_DIR_LIMIT, WorkspaceTreeConfig, WorkspaceTreeSummary,
        build_workspace_tree, format_unix_secs_utc,
    },
};
use self::{
    overrides::{Block0Kind, OverrideImportPolicy, resolve_append_prompt, resolve_block0_override},
    render::{
        build_placed_messages, format_tools_inventory, render_dynamic_project_context,
        render_static_prefix,
    },
    workspace_tree::build_unrestricted_workspace_tree,
};
use crate::{
    context::{
        ContextDiscoveryConfig, ContextFile, MAX_NESTED_AGENTS_MD, RestrictedPathMatcher,
        dedupe_contained_context_files, discover_project_context,
        restricted_paths::entry_spellings,
    },
    error::ContextDiscoveryError,
    frontmatter::prompt_source_contains_content,
    fs_utils::{
        DEFAULT_MAX_FILE_BYTES, DiscoveryContext, canonical_dedupe_key, forward_slash_display,
    },
    rules::{Rule, format_domain_rules_section, format_generic_rules_section},
    skills::{Skill, format_skills_prompt_section},
};

/// Default bundled system prompt instructions.
pub const DEFAULT_SYSTEM_PROMPT_BASE: &str = "\
Helpful, trusted assistant for load-bearing engineering changes in the Oh My Soup coding harness.

# Engineering
- Correctness, then maintainability. Delete deadweight; prefer simple, explicit code.
- Consider performance; avoid redundant allocations, copies, or scans.
- Respect repository invariants, strict security confinement, and fail-closed validation.
- Solve the root cause; verify changes with targeted checks before concluding.";

/// How a rendered system prompt is placed into provider messages.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SystemPromptPlacement {
    /// Emit static prefix and trailing `<project-context>` as `MessageRole::System` messages.
    #[default]
    SystemRole,
    /// Emit static prefix and trailing `<project-context>` as `MessageRole::Developer` messages.
    DeveloperRole,
    /// Fallback for providers/models that do not accept a dedicated system role: wrap the full
    /// rendered system prompt as a synthetic first-turn `MessageRole::User` message.
    SyntheticFirstTurnUser,
    /// Keep the cacheable static prefix in `MessageRole::System` and place the trailing dynamic
    /// `<project-context>` in a synthetic first-turn `MessageRole::User` message.
    StaticSystemDynamicUser,
}

/// One rendered message ready for provider dispatch or conversion to [`CanonicalMessage`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderedPromptMessage {
    /// Message role (`System`, `Developer`, or `User` for synthetic first-turn fallback).
    pub role: MessageRole,
    /// Rendered text payload.
    pub content: String,
    /// `true` when emitted as a synthetic first-turn user message fallback.
    pub is_synthetic: bool,
    /// `true` when this message carries the cacheable static prefix.
    pub cacheable_static_prefix: bool,
}

/// Aggregated multi-root workspace context discovery result.
struct LoadedWorkspaceContexts {
    files: Vec<ContextFile>,
    nested_agents_md: Vec<String>,
    extra_roots_display: Vec<String>,
}

/// Modular builder for constructing cache-split OMS system prompts (`[P0-13]`).
#[derive(Debug, Clone)]
pub struct SystemPromptBuilder {
    ctx: DiscoveryContext,
    cli_overrides: CliPromptOverrides,
    model_overrides: Vec<ModelPromptOverride>,
    model: Option<String>,
    model_role: Option<ModelRole>,
    include_model_in_prompt: bool,
    personality: PersonalityPreset,
    placement: SystemPromptPlacement,
    tools: Vec<String>,
    skills: Vec<Skill>,
    hidden_skills: BTreeSet<String>,
    generic_rules: Vec<Rule>,
    domain_rules: Vec<Rule>,
    context_files: Option<Vec<ContextFile>>,
    context_config: ContextDiscoveryConfig,
    no_context_files: bool,
    additional_workspace_roots: Vec<PathBuf>,
    workspace_tree_config: Option<WorkspaceTreeConfig>,
    workspace_tree_override: Option<WorkspaceTreeSummary>,
    environment_override: Option<EnvironmentFacts>,
    generated_append_parts: Vec<String>,
    max_file_bytes: usize,
}

/// Result of [`SystemPromptBuilder::build`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltSystemPrompt {
    /// Cacheable static prefix (identical across workspaces with identical static inputs).
    pub static_prefix: String,
    /// Trailing dynamic `<project-context>` block, if non-empty.
    pub dynamic_project_context: Option<String>,
    /// Ordered prompt blocks (`[static_prefix]` or `[static_prefix, dynamic_project_context]`).
    pub blocks: Vec<String>,
    /// Effective placement mode applied to [`Self::messages`].
    pub placement: SystemPromptPlacement,
    /// Role-tagged rendered messages respecting [`Self::placement`].
    pub messages: Vec<RenderedPromptMessage>,
    /// Typed `oms-contracts` SHA-256 fingerprint of [`Self::static_prefix`] for prompt-cache sharing.
    pub static_prefix_fingerprint: PromptPrefixFingerprint,
    /// Typed `oms-contracts` SHA-256 digest of the combined prompt blocks.
    pub full_digest: ContentDigest,
    /// Which override source won block 0.
    pub override_source: SystemPromptOverrideSource,
    /// Optional logical [`ModelRole`] associated with this build.
    pub model_role: Option<ModelRole>,
    /// Non-fatal warnings encountered while loading overrides, context, or workspace tree.
    pub warnings: Vec<String>,
}

impl BuiltSystemPrompt {
    /// Convert rendered prompt messages into [`oms_contracts::CanonicalMessage`] entries for the
    /// given `turn_id` and timestamp.
    pub fn to_canonical_messages(
        &self,
        turn_id: TurnId,
        created_at_unix_ms: u64,
    ) -> Vec<CanonicalMessage> {
        let mut out = Vec::with_capacity(self.messages.len());
        for (index, message) in self.messages.iter().enumerate() {
            let entry_id = u64::try_from(index).unwrap_or(0).saturating_add(1);
            let parent_entry_id = if index == 0 {
                None
            } else {
                Some(entry_id.saturating_sub(1))
            };
            out.push(CanonicalMessage {
                entry_id,
                parent_entry_id,
                turn_id,
                role: message.role,
                content: vec![ContentBlock::Text {
                    text: message.content.clone(),
                }],
                created_at_unix_ms,
                injection_receipts: Vec::new(),
            });
        }
        out
    }
}

impl SystemPromptBuilder {
    /// Create a new modular system prompt builder anchored at `ctx`.
    pub fn new(ctx: DiscoveryContext) -> Self {
        Self {
            ctx,
            cli_overrides: CliPromptOverrides::default(),
            model_overrides: Vec::new(),
            model: None,
            model_role: None,
            include_model_in_prompt: true,
            personality: PersonalityPreset::Default,
            placement: SystemPromptPlacement::SystemRole,
            tools: Vec::new(),
            skills: Vec::new(),
            hidden_skills: BTreeSet::new(),
            generic_rules: Vec::new(),
            domain_rules: Vec::new(),
            context_files: None,
            context_config: ContextDiscoveryConfig::default(),
            no_context_files: false,
            additional_workspace_roots: Vec::new(),
            workspace_tree_config: None,
            workspace_tree_override: None,
            environment_override: None,
            generated_append_parts: Vec::new(),
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
        }
    }

    /// Set explicit CLI overrides (`system_prompt`, `system_prompt_template`, `append_system_prompt`).
    pub fn with_cli_overrides(mut self, cli_overrides: CliPromptOverrides) -> Self {
        self.cli_overrides = cli_overrides;
        self
    }

    /// Configure per-model prompt overrides (matched case-insensitively, longest pattern wins).
    pub fn with_model_overrides(mut self, overrides: Vec<ModelPromptOverride>) -> Self {
        self.model_overrides = overrides;
        self
    }

    /// Set the active model identifier (e.g. `"anthropic/claude-opus-4-6"`).
    pub fn with_model(mut self, model: impl Into<String>) -> Self {
        self.model = Some(model.into());
        self
    }

    /// Attach the logical [`oms_contracts::ModelRole`] for this prompt build.
    pub fn with_model_role(mut self, model_role: ModelRole) -> Self {
        self.model_role = Some(model_role);
        self
    }

    /// Control whether the active model name is surfaced inside `<workstation>`.
    pub const fn with_include_model_in_prompt(mut self, include: bool) -> Self {
        self.include_model_in_prompt = include;
        self
    }

    /// Set the personality preset (`Default`, `Friendly`, `Pragmatic`, or `None`).
    pub const fn with_personality(mut self, preset: PersonalityPreset) -> Self {
        self.personality = preset;
        self
    }

    /// Configure prompt placement (`SystemRole`, `DeveloperRole`, `SyntheticFirstTurnUser`, or
    /// `StaticSystemDynamicUser`).
    pub const fn with_placement(mut self, placement: SystemPromptPlacement) -> Self {
        self.placement = placement;
        self
    }

    /// Set the tool names advertised in the static prefix's `# Tool Inventory`.
    pub fn with_tools(mut self, tools: Vec<String>) -> Self {
        self.tools = tools;
        self
    }

    /// Provide discovered skills rendered into `<skills>`.
    pub fn with_skills(mut self, skills: Vec<Skill>) -> Self {
        self.skills = skills;
        self
    }

    /// Mark specific skill names hidden from the `<skills>` listing.
    pub fn with_hidden_skills(mut self, hidden_skills: BTreeSet<String>) -> Self {
        self.hidden_skills = hidden_skills;
        self
    }

    /// Provide always-apply rules rendered into `<generic-rules>`.
    pub fn with_generic_rules(mut self, rules: Vec<Rule>) -> Self {
        self.generic_rules = rules;
        self
    }

    /// Provide on-demand `rule://` rules rendered into `<domain-rules>`.
    pub fn with_domain_rules(mut self, rules: Vec<Rule>) -> Self {
        self.domain_rules = rules;
        self
    }

    /// Supply pre-loaded context files (skips automatic walk-up discovery for the primary cwd).
    pub fn with_context_files(mut self, files: Vec<ContextFile>) -> Self {
        self.context_files = Some(files);
        self
    }

    /// Customize automatic project context discovery options.
    pub fn with_context_config(mut self, config: ContextDiscoveryConfig) -> Self {
        self.context_config = config;
        self
    }

    /// Disable all project context file loading (including additional workspace roots and nested `AGENTS.md`).
    pub const fn with_no_context_files(mut self, disabled: bool) -> Self {
        self.no_context_files = disabled;
        self
    }

    /// Drop every context file named `AGENTS.md` (used for subagent sessions).
    pub const fn with_exclude_agents_md(mut self, exclude: bool) -> Self {
        self.context_config.exclude_agents_md = exclude;
        self
    }

    /// Keep everything that matches `restricted_paths` out of the prompt (`R13`, `CS-48`): context
    /// files, prompt overrides, `PERSONALITY.md`, direct and transitive `@import` targets, skills,
    /// rules, additional workspace roots, and entries of the `<workspace-tree>` that this builder
    /// makes itself.
    pub fn with_restricted_paths(mut self, restricted_paths: Vec<String>) -> Self {
        self.context_config.restricted_paths = restricted_paths;
        self
    }

    /// Add extra workspace root directories (multi-root workspace support).
    pub fn with_additional_workspace_roots(mut self, roots: Vec<PathBuf>) -> Self {
        self.additional_workspace_roots = roots;
        self
    }

    /// Enable or disable the bounded `<workspace-tree>` summary using default bounds.
    pub fn with_include_workspace_tree(mut self, include: bool) -> Self {
        self.workspace_tree_config = if include {
            Some(self.workspace_tree_config.unwrap_or_default())
        } else {
            None
        };
        self
    }

    /// Enable `<workspace-tree>` with explicit traversal and line bounds.
    pub const fn with_workspace_tree_config(mut self, config: WorkspaceTreeConfig) -> Self {
        self.workspace_tree_config = Some(config);
        self
    }

    /// Provide a pre-computed workspace tree summary (skips filesystem walk).
    pub fn with_workspace_tree(mut self, summary: WorkspaceTreeSummary) -> Self {
        self.workspace_tree_override = Some(summary);
        self.workspace_tree_config = Some(self.workspace_tree_config.unwrap_or_default());
        self
    }

    /// Override host environment facts (useful for deterministic testing or remote hosts).
    pub fn with_environment_facts(mut self, facts: EnvironmentFacts) -> Self {
        self.environment_override = Some(facts);
        self
    }

    /// Append runtime-generated sections (e.g. memory or MCP notes) kept distinct from user
    /// `APPEND_SYSTEM.md` instructions.
    pub fn with_generated_append_parts(mut self, parts: Vec<String>) -> Self {
        self.generated_append_parts = parts;
        self
    }

    /// Build the modular system prompt, separating the cacheable static prefix from the trailing
    /// dynamic `<project-context>` block.
    pub fn build(mut self) -> Result<BuiltSystemPrompt, ContextDiscoveryError> {
        if self.cli_overrides.system_prompt.is_some()
            && self.cli_overrides.system_prompt_template.is_some()
        {
            return Err(ContextDiscoveryError::ConflictingOverrides {
                reason: "CLI `system_prompt` and `system_prompt_template` cannot be combined"
                    .to_owned(),
            });
        }

        let mut warnings = Vec::new();
        let restricted =
            RestrictedPathMatcher::for_context(&self.ctx, &self.context_config.restricted_paths);
        retain_unrestricted(&mut self.skills, &restricted, &mut warnings, |skill| {
            Some(&skill.file_path)
        });
        for rules in [&mut self.generic_rules, &mut self.domain_rules] {
            retain_unrestricted(rules, &restricted, &mut warnings, |rule| {
                rule.source_path.as_deref()
            });
        }

        let import_policy = OverrideImportPolicy {
            at_import_config: self.context_config.at_import_config,
            restricted_paths: &self.context_config.restricted_paths,
            restricted: &restricted,
        };

        let user_append = resolve_append_prompt(
            &self.ctx,
            self.cli_overrides.append_system_prompt.as_ref(),
            self.max_file_bytes,
            import_policy,
            &mut warnings,
        )?;
        let composed_append =
            compose_append_prompt(&self.generated_append_parts, user_append.as_deref());

        let loaded_ctx = load_all_workspace_contexts(
            &self.ctx,
            self.context_files,
            &self.context_config,
            &restricted,
            self.no_context_files,
            &self.additional_workspace_roots,
            &mut warnings,
        )?;

        let personality_block = resolve_personality_block(
            self.personality,
            unrestricted_personality_dir(&self.ctx, &restricted, &mut warnings),
            self.max_file_bytes,
            &mut warnings,
        );

        let (override_source, resolved_block0) = resolve_block0_override(
            &self.ctx,
            &self.cli_overrides,
            &self.model_overrides,
            self.model.as_deref(),
            self.max_file_bytes,
            import_policy,
            &mut warnings,
        )?;

        let mut dedupe_sources: Vec<&str> = loaded_ctx
            .files
            .iter()
            .map(|file| file.content.as_str())
            .collect();
        if let Some(ref append_text) = composed_append {
            dedupe_sources.push(append_text.as_str());
        }
        if let Block0Kind::Literal(ref literal) = resolved_block0 {
            dedupe_sources.push(literal.as_str());
        }
        let deduped_generic_rules: Vec<Rule> = self
            .generic_rules
            .iter()
            .filter(|rule| {
                !dedupe_sources
                    .iter()
                    .any(|source| prompt_source_contains_content(source, &rule.content))
            })
            .cloned()
            .collect();

        let skills_section = format_skills_prompt_section(&self.skills, &self.hidden_skills);
        let generic_rules_section = format_generic_rules_section(&deduped_generic_rules);
        let domain_rules_section = format_domain_rules_section(&self.domain_rules);
        let tools_section = format_tools_inventory(&self.tools);

        let static_prefix = render_static_prefix(
            &resolved_block0,
            personality_block.as_deref(),
            skills_section.as_deref(),
            generic_rules_section.as_deref(),
            domain_rules_section.as_deref(),
            tools_section.as_deref(),
        );

        let environment = self
            .environment_override
            .unwrap_or_else(EnvironmentFacts::collect_current);
        let workspace_tree = match (self.workspace_tree_override, self.workspace_tree_config) {
            (Some(summary), _) => Some(summary),
            (None, Some(tree_cfg)) => {
                build_unrestricted_workspace_tree(&self.ctx, tree_cfg, &restricted)
                    .inspect_err(|error| {
                        warnings.push(format!("failed to build workspace tree: {error}"));
                    })
                    .ok()
            }
            (None, None) => None,
        };

        let dynamic_rendered = render_dynamic_project_context(
            &environment,
            self.include_model_in_prompt
                .then_some(self.model.as_deref())
                .flatten(),
            &loaded_ctx.files,
            &loaded_ctx.nested_agents_md,
            workspace_tree.as_ref(),
            &loaded_ctx.extra_roots_display,
            composed_append.as_deref(),
        );
        let dynamic_project_context =
            (!dynamic_rendered.trim().is_empty()).then_some(dynamic_rendered);

        let mut blocks = vec![static_prefix.clone()];
        if let Some(ref dynamic_block) = dynamic_project_context {
            blocks.push(dynamic_block.clone());
        }

        let static_digest = ContentDigest::sha256_of(static_prefix.as_bytes());
        let fingerprint_str = format!("sha256:{}", static_digest.as_hex());
        let static_prefix_fingerprint =
            PromptPrefixFingerprint::new(fingerprint_str).map_err(|error| {
                ContextDiscoveryError::InvalidConfiguration {
                    field: "static_prefix_fingerprint",
                    reason: error.to_string(),
                }
            })?;

        let combined_for_digest = blocks.join("\n\n---\n\n");
        let full_digest = ContentDigest::sha256_of(combined_for_digest.as_bytes());

        let messages = build_placed_messages(
            self.placement,
            &static_prefix,
            dynamic_project_context.as_deref(),
        );

        Ok(BuiltSystemPrompt {
            static_prefix,
            dynamic_project_context,
            blocks,
            placement: self.placement,
            messages,
            static_prefix_fingerprint,
            full_digest,
            override_source,
            model_role: self.model_role,
            warnings,
        })
    }
}

/// Drop every item that was loaded from a restricted file.
fn retain_unrestricted<Item>(
    items: &mut Vec<Item>,
    restricted: &RestrictedPathMatcher,
    warnings: &mut Vec<String>,
    source_path: impl Fn(&Item) -> Option<&Path>,
) {
    items.retain(|item| {
        let Some(path) = source_path(item).filter(|path| restricted.is_restricted_path(path))
        else {
            return true;
        };
        warnings.push(format!(
            "skipping `{}`: matches `restricted_paths`",
            path.display()
        ));
        false
    });
}

/// The agent directory, unless its `PERSONALITY.md` is restricted.
fn unrestricted_personality_dir<'ctx>(
    ctx: &'ctx DiscoveryContext,
    restricted: &RestrictedPathMatcher,
    warnings: &mut Vec<String>,
) -> Option<&'ctx Path> {
    let agent_dir = ctx.agent_dir.as_deref()?;
    let file = agent_dir.join("PERSONALITY.md");
    if !restricted.is_restricted_path(&file) {
        return Some(agent_dir);
    }

    if file.exists() {
        warnings.push(format!(
            "skipping `{}`: matches `restricted_paths`",
            file.display()
        ));
    }
    None
}

/// `entries` of the primary workspace for a search that starts at another root: a relative entry
/// must keep restricting the folder in the primary workspace, also if the other root is inside it.
fn restricted_paths_for_other_root(primary_root: &Path, entries: &[String]) -> Vec<String> {
    let in_primary_root = entries
        .iter()
        .flat_map(|entry| entry_spellings(entry))
        .filter(|entry| !entry.starts_with('~') && !Path::new(entry).is_absolute())
        .map(|entry| primary_root.join(entry).to_string_lossy().into_owned());
    entries.iter().cloned().chain(in_primary_root).collect()
}

fn load_all_workspace_contexts(
    ctx: &DiscoveryContext,
    provided_files: Option<Vec<ContextFile>>,
    context_config: &ContextDiscoveryConfig,
    restricted: &RestrictedPathMatcher,
    no_context_files: bool,
    additional_roots: &[PathBuf],
    warnings: &mut Vec<String>,
) -> Result<LoadedWorkspaceContexts, ContextDiscoveryError> {
    let mut all_files = Vec::new();
    let mut all_nested = BTreeSet::new();

    if let Some(files) = provided_files {
        for file in files {
            if restricted.is_restricted_path(&file.path) {
                warnings.push(format!(
                    "skipping context file `{}`: matches `restricted_paths`",
                    file.display_path
                ));
                continue;
            }
            if !context_config.exclude_agents_md
                || !file
                    .path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.eq_ignore_ascii_case("agents.md"))
            {
                all_files.push(file);
            }
        }
    } else if !no_context_files {
        let primary = discover_project_context(ctx, context_config)?;
        all_files.extend(primary.files);
        for nested in primary.nested_agents_md {
            all_nested.insert(nested);
        }
        warnings.extend(primary.warnings);
    }

    let primary_key = canonical_dedupe_key(&ctx.cwd);
    let mut seen_roots = BTreeSet::from([primary_key]);
    let mut extra_roots_display = Vec::new();
    let extra_config = ContextDiscoveryConfig {
        restricted_paths: restricted_paths_for_other_root(
            ctx.workspace_root(),
            &context_config.restricted_paths,
        ),
        ..context_config.clone()
    };

    for root in additional_roots {
        // Validate every additional workspace root BEFORE displaying or discovering from it so
        // invalid, nonexistent, non-directory, or symlinked roots never leak into
        // `<workspace-roots>` (CS-48).
        let extra_ctx = match ctx.for_additional_root(root) {
            Ok(valid) => valid,
            Err(error) => {
                warnings.push(format!(
                    "ignoring invalid additional workspace root `{}`: {error}",
                    root.display()
                ));
                continue;
            }
        };
        let root_key = canonical_dedupe_key(&extra_ctx.cwd);
        if !seen_roots.insert(root_key) {
            continue;
        }
        if restricted.is_restricted_path(&extra_ctx.cwd) {
            warnings.push(format!(
                "skipping additional workspace root `{}`: matches `restricted_paths`",
                extra_ctx.cwd.display()
            ));
            continue;
        }
        let display_root = forward_slash_display(&extra_ctx.cwd);
        extra_roots_display.push(display_root.clone());

        if no_context_files {
            continue;
        }

        match discover_project_context(&extra_ctx, &extra_config) {
            Ok(extra_discovered) => {
                all_files.extend(extra_discovered.files);
                for nested in extra_discovered.nested_agents_md {
                    all_nested.insert(format!("{display_root}/{nested}"));
                }
                warnings.extend(extra_discovered.warnings);
            }
            Err(error) => warnings.push(format!(
                "failed discovering context for additional workspace root `{}`: {error}",
                extra_ctx.cwd.display()
            )),
        }
    }

    let mut seen_file_paths = BTreeSet::new();
    let mut unique_files = Vec::with_capacity(all_files.len());
    for file in all_files {
        if seen_file_paths.insert(canonical_dedupe_key(&file.path)) {
            unique_files.push(file);
        }
    }

    let files = dedupe_contained_context_files(unique_files);
    let nested_agents_md: Vec<String> = all_nested.into_iter().take(MAX_NESTED_AGENTS_MD).collect();

    Ok(LoadedWorkspaceContexts {
        files,
        nested_agents_md,
        extra_roots_display,
    })
}
