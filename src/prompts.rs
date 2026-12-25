//! Reusable `/prompts:<name>` Markdown prompt templates: multi-ecosystem discovery, YAML
//! frontmatter parsing, positional & named argument expansion, and TUI/CLI fuzzy lookup
//! (`[P1-08]`, `CS-34`, `CS-37`, `CS-48`, `R13`, `R16`).
//!
//! Discovers declarative `.md` templates strictly via `oms-platform-fs-safe::SafeDir` and
//! `walk_confined` across:
//! - `.oms/prompts/` (project walk-up)
//! - `~/.oms/prompts/` and `<agent_dir>/prompts/` (user)
//! - `.claude/commands/` and `~/.claude/commands/`
//! - `.codex/prompts/` and `~/.codex/prompts/`
//! - `.opencode/prompts/` and `~/.config/opencode/prompts/`
//! - `.agent(s)/prompts/` and `~/.agent(s)/prompts/`
//! - Optional plugin / custom prompt directories

pub mod expand;
pub mod lookup;

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use oms_contracts::ContentDigest;
use oms_platform_fs_safe::{EntryKind, SafeDir, WalkConfig};
use serde::{Deserialize, Serialize};

pub use self::{
    expand::{
        DEFAULT_MAX_EXPANDED_PROMPT_BYTES, ExpandedPromptTemplate, MAX_EXPANDED_PROMPT_BYTES,
        MAX_PROMPT_NAMED_VARS, MAX_PROMPT_POSITIONAL_ARGS, MAX_SINGLE_PROMPT_ARG_BYTES,
        PROMPT_INVOCATION_PREFIX, ParsedPromptInvocation, PromptCommandIntent, PromptExpandConfig,
        PromptExpansionArgs, expand_prompt_template_invocation, extract_template_variables,
        parse_prompt_arguments, parse_prompt_command_intent, parse_prompt_template_invocation,
        render_prompt_template, render_prompt_template_with_args,
    },
    lookup::{
        MAX_FUZZY_PROMPT_RESULTS, PromptTemplateFilter, PromptTemplateMatch, find_prompt_template,
        fuzzy_search_prompt_templates, list_prompt_templates,
    },
};
use crate::{
    ecosystem::{
        scan::{
            ScanLimits, SourceSpec, derive_concise_description, has_markdown_extension,
            open_anchor_or_warn, strip_markdown_extension,
        },
        types::{
            DiscoveryEcosystem, DiscoverySource, PrecedenceOrder, ShadowedItem,
            UntrustedContentFrame, tag_untrusted_content,
        },
    },
    frontmatter::{FrontmatterValue, parse_frontmatter},
    fs_utils::{
        DEFAULT_MAX_DIR_ENTRIES, DEFAULT_MAX_FILE_BYTES, DiscoveryContext, DiscoveryLevel,
        SafeTextRead, canonical_dedupe_key, join_fs_rel, join_rel_path, read_confined_utf8,
        walk_confined_subdir,
    },
};

/// Maximum reusable prompt templates admitted in a single discovery pass (`CS-37`).
pub const MAX_DISCOVERED_PROMPT_TEMPLATES: usize = 512;

/// Maximum directory recursion depth when scanning nested prompt template folders (`CS-37`).
const MAX_PROMPT_WALK_DEPTH: usize = 6;

/// Source toggle controlling which ecosystems contribute `/prompts:<name>` templates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromptTemplateSource {
    /// Project `.oms/prompts/**/*.md` (walk-up).
    OmsProject,
    /// User `~/.oms/prompts/**/*.md` and `<agent_dir>/prompts/**/*.md`.
    OmsUser,
    /// Project `.claude/commands/**/*.md` (walk-up).
    ClaudeProject,
    /// User `~/.claude/commands/**/*.md`.
    ClaudeUser,
    /// Project `.codex/prompts/**/*.md` (walk-up).
    CodexProject,
    /// User `~/.codex/prompts/**/*.md`.
    CodexUser,
    /// Project `.opencode/prompts/**/*.md` (walk-up).
    OpencodeProject,
    /// User `~/.config/opencode/prompts/**/*.md`.
    OpencodeUser,
    /// Project `.agent/prompts/**/*.md` and `.agents/prompts/**/*.md` (walk-up).
    AgentsProject,
    /// User `~/.agent/prompts/**/*.md` and `~/.agents/prompts/**/*.md`.
    AgentsUser,
}

impl PromptTemplateSource {
    /// Full default set of all built-in prompt template discovery sources.
    pub fn all() -> BTreeSet<Self> {
        BTreeSet::from([
            Self::OmsProject,
            Self::OmsUser,
            Self::ClaudeProject,
            Self::ClaudeUser,
            Self::CodexProject,
            Self::CodexUser,
            Self::OpencodeProject,
            Self::OpencodeUser,
            Self::AgentsProject,
            Self::AgentsUser,
        ])
    }
}

/// Metadata describing a named `{{var}}` parameter accepted by a [`PromptTemplate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptTemplateVariable {
    /// Variable identifier used inside `{{name}}`.
    pub name: String,
    /// `true` when declared explicitly in YAML frontmatter (vs inferred from body).
    pub declared: bool,
}

/// A reusable declarative Markdown prompt template invocable via `/prompts:<name>` (`R13`, `R16`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptTemplate {
    /// Canonical template name without leading `/prompts:` (nested files use `subdir:stem`).
    pub name: String,
    /// Optional lookup aliases (e.g. bare leaf stem for nested `subdir:stem` templates).
    #[serde(default)]
    pub aliases: Vec<String>,
    /// Concise description from frontmatter or the first non-empty body line.
    pub description: String,
    /// Optional inline argument hint from `argument-hint` / `argumentHint` frontmatter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argument_hint: Option<String>,
    /// Named `{{var}}` variables declared in frontmatter or referenced in [`Self::body`].
    #[serde(default)]
    pub variables: Vec<PromptTemplateVariable>,
    /// Optional categorization tags from YAML frontmatter.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Markdown template body with YAML frontmatter stripped.
    pub body: String,
    /// SHA-256 digest of [`Self::body`].
    pub content_digest: ContentDigest,
    /// Optional subdirectory namespace relative to the prompts root (e.g. `"ops"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subdir: Option<String>,
    /// Explicit provenance and trust classification (`R13`).
    pub source: DiscoverySource,
}

impl PromptTemplate {
    /// Render the raw template body wrapped in an `R13` untrusted-content provenance frame.
    pub fn to_tagged_frame(&self) -> UntrustedContentFrame {
        tag_untrusted_content(&self.body, &self.source, "prompt-template")
    }
}

/// Configuration for [`discover_prompt_templates`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromptTemplateDiscoveryConfig {
    /// Enabled discovery sources. Default: [`PromptTemplateSource::all`].
    pub sources: BTreeSet<PromptTemplateSource>,
    /// Precedence ordering when multiple sources define the same template name.
    pub precedence: PrecedenceOrder,
    /// Optional explicit override for `~/.config/opencode` (useful for XDG/test isolation).
    pub opencode_user_dir: Option<PathBuf>,
    /// Optional extra plugin/custom directories containing `*.md` prompt templates.
    pub extra_directories: Vec<PathBuf>,
    /// Maximum bytes read from any single prompt template file (`CS-37`).
    pub max_file_bytes: usize,
    /// Maximum filesystem entries scanned per prompt directory (`CS-37`).
    pub max_entries_per_dir: usize,
}

impl Default for PromptTemplateDiscoveryConfig {
    fn default() -> Self {
        Self {
            sources: PromptTemplateSource::all(),
            precedence: PrecedenceOrder::EcosystemPriority,
            opencode_user_dir: None,
            extra_directories: Vec::new(),
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_entries_per_dir: DEFAULT_MAX_DIR_ENTRIES,
        }
    }
}

/// Output of [`discover_prompt_templates`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PromptTemplateDiscoveryResult {
    /// Winning deduplicated prompt templates sorted deterministically by name.
    pub templates: Vec<PromptTemplate>,
    /// Lower-precedence templates shadowed by a higher-precedence template of the same name.
    pub shadowed: Vec<ShadowedItem<PromptTemplate>>,
    /// Non-fatal warnings (blocked symlinks, truncated files, malformed frontmatter).
    pub warnings: Vec<String>,
}

/// Internal candidate carrying enabled/disabled state so higher-priority `enabled: false`
/// templates suppress lower-priority templates of the same name.
enum ScannedPromptCandidate {
    Active(Box<PromptTemplate>),
    Disabled {
        name: String,
        source: DiscoverySource,
    },
}

/// Discover reusable `/prompts:<name>` Markdown templates across `.oms/prompts/`,
/// `~/.oms/prompts/`, `<agent_dir>/prompts/`, `.claude/commands/`, `.codex/prompts/`,
/// `.opencode/prompts/`, and `.agent(s)/prompts/` using confined `SafeDir`/`walk_confined` reads.
pub fn discover_prompt_templates(
    ctx: &DiscoveryContext,
    config: &PromptTemplateDiscoveryConfig,
) -> PromptTemplateDiscoveryResult {
    discover_prompt_templates_with_extra_items(ctx, config, Vec::new())
}

/// Crate-internal variant used by [`crate::ecosystem::discover_ecosystem`] so plugin-discovered
/// prompts participate in the same precedence & `enabled: false` suppression pass.
pub(crate) fn discover_prompt_templates_with_extra_items(
    ctx: &DiscoveryContext,
    config: &PromptTemplateDiscoveryConfig,
    extra_templates: Vec<PromptTemplate>,
) -> PromptTemplateDiscoveryResult {
    let limits = ScanLimits {
        max_file_bytes: config.max_file_bytes,
        max_entries_per_dir: config.max_entries_per_dir,
    };
    let ancestors = ctx.project_ancestors();
    let mut candidates = Vec::new();
    let mut warnings = Vec::new();
    let mut seen_canonical = BTreeSet::new();

    // 1. Native OMS project & user prompts.
    if config.sources.contains(&PromptTemplateSource::OmsProject) {
        for ancestor in &ancestors {
            scan_prompt_anchor(
                &PromptAnchorSpec {
                    anchor_dir: &ancestor.dir,
                    rel_dir: ".oms/prompts",
                    ecosystem: DiscoveryEcosystem::Oms,
                    level: DiscoveryLevel::Project,
                    limits,
                },
                &mut seen_canonical,
                &mut candidates,
                &mut warnings,
            );
        }
    }
    if config.sources.contains(&PromptTemplateSource::OmsUser) {
        if let Some(ref home_dir) = ctx.home {
            scan_prompt_anchor(
                &PromptAnchorSpec {
                    anchor_dir: home_dir,
                    rel_dir: ".oms/prompts",
                    ecosystem: DiscoveryEcosystem::Oms,
                    level: DiscoveryLevel::User,
                    limits,
                },
                &mut seen_canonical,
                &mut candidates,
                &mut warnings,
            );
        }
        if let Some(ref agent_dir) = ctx.agent_dir {
            scan_prompt_anchor(
                &PromptAnchorSpec {
                    anchor_dir: agent_dir,
                    rel_dir: "prompts",
                    ecosystem: DiscoveryEcosystem::Oms,
                    level: DiscoveryLevel::User,
                    limits,
                },
                &mut seen_canonical,
                &mut candidates,
                &mut warnings,
            );
        }
    }

    // 2. Claude `.claude/commands/` and `~/.claude/commands/`.
    if config
        .sources
        .contains(&PromptTemplateSource::ClaudeProject)
    {
        for ancestor in &ancestors {
            scan_prompt_anchor(
                &PromptAnchorSpec {
                    anchor_dir: &ancestor.dir,
                    rel_dir: ".claude/commands",
                    ecosystem: DiscoveryEcosystem::Claude,
                    level: DiscoveryLevel::Project,
                    limits,
                },
                &mut seen_canonical,
                &mut candidates,
                &mut warnings,
            );
        }
    }
    if config.sources.contains(&PromptTemplateSource::ClaudeUser) {
        if let Some(ref home_dir) = ctx.home {
            scan_prompt_anchor(
                &PromptAnchorSpec {
                    anchor_dir: home_dir,
                    rel_dir: ".claude/commands",
                    ecosystem: DiscoveryEcosystem::Claude,
                    level: DiscoveryLevel::User,
                    limits,
                },
                &mut seen_canonical,
                &mut candidates,
                &mut warnings,
            );
        }
    }

    // 3. Codex `.codex/prompts/` and `~/.codex/prompts/`.
    if config.sources.contains(&PromptTemplateSource::CodexProject) {
        for ancestor in &ancestors {
            scan_prompt_anchor(
                &PromptAnchorSpec {
                    anchor_dir: &ancestor.dir,
                    rel_dir: ".codex/prompts",
                    ecosystem: DiscoveryEcosystem::Codex,
                    level: DiscoveryLevel::Project,
                    limits,
                },
                &mut seen_canonical,
                &mut candidates,
                &mut warnings,
            );
        }
    }
    if config.sources.contains(&PromptTemplateSource::CodexUser) {
        if let Some(ref home_dir) = ctx.home {
            scan_prompt_anchor(
                &PromptAnchorSpec {
                    anchor_dir: home_dir,
                    rel_dir: ".codex/prompts",
                    ecosystem: DiscoveryEcosystem::Codex,
                    level: DiscoveryLevel::User,
                    limits,
                },
                &mut seen_canonical,
                &mut candidates,
                &mut warnings,
            );
        }
    }

    // 4. Shared `.agent(s)/prompts/` and `~/.agent(s)/prompts/`.
    if config
        .sources
        .contains(&PromptTemplateSource::AgentsProject)
    {
        for ancestor in &ancestors {
            for rel_dir in [".agent/prompts", ".agents/prompts"] {
                scan_prompt_anchor(
                    &PromptAnchorSpec {
                        anchor_dir: &ancestor.dir,
                        rel_dir,
                        ecosystem: DiscoveryEcosystem::Agents,
                        level: DiscoveryLevel::Project,
                        limits,
                    },
                    &mut seen_canonical,
                    &mut candidates,
                    &mut warnings,
                );
            }
        }
    }
    if config.sources.contains(&PromptTemplateSource::AgentsUser) {
        if let Some(ref home_dir) = ctx.home {
            for rel_dir in [".agent/prompts", ".agents/prompts"] {
                scan_prompt_anchor(
                    &PromptAnchorSpec {
                        anchor_dir: home_dir,
                        rel_dir,
                        ecosystem: DiscoveryEcosystem::Agents,
                        level: DiscoveryLevel::User,
                        limits,
                    },
                    &mut seen_canonical,
                    &mut candidates,
                    &mut warnings,
                );
            }
        }
    }

    // 5. OpenCode `.opencode/prompts/` and `~/.config/opencode/prompts/`.
    if config
        .sources
        .contains(&PromptTemplateSource::OpencodeProject)
    {
        for ancestor in &ancestors {
            scan_prompt_anchor(
                &PromptAnchorSpec {
                    anchor_dir: &ancestor.dir,
                    rel_dir: ".opencode/prompts",
                    ecosystem: DiscoveryEcosystem::Opencode,
                    level: DiscoveryLevel::Project,
                    limits,
                },
                &mut seen_canonical,
                &mut candidates,
                &mut warnings,
            );
        }
    }
    if config.sources.contains(&PromptTemplateSource::OpencodeUser) {
        if let Some(ref custom_dir) = config.opencode_user_dir {
            scan_prompt_anchor(
                &PromptAnchorSpec {
                    anchor_dir: custom_dir,
                    rel_dir: "prompts",
                    ecosystem: DiscoveryEcosystem::Opencode,
                    level: DiscoveryLevel::User,
                    limits,
                },
                &mut seen_canonical,
                &mut candidates,
                &mut warnings,
            );
        } else if let Some(ref home_dir) = ctx.home {
            scan_prompt_anchor(
                &PromptAnchorSpec {
                    anchor_dir: home_dir,
                    rel_dir: ".config/opencode/prompts",
                    ecosystem: DiscoveryEcosystem::Opencode,
                    level: DiscoveryLevel::User,
                    limits,
                },
                &mut seen_canonical,
                &mut candidates,
                &mut warnings,
            );
        }
    }

    // 6. Optional extra/plugin prompt directories.
    for extra_dir in &config.extra_directories {
        scan_prompt_anchor(
            &PromptAnchorSpec {
                anchor_dir: extra_dir,
                rel_dir: "",
                ecosystem: DiscoveryEcosystem::OmsPlugins,
                level: DiscoveryLevel::User,
                limits,
            },
            &mut seen_canonical,
            &mut candidates,
            &mut warnings,
        );
    }

    for extra_template in extra_templates {
        candidates.push(ScannedPromptCandidate::Active(Box::new(extra_template)));
    }

    resolve_prompt_candidates(candidates, config.precedence, warnings)
}

/// Shared crate-internal scanner used by Codex, `OpenCode`, and plugin providers to load prompt
/// templates from a single confined `rel_dir` beneath `safe_anchor`.
pub(crate) fn scan_prompt_templates_dir(
    safe_anchor: &SafeDir,
    spec: &SourceSpec<'_>,
    rel_dir: &str,
    out: &mut Vec<PromptTemplate>,
    warnings: &mut Vec<String>,
) {
    let mut seen_canonical = BTreeSet::new();
    let mut candidates = Vec::new();
    scan_prompt_candidates_in_safe_dir(
        safe_anchor,
        spec,
        rel_dir,
        &mut seen_canonical,
        &mut candidates,
        warnings,
    );
    for candidate in candidates {
        if out.len() >= MAX_DISCOVERED_PROMPT_TEMPLATES {
            break;
        }
        if let ScannedPromptCandidate::Active(template) = candidate {
            out.push(*template);
        }
    }
}

struct PromptAnchorSpec<'scope> {
    anchor_dir: &'scope Path,
    rel_dir: &'scope str,
    ecosystem: DiscoveryEcosystem,
    level: DiscoveryLevel,
    limits: ScanLimits,
}

fn scan_prompt_anchor(
    anchor: &PromptAnchorSpec<'_>,
    seen_canonical: &mut BTreeSet<PathBuf>,
    candidates: &mut Vec<ScannedPromptCandidate>,
    warnings: &mut Vec<String>,
) {
    let Some(safe_anchor) = open_anchor_or_warn(anchor.anchor_dir, "prompts", warnings) else {
        return;
    };
    let spec = SourceSpec {
        anchor_dir: anchor.anchor_dir,
        ecosystem: anchor.ecosystem,
        level: anchor.level,
        origin: None,
        plugin_name: None,
        plugin_root: None,
        limits: anchor.limits,
    };
    scan_prompt_candidates_in_safe_dir(
        &safe_anchor,
        &spec,
        anchor.rel_dir,
        seen_canonical,
        candidates,
        warnings,
    );
}

fn scan_prompt_candidates_in_safe_dir(
    safe_anchor: &SafeDir,
    spec: &SourceSpec<'_>,
    rel_dir: &str,
    seen_canonical: &mut BTreeSet<PathBuf>,
    candidates: &mut Vec<ScannedPromptCandidate>,
    warnings: &mut Vec<String>,
) {
    let display_dir = join_fs_rel(spec.anchor_dir, rel_dir);
    let walk_cfg = WalkConfig {
        max_depth: MAX_PROMPT_WALK_DEPTH,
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
                "blocked prompts directory `{}`: {reason}",
                display_dir.display()
            ));
            return;
        }
    };
    if report.truncated {
        warnings.push(format!(
            "prompts directory `{}` exceeded scan limit; truncating listing",
            display_dir.display()
        ));
    }

    let mut md_entries = Vec::new();
    for entry in report.entries {
        match entry.file_type {
            EntryKind::File if has_markdown_extension(&entry.rel_path) => {
                md_entries.push(entry.rel_path);
            }
            EntryKind::Symlink => {
                warnings.push(format!(
                    "skipping symlinked prompt template `{}` under `{}`",
                    entry.rel_path,
                    display_dir.display()
                ));
            }
            EntryKind::File | EntryKind::Directory | EntryKind::Other => {}
        }
    }
    md_entries.sort();

    for entry_rel in md_entries {
        let Some(without_ext) = strip_markdown_extension(&entry_rel) else {
            continue;
        };
        if without_ext.is_empty() {
            continue;
        }
        let full_rel = join_rel_path(rel_dir, &entry_rel);
        let file_path = join_fs_rel(spec.anchor_dir, &full_rel);
        let canonical_key = canonical_dedupe_key(&file_path);
        if !seen_canonical.insert(canonical_key) {
            continue;
        }

        match read_confined_utf8(safe_anchor, &full_rel, spec.limits.max_file_bytes) {
            SafeTextRead::Missing => {}
            SafeTextRead::Blocked { reason } => {
                warnings.push(format!(
                    "blocked prompt template `{}`: {reason}",
                    file_path.display()
                ));
            }
            SafeTextRead::Loaded { content, truncated } => {
                if truncated {
                    warnings.push(format!(
                        "prompt template `{}` exceeded {} byte limit and was truncated",
                        file_path.display(),
                        spec.limits.max_file_bytes
                    ));
                }
                let source = spec.build_source(file_path);
                if let Some(candidate) =
                    parse_prompt_template_markdown(without_ext, &content, source, warnings)
                {
                    candidates.push(candidate);
                }
            }
        }
    }
}

fn parse_prompt_template_markdown(
    rel_without_ext: &str,
    raw_content: &str,
    source: DiscoverySource,
    warnings: &mut Vec<String>,
) -> Option<ScannedPromptCandidate> {
    let parsed = parse_frontmatter(raw_content);
    for fm_warning in parsed.warnings {
        warnings.push(format!(
            "prompt template `{}`: {fm_warning}",
            source.display_path
        ));
    }

    let (subdir, default_name, leaf_alias) = match rel_without_ext.rsplit_once('/') {
        Some((parent, leaf)) => (
            Some(parent.replace('/', ":")),
            rel_without_ext.replace('/', ":"),
            Some(leaf.to_owned()),
        ),
        None => (None, rel_without_ext.to_owned(), None),
    };

    let name = parsed
        .fields
        .get("name")
        .and_then(FrontmatterValue::as_str)
        .map(str::trim)
        .filter(|val| {
            !val.is_empty()
                && !val.contains('/')
                && !val.contains('\\')
                && !val.chars().any(char::is_whitespace)
        })
        .unwrap_or(&default_name)
        .to_owned();

    if parsed
        .fields
        .get("enabled")
        .and_then(FrontmatterValue::as_bool)
        == Some(false)
    {
        return Some(ScannedPromptCandidate::Disabled { name, source });
    }

    if parsed.body.trim().is_empty() {
        return None;
    }

    let fm_desc = parsed
        .fields
        .get("description")
        .and_then(FrontmatterValue::as_str)
        .map_or("", str::trim);
    let description = derive_concise_description(fm_desc, &parsed.body);

    let argument_hint = parsed
        .fields
        .get("argumentHint")
        .or_else(|| parsed.fields.get("argument_hint"))
        .and_then(FrontmatterValue::as_str)
        .map(str::trim)
        .filter(|val| !val.is_empty())
        .map(ToOwned::to_owned);

    let tags = parsed
        .fields
        .get("tags")
        .map_or_default(FrontmatterValue::to_string_list);

    let mut aliases = Vec::new();
    if let Some(leaf) = leaf_alias {
        if leaf != name {
            aliases.push(leaf);
        }
    }
    if let Some(extra_aliases) = parsed.fields.get("aliases") {
        for alias in extra_aliases.to_string_list() {
            if alias != name && !aliases.contains(&alias) {
                aliases.push(alias);
            }
        }
    }

    let variables = collect_template_variables(&parsed.fields, &parsed.body);
    let content_digest = ContentDigest::sha256_of(parsed.body.as_bytes());

    Some(ScannedPromptCandidate::Active(Box::new(PromptTemplate {
        name,
        aliases,
        description,
        argument_hint,
        variables,
        tags,
        body: parsed.body,
        content_digest,
        subdir,
        source,
    })))
}

fn collect_template_variables(
    fields: &BTreeMap<String, FrontmatterValue>,
    body: &str,
) -> Vec<PromptTemplateVariable> {
    let mut vars_map: BTreeMap<String, bool> = BTreeMap::new();
    if let Some(declared) = fields.get("variables").or_else(|| fields.get("args")) {
        for raw in declared.to_string_list() {
            for item in raw.split(',') {
                let clean = item.trim();
                if expand::is_valid_var_name(clean) {
                    vars_map.insert(clean.to_owned(), true);
                }
            }
        }
    }
    for inferred in extract_template_variables(body) {
        vars_map.entry(inferred).or_insert(false);
    }
    vars_map
        .into_iter()
        .map(|(name, declared)| PromptTemplateVariable { name, declared })
        .collect()
}

fn resolve_prompt_candidates(
    mut candidates: Vec<ScannedPromptCandidate>,
    precedence: PrecedenceOrder,
    mut warnings: Vec<String>,
) -> PromptTemplateDiscoveryResult {
    // Stable sort preserves ancestor walk-up order (closest to cwd first) within identical rank.
    candidates.sort_by(|left, right| {
        let left_src = candidate_source(left);
        let right_src = candidate_source(right);
        compare_source_precedence(left_src, right_src, precedence)
    });

    let mut winners: BTreeMap<String, DiscoverySource> = BTreeMap::new();
    let mut templates = Vec::new();
    let mut shadowed = Vec::new();

    for candidate in candidates {
        match candidate {
            ScannedPromptCandidate::Disabled { name, source } => {
                winners.entry(name).or_insert(source);
            }
            ScannedPromptCandidate::Active(template) => {
                if let Some(winner_source) = winners.get(&template.name) {
                    shadowed.push(ShadowedItem {
                        item: *template,
                        winner_source: winner_source.clone(),
                        reason: "shadowed by higher-precedence prompt template of the same name"
                            .to_owned(),
                    });
                    continue;
                }
                if templates.len() >= MAX_DISCOVERED_PROMPT_TEMPLATES {
                    warnings.push(format!(
                        "prompt template limit ({MAX_DISCOVERED_PROMPT_TEMPLATES}) reached; skipping remaining templates"
                    ));
                    break;
                }
                winners.insert(template.name.clone(), template.source.clone());
                templates.push(*template);
            }
        }
    }

    templates.sort_by(|left, right| left.name.cmp(&right.name));

    PromptTemplateDiscoveryResult {
        templates,
        shadowed,
        warnings,
    }
}

const fn candidate_source(candidate: &ScannedPromptCandidate) -> &DiscoverySource {
    match candidate {
        ScannedPromptCandidate::Active(template) => &template.source,
        ScannedPromptCandidate::Disabled { source, .. } => source,
    }
}

pub(crate) fn compare_source_precedence(
    left: &DiscoverySource,
    right: &DiscoverySource,
    order: PrecedenceOrder,
) -> std::cmp::Ordering {
    match order {
        PrecedenceOrder::EcosystemPriority => right
            .priority
            .cmp(&left.priority)
            .then_with(|| left.level.cmp(&right.level)),
        PrecedenceOrder::ScopeThenEcosystem => left
            .level
            .cmp(&right.level)
            .then_with(|| right.priority.cmp(&left.priority)),
    }
}
