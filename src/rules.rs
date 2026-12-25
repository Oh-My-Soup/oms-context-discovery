//! Rules discovery, frontmatter parsing, rule bucketing, bundled defaults, and confined
//! `rule://<name>` URI resolution (`[P0-12]`).

pub mod bucketing;
pub mod builtins;

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use oms_contracts::ContentDigest;
use oms_platform_fs_safe::EntryKind;
use serde::{Deserialize, Serialize};

pub use self::{
    bucketing::{
        BucketRulesOptions, ResolvedRuleResource, RuleBuckets, bucket_rules,
        format_domain_rules_section, format_generic_rules_section, resolve_rule_uri,
        rule_applies_to_agent,
    },
    builtins::{BUILTIN_RULE_SOURCES, BuiltinRuleSource},
};
use crate::{
    context::RestrictedPathMatcher,
    frontmatter::{FrontmatterValue, ParsedDocument, parse_frontmatter},
    fs_utils::{
        DEFAULT_MAX_DIR_ENTRIES, DEFAULT_MAX_FILE_BYTES, DiscoveryContext, DiscoveryLevel,
        SafeTextRead, join_fs_rel, join_rel_path, list_confined_subdir, open_confined_anchor,
        read_confined_file_in_dir, read_confined_utf8,
    },
};

/// Provider ID for bundled default rules shipped with `oms-context-discovery`.
pub const BUILTIN_DEFAULTS_PROVIDER_ID: &str = "builtin-defaults";

/// Canonical URI scheme prefix for rules.
pub const RULE_URI_SCHEME: &str = "rule://";

/// Agent name used for the top-level (non-subagent) session when evaluating `agents` scoping.
pub const MAIN_AGENT_RULE_NAME: &str = "main";

/// Fallback agent name for subagent sessions with no explicit agent name.
pub const SUB_AGENT_RULE_NAME: &str = "sub";

/// Maximum rules discovered across all sources (`CS-37`).
pub const MAX_DISCOVERED_RULES: usize = 512;

/// Maximum compiled regex size permitted when validating TTSR rule conditions (`CS-37`).
pub const MAX_RULE_REGEX_BYTES: usize = 256 * 1024;

/// Per-rule TTSR interrupt mode override.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RuleInterruptMode {
    Never,
    ProseOnly,
    ToolOnly,
    Always,
}

impl RuleInterruptMode {
    fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "never" => Some(Self::Never),
            "prose-only" | "prose_only" => Some(Self::ProseOnly),
            "tool-only" | "tool_only" => Some(Self::ToolOnly),
            "always" => Some(Self::Always),
            _ => None,
        }
    }
}

/// Per-rule TTSR repeat mode override.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RuleRepeatMode {
    Once,
    AfterGap,
    Always,
}

impl RuleRepeatMode {
    fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "once" => Some(Self::Once),
            "after-gap" | "after_gap" => Some(Self::AfterGap),
            "always" => Some(Self::Always),
            _ => None,
        }
    }
}

/// Source provider that supplied a discovered [`Rule`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleProvider {
    /// `.oms/rules`, `.oms/RULES.md`, `~/.oms/agent/rules`, `~/.oms/agent/RULES.md`
    Native,
    /// `.agents/rules`, `.agent/rules`, `~/.agents/rules`, `~/.agent/rules`
    Agents,
    /// Bundled default rules (`builtin-defaults`)
    BuiltinDefaults,
}

impl RuleProvider {
    /// Canonical lowercase provider identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Agents => "agents",
            Self::BuiltinDefaults => BUILTIN_DEFAULTS_PROVIDER_ID,
        }
    }
}

/// Discovery source toggle for [`RuleDiscoveryConfig`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleSource {
    /// Project `.oms/rules` and nearest `.oms/RULES.md`.
    OmsProject,
    /// User `<agent_dir>/rules` and `<agent_dir>/RULES.md`.
    OmsUser,
    /// Project `.agents/rules` and `.agent/rules`.
    AgentsProject,
    /// User `~/.agents/rules` and `~/.agent/rules`.
    AgentsUser,
    /// Bundled curated default rules (`builtin-defaults`).
    BuiltinDefaults,
}

impl RuleSource {
    /// Return the full default set of all rule discovery sources.
    pub fn all() -> BTreeSet<Self> {
        BTreeSet::from([
            Self::OmsProject,
            Self::OmsUser,
            Self::AgentsProject,
            Self::AgentsUser,
            Self::BuiltinDefaults,
        ])
    }
}

/// A discovered rule parsed from Markdown + YAML frontmatter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    /// Unique rule name (filename stem without `.md`/`.mdc`, or sticky `RULES` / `RULES@project`).
    pub name: String,
    /// Rule markdown body with frontmatter stripped.
    pub content: String,
    /// SHA-256 digest of [`Self::content`].
    pub content_digest: ContentDigest,
    /// Whether this rule is enabled (`enabled: false` skips during discovery).
    pub enabled: bool,
    /// Optional concise description (used for on-demand `<domain-rules>`).
    pub description: Option<String>,
    /// Optional file globs this rule applies to.
    pub globs: Vec<String>,
    /// When `true`, rule content is always injected into `<generic-rules>`.
    pub always_apply: bool,
    /// Regex condition(s) that trigger TTSR stream matching.
    pub condition: Vec<String>,
    /// Optional ast-grep pattern condition(s) for edit/write stream matching.
    pub ast_condition: Vec<String>,
    /// Optional natural-language judge question for judged rules.
    pub question: Option<String>,
    /// Optional stream scope tokens (e.g. `text`, `thinking`, `tool:edit(*.rs)`).
    pub scope: Vec<String>,
    /// Optional lowercased agent-name globs this rule applies to (empty = all agents).
    pub agents: Vec<String>,
    /// Per-rule TTSR interrupt mode override.
    pub interrupt_mode: Option<RuleInterruptMode>,
    /// Per-rule TTSR repeat mode override.
    pub repeat_mode: Option<RuleRepeatMode>,
    /// Provider that supplied this rule.
    pub provider: RuleProvider,
    /// Scope level (project, user, or bundled).
    pub level: DiscoveryLevel,
    /// Backing filesystem path for disk-loaded rules, or `None` for bundled defaults.
    pub source_path: Option<PathBuf>,
    /// Confined root directory holding `source_path`, used for symlink-safe re-verification.
    pub root_dir: Option<PathBuf>,
}

impl Rule {
    /// Returns `true` when this rule defines any TTSR trigger (`condition`, `ast_condition`, or `question`).
    pub fn has_ttsr_trigger(&self) -> bool {
        !self.condition.is_empty() || !self.ast_condition.is_empty() || self.question.is_some()
    }
}

/// Configuration for [`discover_rules`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleDiscoveryConfig {
    /// Enabled rule discovery sources. Default: [`RuleSource::all`].
    pub sources: BTreeSet<RuleSource>,
    /// Maximum bytes read from any single rule file (`CS-37`).
    pub max_file_bytes: usize,
    /// Maximum entries read from any single rules directory (`CS-37`).
    pub max_entries_per_dir: usize,
    /// Workspace-relative, absolute, or `~`-prefixed paths whose rules must be skipped unread with
    /// a warning (`R13`, `CS-48`).
    pub restricted_paths: Vec<String>,
}

impl Default for RuleDiscoveryConfig {
    fn default() -> Self {
        Self {
            sources: RuleSource::all(),
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_entries_per_dir: DEFAULT_MAX_DIR_ENTRIES,
            restricted_paths: Vec::new(),
        }
    }
}

/// Output of [`discover_rules`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleDiscoveryResult {
    /// Discovered enabled rules, deduplicated by name (highest priority first-wins).
    pub rules: Vec<Rule>,
    /// Non-fatal warnings (blocked symlinks, truncated files, malformed frontmatter).
    pub warnings: Vec<String>,
}

/// Discover rules from project `.oms/rules`, `.agents/rules`, sticky `RULES.md`, user rules dirs,
/// and bundled curated default rules.
pub fn discover_rules(ctx: &DiscoveryContext, config: &RuleDiscoveryConfig) -> RuleDiscoveryResult {
    let ancestors = ctx.project_ancestors();
    let restricted = RestrictedPathMatcher::new(ctx.workspace_root(), &config.restricted_paths);
    let mut rules = Vec::new();
    let mut seen_names = BTreeSet::new();
    let mut warnings = Vec::new();

    if config.sources.contains(&RuleSource::OmsProject) {
        for ancestor in &ancestors {
            scan_rules_dir(
                &RuleScanSpec {
                    anchor_dir: &ancestor.dir,
                    rel_dir: ".oms/rules",
                    provider: RuleProvider::Native,
                    level: DiscoveryLevel::Project,
                    restricted: &restricted,
                    config,
                },
                &mut seen_names,
                &mut rules,
                &mut warnings,
            );
        }
        for ancestor in &ancestors {
            match load_sticky_rules_file(
                &ancestor.dir,
                ".oms/RULES.md",
                "RULES@project",
                DiscoveryLevel::Project,
                &restricted,
                config.max_file_bytes,
                &mut warnings,
            ) {
                StickyRuleLoad::Missing => {}
                StickyRuleLoad::Disabled => {
                    seen_names.insert("RULES@project".to_owned());
                    break;
                }
                StickyRuleLoad::Active(sticky) => {
                    if rules.len() < MAX_DISCOVERED_RULES && seen_names.insert(sticky.name.clone())
                    {
                        rules.push(*sticky);
                    }
                    break;
                }
            }
        }
    }

    if config.sources.contains(&RuleSource::OmsUser) {
        if let Some(ref agent_dir) = ctx.agent_dir {
            scan_rules_dir(
                &RuleScanSpec {
                    anchor_dir: agent_dir,
                    rel_dir: "rules",
                    provider: RuleProvider::Native,
                    level: DiscoveryLevel::User,
                    restricted: &restricted,
                    config,
                },
                &mut seen_names,
                &mut rules,
                &mut warnings,
            );
            match load_sticky_rules_file(
                agent_dir,
                "RULES.md",
                "RULES",
                DiscoveryLevel::User,
                &restricted,
                config.max_file_bytes,
                &mut warnings,
            ) {
                StickyRuleLoad::Missing => {}
                StickyRuleLoad::Disabled => {
                    seen_names.insert("RULES".to_owned());
                }
                StickyRuleLoad::Active(sticky) => {
                    if rules.len() < MAX_DISCOVERED_RULES && seen_names.insert(sticky.name.clone())
                    {
                        rules.push(*sticky);
                    }
                }
            }
        }
    }

    if config.sources.contains(&RuleSource::AgentsProject) {
        for ancestor in &ancestors {
            for rel_dir in [".agent/rules", ".agents/rules"] {
                scan_rules_dir(
                    &RuleScanSpec {
                        anchor_dir: &ancestor.dir,
                        rel_dir,
                        provider: RuleProvider::Agents,
                        level: DiscoveryLevel::Project,
                        restricted: &restricted,
                        config,
                    },
                    &mut seen_names,
                    &mut rules,
                    &mut warnings,
                );
            }
        }
    }

    if config.sources.contains(&RuleSource::AgentsUser) {
        if let Some(ref home_dir) = ctx.home {
            for rel_dir in [".agent/rules", ".agents/rules"] {
                scan_rules_dir(
                    &RuleScanSpec {
                        anchor_dir: home_dir,
                        rel_dir,
                        provider: RuleProvider::Agents,
                        level: DiscoveryLevel::User,
                        restricted: &restricted,
                        config,
                    },
                    &mut seen_names,
                    &mut rules,
                    &mut warnings,
                );
            }
        }
    }

    if config.sources.contains(&RuleSource::BuiltinDefaults) {
        for builtin in BUILTIN_RULE_SOURCES {
            if rules.len() >= MAX_DISCOVERED_RULES {
                break;
            }
            if seen_names.contains(builtin.name) {
                continue;
            }
            if let Some(rule) = parse_rule_markdown(
                builtin.name,
                builtin.content,
                RuleProvider::BuiltinDefaults,
                DiscoveryLevel::Bundled,
                None,
                None,
                &mut warnings,
            ) {
                if seen_names.insert(rule.name.clone()) {
                    rules.push(rule);
                }
            }
        }
    }

    rules.sort_by(|left, right| left.name.cmp(&right.name));

    RuleDiscoveryResult { rules, warnings }
}

enum ParsedRuleOutcome {
    Active(Box<Rule>),
    Disabled,
    Empty,
}

/// Parse a single Markdown rule document (returning `None` if `enabled: false` or empty body).
pub fn parse_rule_markdown(
    rule_name: &str,
    raw_content: &str,
    provider: RuleProvider,
    level: DiscoveryLevel,
    source_path: Option<PathBuf>,
    root_dir: Option<PathBuf>,
    warnings: &mut Vec<String>,
) -> Option<Rule> {
    match parse_rule_markdown_outcome(
        rule_name,
        raw_content,
        provider,
        level,
        source_path,
        root_dir,
        warnings,
    ) {
        ParsedRuleOutcome::Active(rule) => Some(*rule),
        ParsedRuleOutcome::Disabled | ParsedRuleOutcome::Empty => None,
    }
}

fn parse_rule_markdown_outcome(
    rule_name: &str,
    raw_content: &str,
    provider: RuleProvider,
    level: DiscoveryLevel,
    source_path: Option<PathBuf>,
    root_dir: Option<PathBuf>,
    warnings: &mut Vec<String>,
) -> ParsedRuleOutcome {
    let parsed: ParsedDocument = parse_frontmatter(raw_content);
    for fm_warning in parsed.warnings {
        warnings.push(format!("rule `{rule_name}`: {fm_warning}"));
    }

    let enabled = parsed
        .fields
        .get("enabled")
        .and_then(FrontmatterValue::as_bool)
        .unwrap_or(true);
    if !enabled {
        return ParsedRuleOutcome::Disabled;
    }
    if parsed.body.trim().is_empty() {
        return ParsedRuleOutcome::Empty;
    }

    let description = parsed
        .fields
        .get("description")
        .and_then(FrontmatterValue::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned);

    let globs = parsed
        .fields
        .get("globs")
        .map_or_default(FrontmatterValue::to_string_list);

    let always_apply = parsed
        .fields
        .get("alwaysApply")
        .or_else(|| parsed.fields.get("always_apply"))
        .and_then(FrontmatterValue::as_bool)
        .unwrap_or(false);

    let (condition, ast_condition, question, scope) = parse_condition_and_scope(&parsed.fields);
    let agents = parse_rule_agents(parsed.fields.get("agents"));

    let interrupt_mode = parsed
        .fields
        .get("interruptMode")
        .or_else(|| parsed.fields.get("interrupt_mode"))
        .and_then(FrontmatterValue::as_str)
        .and_then(RuleInterruptMode::parse);

    let repeat_mode = parsed
        .fields
        .get("repeatMode")
        .or_else(|| parsed.fields.get("repeat_mode"))
        .and_then(FrontmatterValue::as_str)
        .and_then(RuleRepeatMode::parse);

    let content_digest = ContentDigest::sha256_of(parsed.body.as_bytes());

    ParsedRuleOutcome::Active(Box::new(Rule {
        name: rule_name.to_owned(),
        content: parsed.body,
        content_digest,
        enabled,
        description,
        globs,
        always_apply,
        condition,
        ast_condition,
        question,
        scope,
        agents,
        interrupt_mode,
        repeat_mode,
        provider,
        level,
        source_path,
        root_dir,
    }))
}

struct RuleScanSpec<'scope> {
    anchor_dir: &'scope Path,
    rel_dir: &'scope str,
    provider: RuleProvider,
    level: DiscoveryLevel,
    restricted: &'scope RestrictedPathMatcher,
    config: &'scope RuleDiscoveryConfig,
}

fn scan_rules_dir(
    spec: &RuleScanSpec<'_>,
    seen_names: &mut BTreeSet<String>,
    rules: &mut Vec<Rule>,
    warnings: &mut Vec<String>,
) {
    let display_dir = join_fs_rel(spec.anchor_dir, spec.rel_dir);
    let safe_anchor = match open_confined_anchor(spec.anchor_dir) {
        Ok(Some(opened)) => opened,
        Ok(None) => return,
        Err(reason) => {
            warnings.push(format!(
                "blocked rules directory `{}`: {reason}",
                display_dir.display()
            ));
            return;
        }
    };
    let entries =
        match list_confined_subdir(&safe_anchor, spec.rel_dir, spec.config.max_entries_per_dir) {
            Ok(Some((entries, truncated))) => {
                if truncated {
                    warnings.push(format!(
                        "rules directory `{}` exceeded {} entries; truncating listing",
                        display_dir.display(),
                        spec.config.max_entries_per_dir
                    ));
                }
                entries
            }
            Ok(None) => return,
            Err(reason) => {
                warnings.push(format!(
                    "blocked rules directory `{}`: {reason}",
                    display_dir.display()
                ));
                return;
            }
        };

    for entry in entries {
        if rules.len() >= MAX_DISCOVERED_RULES {
            break;
        }
        if entry.name.starts_with('.') || entry.kind != EntryKind::File {
            continue;
        }
        let stem = entry
            .name
            .strip_suffix(".md")
            .or_else(|| entry.name.strip_suffix(".mdc"));
        let Some(rule_name) = stem else {
            continue;
        };
        if !is_valid_rule_name(rule_name) {
            warnings.push(format!(
                "skipping rule with invalid name `{rule_name}` in `{}`",
                display_dir.display()
            ));
            continue;
        }

        let entry_rel = join_rel_path(spec.rel_dir, &entry.name);
        let file_path = join_fs_rel(spec.anchor_dir, &entry_rel);
        if spec.restricted.skips(&file_path, warnings) {
            continue;
        }

        match read_confined_utf8(&safe_anchor, &entry_rel, spec.config.max_file_bytes) {
            SafeTextRead::Missing => {}
            SafeTextRead::Blocked { reason } => {
                warnings.push(format!(
                    "blocked rule file `{}`: {reason}",
                    file_path.display()
                ));
            }
            SafeTextRead::Loaded { content, truncated } => {
                if truncated {
                    warnings.push(format!(
                        "rule file `{}` exceeded {} byte limit and was truncated",
                        file_path.display(),
                        spec.config.max_file_bytes
                    ));
                }
                if seen_names.contains(rule_name) {
                    continue;
                }
                match parse_rule_markdown_outcome(
                    rule_name,
                    &content,
                    spec.provider,
                    spec.level,
                    Some(file_path),
                    Some(spec.anchor_dir.to_path_buf()),
                    warnings,
                ) {
                    ParsedRuleOutcome::Active(rule) => {
                        if seen_names.insert(rule.name.clone()) {
                            rules.push(*rule);
                        }
                    }
                    ParsedRuleOutcome::Disabled => {
                        // Record disabled higher-priority rules so lower-priority and bundled
                        // defaults with the same name are suppressed.
                        seen_names.insert(rule_name.to_owned());
                    }
                    ParsedRuleOutcome::Empty => {}
                }
            }
        }
    }
}

enum StickyRuleLoad {
    Missing,
    Disabled,
    Active(Box<Rule>),
}

fn load_sticky_rules_file(
    anchor_dir: &Path,
    rel_file: &str,
    rule_name: &str,
    level: DiscoveryLevel,
    restricted: &RestrictedPathMatcher,
    max_file_bytes: usize,
    warnings: &mut Vec<String>,
) -> StickyRuleLoad {
    let file_path = join_fs_rel(anchor_dir, rel_file);
    if restricted.skips(&file_path, warnings) {
        return StickyRuleLoad::Missing;
    }

    match read_confined_file_in_dir(anchor_dir, rel_file, max_file_bytes) {
        SafeTextRead::Missing => StickyRuleLoad::Missing,
        SafeTextRead::Blocked { reason } => {
            warnings.push(format!(
                "blocked sticky RULES.md `{}`: {reason}",
                file_path.display()
            ));
            StickyRuleLoad::Missing
        }
        SafeTextRead::Loaded { content, truncated } => {
            if truncated {
                warnings.push(format!(
                    "sticky RULES.md `{}` exceeded {max_file_bytes} bytes and was truncated",
                    file_path.display()
                ));
            }
            match parse_rule_markdown_outcome(
                rule_name,
                &content,
                RuleProvider::Native,
                level,
                Some(file_path),
                Some(anchor_dir.to_path_buf()),
                warnings,
            ) {
                ParsedRuleOutcome::Active(mut rule) => {
                    rule.always_apply = true;
                    StickyRuleLoad::Active(rule)
                }
                ParsedRuleOutcome::Disabled => StickyRuleLoad::Disabled,
                ParsedRuleOutcome::Empty => StickyRuleLoad::Missing,
            }
        }
    }
}

fn is_valid_rule_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
        && !name.contains('?')
        && !name.contains('#')
        && !name.chars().any(char::is_whitespace)
        && name != "."
        && name != ".."
        && !name.contains("..")
}

fn parse_condition_and_scope(
    fields: &BTreeMap<String, FrontmatterValue>,
) -> (Vec<String>, Vec<String>, Option<String>, Vec<String>) {
    let raw_conditions = fields
        .get("condition")
        .or_else(|| fields.get("ttsr_trigger"))
        .or_else(|| fields.get("ttsrTrigger"))
        .map_or_default(FrontmatterValue::to_string_list);

    let ast_condition = fields
        .get("astCondition")
        .or_else(|| fields.get("ast_condition"))
        .map_or_default(FrontmatterValue::to_string_list);

    let question = fields
        .get("question")
        .and_then(FrontmatterValue::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned);

    let raw_scope = fields.get("scope").map_or_default(normalize_scope_tokens);

    let mut condition = Vec::new();
    let mut inferred_scope = Vec::new();
    for token in raw_conditions {
        if is_likely_file_glob(&token) {
            inferred_scope.push(format!("tool:edit({token})"));
            inferred_scope.push(format!("tool:write({token})"));
        } else {
            condition.push(token);
        }
    }
    if condition.is_empty() && !inferred_scope.is_empty() {
        condition.push(".*".to_owned());
    }

    let condition = dedupe_preserving_order(condition);
    let mut combined_scope = raw_scope;
    combined_scope.extend(inferred_scope);
    let scope = dedupe_preserving_order(combined_scope);

    (
        condition,
        dedupe_preserving_order(ast_condition),
        question,
        scope,
    )
}

fn parse_rule_agents(value: Option<&FrontmatterValue>) -> Vec<String> {
    let Some(val) = value else {
        return Vec::new();
    };
    let tokens = normalize_scope_tokens(val);
    let normalized = tokens
        .into_iter()
        .map(|token| {
            let compact = token
                .split(',')
                .map(str::trim)
                .collect::<Vec<_>>()
                .join(",");
            compact.to_ascii_lowercase()
        })
        .collect();
    dedupe_preserving_order(normalized)
}

fn normalize_scope_tokens(value: &FrontmatterValue) -> Vec<String> {
    let mut out = Vec::new();
    for raw in value.to_string_list() {
        for token in split_scope_tokens(&raw) {
            let unquoted = strip_matching_quotes(token.trim()).trim().to_owned();
            if !unquoted.is_empty() {
                out.push(unquoted);
            }
        }
    }
    dedupe_preserving_order(out)
}

fn strip_matching_quotes(text: &str) -> &str {
    if text.len() >= 2 {
        if let Some(inner) = text
            .strip_prefix('"')
            .and_then(|rest| rest.strip_suffix('"'))
        {
            return inner;
        }
        if let Some(inner) = text
            .strip_prefix('\'')
            .and_then(|rest| rest.strip_suffix('\''))
        {
            return inner;
        }
    }
    text
}

fn split_scope_tokens(raw: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut paren_depth: usize = 0;
    let mut bracket_depth: usize = 0;
    let mut brace_depth: usize = 0;
    let mut quote: Option<char> = None;
    let mut prev_backslash = false;

    for ch in raw.chars() {
        if let Some(active_quote) = quote {
            current.push(ch);
            if ch == active_quote && !prev_backslash {
                quote = None;
            }
            prev_backslash = ch == '\\' && !prev_backslash;
            continue;
        }
        prev_backslash = false;
        match ch {
            '"' | '\'' => {
                quote = Some(ch);
                current.push(ch);
            }
            '(' => {
                paren_depth = paren_depth.saturating_add(1);
                current.push(ch);
            }
            ')' => {
                paren_depth = paren_depth.saturating_sub(1);
                current.push(ch);
            }
            '[' => {
                bracket_depth = bracket_depth.saturating_add(1);
                current.push(ch);
            }
            ']' => {
                bracket_depth = bracket_depth.saturating_sub(1);
                current.push(ch);
            }
            '{' => {
                brace_depth = brace_depth.saturating_add(1);
                current.push(ch);
            }
            '}' => {
                brace_depth = brace_depth.saturating_sub(1);
                current.push(ch);
            }
            ',' if paren_depth == 0 && bracket_depth == 0 && brace_depth == 0 => {
                let piece = current.trim();
                if !piece.is_empty() {
                    tokens.push(piece.to_owned());
                }
                current.clear();
            }
            _ => current.push(ch),
        }
    }

    let tail = current.trim();
    if !tail.is_empty() {
        tokens.push(tail.to_owned());
    }
    tokens
}

fn is_likely_file_glob(value: &str) -> bool {
    let token = value.trim();
    if token.is_empty() {
        return false;
    }
    if token
        .chars()
        .any(|ch| matches!(ch, '\\' | '^' | '$' | '+' | '|' | '(' | ')'))
    {
        return false;
    }
    if !token
        .chars()
        .any(|ch| matches!(ch, '?' | '*' | '[' | ']' | '{' | '}'))
    {
        return false;
    }
    if token.contains('/') {
        return true;
    }
    token
        .strip_prefix("*.")
        .is_some_and(|ext| !ext.is_empty() && !ext.chars().any(char::is_whitespace))
}

fn dedupe_preserving_order(items: Vec<String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        if seen.insert(item.clone()) {
            out.push(item);
        }
    }
    out
}
