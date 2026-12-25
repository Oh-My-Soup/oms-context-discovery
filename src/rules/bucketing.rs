//! Rule bucketing (`TTSR` vs `<generic-rules>` vs `<domain-rules>`), agent scoping,
//! prompt formatting, and confined `rule://<name>` URI resolution (`[P0-12]`).

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

use oms_contracts::ContentDigest;
use oms_platform_fs_safe::{SafeDir, WorkspaceBoundary, glob_match, slash_text};
use regex::RegexBuilder;
use serde::{Deserialize, Serialize};

use crate::{
    context::RestrictedPathMatcher,
    error::ContextDiscoveryError,
    frontmatter::prompt_source_contains_content,
    rules::{MAX_RULE_REGEX_BYTES, RULE_URI_SCHEME, Rule, RuleProvider, is_valid_rule_name},
};

/// Options controlling [`bucket_rules`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BucketRulesOptions {
    /// Rule names to drop completely before any bucket assignment.
    pub disabled_rules: Vec<String>,
    /// When `false`, drop every rule from [`RuleProvider::BuiltinDefaults`]. Default: `true`.
    pub include_builtin_rules: bool,
    /// Active agent name (e.g. `"main"`, `"scout"`, `"reviewer"`); `None` disables agent scoping.
    pub agent_name: Option<String>,
    /// Prompt/context file texts (such as loaded `AGENTS.md` files) used to deduplicate
    /// `<generic-rules>` always-apply entries.
    pub dedupe_against_sources: Vec<String>,
}

impl Default for BucketRulesOptions {
    fn default() -> Self {
        Self::enabled_defaults()
    }
}

impl BucketRulesOptions {
    /// Construct default bucketing options with bundled rules enabled and no disabled names.
    pub fn enabled_defaults() -> Self {
        Self {
            disabled_rules: Vec::new(),
            include_builtin_rules: true,
            agent_name: None,
            dedupe_against_sources: Vec::new(),
        }
    }
}

/// Rules partitioned into TTSR trigger rules, `<generic-rules>` always-apply rules, and on-demand
/// `rule://` `<domain-rules>`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuleBuckets {
    /// Rules with valid `condition`, `ast_condition`, or `question` triggers for TTSR matching.
    pub ttsr_rules: Vec<Rule>,
    /// Always-apply rules rendered into `<generic-rules>` (deduplicated against `AGENTS.md` and
    /// other provided prompt sources).
    pub generic_rules: Vec<Rule>,
    /// On-demand rules with a `description`, rendered into `<domain-rules>` and addressable via
    /// `rule://<name>`.
    pub domain_rules: Vec<Rule>,
    /// Warnings emitted while validating rule conditions during bucketing.
    pub warnings: Vec<String>,
}

/// Resolved rule payload returned by [`resolve_rule_uri`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedRuleResource {
    /// Original `rule://<name>` URI.
    pub uri: String,
    /// Matched rule name.
    pub rule_name: String,
    /// Rule body with frontmatter stripped.
    pub content: String,
    /// SHA-256 digest of [`Self::content`].
    pub content_digest: ContentDigest,
    /// Backing path on disk, or `None` for bundled defaults.
    pub source_path: Option<PathBuf>,
}

/// Returns `true` when `rule`'s `agents` glob list admits `agent_name` (empty `agents` or `None`
/// `agent_name` admits all).
pub fn rule_applies_to_agent(rule: &Rule, agent_name: Option<&str>) -> bool {
    if rule.agents.is_empty() {
        return true;
    }
    let Some(raw_agent) = agent_name else {
        return true;
    };
    let normalized = raw_agent.trim().to_ascii_lowercase();
    rule.agents
        .iter()
        .any(|pattern| pattern == &normalized || glob_match(pattern, &normalized))
}

/// Filter and partition rules into TTSR trigger rules, `<generic-rules>` always-apply rules
/// (deduplicated against `AGENTS.md` and other prompt sources), and on-demand `rule://`
/// `<domain-rules>` (`[P0-12]`).
///
/// Precedence:
/// 1. `disabled_rules` — dropped before any bucket assignment
/// 2. `include_builtin_rules == false` — drops [`RuleProvider::BuiltinDefaults`] rules
/// 3. `agents` scope — rules not matching `agent_name` are dropped
/// 4. TTSR — rules with `condition` / `ast_condition` / `question` (regex validated)
/// 5. Generic (`<generic-rules>`) — `always_apply == true`, deduplicated against `dedupe_against_sources`
/// 6. Domain (`<domain-rules>`) — rules with a non-empty `description`
pub fn bucket_rules(rules: &[Rule], options: &BucketRulesOptions) -> RuleBuckets {
    let disabled: BTreeSet<String> = options
        .disabled_rules
        .iter()
        .map(|entry| entry.trim().to_owned())
        .filter(|entry| !entry.is_empty())
        .collect();

    let mut buckets = RuleBuckets::default();

    for rule in rules {
        if !rule.enabled || disabled.contains(&rule.name) {
            continue;
        }
        if !options.include_builtin_rules && rule.provider == RuleProvider::BuiltinDefaults {
            continue;
        }
        if !rule_applies_to_agent(rule, options.agent_name.as_deref()) {
            continue;
        }

        if rule.has_ttsr_trigger() {
            match validate_rule_conditions(rule) {
                Ok(()) => {
                    buckets.ttsr_rules.push(rule.clone());
                    continue;
                }
                Err(reason) => {
                    buckets.warnings.push(format!(
                        "TTSR rule `{}` has invalid regex condition ({reason}); skipping TTSR registration",
                        rule.name
                    ));
                }
            }
        }

        if rule.always_apply {
            let already_present = options
                .dedupe_against_sources
                .iter()
                .any(|source| prompt_source_contains_content(source, &rule.content));
            if !already_present {
                buckets.generic_rules.push(rule.clone());
            }
            continue;
        }

        if rule
            .description
            .as_deref()
            .is_some_and(|desc| !desc.trim().is_empty())
        {
            buckets.domain_rules.push(rule.clone());
        }
    }

    buckets
}

/// Format always-apply rules into the `<generic-rules>` prompt section.
pub fn format_generic_rules_section(generic_rules: &[Rule]) -> Option<String> {
    if generic_rules.is_empty() {
        return None;
    }
    let bodies: Vec<&str> = generic_rules
        .iter()
        .map(|rule| rule.content.trim())
        .filter(|body| !body.is_empty())
        .collect();
    if bodies.is_empty() {
        return None;
    }
    Some(format!(
        "<generic-rules>\n{}\n</generic-rules>",
        bodies.join("\n\n")
    ))
}

/// Format on-demand rulebook rules into the `<domain-rules>` prompt section.
pub fn format_domain_rules_section(domain_rules: &[Rule]) -> Option<String> {
    if domain_rules.is_empty() {
        return None;
    }
    let mut lines = Vec::with_capacity(domain_rules.len().saturating_add(2));
    lines.push("<domain-rules>".to_owned());
    for rule in domain_rules {
        let description = rule.description.as_deref().unwrap_or("").trim();
        if rule.globs.is_empty() {
            lines.push(format!("- {}: {description}", rule.name));
        } else {
            lines.push(format!(
                "- {} ({}): {description}",
                rule.name,
                rule.globs.join(", ")
            ));
        }
    }
    lines.push("</domain-rules>".to_owned());
    Some(lines.join("\n"))
}

/// Resolve a confined `rule://<name>` URI against `rules` (`[P0-12]`).
///
/// Strictly rejects:
/// - non-`rule://` URIs, empty names, path traversal (`..`, `.`), slashes (`/`, `\`), queries,
///   fragments, NUL bytes, and whitespace
/// - rules not present in `rules`
/// - file-backed rules whose backing file has escaped its confined `root_dir` via symlink
/// - file-backed rules whose backing file `restricted` matches (`R13`, `CS-48`)
pub fn resolve_rule_uri(
    uri: &str,
    rules: &[Rule],
    restricted: &RestrictedPathMatcher,
) -> Result<ResolvedRuleResource, ContextDiscoveryError> {
    let trimmed = uri.trim();
    let rule_name =
        trimmed
            .strip_prefix(RULE_URI_SCHEME)
            .ok_or_else(|| ContextDiscoveryError::InvalidUri {
                uri: trimmed.to_owned(),
                reason: "URI must start with `rule://`".to_owned(),
            })?;

    if !is_valid_rule_name(rule_name) {
        return Err(ContextDiscoveryError::PathConfinementViolation {
            target: trimmed.to_owned(),
            reason: format!("invalid or unsafe rule name `{rule_name}`"),
        });
    }

    let matched = rules
        .iter()
        .find(|rule| rule.name == rule_name && rule.enabled)
        .ok_or_else(|| ContextDiscoveryError::UnknownRule {
            name: rule_name.to_owned(),
        })?;

    let is_restricted = matched
        .source_path
        .as_deref()
        .is_some_and(|path| restricted.is_restricted_path(path));
    if is_restricted {
        return Err(ContextDiscoveryError::PathConfinementViolation {
            target: trimmed.to_owned(),
            reason: "matches `restricted_paths`".to_owned(),
        });
    }

    if let (Some(source_path), Some(root_dir)) = (&matched.source_path, &matched.root_dir) {
        verify_rule_file_confined(trimmed, source_path, root_dir)?;
    }

    Ok(ResolvedRuleResource {
        uri: trimmed.to_owned(),
        rule_name: matched.name.clone(),
        content: matched.content.clone(),
        content_digest: matched.content_digest.clone(),
        source_path: matched.source_path.clone(),
    })
}

fn verify_rule_file_confined(
    uri: &str,
    source_path: &Path,
    root_dir: &Path,
) -> Result<(), ContextDiscoveryError> {
    // Construct `WorkspaceBoundary` from `root_dir` directly (without pre-canonicalizing) so
    // non-canonical OS prefixes (e.g. macOS `/var` vs `/private/var` or Windows 8.3 short paths)
    // match both lexical and canonical forms while rejecting symlinks escaping `root_dir`.
    let boundary = WorkspaceBoundary::new(root_dir)?;
    let contained = boundary.resolve(source_path).map_err(|error| {
        ContextDiscoveryError::PathConfinementViolation {
            target: uri.to_owned(),
            reason: error.to_string(),
        }
    })?;
    let rel_str = slash_text(&contained.relative).ok_or_else(|| {
        ContextDiscoveryError::PathConfinementViolation {
            target: uri.to_owned(),
            reason: "rule path is not valid UTF-8".to_owned(),
        }
    })?;
    // Open `root_dir` directly without pre-canonicalizing, then open the target strictly as a
    // regular file (`open_file_readonly` rejects symlinks, directories, and FIFOs without blocking).
    let safe_root = SafeDir::open(root_dir).map_err(|error| {
        ContextDiscoveryError::PathConfinementViolation {
            target: uri.to_owned(),
            reason: error.to_string(),
        }
    })?;
    let _file = safe_root.open_file_readonly(&rel_str).map_err(|error| {
        ContextDiscoveryError::PathConfinementViolation {
            target: uri.to_owned(),
            reason: error.to_string(),
        }
    })?;
    Ok(())
}

fn validate_rule_conditions(rule: &Rule) -> Result<(), String> {
    for pattern in &rule.condition {
        RegexBuilder::new(pattern)
            .size_limit(MAX_RULE_REGEX_BYTES)
            .dfa_size_limit(MAX_RULE_REGEX_BYTES)
            .build()
            .map_err(|error| error.to_string())?;
    }
    Ok(())
}
