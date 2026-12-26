//! `/prompts:<name>` invocation parsing, positional & named argument parsing, and
//! bounded, single-pass, injection-safe prompt template expansion (`CS-34`, `CS-37`, `R13`, `R16`).

use std::collections::{BTreeMap, BTreeSet};

use oms_contracts::ContentDigest;
use serde::{Deserialize, Serialize};

use crate::{
    commands::parse_command_args,
    ecosystem::types::{ContentTrustTag, tag_untrusted_content},
    error::ContextDiscoveryError,
    frontmatter::close_unclosed_code_fence,
    prompts::{PromptTemplate, lookup::find_prompt_template},
};

/// Canonical slash prefix for invoking reusable prompt templates (`/prompts:<name>`).
pub const PROMPT_INVOCATION_PREFIX: &str = "/prompts:";

/// Hard upper bound on expanded prompt template output size (`1 MiB`, `CS-37`).
pub const MAX_EXPANDED_PROMPT_BYTES: usize = 1024 * 1024;

/// Default maximum expanded prompt template output size (`512 KiB`, `CS-37`).
pub const DEFAULT_MAX_EXPANDED_PROMPT_BYTES: usize = 512 * 1024;

/// Default maximum positional arguments accepted by a single prompt invocation (`CS-37`).
pub const MAX_PROMPT_POSITIONAL_ARGS: usize = 128;

/// Default maximum named `{{var}}` bindings accepted by a single prompt invocation (`CS-37`).
pub const MAX_PROMPT_NAMED_VARS: usize = 128;

/// Default maximum byte length of any single argument value (`64 KiB`, `CS-37`).
pub const MAX_SINGLE_PROMPT_ARG_BYTES: usize = 64 * 1024;

/// Parsed `/prompts:<name> [raw_args]` invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedPromptInvocation {
    /// Requested template name (may include namespace `:`, e.g. `"ops:deploy"`).
    pub name: String,
    /// Raw untokenized argument string following the template name.
    pub raw_args: String,
}

/// High-level user intent parsed from a `/prompts` or `/prompts:<name>` command input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PromptCommandIntent {
    /// User asked to list or filter templates (`/prompts` or `/prompts:` with optional filter).
    List {
        /// Optional fuzzy filter query following `/prompts`.
        filter: String,
    },
    /// User invoked a specific template (`/prompts:<name> [args]`).
    Invoke(ParsedPromptInvocation),
}

/// Structured positional and named arguments supplied to prompt template expansion.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptExpansionArgs {
    /// Positional arguments (`$1`, `$2`, ..., `$@`, `$ARGUMENTS`, `$@[start:len]`).
    pub positional: Vec<String>,
    /// Named variable bindings (`{{var}}`).
    pub named: BTreeMap<String, String>,
    /// Optional raw combined argument string used for `$ARGUMENTS` / `$@` / `{{ARGUMENTS}}`
    /// and fallback append. Defaults to `positional.join(" ")` when `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_all: Option<String>,
}

impl PromptExpansionArgs {
    /// Construct an empty [`PromptExpansionArgs`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Append a positional argument.
    pub fn with_positional(mut self, value: impl Into<String>) -> Self {
        self.positional.push(value.into());
        self
    }

    /// Set a named `{{key}}` variable binding.
    pub fn with_named(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.named.insert(key.into(), value.into());
        self
    }

    /// Override the combined `$ARGUMENTS` / `$@` text.
    pub fn with_raw_all(mut self, raw_all: impl Into<String>) -> Self {
        self.raw_all = Some(raw_all.into());
        self
    }

    fn effective_all_args(&self) -> String {
        if let Some(ref raw) = self.raw_all {
            raw.clone()
        } else {
            self.positional.join(" ")
        }
    }
}

/// Bounds and safety policy governing prompt template expansion (`CS-37`, `R13`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PromptExpandConfig {
    /// Maximum expanded UTF-8 byte length (clamped to [`MAX_EXPANDED_PROMPT_BYTES`]).
    pub max_expanded_bytes: usize,
    /// Maximum positional argument count (`CS-37`).
    pub max_positional_args: usize,
    /// Maximum named variable binding count (`CS-37`).
    pub max_named_vars: usize,
    /// Maximum byte length of any single argument value (`CS-37`).
    pub max_single_arg_bytes: usize,
    /// When `true`, fail closed if any `{{var}}` without a default value has no binding.
    pub strict_unknown_vars: bool,
    /// When `true`, close any unclosed markdown fenced code block at the end of output.
    pub close_unclosed_fences: bool,
    /// When `true`, wrap untrusted templates (`UntrustedProject` / `UntrustedPlugin`) in an `R13`
    /// `<untrusted-content>` provenance frame.
    pub tag_untrusted: bool,
}

impl Default for PromptExpandConfig {
    fn default() -> Self {
        Self {
            max_expanded_bytes: DEFAULT_MAX_EXPANDED_PROMPT_BYTES,
            max_positional_args: MAX_PROMPT_POSITIONAL_ARGS,
            max_named_vars: MAX_PROMPT_NAMED_VARS,
            max_single_arg_bytes: MAX_SINGLE_PROMPT_ARG_BYTES,
            strict_unknown_vars: false,
            close_unclosed_fences: true,
            tag_untrusted: false,
        }
    }
}

/// Result of expanding a [`PromptTemplate`] with arguments.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpandedPromptTemplate {
    /// Canonical name of the expanded prompt template.
    pub template_name: String,
    /// Final rendered UTF-8 prompt text (within configured byte bounds).
    pub rendered: String,
    /// SHA-256 digest of [`Self::rendered`].
    pub content_digest: ContentDigest,
    /// Trust classification inherited from the template's [`crate::DiscoverySource`].
    pub trust: ContentTrustTag,
    /// `true` when `rendered` was wrapped in an `R13` `<untrusted-content>` frame.
    pub untrusted_framed: bool,
    /// Named `{{var}}` placeholders left unresolved (empty when all resolved or strict mode).
    pub unresolved_variables: Vec<String>,
}

/// Parse a `/prompts:<name> [args]` user invocation.
///
/// Returns `None` when `text` does not begin with `/prompts:` or omits a valid template name.
pub fn parse_prompt_template_invocation(text: &str) -> Option<ParsedPromptInvocation> {
    let trimmed = text.trim();
    let after_prefix = trimmed.strip_prefix(PROMPT_INVOCATION_PREFIX)?;
    if after_prefix.is_empty() {
        return None;
    }
    let (name, raw_args) = match after_prefix.find([' ', '\t', '\n', '\r']) {
        Some(split_idx) => (
            after_prefix.get(..split_idx)?,
            after_prefix
                .get(split_idx..)
                .unwrap_or("")
                .trim_start_matches([' ', '\t']),
        ),
        None => (after_prefix, ""),
    };
    if !is_valid_invocation_name(name) {
        return None;
    }
    Some(ParsedPromptInvocation {
        name: name.to_owned(),
        raw_args: raw_args.to_owned(),
    })
}

/// Parse either a `/prompts` listing trigger or a `/prompts:<name> [args]` invocation.
pub fn parse_prompt_command_intent(text: &str) -> Option<PromptCommandIntent> {
    let trimmed = text.trim();
    if let Some(invocation) = parse_prompt_template_invocation(trimmed) {
        return Some(PromptCommandIntent::Invoke(invocation));
    }
    if trimmed == "/prompts" || trimmed == PROMPT_INVOCATION_PREFIX {
        return Some(PromptCommandIntent::List {
            filter: String::new(),
        });
    }
    if let Some(after_list) = trimmed.strip_prefix("/prompts ") {
        return Some(PromptCommandIntent::List {
            filter: after_list.trim().to_owned(),
        });
    }
    None
}

/// Extract all distinct named `{{var}}` placeholder identifiers referenced inside `template_body`
/// (excluding built-in `ARGUMENTS` / `arguments`).
pub fn extract_template_variables(template_body: &str) -> Vec<String> {
    let mut vars = BTreeSet::new();
    let mut cursor: usize = 0;

    while cursor < template_body.len() {
        let rest = template_body.get(cursor..).unwrap_or("");
        if let Some(after_open) = rest.strip_prefix("{{") {
            if let Some(close_rel) = after_open.find("}}") {
                let expr = after_open.get(..close_rel).unwrap_or("").trim();
                let advance = 2usize.saturating_add(close_rel).saturating_add(2);
                if expr == "ARGUMENTS" || expr == "arguments" {
                    cursor = cursor.saturating_add(advance);
                    continue;
                }
                if let Some((var_name, _default_val)) = parse_mustache_expr(expr) {
                    vars.insert(var_name.to_owned());
                    cursor = cursor.saturating_add(advance);
                    continue;
                }
            }
        }
        if let Some(ch) = rest.chars().next() {
            cursor = cursor.saturating_add(ch.len_utf8());
        } else {
            break;
        }
    }

    vars.into_iter().collect()
}

/// Parse raw CLI/TUI arguments into positional and named (`key=value` / `--key=value`) bindings.
///
/// Tokens whose key appears in `template_vars` are bound exclusively as named variables so
/// mixed invocations like `/prompts:deploy api env=staging` deliver `$1 = "api"` and
/// `{{env}} = "staging"`. Tokens matching `key=value` whose key is NOT in `template_vars` are
/// still recorded in `named` AND retained in `positional` so purely positional templates work
/// seamlessly on `a=1 b=2` inputs.
pub fn parse_prompt_arguments(
    raw_args: &str,
    template_vars: &BTreeSet<String>,
) -> PromptExpansionArgs {
    let tokens = parse_command_args(raw_args);
    let mut positional = Vec::new();
    let mut named = BTreeMap::new();
    let mut all_tokens = Vec::with_capacity(tokens.len());

    for token in tokens {
        all_tokens.push(token.clone());
        if let Some((key, val)) = parse_named_arg_token(&token) {
            named.insert(key.to_owned(), val.to_owned());
            if template_vars.contains(key) {
                continue;
            }
        }
        positional.push(token);
    }

    let raw_all = if all_tokens.is_empty() {
        None
    } else {
        Some(all_tokens.join(" "))
    };

    PromptExpansionArgs {
        positional,
        named,
        raw_all,
    }
}

/// Expand `template` using a raw CLI/TUI argument string under `config` bounds (`CS-37`, `R13`).
pub fn render_prompt_template(
    template: &PromptTemplate,
    raw_args: &str,
    config: PromptExpandConfig,
) -> Result<ExpandedPromptTemplate, ContextDiscoveryError> {
    let declared: BTreeSet<String> = template
        .variables
        .iter()
        .map(|var| var.name.clone())
        .chain(extract_template_variables(&template.body))
        .collect();
    let parsed_args = parse_prompt_arguments(raw_args, &declared);
    render_prompt_template_with_args(template, &parsed_args, config)
}

/// Expand `template` using explicit structured positional & named [`PromptExpansionArgs`] in a
/// single non-recursive pass (`CS-34`, `CS-37`, `R13`).
///
/// Guarantees:
/// - **Single-pass injection safety**: substituted argument values containing `$1`, `$ARGUMENTS`,
///   `{{var}}`, `$(cmd)`, or backticks are NEVER re-scanned, re-expanded, or executed.
/// - **Fail-closed bounds**: rejects NUL bytes, excessive argument counts/lengths, and expanded
///   outputs exceeding `config.max_expanded_bytes` (clamped to [`MAX_EXPANDED_PROMPT_BYTES`]).
pub fn render_prompt_template_with_args(
    template: &PromptTemplate,
    args: &PromptExpansionArgs,
    config: PromptExpandConfig,
) -> Result<ExpandedPromptTemplate, ContextDiscoveryError> {
    validate_expansion_inputs(template, args, config)?;

    let max_bytes = config.max_expanded_bytes.min(MAX_EXPANDED_PROMPT_BYTES);
    let all_args = args.effective_all_args();

    let mut out = String::with_capacity(template.body.len().min(max_bytes));
    let mut used_placeholder = false;
    let mut unresolved = BTreeSet::new();
    let mut cursor: usize = 0;

    while cursor < template.body.len() {
        let rest = template.body.get(cursor..).unwrap_or("");

        // 1. Named / mustache placeholders: `{{var}}`, `{{var:-default}}`, `{{ARGUMENTS}}`.
        if let Some(after_open) = rest.strip_prefix("{{") {
            if let Some(close_rel) = after_open.find("}}") {
                let expr = after_open.get(..close_rel).unwrap_or("").trim();
                let advance = 2usize.saturating_add(close_rel).saturating_add(2);
                if expr == "ARGUMENTS" || expr == "arguments" {
                    push_bounded(&mut out, &all_args, max_bytes, &template.name)?;
                    used_placeholder = true;
                    cursor = cursor.saturating_add(advance);
                    continue;
                }
                if let Some((var_name, default_val)) = parse_mustache_expr(expr) {
                    if let Some(bound_val) = args.named.get(var_name) {
                        push_bounded(&mut out, bound_val, max_bytes, &template.name)?;
                        used_placeholder = true;
                        cursor = cursor.saturating_add(advance);
                        continue;
                    }
                    if let Some(fallback) = default_val {
                        push_bounded(&mut out, fallback, max_bytes, &template.name)?;
                        used_placeholder = true;
                        cursor = cursor.saturating_add(advance);
                        continue;
                    }
                    if config.strict_unknown_vars {
                        return Err(ContextDiscoveryError::InvalidPromptArgument {
                            reason: format!(
                                "missing required template variable `{{{{{var_name}}}}}` for `{}`",
                                template.name
                            ),
                        });
                    }
                    unresolved.insert(var_name.to_owned());
                    let literal = rest.get(..advance).unwrap_or("");
                    push_bounded(&mut out, literal, max_bytes, &template.name)?;
                    used_placeholder = true;
                    cursor = cursor.saturating_add(advance);
                    continue;
                }
            }
        }

        // 2. `$ARGUMENTS`
        if rest.starts_with("$ARGUMENTS") {
            push_bounded(&mut out, &all_args, max_bytes, &template.name)?;
            used_placeholder = true;
            cursor = cursor.saturating_add("$ARGUMENTS".len());
            continue;
        }

        // 3. `$@[start]` or `$@[start:len]`
        if let Some(after_slice) = rest.strip_prefix("$@[") {
            if let Some(close_rel) = after_slice.find(']') {
                let spec = after_slice.get(..close_rel).unwrap_or("");
                if let Some(replacement) = eval_positional_slice(spec, &args.positional) {
                    push_bounded(&mut out, &replacement, max_bytes, &template.name)?;
                    used_placeholder = true;
                    cursor = cursor
                        .saturating_add(3)
                        .saturating_add(close_rel)
                        .saturating_add(1);
                    continue;
                }
            }
        }

        // 4. `$@`
        if rest.starts_with("$@") {
            push_bounded(&mut out, &all_args, max_bytes, &template.name)?;
            used_placeholder = true;
            cursor = cursor.saturating_add(2);
            continue;
        }

        // 5. Positional `$1`, `$2`, ...
        if let Some(after_dollar) = rest.strip_prefix('$') {
            let digits_len = after_dollar.bytes().take_while(u8::is_ascii_digit).count();
            if digits_len > 0 {
                let digit_str = after_dollar.get(..digits_len).unwrap_or("");
                if let Ok(one_based) = digit_str.parse::<usize>() {
                    if let Some(zero_based) = one_based.checked_sub(1) {
                        if let Some(value) = args.positional.get(zero_based) {
                            push_bounded(&mut out, value, max_bytes, &template.name)?;
                        }
                    }
                    used_placeholder = true;
                    cursor = cursor.saturating_add(1).saturating_add(digits_len);
                    continue;
                }
            }
        }

        // 6. Verbatim character copy.
        if let Some(ch) = rest.chars().next() {
            let mut buf = [0u8; 4];
            let encoded = ch.encode_utf8(&mut buf);
            push_bounded(&mut out, encoded, max_bytes, &template.name)?;
            cursor = cursor.saturating_add(ch.len_utf8());
        } else {
            break;
        }
    }

    if !used_placeholder && !all_args.is_empty() {
        if !out.is_empty() {
            push_bounded(&mut out, "\n\n", max_bytes, &template.name)?;
        }
        push_bounded(&mut out, &all_args, max_bytes, &template.name)?;
    }

    if config.close_unclosed_fences {
        let closed = close_unclosed_code_fence(&out);
        if closed.len() > max_bytes {
            return Err(ContextDiscoveryError::ExpansionLimitExceeded {
                target: template.name.clone(),
                max_bytes,
            });
        }
        out = closed;
    }

    let (final_rendered, untrusted_framed) =
        if config.tag_untrusted && template.source.trust.is_untrusted() {
            let frame = tag_untrusted_content(&out, &template.source, "prompt-template");
            if frame.rendered.len() > max_bytes {
                return Err(ContextDiscoveryError::ExpansionLimitExceeded {
                    target: template.name.clone(),
                    max_bytes,
                });
            }
            (frame.rendered, true)
        } else {
            (out, false)
        };

    let content_digest = ContentDigest::sha256_of(final_rendered.as_bytes());
    Ok(ExpandedPromptTemplate {
        template_name: template.name.clone(),
        rendered: final_rendered,
        content_digest,
        trust: template.source.trust,
        untrusted_framed,
        unresolved_variables: unresolved.into_iter().collect(),
    })
}

/// Resolve and expand a `/prompts:<name> [args]` invocation against `templates`.
///
/// Returns `Ok(None)` if `text` is not a `/prompts:<name>` invocation, `Err(UnknownPromptTemplate)`
/// if the name matches no template, or `Ok(Some(ExpandedPromptTemplate))` on success.
pub fn expand_prompt_template_invocation(
    text: &str,
    templates: &[PromptTemplate],
    config: PromptExpandConfig,
) -> Result<Option<ExpandedPromptTemplate>, ContextDiscoveryError> {
    let Some(invocation) = parse_prompt_template_invocation(text) else {
        return Ok(None);
    };
    let template = find_prompt_template(templates, &invocation.name).ok_or_else(|| {
        ContextDiscoveryError::UnknownPromptTemplate {
            name: invocation.name.clone(),
        }
    })?;
    let expanded = render_prompt_template(template, &invocation.raw_args, config)?;
    Ok(Some(expanded))
}

fn validate_expansion_inputs(
    template: &PromptTemplate,
    args: &PromptExpansionArgs,
    config: PromptExpandConfig,
) -> Result<(), ContextDiscoveryError> {
    if template.body.contains('\0') {
        return Err(ContextDiscoveryError::InvalidTemplate {
            source_label: template.name.clone(),
            reason: "template body must not contain NUL bytes".to_owned(),
        });
    }
    if args.positional.len() > config.max_positional_args {
        return Err(ContextDiscoveryError::InvalidPromptArgument {
            reason: format!(
                "positional argument count {} exceeds limit {}",
                args.positional.len(),
                config.max_positional_args
            ),
        });
    }
    if args.named.len() > config.max_named_vars {
        return Err(ContextDiscoveryError::InvalidPromptArgument {
            reason: format!(
                "named variable count {} exceeds limit {}",
                args.named.len(),
                config.max_named_vars
            ),
        });
    }
    for value in &args.positional {
        validate_single_arg_value(value, config.max_single_arg_bytes)?;
    }
    for (key, value) in &args.named {
        if !is_valid_var_name(key) {
            return Err(ContextDiscoveryError::InvalidPromptArgument {
                reason: format!("invalid variable name `{key}`"),
            });
        }
        validate_single_arg_value(value, config.max_single_arg_bytes)?;
    }
    if let Some(ref raw_all) = args.raw_all {
        if raw_all.contains('\0') {
            return Err(ContextDiscoveryError::InvalidPromptArgument {
                reason: "argument text must not contain NUL bytes".to_owned(),
            });
        }
    }
    Ok(())
}

fn validate_single_arg_value(value: &str, max_bytes: usize) -> Result<(), ContextDiscoveryError> {
    if value.contains('\0') {
        return Err(ContextDiscoveryError::InvalidPromptArgument {
            reason: "argument value must not contain NUL bytes".to_owned(),
        });
    }
    if value.len() > max_bytes {
        return Err(ContextDiscoveryError::InvalidPromptArgument {
            reason: format!(
                "argument length {} exceeds limit {max_bytes} bytes",
                value.len()
            ),
        });
    }
    Ok(())
}

fn push_bounded(
    out: &mut String,
    piece: &str,
    max_bytes: usize,
    target_name: &str,
) -> Result<(), ContextDiscoveryError> {
    let next_len = out.len().checked_add(piece.len()).ok_or_else(|| {
        ContextDiscoveryError::ExpansionLimitExceeded {
            target: target_name.to_owned(),
            max_bytes,
        }
    })?;
    if next_len > max_bytes {
        return Err(ContextDiscoveryError::ExpansionLimitExceeded {
            target: target_name.to_owned(),
            max_bytes,
        });
    }
    out.push_str(piece);
    Ok(())
}

fn parse_mustache_expr(expr: &str) -> Option<(&str, Option<&str>)> {
    let (raw_name, default_val) = match expr.split_once(":-") {
        Some((name, fallback)) => (name.trim(), Some(fallback)),
        None => (expr.trim(), None),
    };
    if !is_valid_var_name(raw_name) {
        return None;
    }
    Some((raw_name, default_val))
}

fn parse_named_arg_token(token: &str) -> Option<(&str, &str)> {
    let candidate = token.strip_prefix("--").unwrap_or(token);
    let (key, value) = candidate.split_once('=')?;
    if !is_valid_var_name(key) {
        return None;
    }
    Some((key, value))
}

fn eval_positional_slice(spec: &str, args: &[String]) -> Option<String> {
    let (start_raw, len_raw) = match spec.split_once(':') {
        Some((start, len)) => (start, Some(len)),
        None => (spec, None),
    };
    if start_raw.is_empty() || !start_raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let start_one_based = start_raw.parse::<usize>().ok()?;
    let Some(start_idx) = start_one_based.checked_sub(1) else {
        return Some(String::new());
    };
    let tail = args.get(start_idx..).unwrap_or(&[]);
    match len_raw {
        None | Some("") => Some(tail.join(" ")),
        Some(len_str) => {
            if !len_str.bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            let count = len_str.parse::<usize>().ok()?;
            let slice = tail.get(..count.min(tail.len())).unwrap_or(&[]);
            Some(slice.join(" "))
        }
    }
}

pub(super) fn is_valid_var_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .next()
            .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
        && name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
}

fn is_valid_invocation_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
        && !name.contains("..")
        && !name.chars().any(char::is_whitespace)
}
