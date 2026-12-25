//! Skill allowlist filtering, `<skills>` prompt section rendering, and `/skill:<name>`
//! user-invocation parsing and confined expansion (`[P0-11]`).

use std::{collections::BTreeSet, path::PathBuf};

use oms_contracts::ContentDigest;
use serde::{Deserialize, Serialize};

use crate::{
    context::RestrictedPathMatcher,
    error::ContextDiscoveryError,
    frontmatter::parse_frontmatter,
    skills::{
        Skill, matches_any_glob,
        uri::{SKILL_URI_SCHEME, resolve_skill_uri},
    },
};

/// Filter `skills` by an agent definition's optional `skills` allowlist (`[P0-11]`).
///
/// - `None` keeps all skills.
/// - `Some(&[])` keeps no skills (fail-closed empty allowlist).
/// - `Some(patterns)` keeps skills whose [`Skill::name`] matches any glob pattern in `patterns`.
pub fn filter_skills_by_allowlist(skills: &[Skill], allowlist: Option<&[String]>) -> Vec<Skill> {
    let Some(patterns) = allowlist else {
        return skills.to_vec();
    };
    if patterns.is_empty() {
        return Vec::new();
    }
    skills
        .iter()
        .filter(|skill| matches_any_glob(patterns, &skill.name))
        .cloned()
        .collect()
}

/// Format visible skills into the `<skills>` prompt section.
///
/// Skills with `hide == true` or whose name appears in `hidden_names` are omitted from the prompt
/// listing (while remaining accessible via `skill://<name>` and `/skill:<name>`).
pub fn format_skills_prompt_section(
    skills: &[Skill],
    hidden_names: &BTreeSet<String>,
) -> Option<String> {
    let visible: Vec<&Skill> = skills
        .iter()
        .filter(|skill| !skill.hide && !hidden_names.contains(&skill.name))
        .collect();
    if visible.is_empty() {
        return None;
    }

    let mut lines = Vec::with_capacity(visible.len().saturating_add(3));
    lines.push("Matching skill → MUST read skill://<name> first.".to_owned());
    lines.push("<skills>".to_owned());
    for skill in visible {
        let condensed = collapse_whitespace(&skill.description);
        lines.push(format!("- {}: {condensed}", skill.name));
    }
    lines.push("</skills>".to_owned());
    Some(lines.join("\n"))
}

fn collapse_whitespace(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Parsed `/skill:<name>` invocation from a user prompt (either leading or mid-prompt).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedSkillInvocation {
    /// Skill name after `/skill:` (bare `<name>` or collision-namespaced `<ns>/<name>`).
    pub name: String,
    /// Remaining user arguments outside the `/skill:<name>` token.
    pub args: String,
    /// Original trimmed prompt text.
    pub prompt: String,
}

/// Rendered user-invoked skill prompt ready to submit as a user message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpandedSkillPrompt {
    /// Registered skill name that was expanded.
    pub skill_name: String,
    /// Absolute path to the skill's `SKILL.md`.
    pub file_path: PathBuf,
    /// Rendered prompt text containing the skill body, base directory, and user arguments.
    pub rendered: String,
    /// SHA-256 digest of the rendered prompt.
    pub content_digest: ContentDigest,
}

/// Detect a `/skill:<name>` invocation at the start of `text` or embedded mid-prompt.
///
/// Mid-prompt tokens are suppressed when `text` starts with another `/command` or a local
/// execution sigil (`!` or `$ `).
pub fn parse_skill_invocation(text: &str) -> Option<ParsedSkillInvocation> {
    let trimmed_start = text.trim_start();
    if let Some(after_prefix) = trimmed_start.strip_prefix("/skill:") {
        let token_len = after_prefix
            .find(char::is_whitespace)
            .unwrap_or(after_prefix.len());
        let name = after_prefix.get(..token_len)?;
        if !is_valid_invocation_skill_name(name) {
            return None;
        }
        let args = after_prefix
            .get(token_len..)
            .unwrap_or("")
            .trim()
            .to_owned();
        return Some(ParsedSkillInvocation {
            name: name.to_owned(),
            args,
            prompt: text.trim().to_owned(),
        });
    }

    if !allows_mid_prompt_skill_tokens(trimmed_start) {
        return None;
    }

    let (token_start, token_end, name) = locate_mid_prompt_skill_token(text)?;
    let before = text.get(..token_start).unwrap_or("").trim();
    let after = text.get(token_end..).unwrap_or("").trim();
    let args = match (before.is_empty(), after.is_empty()) {
        (false, false) => format!("{before} {after}"),
        (false, true) => before.to_owned(),
        (true, false) => after.to_owned(),
        (true, true) => String::new(),
    };

    Some(ParsedSkillInvocation {
        name: name.to_owned(),
        args,
        prompt: text.trim().to_owned(),
    })
}

/// Expand a `/skill:<name>` invocation against `skills`, reading the skill's `SKILL.md` strictly
/// through confined URI resolution (`resolve_skill_uri`), which refuses what `restricted` matches.
///
/// Returns `Ok(None)` when `text` does not contain a `/skill:<name>` invocation.
pub fn expand_skill_invocation(
    text: &str,
    skills: &[Skill],
    restricted: &RestrictedPathMatcher,
    max_bytes: usize,
) -> Result<Option<ExpandedSkillPrompt>, ContextDiscoveryError> {
    let Some(parsed) = parse_skill_invocation(text) else {
        return Ok(None);
    };
    let uri = format!("{SKILL_URI_SCHEME}{}", parsed.name);
    let resolved = resolve_skill_uri(&uri, skills, restricted, max_bytes)?;
    let body = parse_frontmatter(&resolved.content).body;
    let skill = skills
        .iter()
        .find(|candidate| candidate.name == resolved.skill_name)
        .ok_or_else(|| ContextDiscoveryError::UnknownSkill {
            name: parsed.name.clone(),
        })?;

    let rendered = render_user_skill_prompt(skill, &body, &parsed.args);
    let content_digest = ContentDigest::sha256_of(rendered.as_bytes());
    Ok(Some(ExpandedSkillPrompt {
        skill_name: skill.name.clone(),
        file_path: skill.file_path.clone(),
        rendered,
        content_digest,
    }))
}

fn render_user_skill_prompt(skill: &Skill, body: &str, user_args: &str) -> String {
    let mut out = format!(
        "[IMPORTANT: User invoked the \"{}\" skill; follow its instructions. Full skill below.]\n\n{}\n\n---\n\n[Skill directory: {}]\nResolve relative paths in this skill against this absolute directory.",
        skill.name,
        body.trim(),
        skill.base_dir.display()
    );
    let trimmed_args = user_args.trim();
    if !trimmed_args.is_empty() {
        out.push_str("\nUser: ");
        out.push_str(trimmed_args);
    }
    out
}

fn allows_mid_prompt_skill_tokens(trimmed_start: &str) -> bool {
    if trimmed_start.starts_with('/') || trimmed_start.starts_with('!') {
        return false;
    }
    if let Some(after_dollar) = trimmed_start.strip_prefix('$') {
        if after_dollar.is_empty()
            || after_dollar.starts_with([' ', '\t', '\n', '\r'])
            || after_dollar
                .strip_prefix('$')
                .is_some_and(|rest| rest.is_empty() || rest.starts_with([' ', '\t', '\n', '\r']))
        {
            return false;
        }
    }
    true
}

fn locate_mid_prompt_skill_token(text: &str) -> Option<(usize, usize, &str)> {
    let needle = "/skill:";
    let mut search_from: usize = 0;

    while let Some(rel_idx) = text.get(search_from..)?.find(needle) {
        let token_start = search_from.saturating_add(rel_idx);
        let preceded_by_boundary = token_start == 0
            || text
                .get(..token_start)
                .and_then(|prefix| prefix.chars().next_back())
                .is_some_and(char::is_whitespace);

        let name_start = token_start.saturating_add(needle.len());
        let tail = text.get(name_start..)?;
        let name_len = tail.find(char::is_whitespace).unwrap_or(tail.len());
        let token_end = name_start.saturating_add(name_len);
        let candidate_name = tail.get(..name_len)?;

        if preceded_by_boundary && is_valid_invocation_skill_name(candidate_name) {
            return Some((token_start, token_end, candidate_name));
        }

        search_from = name_start;
    }

    None
}

fn is_valid_invocation_skill_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 256 || name.contains('\\') || name.contains('\0') {
        return false;
    }
    let mut segments = name.split('/');
    let Some(first) = segments.next() else {
        return false;
    };
    if first.is_empty() || first == "." || first == ".." {
        return false;
    }
    match segments.next() {
        None => true,
        Some(second) => {
            !second.is_empty() && second != "." && second != ".." && segments.next().is_none()
        }
    }
}
