//! Listing, exact/alias resolution, and deterministic fuzzy lookup API for TUI/CLI
//! `/prompts:<name>` autocomplete and command dispatch (`CS-37`).

use serde::{Deserialize, Serialize};

use crate::{
    ecosystem::types::DiscoveryEcosystem, fs_utils::DiscoveryLevel, prompts::PromptTemplate,
};

/// Maximum number of results returned by [`fuzzy_search_prompt_templates`] (`CS-37`).
pub const MAX_FUZZY_PROMPT_RESULTS: usize = 100;

/// Maximum query length accepted by [`fuzzy_search_prompt_templates`] (`CS-37`).
const MAX_FUZZY_QUERY_CHARS: usize = 128;

/// Filter criteria for [`list_prompt_templates`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PromptTemplateFilter {
    /// Restrict results to a specific ecosystem, if set.
    pub ecosystem: Option<DiscoveryEcosystem>,
    /// Restrict results to a specific scope level (`Project`, `User`, `Bundled`), if set.
    pub level: Option<DiscoveryLevel>,
    /// Restrict results to templates carrying this tag (ASCII case-insensitive), if set.
    pub tag: Option<String>,
    /// Restrict results to templates whose canonical name starts with this prefix (case-insensitive).
    pub name_prefix: Option<String>,
}

/// Ranked fuzzy search match suitable for TUI/CLI `/prompts:<name>` pickers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptTemplateMatch {
    /// Canonical template name.
    pub name: String,
    /// Full `/prompts:<name>` trigger string.
    pub trigger: String,
    /// Concise template description for picker rendering.
    pub description: String,
    /// Source ecosystem label (`native`, `claude`, `codex`, `opencode`, ...).
    pub ecosystem: DiscoveryEcosystem,
    /// Scope level (`project`, `user`, `bundled`).
    pub level: DiscoveryLevel,
    /// Deterministic relevance score (higher = stronger match).
    pub score: u32,
    /// Character indices inside [`Self::name`] that matched the query (for TUI highlighting).
    pub matched_indices: Vec<usize>,
}

/// List prompt templates matching `filter` in deterministic sorted order by name.
pub fn list_prompt_templates<'items>(
    templates: &'items [PromptTemplate],
    filter: &PromptTemplateFilter,
) -> Vec<&'items PromptTemplate> {
    let mut matches: Vec<&PromptTemplate> = templates
        .iter()
        .filter(|template| {
            if let Some(eco) = filter.ecosystem {
                if template.source.ecosystem != eco {
                    return false;
                }
            }
            if let Some(level) = filter.level {
                if template.source.level != level {
                    return false;
                }
            }
            if let Some(ref tag) = filter.tag {
                let wanted = tag.trim();
                if !wanted.is_empty()
                    && !template
                        .tags
                        .iter()
                        .any(|candidate| candidate.eq_ignore_ascii_case(wanted))
                {
                    return false;
                }
            }
            if let Some(ref prefix) = filter.name_prefix {
                let wanted = prefix.trim().to_ascii_lowercase();
                if !wanted.is_empty() && !template.name.to_ascii_lowercase().starts_with(&wanted) {
                    return false;
                }
            }
            true
        })
        .collect();

    matches.sort_by(|left, right| left.name.cmp(&right.name));
    matches
}

/// Look up a single [`PromptTemplate`] by exact name or unambiguous alias.
///
/// Precedence:
/// 1. Exact case-sensitive match on [`PromptTemplate::name`].
/// 2. Exact ASCII case-insensitive match on [`PromptTemplate::name`].
/// 3. Exact case-sensitive match on [`PromptTemplate::aliases`].
/// 4. Exact ASCII case-insensitive match on [`PromptTemplate::aliases`].
pub fn find_prompt_template<'items>(
    templates: &'items [PromptTemplate],
    name: &str,
) -> Option<&'items PromptTemplate> {
    let query = name.trim();
    if query.is_empty() {
        return None;
    }
    if let Some(exact) = templates.iter().find(|item| item.name == query) {
        return Some(exact);
    }
    if let Some(ci_exact) = templates
        .iter()
        .find(|item| item.name.eq_ignore_ascii_case(query))
    {
        return Some(ci_exact);
    }
    if let Some(alias) = templates
        .iter()
        .find(|item| item.aliases.iter().any(|candidate| candidate == query))
    {
        return Some(alias);
    }
    templates.iter().find(|item| {
        item.aliases
            .iter()
            .any(|candidate| candidate.eq_ignore_ascii_case(query))
    })
}

/// Fuzzy-search `templates` for TUI/CLI `/prompts:<query>` completion, returning at most `limit`
/// (capped at [`MAX_FUZZY_PROMPT_RESULTS`]) ranked [`PromptTemplateMatch`] items.
///
/// An empty query returns all templates in deterministic alphabetical order up to `limit`.
pub fn fuzzy_search_prompt_templates(
    templates: &[PromptTemplate],
    query: &str,
    limit: usize,
) -> Vec<PromptTemplateMatch> {
    let effective_limit = limit.min(MAX_FUZZY_PROMPT_RESULTS);
    if effective_limit == 0 {
        return Vec::new();
    }

    let trimmed = query.trim();
    let trimmed = trimmed.strip_prefix("/prompts:").unwrap_or(trimmed).trim();

    if trimmed.is_empty() {
        let mut all: Vec<&PromptTemplate> = templates.iter().collect();
        all.sort_by(|left, right| left.name.cmp(&right.name));
        return all
            .into_iter()
            .take(effective_limit)
            .map(|template| PromptTemplateMatch {
                trigger: format!("/prompts:{}", template.name),
                name: template.name.clone(),
                description: template.description.clone(),
                ecosystem: template.source.ecosystem,
                level: template.source.level,
                score: 100,
                matched_indices: Vec::new(),
            })
            .collect();
    }

    let query_chars: Vec<char> = trimmed
        .chars()
        .take(MAX_FUZZY_QUERY_CHARS)
        .map(|ch| ch.to_ascii_lowercase())
        .collect();
    let query_lower: String = query_chars.iter().collect();

    let mut scored: Vec<(u32, u16, PromptTemplateMatch)> = Vec::new();
    for template in templates {
        if let Some((score, matched_indices)) =
            score_template_candidate(template, trimmed, &query_lower, &query_chars)
        {
            scored.push((
                score,
                template.source.priority,
                PromptTemplateMatch {
                    trigger: format!("/prompts:{}", template.name),
                    name: template.name.clone(),
                    description: template.description.clone(),
                    ecosystem: template.source.ecosystem,
                    level: template.source.level,
                    score,
                    matched_indices,
                },
            ));
        }
    }

    scored.sort_by(|left, right| {
        right
            .0
            .cmp(&left.0)
            .then_with(|| right.1.cmp(&left.1))
            .then_with(|| left.2.name.cmp(&right.2.name))
    });

    scored
        .into_iter()
        .take(effective_limit)
        .map(|(_, _, item)| item)
        .collect()
}

fn score_template_candidate(
    template: &PromptTemplate,
    raw_query: &str,
    query_lower: &str,
    query_chars: &[char],
) -> Option<(u32, Vec<usize>)> {
    let name_chars: Vec<char> = template.name.chars().collect();
    let name_lower_chars: Vec<char> = name_chars.iter().map(char::to_ascii_lowercase).collect();
    let name_lower: String = name_lower_chars.iter().collect();

    // 1. Exact name match.
    if template.name == raw_query {
        return Some((1_000, (0..name_chars.len()).collect()));
    }
    if name_lower == query_lower {
        return Some((950, (0..name_chars.len()).collect()));
    }

    // 2. Exact alias match.
    if template
        .aliases
        .iter()
        .any(|alias| alias.eq_ignore_ascii_case(raw_query))
    {
        let indices = name_lower
            .rfind(query_lower)
            .and_then(|byte_idx| {
                name_lower
                    .get(..byte_idx)
                    .map(|prefix| prefix.chars().count())
            })
            .map_or_else(Vec::new, |start| {
                (start
                    ..start
                        .saturating_add(query_chars.len())
                        .min(name_chars.len()))
                    .collect()
            });
        return Some((900, indices));
    }

    // 3. Prefix match on canonical name.
    if name_lower.starts_with(query_lower) {
        let remainder = name_chars.len().saturating_sub(query_chars.len());
        let len_bonus = u32::try_from(64usize.saturating_sub(remainder.min(64))).unwrap_or(0);
        return Some((
            800u32.saturating_add(len_bonus),
            (0..query_chars.len()).collect(),
        ));
    }

    // 4. Prefix match on any alias.
    if template
        .aliases
        .iter()
        .any(|alias| alias.to_ascii_lowercase().starts_with(query_lower))
    {
        return Some((720, Vec::new()));
    }

    // 5. Contiguous substring match in canonical name.
    if let Some(byte_pos) = name_lower.find(query_lower) {
        let char_pos = name_lower
            .get(..byte_pos)
            .map_or(0, |prefix| prefix.chars().count());
        let boundary_bonus = if char_pos == 0
            || name_chars
                .get(char_pos.saturating_sub(1))
                .is_some_and(|prev| matches!(*prev, '-' | '_' | ':' | '/'))
        {
            80u32
        } else {
            0u32
        };
        let indices = (char_pos..char_pos.saturating_add(query_chars.len())).collect();
        return Some((550u32.saturating_add(boundary_bonus), indices));
    }

    // 6. Ordered character subsequence match in canonical name (with boundary & run bonuses).
    if let Some((subseq_score, indices)) = match_subsequence(&name_lower_chars, query_chars) {
        return Some((300u32.saturating_add(subseq_score), indices));
    }

    // 7. Tag match.
    if template
        .tags
        .iter()
        .any(|tag| tag.to_ascii_lowercase().contains(query_lower))
    {
        return Some((180, Vec::new()));
    }

    // 8. Description substring match.
    if template
        .description
        .to_ascii_lowercase()
        .contains(query_lower)
    {
        return Some((120, Vec::new()));
    }

    None
}

fn match_subsequence(haystack: &[char], needle: &[char]) -> Option<(u32, Vec<usize>)> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    let mut indices = Vec::with_capacity(needle.len());
    let mut score: u32 = 0;
    let mut hay_idx: usize = 0;
    let mut prev_match: Option<usize> = None;

    for &target in needle {
        let mut found: Option<usize> = None;
        while hay_idx < haystack.len() {
            if haystack.get(hay_idx) == Some(&target) {
                found = Some(hay_idx);
                hay_idx = hay_idx.saturating_add(1);
                break;
            }
            hay_idx = hay_idx.saturating_add(1);
        }
        let matched_pos = found?;
        indices.push(matched_pos);

        if prev_match == Some(matched_pos.saturating_sub(1)) {
            score = score.saturating_add(20);
        }
        if matched_pos == 0
            || haystack
                .get(matched_pos.saturating_sub(1))
                .is_some_and(|prev| matches!(*prev, '-' | '_' | ':' | '/'))
        {
            score = score.saturating_add(30);
        }
        prev_match = Some(matched_pos);
    }

    let spread = indices
        .last()
        .copied()
        .unwrap_or(0)
        .saturating_sub(indices.first().copied().unwrap_or(0));
    let compactness = u32::try_from(64usize.saturating_sub(spread.min(64))).unwrap_or(0);
    Some((score.saturating_add(compactness).min(240), indices))
}
