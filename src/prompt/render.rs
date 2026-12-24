//! Rendering helpers for the cacheable static prefix, trailing dynamic `<project-context>`,
//! and provider message placement modes (`[P0-13]`).

use oms_contracts::MessageRole;

use crate::{
    context::ContextFile,
    frontmatter::close_unclosed_code_fence,
    prompt::{
        DEFAULT_SYSTEM_PROMPT_BASE, RenderedPromptMessage, SystemPromptPlacement,
        environment::EnvironmentFacts, overrides::Block0Kind, workspace_tree::WorkspaceTreeSummary,
    },
};

pub(crate) fn format_tools_inventory(tools: &[String]) -> Option<String> {
    if tools.is_empty() {
        return None;
    }
    Some(format!("# Tool Inventory\n{}", tools.join(", ")))
}

pub(crate) fn render_static_prefix(
    block0: &Block0Kind,
    personality: Option<&str>,
    skills_section: Option<&str>,
    generic_rules_section: Option<&str>,
    domain_rules_section: Option<&str>,
    tools_section: Option<&str>,
) -> String {
    match block0 {
        Block0Kind::Template(template) => render_prompt_template(
            template,
            personality.unwrap_or(""),
            skills_section.unwrap_or(""),
            generic_rules_section.unwrap_or(""),
            domain_rules_section.unwrap_or(""),
            tools_section.unwrap_or(""),
        ),
        Block0Kind::Literal(literal) => {
            let mut sections = vec![literal.trim().to_owned()];
            if let Some(skills) = skills_section {
                sections.push(skills.to_owned());
            }
            if let Some(generic) = generic_rules_section {
                sections.push(generic.to_owned());
            }
            if let Some(domain) = domain_rules_section {
                sections.push(domain.to_owned());
            }
            if let Some(tools) = tools_section {
                sections.push(tools.to_owned());
            }
            sections.join("\n\n")
        }
        Block0Kind::Default => {
            let mut sections = vec![DEFAULT_SYSTEM_PROMPT_BASE.to_owned()];
            if let Some(persona) = personality {
                sections.push(format!("# Personality\n{persona}"));
            }
            if let Some(skills) = skills_section {
                sections.push(skills.to_owned());
            }
            if let Some(generic) = generic_rules_section {
                sections.push(generic.to_owned());
            }
            if let Some(domain) = domain_rules_section {
                sections.push(domain.to_owned());
            }
            if let Some(tools) = tools_section {
                sections.push(tools.to_owned());
            }
            sections.join("\n\n")
        }
    }
}

/// Single-pass slot substitution for `SYSTEM_TEMPLATE.md` (`{{personality}}`, `{{skills}}`,
/// `{{generic_rules}}`, `{{domain_rules}}`, `{{tools}}`).
fn render_prompt_template(
    template: &str,
    personality: &str,
    skills: &str,
    generic_rules: &str,
    domain_rules: &str,
    tools: &str,
) -> String {
    let mut out = String::with_capacity(template.len());
    let mut cursor: usize = 0;

    while cursor < template.len() {
        let rest = template.get(cursor..).unwrap_or("");
        if let Some(after_open) = rest.strip_prefix("{{") {
            if let Some(close_rel) = after_open.find("}}") {
                let slot = after_open.get(..close_rel).unwrap_or("").trim();
                let replacement = match slot {
                    "personality" => Some(personality),
                    "skills" => Some(skills),
                    "generic_rules" | "alwaysApplyRules" => Some(generic_rules),
                    "domain_rules" | "rules" => Some(domain_rules),
                    "tools" | "toolInventory" => Some(tools),
                    _ => None,
                };
                if let Some(value) = replacement {
                    out.push_str(value);
                    cursor = cursor
                        .saturating_add(2)
                        .saturating_add(close_rel)
                        .saturating_add(2);
                    continue;
                }
            }
        }
        if let Some(ch) = rest.chars().next() {
            out.push(ch);
            cursor = cursor.saturating_add(ch.len_utf8());
        } else {
            break;
        }
    }

    out.trim().to_owned()
}

pub(crate) fn render_dynamic_project_context(
    environment: &EnvironmentFacts,
    model: Option<&str>,
    context_files: &[ContextFile],
    nested_agents_md: &[String],
    workspace_tree: Option<&WorkspaceTreeSummary>,
    extra_roots: &[String],
    append_prompt: Option<&str>,
) -> String {
    let mut inner_sections = Vec::new();

    let mut workstation_lines = vec!["<workstation>".to_owned()];
    for entry in environment.to_entries() {
        workstation_lines.push(format!("- {}: {}", entry.label, entry.value));
    }
    if let Some(model_name) = model.map(str::trim).filter(|name| !name.is_empty()) {
        workstation_lines.push(format!("- Model: {model_name}"));
    }
    workstation_lines.push("</workstation>".to_owned());
    inner_sections.push(workstation_lines.join("\n"));

    if !context_files.is_empty() {
        let mut repo_rules = vec![
            "<repo-rules>".to_owned(),
            "MUST follow these context files for all tasks:".to_owned(),
        ];
        for file in context_files {
            let safe_body = close_unclosed_code_fence(file.content.trim());
            repo_rules.push(format!(
                "<file path=\"{}\">\n{safe_body}\n</file>",
                file.display_path
            ));
        }
        repo_rules.push("</repo-rules>".to_owned());
        inner_sections.push(repo_rules.join("\n"));
    }

    if !nested_agents_md.is_empty() {
        let mut dir_ctx = vec![
            "<dir-context>".to_owned(),
            "Some directories may have rules; deeper rules override higher ones.".to_owned(),
            "Before changes in these directories, MUST read:".to_owned(),
        ];
        for nested_path in nested_agents_md {
            dir_ctx.push(format!("- {nested_path}"));
        }
        dir_ctx.push("</dir-context>".to_owned());
        inner_sections.push(dir_ctx.join("\n"));
    }

    if let Some(tree) = workspace_tree {
        if !tree.rendered.trim().is_empty() {
            let mut tree_block = vec![
                "<workspace-tree>".to_owned(),
                "Working-directory layout: newest mtime first.".to_owned(),
                tree.rendered.clone(),
            ];
            if tree.truncated {
                tree_block.push(
                    "Some entries elided to shorten tree — use glob/read to inspect deeper."
                        .to_owned(),
                );
            }
            tree_block.push("</workspace-tree>".to_owned());
            inner_sections.push(tree_block.join("\n"));
        }
    }

    if !extra_roots.is_empty() {
        let mut roots_block = vec![
            "<workspace-roots>".to_owned(),
            "Additional workspace directories:".to_owned(),
        ];
        for root in extra_roots {
            roots_block.push(format!("- {root}"));
        }
        roots_block.push("</workspace-roots>".to_owned());
        inner_sections.push(roots_block.join("\n"));
    }

    let mut rendered = format!(
        "<project-context>\n{}\n</project-context>",
        inner_sections.join("\n\n")
    );

    if let Some(append_text) = append_prompt.map(str::trim).filter(|text| !text.is_empty()) {
        rendered.push_str("\n\n");
        rendered.push_str(append_text);
    }

    rendered
}

pub(crate) fn build_placed_messages(
    placement: SystemPromptPlacement,
    static_prefix: &str,
    dynamic_project_context: Option<&str>,
) -> Vec<RenderedPromptMessage> {
    match placement {
        SystemPromptPlacement::SystemRole => {
            let mut out = vec![RenderedPromptMessage {
                role: MessageRole::System,
                content: static_prefix.to_owned(),
                is_synthetic: false,
                cacheable_static_prefix: true,
            }];
            if let Some(dynamic) = dynamic_project_context {
                out.push(RenderedPromptMessage {
                    role: MessageRole::System,
                    content: dynamic.to_owned(),
                    is_synthetic: false,
                    cacheable_static_prefix: false,
                });
            }
            out
        }
        SystemPromptPlacement::DeveloperRole => {
            let mut out = vec![RenderedPromptMessage {
                role: MessageRole::Developer,
                content: static_prefix.to_owned(),
                is_synthetic: false,
                cacheable_static_prefix: true,
            }];
            if let Some(dynamic) = dynamic_project_context {
                out.push(RenderedPromptMessage {
                    role: MessageRole::Developer,
                    content: dynamic.to_owned(),
                    is_synthetic: false,
                    cacheable_static_prefix: false,
                });
            }
            out
        }
        SystemPromptPlacement::SyntheticFirstTurnUser => {
            let combined = match dynamic_project_context {
                Some(dynamic) => format!(
                    "<system-instructions>\n{static_prefix}\n\n{dynamic}\n</system-instructions>"
                ),
                None => format!("<system-instructions>\n{static_prefix}\n</system-instructions>"),
            };
            vec![RenderedPromptMessage {
                role: MessageRole::User,
                content: combined,
                is_synthetic: true,
                cacheable_static_prefix: false,
            }]
        }
        SystemPromptPlacement::StaticSystemDynamicUser => {
            let mut out = vec![RenderedPromptMessage {
                role: MessageRole::System,
                content: static_prefix.to_owned(),
                is_synthetic: false,
                cacheable_static_prefix: true,
            }];
            if let Some(dynamic) = dynamic_project_context {
                out.push(RenderedPromptMessage {
                    role: MessageRole::User,
                    content: dynamic.to_owned(),
                    is_synthetic: true,
                    cacheable_static_prefix: false,
                });
            }
            out
        }
    }
}
