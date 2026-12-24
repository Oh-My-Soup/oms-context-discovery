//! Bundled declarative Markdown slash command templates (`/review`, `/annotate`, `/ci-green`).
//!
//! Strictly declarative Markdown ONLY — zero executable code (`R16`).

/// One bundled declarative slash command template.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BundledSlashCommand {
    /// Command name without leading `/`.
    pub name: &'static str,
    /// Raw Markdown template including YAML frontmatter.
    pub content: &'static str,
}

/// Bundled `/review` declarative code review command template.
pub const REVIEW_COMMAND_MD: &str = r#"---
name: review
description: Review code changes for correctness, security, and maintainability
argument-hint: "[ref|branch|files] [focus instructions]"
---
## Code Review Request

Perform a thorough, evidence-based code review of the requested target or current uncommitted changes.

### Review Scope
- Target / Focus: $ARGUMENTS
- If no target is given, inspect the current working tree diff and staged changes.

### Review Checklist
1. **Correctness & Edge Cases**: Logic bugs, boundary conditions, error handling, race conditions, resource leaks.
2. **Security & Confinement**: Untrusted input validation, path traversal/symlink safety, secret leakage, fail-closed checks.
3. **Architecture & Maintainability**: Clear ownership, minimal surface area, adherence to existing project conventions.
4. **Verification**: Confirm tests cover changed behavior and edge cases.

### Output Format
- Report concrete findings grouped by severity (`critical`, `high`, `medium`, `low`) with exact `path:line` references, impact, and minimal fix.
- End with an explicit verdict (`approve`, `request-changes`, or `comment`) and any remaining verification gaps.
"#;

/// Bundled `/annotate` declarative annotation & structured feedback command template.
pub const ANNOTATE_COMMAND_MD: &str = r#"---
name: annotate
description: Annotate a diff, file, or response with line-anchored structured feedback
argument-hint: "[file|diff|focus]"
---
## Structured Annotation Request

Inspect the target text, file, or diff and produce concise, actionable line-anchored annotations without modifying files unless explicitly asked.

### Target
$ARGUMENTS

### Annotation Guidelines
1. Anchor every note to an exact file path, line range, or quoted span.
2. Classify each annotation as `blocker`, `suggestion`, `question`, or `praise`.
3. Keep each note concrete: name the invariant, risk, or alternative directly.
4. Summarize cross-cutting themes at the end in 3–5 bullet points.
"#;

/// Bundled `/ci-green` declarative CI iteration command template.
pub const CI_GREEN_COMMAND_MD: &str = r#"---
name: ci-green
description: Iterate on CI checks and failures until the current branch is green
argument-hint: "[branch|workflow|notes]"
---
<critical>
MUST continue until current branch CI checks are green; NEVER stop after a single fix attempt.
</critical>

<procedure>
1. Inspect workflow runs and check statuses for the current HEAD commit (or specified target: $ARGUMENTS).
2. For each failing check, read the failing job logs and isolate the root cause.
3. Apply the minimal, clean fix addressing the root cause rather than suppressing checks.
4. Run the corresponding local verification commands before pushing.
5. Push the updated branch and immediately monitor the workflow runs for the new HEAD commit.
6. Repeat until all required CI checks on the latest HEAD commit succeed.
</procedure>

<caution>
Each push starts a fresh CI attempt; verify the latest HEAD commit before concluding.
</caution>
"#;

/// All bundled declarative Markdown slash commands shipped with `oms-context-discovery`.
pub const BUNDLED_SLASH_COMMANDS: &[BundledSlashCommand] = &[
    BundledSlashCommand {
        name: "annotate",
        content: ANNOTATE_COMMAND_MD,
    },
    BundledSlashCommand {
        name: "ci-green",
        content: CI_GREEN_COMMAND_MD,
    },
    BundledSlashCommand {
        name: "review",
        content: REVIEW_COMMAND_MD,
    },
];
