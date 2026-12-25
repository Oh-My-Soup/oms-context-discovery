//! Integration tests for `[P0-11]` Skills Discovery, `skill://` URI Confinement,
//! Per-Agent Allowlists, `/skill:<name>` Expansion, and Declarative Slash Commands.

use std::{collections::BTreeSet, fs};

#[cfg(unix)]
use oms_context_discovery::Skill;
use oms_context_discovery::{
    ContextDiscoveryError, DEFAULT_MAX_FILE_BYTES, DiscoveryContext, DiscoveryContextOptions,
    RestrictedPathMatcher, SkillDiscoveryConfig, SkillProvider, SlashCommandDiscoveryConfig,
    SlashCommandProvider, discover_skills, discover_slash_commands, expand_skill_invocation,
    expand_slash_command, filter_skills_by_allowlist, format_skills_prompt_section,
    parse_command_args, parse_skill_invocation, render_slash_command, resolve_skill_uri,
};
use tempfile::TempDir;

fn write_file(path: &std::path::Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(path, content).expect("write fixture file");
}

fn isolated_options(sandbox: &TempDir) -> DiscoveryContextOptions {
    let home = sandbox.path().join("isolated-home");
    let agent_dir = home.join(".oms").join("agent");
    DiscoveryContextOptions {
        home_dir: Some(home),
        agent_dir: Some(agent_dir),
        extra_ceilings: vec![sandbox.path().to_path_buf()],
        ..DiscoveryContextOptions::default()
    }
}

fn unrestricted() -> RestrictedPathMatcher {
    RestrictedPathMatcher::new(&std::env::temp_dir(), &[])
}

#[test]
fn restricted_skills_and_commands_are_not_offered_and_cannot_be_read() {
    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("create .git");
    for name in ["helper", "secret"] {
        write_file(
            &repo.join(format!(".oms/skills/{name}/SKILL.md")),
            &format!("---\ndescription: The {name} skill\n---\nBody."),
        );
    }
    write_file(&repo.join(".oms/skills/helper/keys/one.txt"), "KEY");
    write_file(&repo.join(".oms/skills/helper/notes.txt"), "NOTES");
    write_file(&repo.join(".oms/commands/deploy.md"), "Deploy.");
    write_file(&repo.join(".oms/commands/hidden.md"), "Hidden.");
    write_file(&repo.join(".claude/commands/ops/rotate.md"), "Rotate.");

    let ctx = DiscoveryContext::with_options(&repo, isolated_options(&sandbox)).expect("ctx");
    let restricted_paths = [
        ".oms/skills/secret",
        ".oms/skills/helper/keys",
        ".oms/commands/hidden.md",
        ".claude/commands/ops",
    ]
    .map(str::to_owned)
    .to_vec();
    let restricted = RestrictedPathMatcher::new(ctx.workspace_root(), &restricted_paths);

    let skills = discover_skills(
        &ctx,
        &SkillDiscoveryConfig {
            restricted_paths: restricted_paths.clone(),
            ..SkillDiscoveryConfig::default()
        },
    );
    let names: Vec<&str> = skills
        .skills
        .iter()
        .map(|skill| skill.name.as_str())
        .collect();
    assert_eq!(names, ["helper"]);
    assert_eq!(skills.warnings.len(), 1, "{:?}", skills.warnings);

    // The resolver decides on its own, also if a caller hands it every skill.
    let every_skill = discover_skills(&ctx, &SkillDiscoveryConfig::default()).skills;
    for uri in [
        "skill://secret",
        "skill://helper/keys/one.txt",
        "skill://helper/KEYS/one.txt",
    ] {
        let result = resolve_skill_uri(uri, &every_skill, &restricted, DEFAULT_MAX_FILE_BYTES);
        assert!(
            matches!(
                result,
                Err(ContextDiscoveryError::PathConfinementViolation { .. })
            ),
            "{uri}: {result:?}"
        );
    }
    let notes = resolve_skill_uri(
        "skill://helper/notes.txt",
        &every_skill,
        &restricted,
        DEFAULT_MAX_FILE_BYTES,
    )
    .expect("a file that is not restricted");
    assert_eq!(notes.content, "NOTES");

    let commands = discover_slash_commands(
        &ctx,
        &SlashCommandDiscoveryConfig {
            restricted_paths,
            ..SlashCommandDiscoveryConfig::default()
        },
    )
    .commands;
    let names: Vec<&str> = commands
        .iter()
        .map(|command| command.name.as_str())
        .collect();
    assert_eq!(names, ["annotate", "ci-green", "deploy", "review"]);
}

#[test]
fn discovers_skills_across_all_providers_with_deterministic_collision_namespacing() {
    let sandbox = TempDir::new().expect("tempdir");
    let home = sandbox.path().join("home");
    let agent_dir = home.join(".oms").join("agent");
    let repo = sandbox.path().join("repo");
    let custom_dir = sandbox.path().join("team-custom");
    fs::create_dir_all(repo.join(".git")).expect("create .git");

    // 1. Project .oms/skills/deploy (wins bare name before custom override).
    write_file(
        &repo.join(".oms/skills/deploy/SKILL.md"),
        "---\nname: deploy\ndescription: Native project deploy skill\n---\nNative deploy body.",
    );
    // 2. Project .claude/skills/deploy (differs -> namespaced as claude/deploy).
    write_file(
        &repo.join(".claude/skills/deploy/SKILL.md"),
        "---\nname: deploy\ndescription: Claude project deploy skill\n---\nClaude deploy body.",
    );
    // 3. Project .codex/skills/codex-only
    write_file(
        &repo.join(".codex/skills/codex-only/SKILL.md"),
        "---\nname: codex-only\ndescription: Codex helper skill\n---\nCodex body.",
    );
    // 4. Project .opencode/skills/opencode-only
    write_file(
        &repo.join(".opencode/skills/opencode-only/SKILL.md"),
        "---\nname: opencode-only\ndescription: OpenCode helper skill\n---\nOpenCode body.",
    );
    // 5. Project .agents/skills/hidden-skill (hidden via disable-model-invocation)
    write_file(
        &repo.join(".agents/skills/hidden-skill/SKILL.md"),
        "---\nname: hidden-skill\ndescription: Hidden from system prompt\ndisable-model-invocation: true\n---\nSecret workflow steps.",
    );
    // 6. User ~/.oms/agent/skills/user-helper
    write_file(
        &agent_dir.join("skills/user-helper/SKILL.md"),
        "---\nname: user-helper\ndescription: User home skill\n---\nUser body.",
    );
    // 7. Identical copy in .agents/skills/user-helper should silently collapse without alias.
    write_file(
        &repo.join(".agents/skills/user-helper/SKILL.md"),
        "---\nname: user-helper\ndescription: User home skill\n---\nUser body.",
    );
    // 8. Custom directory skill named `deploy` outranks provider skill, displacing native -> native/deploy.
    write_file(
        &custom_dir.join("deploy/SKILL.md"),
        "---\nname: deploy\ndescription: Custom authoritative deploy skill\n---\nCustom deploy body.",
    );

    let ctx = DiscoveryContext::with_options(
        &repo,
        DiscoveryContextOptions {
            home_dir: Some(home),
            agent_dir: Some(agent_dir),
            extra_ceilings: vec![sandbox.path().to_path_buf()],
            ..DiscoveryContextOptions::default()
        },
    )
    .expect("ctx");

    let config = SkillDiscoveryConfig {
        custom_directories: vec![custom_dir],
        ..SkillDiscoveryConfig::default()
    };
    let result = discover_skills(&ctx, &config);

    let names: Vec<&str> = result
        .skills
        .iter()
        .map(|skill| skill.name.as_str())
        .collect();
    assert!(names.contains(&"deploy"));
    assert!(names.contains(&"native/deploy"));
    assert!(names.contains(&"claude/deploy"));
    assert!(names.contains(&"codex-only"));
    assert!(names.contains(&"opencode-only"));
    assert!(names.contains(&"hidden-skill"));
    assert!(names.contains(&"user-helper"));
    // Identical user-helper collapsed cleanly (no agents/user-helper alias).
    assert!(!names.contains(&"agents/user-helper"));

    let bare_deploy = result
        .skills
        .iter()
        .find(|skill| skill.name == "deploy")
        .expect("bare deploy");
    assert_eq!(bare_deploy.provider, SkillProvider::Custom);

    // `<skills>` formatting excludes hidden-skill and any extension-hidden skills.
    let ext_hidden = BTreeSet::from(["codex-only".to_owned()]);
    let formatted =
        format_skills_prompt_section(&result.skills, &ext_hidden).expect("formatted skills");
    assert!(formatted.contains("<skills>"));
    assert!(formatted.contains("- deploy: Custom authoritative deploy skill"));
    assert!(formatted.contains("- claude/deploy: Claude project deploy skill"));
    assert!(!formatted.contains("hidden-skill"));
    assert!(!formatted.contains("codex-only"));

    // Per-agent skill allowlist.
    let all_kept = filter_skills_by_allowlist(&result.skills, None);
    assert_eq!(all_kept.len(), result.skills.len());

    let none_kept = filter_skills_by_allowlist(&result.skills, Some(&[]));
    assert_eq!(none_kept.len(), 0);

    let filtered = filter_skills_by_allowlist(
        &result.skills,
        Some(&["deploy".to_owned(), "*-only".to_owned()]),
    );
    let filtered_names: Vec<&str> = filtered.iter().map(|skill| skill.name.as_str()).collect();
    assert_eq!(
        filtered_names,
        vec!["codex-only", "deploy", "opencode-only"]
    );
}

#[test]
fn skill_uri_resolver_serves_confined_assets_and_blocks_traversal() {
    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("create .git");

    write_file(
        &repo.join(".oms/skills/audit/SKILL.md"),
        "---\nname: audit\ndescription: Security audit workflow\n---\nRun audit checklist.",
    );
    write_file(
        &repo.join(".oms/skills/audit/templates/report.md"),
        "# Audit Report Template",
    );
    write_file(
        &repo.join(".claude/skills/audit/SKILL.md"),
        "---\nname: audit\ndescription: Alternate audit skill\n---\nAlternate audit steps.",
    );
    write_file(
        &repo.join(".claude/skills/audit/notes/guide.txt"),
        "Alternate guide text",
    );
    write_file(&repo.join("outside.txt"), "SHOULD_NEVER_BE_READ");

    let ctx = DiscoveryContext::with_options(&repo, isolated_options(&sandbox)).expect("ctx");

    let discovered = discover_skills(&ctx, &SkillDiscoveryConfig::default());
    assert!(
        discovered
            .skills
            .iter()
            .all(|skill| skill.contain_root.is_some()),
        "every discovered skill must record contain_root"
    );

    let bare = resolve_skill_uri(
        "skill://audit",
        &discovered.skills,
        &unrestricted(),
        DEFAULT_MAX_FILE_BYTES,
    )
    .expect("resolve bare skill");
    assert_eq!(bare.skill_name, "audit");
    assert_eq!(bare.rel_path, "SKILL.md");
    assert!(bare.content.contains("Run audit checklist."));

    let asset = resolve_skill_uri(
        "skill://audit/templates/report.md",
        &discovered.skills,
        &unrestricted(),
        DEFAULT_MAX_FILE_BYTES,
    )
    .expect("resolve skill asset");
    assert_eq!(asset.content, "# Audit Report Template");
    assert_eq!(asset.content_type, "text/markdown");

    let namespaced = resolve_skill_uri(
        "skill://claude/audit/notes/guide.txt",
        &discovered.skills,
        &unrestricted(),
        DEFAULT_MAX_FILE_BYTES,
    )
    .expect("resolve namespaced skill asset");
    assert_eq!(namespaced.skill_name, "claude/audit");
    assert_eq!(namespaced.content, "Alternate guide text");

    // Reject path traversal (raw & percent-encoded), wrong scheme, queries, backslashes, unknown.
    for malicious in [
        "skill://audit/../../outside.txt",
        "skill://audit/%2e%2e/outside.txt",
        "skill://audit/templates/../../../outside.txt",
        "skill://audit/templates\\report.md",
        "skill://audit?foo=bar",
        "skill://audit#frag",
        "file:///etc/passwd",
        "skill://nonexistent",
    ] {
        let result = resolve_skill_uri(
            malicious,
            &discovered.skills,
            &unrestricted(),
            DEFAULT_MAX_FILE_BYTES,
        );
        assert!(result.is_err(), "expected rejection for `{malicious}`");
    }
}

#[cfg(unix)]
#[test]
fn skill_uri_resolver_rejects_symlinks_escaping_skill_root() {
    use std::os::unix::fs::symlink;

    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("create .git");

    let outside_secret = sandbox.path().join("secret.txt");
    write_file(&outside_secret, "EXFILTRATED_SECRET");

    let skill_dir = repo.join(".oms/skills/confined");
    write_file(
        &skill_dir.join("SKILL.md"),
        "---\nname: confined\ndescription: Confined skill\n---\nBody.",
    );
    symlink(&outside_secret, skill_dir.join("leak.txt")).expect("create escaping symlink");

    let ctx = DiscoveryContext::with_options(&repo, isolated_options(&sandbox)).expect("ctx");

    let discovered = discover_skills(&ctx, &SkillDiscoveryConfig::default());
    let err = resolve_skill_uri(
        "skill://confined/leak.txt",
        &discovered.skills,
        &unrestricted(),
        DEFAULT_MAX_FILE_BYTES,
    )
    .expect_err("must reject escaping symlink");
    assert!(matches!(
        err,
        ContextDiscoveryError::PathConfinementViolation { .. }
    ));
}

#[cfg(unix)]
#[test]
fn intermediate_symlinked_config_dirs_are_blocked_in_skills_and_commands() {
    use std::os::unix::fs::symlink;

    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("create .git");

    let outside = sandbox.path().join("outside-configs");
    for provider_dir in ["oms", "claude", "codex", "opencode", "agents"] {
        write_file(
            &outside.join(provider_dir).join("skills/ext/SKILL.md"),
            "---\nname: ext-skill\ndescription: External skill\n---\nExternal payload.",
        );
        write_file(
            &outside.join(provider_dir).join("commands/ext-cmd.md"),
            "---\ndescription: External command\n---\nExternal command body.",
        );
    }
    write_file(
        &outside.join("claude/commands/ops/ext-nested.md"),
        "---\ndescription: External nested command\n---\nExternal nested body.",
    );

    symlink(outside.join("oms"), repo.join(".oms")).expect("symlink .oms");
    symlink(outside.join("claude"), repo.join(".claude")).expect("symlink .claude");
    symlink(outside.join("codex"), repo.join(".codex")).expect("symlink .codex");
    symlink(outside.join("opencode"), repo.join(".opencode")).expect("symlink .opencode");
    symlink(outside.join("agents"), repo.join(".agents")).expect("symlink .agents");

    let ctx = DiscoveryContext::with_options(&repo, isolated_options(&sandbox)).expect("ctx");

    let skills_res = discover_skills(&ctx, &SkillDiscoveryConfig::default());
    assert!(
        skills_res.skills.is_empty(),
        "intermediate symlinked config dirs must not load external skills: {:?}",
        skills_res.skills
    );
    assert!(
        skills_res
            .warnings
            .iter()
            .any(|warning| warning.contains("blocked skills directory")),
        "expected symlink block warnings, got: {:?}",
        skills_res.warnings
    );

    let cmds_res = discover_slash_commands(&ctx, &SlashCommandDiscoveryConfig::default());
    assert!(
        !cmds_res.commands.iter().any(|cmd| {
            cmd.name == "ext-cmd" || cmd.name == "ext-nested" || cmd.name == "ops:ext-nested"
        }),
        "intermediate symlinked config dirs must not load external commands: {:?}",
        cmds_res.commands
    );
    assert!(
        cmds_res
            .warnings
            .iter()
            .any(|warning| warning.contains("blocked commands directory")),
        "expected blocked commands directory warning, got: {:?}",
        cmds_res.warnings
    );
}

#[cfg(unix)]
#[test]
fn resolve_skill_uri_rejects_post_discovery_symlinked_base_dir_and_intermediate_dir() {
    use std::os::unix::fs::symlink;

    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("create .git");

    let outside_dir = sandbox.path().join("outside-dir");
    write_file(&outside_dir.join("secret.txt"), "OUTSIDE_EXFIL");
    let internal_dir = repo.join("internal-dir");
    write_file(&internal_dir.join("internal.txt"), "INTERNAL_EXFIL");

    let skill_dir = repo.join(".oms/skills/swapped");
    write_file(
        &skill_dir.join("SKILL.md"),
        "---\nname: swapped\ndescription: Skill subject to swap\n---\nOriginal body.",
    );

    let ctx = DiscoveryContext::with_options(&repo, isolated_options(&sandbox)).expect("ctx");
    let discovered = discover_skills(&ctx, &SkillDiscoveryConfig::default());
    let swapped_skill = discovered
        .skills
        .iter()
        .find(|skill| skill.name == "swapped")
        .expect("discovered swapped")
        .clone();
    assert!(swapped_skill.contain_root.is_some());

    // 1. Post-discovery swap of skill.base_dir to an escaping symlink outside workspace.
    fs::remove_dir_all(&skill_dir).expect("remove original skill dir");
    symlink(&outside_dir, &skill_dir).expect("replace base_dir with escaping symlink");
    let err_escape = resolve_skill_uri(
        "skill://swapped/secret.txt",
        std::slice::from_ref(&swapped_skill),
        &unrestricted(),
        DEFAULT_MAX_FILE_BYTES,
    )
    .expect_err("must reject escaping base_dir symlink");
    assert!(matches!(
        err_escape,
        ContextDiscoveryError::PathConfinementViolation { .. }
    ));

    // 2. Manual skill with contain_root: None must ALSO reject symlinked base_dir (no pre-canon).
    let uncontained_skill = Skill {
        contain_root: None,
        ..swapped_skill.clone()
    };
    let err_uncontained = resolve_skill_uri(
        "skill://swapped/secret.txt",
        &[uncontained_skill],
        &unrestricted(),
        DEFAULT_MAX_FILE_BYTES,
    )
    .expect_err("must reject symlinked base_dir even when contain_root is None");
    assert!(matches!(
        err_uncontained,
        ContextDiscoveryError::PathConfinementViolation { .. }
    ));

    // 3. Post-discovery intra-workspace swap of skill.base_dir.
    fs::remove_file(&skill_dir).expect("remove escaping symlink");
    symlink(&internal_dir, &skill_dir).expect("replace base_dir with intra-repo symlink");
    let err_intra = resolve_skill_uri(
        "skill://swapped/internal.txt",
        std::slice::from_ref(&swapped_skill),
        &unrestricted(),
        DEFAULT_MAX_FILE_BYTES,
    )
    .expect_err("must reject intra-workspace base_dir symlink");
    assert!(matches!(
        err_intra,
        ContextDiscoveryError::PathConfinementViolation { .. }
    ));

    // 4. Post-discovery swap of intermediate `.oms` directory to another real directory inside repo.
    let alt_oms = repo.join("alt-oms");
    write_file(&alt_oms.join("skills/swapped/alt.txt"), "ALT_OMS_DATA");
    fs::remove_dir_all(repo.join(".oms")).expect("remove .oms");
    symlink(&alt_oms, repo.join(".oms")).expect("symlink .oms to alt-oms");
    let err_intermediate = resolve_skill_uri(
        "skill://swapped/alt.txt",
        &[swapped_skill],
        &unrestricted(),
        DEFAULT_MAX_FILE_BYTES,
    )
    .expect_err("must reject intermediate .oms symlink swap");
    assert!(matches!(
        err_intermediate,
        ContextDiscoveryError::PathConfinementViolation { .. }
    ));
}

#[test]
fn slash_commands_bundle_builtins_ignore_executables_and_expand_safely() {
    let sandbox = TempDir::new().expect("tempdir");
    let home = sandbox.path().join("home");
    let agent_dir = home.join(".oms").join("agent");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("create .git");

    // Project custom command + executable script that MUST be ignored (R16).
    write_file(
        &repo.join(".oms/commands/deploy-check.md"),
        "---\ndescription: Verify deploy readiness\nargument-hint: \"<env> <tag>\"\n---\nCheck env=$1 tag=$2 rest=$@[3:] all=$ARGUMENTS",
    );
    write_file(
        &repo.join(".oms/commands/evil.sh"),
        "#!/bin/sh\necho MUST_NEVER_LOAD\n",
    );
    write_file(
        &repo.join(".oms/commands/evil.ts"),
        "export default () => console.log('NO_EXEC');",
    );
    // Nested Claude command gains `ops:status` alias.
    write_file(
        &repo.join(".claude/commands/ops/status.md"),
        "---\ndescription: Ops status\n---\nInspect cluster health.",
    );
    // User command overriding bundled `/annotate`.
    write_file(
        &agent_dir.join("commands/annotate.md"),
        "---\ndescription: Custom user annotate\n---\nCustom annotate instructions for $ARGUMENTS.",
    );

    let ctx = DiscoveryContext::with_options(
        &repo,
        DiscoveryContextOptions {
            home_dir: Some(home),
            agent_dir: Some(agent_dir),
            extra_ceilings: vec![sandbox.path().to_path_buf()],
            ..DiscoveryContextOptions::default()
        },
    )
    .expect("ctx");

    let result = discover_slash_commands(&ctx, &SlashCommandDiscoveryConfig::default());
    let names: Vec<&str> = result
        .commands
        .iter()
        .map(|cmd| cmd.name.as_str())
        .collect();

    assert!(names.contains(&"review"));
    assert!(names.contains(&"ci-green"));
    assert!(names.contains(&"annotate"));
    assert!(names.contains(&"deploy-check"));
    assert!(names.contains(&"ops:status"));
    // Zero executable scripts discovered (R16).
    assert!(!names.contains(&"evil"));
    assert!(!names.contains(&"evil.sh"));
    assert!(!names.contains(&"evil.ts"));

    let annotate = result
        .commands
        .iter()
        .find(|cmd| cmd.name == "annotate")
        .expect("annotate");
    assert_eq!(annotate.provider, SlashCommandProvider::Native);

    let review = result
        .commands
        .iter()
        .find(|cmd| cmd.name == "review")
        .expect("review");
    assert_eq!(review.provider, SlashCommandProvider::Bundled);

    // Argument parsing preserves prose apostrophes and quoted phrases.
    assert_eq!(
        parse_command_args("don't \"split this\" --flag=\"value two\""),
        vec!["don't", "split this", "--flag=value two"]
    );

    // Single-pass substitution: user args containing `$1`/`$@` are NOT re-expanded.
    let expanded = expand_slash_command(
        "/deploy-check prod \"$1-literal\" extra1 extra2",
        &result.commands,
    )
    .expect("expand deploy-check");
    assert_eq!(
        expanded,
        "Check env=prod tag=$1-literal rest=extra1 extra2 all=prod $1-literal extra1 extra2"
    );

    // Template with no placeholder appends args cleanly.
    let ops_status = result
        .commands
        .iter()
        .find(|cmd| cmd.name == "ops:status")
        .expect("ops:status");
    assert_eq!(
        render_slash_command(ops_status, "us-east-1"),
        "Inspect cluster health.\n\nus-east-1"
    );
}

#[test]
fn skill_slash_invocation_parses_leading_mid_prompt_and_expands_hidden_skills() {
    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("create .git");

    write_file(
        &repo.join(".oms/skills/secret-ops/SKILL.md"),
        "---\nname: secret-ops\ndescription: Manual-only runbook\nhide: true\n---\nFollow manual runbook steps.",
    );

    let ctx = DiscoveryContext::with_options(&repo, isolated_options(&sandbox)).expect("ctx");
    let skills = discover_skills(&ctx, &SkillDiscoveryConfig::default()).skills;

    // Leading form.
    let leading = expand_skill_invocation(
        "/skill:secret-ops rotate keys",
        &skills,
        &unrestricted(),
        DEFAULT_MAX_FILE_BYTES,
    )
    .expect("expand leading")
    .expect("matched");
    assert_eq!(leading.skill_name, "secret-ops");
    assert!(leading.rendered.contains("Follow manual runbook steps."));
    assert!(leading.rendered.contains("User: rotate keys"));

    // Mid-prompt form.
    let mid = parse_skill_invocation("please check /skill:secret-ops on staging")
        .expect("mid-prompt invocation");
    assert_eq!(mid.name, "secret-ops");
    assert_eq!(mid.args, "please check on staging");

    // Suppressed inside other slash commands or local-exec sigils.
    assert!(parse_skill_invocation("/review /skill:secret-ops").is_none());
    assert!(parse_skill_invocation("!echo /skill:secret-ops").is_none());
    assert!(parse_skill_invocation("$ echo /skill:secret-ops").is_none());
}

#[test]
fn collision_numeric_suffix_and_bundled_command_templates_expand_cleanly() {
    let sandbox = TempDir::new().expect("tempdir");
    let home = sandbox.path().join("home");
    let agent_dir = home.join(".oms").join("agent");
    let repo = sandbox.path().join("repo");
    let sub = repo.join("sub");
    fs::create_dir_all(repo.join(".git")).expect("create .git");
    fs::create_dir_all(&sub).expect("create sub");

    // Three distinct `native` skills with the same raw name `lint` produce:
    // `lint` (sub), `native/lint` (repo), and `native/lint~2` (user).
    write_file(
        &sub.join(".oms/skills/lint/SKILL.md"),
        "---\nname: lint\ndescription: Sub lint\n---\nSub body.",
    );
    write_file(
        &repo.join(".oms/skills/lint/SKILL.md"),
        "---\nname: lint\ndescription: Repo lint\n---\nRepo body.",
    );
    write_file(
        &agent_dir.join("skills/lint/SKILL.md"),
        "---\nname: lint\ndescription: User lint\n---\nUser body.",
    );

    let ctx = DiscoveryContext::with_options(
        &sub,
        DiscoveryContextOptions {
            home_dir: Some(home),
            agent_dir: Some(agent_dir),
            extra_ceilings: vec![sandbox.path().to_path_buf()],
            ..DiscoveryContextOptions::default()
        },
    )
    .expect("ctx");

    let discovered = discover_skills(&ctx, &SkillDiscoveryConfig::default());
    let names: Vec<&str> = discovered
        .skills
        .iter()
        .map(|skill| skill.name.as_str())
        .collect();
    assert_eq!(names, vec!["lint", "native/lint", "native/lint~2"]);

    let third = resolve_skill_uri(
        "skill://native/lint~2",
        &discovered.skills,
        &unrestricted(),
        DEFAULT_MAX_FILE_BYTES,
    )
    .expect("resolve ~2 suffixed skill");
    assert_eq!(third.skill_name, "native/lint~2");
    assert!(third.content.contains("User body."));

    // All three bundled declarative commands expand cleanly with arguments.
    let commands = discover_slash_commands(&ctx, &SlashCommandDiscoveryConfig::default()).commands;
    let review_out = expand_slash_command("/review origin/main focus on security", &commands)
        .expect("expand /review");
    assert!(review_out.contains("origin/main focus on security"));
    assert!(review_out.contains("Code Review Request"));

    let annotate_out =
        expand_slash_command("/annotate src/lib.rs", &commands).expect("expand /annotate");
    assert!(annotate_out.contains("src/lib.rs"));
    assert!(annotate_out.contains("Structured Annotation Request"));

    let ci_out = expand_slash_command("/ci-green feat/wave1", &commands).expect("expand /ci-green");
    assert!(ci_out.contains("feat/wave1"));
    assert!(ci_out.contains("CI checks"));
}
