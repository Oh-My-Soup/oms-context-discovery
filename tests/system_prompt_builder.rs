//! Integration tests for `[P0-13]` Modular System Prompt Builder, Static-Prefix Cache
//! Stability, Overrides, Personalities, Environment/Cgroup Facts, Bounded Workspace Tree,
//! Multi-Root Workspaces, and Synthetic First-Turn User-Message Placement Fallback.

use std::fs;

use oms_context_discovery::{
    CgroupLimits, CliPromptOverrides, ContextDiscoveryError, DEFAULT_TITLE_SYSTEM_PROMPT,
    DiscoveryContext, DiscoveryContextOptions, DiscoveryLevel, EnvironmentFacts,
    ModelPromptOverride, OverrideContent, PersonalityPreset, RuleDiscoveryConfig,
    SkillDiscoveryConfig, SystemPromptBuilder, SystemPromptOverrideSource, SystemPromptPlacement,
    WorkspaceTreeConfig, build_workspace_tree, compose_append_prompt, discover_rules,
    discover_skills, discover_title_system_prompt,
    discover_title_system_prompt_with_restricted_paths, format_bytes, format_millicores,
    format_unix_secs_utc, parse_linux_meminfo_total_bytes, read_cgroup_limits_from_root,
};
use oms_contracts::{MessageRole, ModelRole, TurnId};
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

fn fixed_env() -> EnvironmentFacts {
    EnvironmentFacts {
        os: "linux 6.12.0".to_owned(),
        arch: "x86_64".to_owned(),
        host_cpu_cores: Some(16),
        host_memory_bytes: Some(32 * 1024 * 1024 * 1024),
        cgroup_limits: CgroupLimits {
            memory_bytes: Some(4 * 1024 * 1024 * 1024),
            cpu_millicores: Some(2_500),
        },
    }
}

#[test]
fn static_prefix_is_byte_identical_across_different_workspaces() {
    let sandbox = TempDir::new().expect("tempdir");
    let home = sandbox.path().join("home");
    let agent_dir = home.join(".oms").join("agent");
    fs::create_dir_all(&agent_dir).expect("agent dir");

    let repo_alpha = sandbox.path().join("repo-alpha");
    let repo_beta = sandbox.path().join("repo-beta");
    fs::create_dir_all(repo_alpha.join(".git")).expect("git alpha");
    fs::create_dir_all(repo_beta.join(".git")).expect("git beta");

    write_file(&repo_alpha.join("AGENTS.md"), "Alpha project rules.");
    write_file(&repo_alpha.join(".oms/APPEND_SYSTEM.md"), "Alpha append.");
    write_file(&repo_beta.join("AGENTS.md"), "Beta project rules.");
    write_file(&repo_beta.join("sub/AGENTS.md"), "Beta nested rules.");

    let ctx_alpha = DiscoveryContext::with_options(
        &repo_alpha,
        DiscoveryContextOptions {
            home_dir: Some(home.clone()),
            agent_dir: Some(agent_dir.clone()),
            extra_ceilings: vec![sandbox.path().to_path_buf()],
            ..DiscoveryContextOptions::default()
        },
    )
    .expect("ctx alpha");
    let ctx_beta = DiscoveryContext::with_options(
        &repo_beta,
        DiscoveryContextOptions {
            home_dir: Some(home),
            agent_dir: Some(agent_dir),
            extra_ceilings: vec![sandbox.path().to_path_buf()],
            ..DiscoveryContextOptions::default()
        },
    )
    .expect("ctx beta");

    let prompt_alpha = SystemPromptBuilder::new(ctx_alpha)
        .with_environment_facts(fixed_env())
        .with_tools(vec!["read".to_owned(), "edit".to_owned()])
        .with_personality(PersonalityPreset::Pragmatic)
        .with_model("anthropic/claude-opus-4-6")
        .with_model_role(ModelRole::Default)
        .build()
        .expect("build alpha");

    let prompt_beta = SystemPromptBuilder::new(ctx_beta)
        .with_environment_facts(fixed_env())
        .with_tools(vec!["read".to_owned(), "edit".to_owned()])
        .with_personality(PersonalityPreset::Pragmatic)
        .with_model("anthropic/claude-opus-4-6")
        .with_model_role(ModelRole::Default)
        .build()
        .expect("build beta");

    // Static prefix + typed PromptPrefixFingerprint are 100% identical across directories!
    assert_eq!(prompt_alpha.static_prefix, prompt_beta.static_prefix);
    assert_eq!(
        prompt_alpha.static_prefix_fingerprint,
        prompt_beta.static_prefix_fingerprint
    );
    // Dynamic `<project-context>` differs cleanly and carries workspace-specific files.
    assert_ne!(
        prompt_alpha.dynamic_project_context,
        prompt_beta.dynamic_project_context
    );
    assert_ne!(prompt_alpha.full_digest, prompt_beta.full_digest);

    let alpha_dyn = prompt_alpha
        .dynamic_project_context
        .as_deref()
        .expect("alpha dynamic");
    assert!(alpha_dyn.contains("<project-context>"));
    assert!(alpha_dyn.contains("Alpha project rules."));
    assert!(alpha_dyn.contains("Alpha append."));
    assert!(alpha_dyn.contains("Memory limit: 4 GiB (cgroup; host has 32 GiB)"));
    assert!(alpha_dyn.contains("CPU limit: 2.5 cores (cgroup quota; host has 16)"));

    let beta_dyn = prompt_beta
        .dynamic_project_context
        .as_deref()
        .expect("beta dynamic");
    assert!(beta_dyn.contains("Beta project rules."));
    assert!(beta_dyn.contains("sub/AGENTS.md"));
}

#[test]
fn override_precedence_honors_cli_discovered_and_longest_model_match() {
    let sandbox = TempDir::new().expect("tempdir");
    let home = sandbox.path().join("home");
    let agent_dir = home.join(".oms").join("agent");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("git");

    let make_ctx = || {
        DiscoveryContext::with_options(
            &repo,
            DiscoveryContextOptions {
                home_dir: Some(home.clone()),
                agent_dir: Some(agent_dir.clone()),
                extra_ceilings: vec![sandbox.path().to_path_buf()],
                ..DiscoveryContextOptions::default()
            },
        )
        .expect("ctx")
    };

    // 1. Per-model override: longest pattern wins when no discovered/CLI override exists.
    let model_overrides = vec![
        ModelPromptOverride {
            model_pattern: "claude".to_owned(),
            content: OverrideContent::Literal("SHORT_CLAUDE_PROMPT".to_owned()),
        },
        ModelPromptOverride {
            model_pattern: "claude-opus-4".to_owned(),
            content: OverrideContent::Template("OPUS_4_TEMPLATE\n{{personality}}".to_owned()),
        },
    ];
    let model_built = SystemPromptBuilder::new(make_ctx())
        .with_environment_facts(fixed_env())
        .with_model("anthropic/claude-opus-4-6")
        .with_model_overrides(model_overrides.clone())
        .with_personality(PersonalityPreset::Friendly)
        .build()
        .expect("model override build");
    assert_eq!(
        model_built.override_source,
        SystemPromptOverrideSource::ModelOverride {
            pattern: "claude-opus-4".to_owned(),
        }
    );
    assert!(model_built.static_prefix.contains("OPUS_4_TEMPLATE"));
    assert!(
        model_built
            .static_prefix
            .contains("Warm, supportive collaborator")
    );

    // 2. User SYSTEM_TEMPLATE.md beats per-model override.
    write_file(
        &agent_dir.join("SYSTEM_TEMPLATE.md"),
        "USER_TEMPLATE_PROMPT\n{{tools}}",
    );
    let user_tpl = SystemPromptBuilder::new(make_ctx())
        .with_environment_facts(fixed_env())
        .with_model("anthropic/claude-opus-4-6")
        .with_model_overrides(model_overrides.clone())
        .with_tools(vec!["read".to_owned()])
        .build()
        .expect("user template build");
    assert!(matches!(
        user_tpl.override_source,
        SystemPromptOverrideSource::DiscoveredTemplate {
            level: DiscoveryLevel::User,
            ..
        }
    ));
    assert!(user_tpl.static_prefix.contains("USER_TEMPLATE_PROMPT"));
    assert!(user_tpl.static_prefix.contains("# Tool Inventory\nread"));

    // 3. Project SYSTEM.md beats user SYSTEM_TEMPLATE.md and expands @imports.
    write_file(&repo.join("shared-policy.md"), "INLINED_SYSTEM_IMPORT");
    write_file(
        &repo.join(".oms/SYSTEM.md"),
        "PROJECT_LITERAL_SYSTEM @../shared-policy.md",
    );
    let proj_lit = SystemPromptBuilder::new(make_ctx())
        .with_environment_facts(fixed_env())
        .with_model("anthropic/claude-opus-4-6")
        .with_model_overrides(model_overrides)
        .build()
        .expect("project literal build");
    assert!(matches!(
        proj_lit.override_source,
        SystemPromptOverrideSource::DiscoveredLiteral {
            level: DiscoveryLevel::Project,
            ..
        }
    ));
    assert!(
        proj_lit
            .static_prefix
            .contains("PROJECT_LITERAL_SYSTEM INLINED_SYSTEM_IMPORT")
    );

    // 4. CLI literal beats project SYSTEM.md.
    let cli_lit = SystemPromptBuilder::new(make_ctx())
        .with_environment_facts(fixed_env())
        .with_cli_overrides(CliPromptOverrides {
            system_prompt: Some(OverrideContent::Literal("CLI_WINS_ALL".to_owned())),
            ..CliPromptOverrides::default()
        })
        .build()
        .expect("cli literal");
    assert_eq!(
        cli_lit.override_source,
        SystemPromptOverrideSource::CliLiteral
    );
    assert!(cli_lit.static_prefix.starts_with("CLI_WINS_ALL"));

    // 5. Conflicting CLI literal + CLI template fails closed.
    let conflict = SystemPromptBuilder::new(make_ctx())
        .with_cli_overrides(CliPromptOverrides {
            system_prompt: Some(OverrideContent::Literal("A".to_owned())),
            system_prompt_template: Some(OverrideContent::Template("B".to_owned())),
            append_system_prompt: None,
        })
        .build()
        .expect_err("must reject conflicting CLI overrides");
    assert!(matches!(
        conflict,
        ContextDiscoveryError::ConflictingOverrides { .. }
    ));

    // 6. Empty CLI template fails closed.
    let empty_tpl = SystemPromptBuilder::new(make_ctx())
        .with_cli_overrides(CliPromptOverrides {
            system_prompt_template: Some(OverrideContent::Template("   \n".to_owned())),
            ..CliPromptOverrides::default()
        })
        .build()
        .expect_err("must reject empty CLI template");
    assert!(matches!(
        empty_tpl,
        ContextDiscoveryError::InvalidTemplate { .. }
    ));
}

#[test]
fn personality_presets_override_and_title_system_discovery_work() {
    let sandbox = TempDir::new().expect("tempdir");
    let home = sandbox.path().join("home");
    let agent_dir = home.join(".oms").join("agent");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("git");
    fs::create_dir_all(&agent_dir).expect("agent_dir");

    let make_ctx = || {
        DiscoveryContext::with_options(
            &repo,
            DiscoveryContextOptions {
                home_dir: Some(home.clone()),
                agent_dir: Some(agent_dir.clone()),
                extra_ceilings: vec![sandbox.path().to_path_buf()],
                ..DiscoveryContextOptions::default()
            },
        )
        .expect("ctx")
    };

    // Bundled TITLE_SYSTEM default when no override file exists.
    let mut warnings = Vec::new();
    let bundled_title = discover_title_system_prompt(&make_ctx(), 0, &mut warnings);
    assert_eq!(bundled_title.level, DiscoveryLevel::Bundled);
    assert_eq!(bundled_title.content, DEFAULT_TITLE_SYSTEM_PROMPT);

    // User TITLE_SYSTEM.md, then project TITLE_SYSTEM.md overrides user.
    write_file(&agent_dir.join("TITLE_SYSTEM.md"), "USER_TITLE_PROMPT");
    let user_title = discover_title_system_prompt(&make_ctx(), 0, &mut warnings);
    assert_eq!(user_title.level, DiscoveryLevel::User);
    assert_eq!(user_title.content, "USER_TITLE_PROMPT");

    write_file(&repo.join(".oms/TITLE_SYSTEM.md"), "PROJECT_TITLE_PROMPT");
    let project_title = discover_title_system_prompt(&make_ctx(), 0, &mut warnings);
    assert_eq!(project_title.level, DiscoveryLevel::Project);
    assert_eq!(project_title.content, "PROJECT_TITLE_PROMPT");

    // PERSONALITY.md overrides preset when preset != None; PersonalityPreset::None omits block.
    write_file(
        &agent_dir.join("PERSONALITY.md"),
        "Custom concise security-focused persona.",
    );
    let with_override = SystemPromptBuilder::new(make_ctx())
        .with_environment_facts(fixed_env())
        .with_personality(PersonalityPreset::Default)
        .build()
        .expect("with personality override");
    assert!(
        with_override
            .static_prefix
            .contains("Custom concise security-focused persona.")
    );

    let with_none = SystemPromptBuilder::new(make_ctx())
        .with_environment_facts(fixed_env())
        .with_personality(PersonalityPreset::None)
        .build()
        .expect("with none personality");
    assert!(!with_none.static_prefix.contains("# Personality"));
    assert!(
        !with_none
            .static_prefix
            .contains("Custom concise security-focused persona.")
    );

    // Compose append keeps user instructions clearly separated from generated parts.
    let composed = compose_append_prompt(
        &["Generated memory block".to_owned()],
        Some("User override text"),
    )
    .expect("composed append");
    assert!(composed.contains("Generated memory block"));
    assert!(composed.contains("## User Instructions"));
    assert!(composed.contains("User override text"));
}

#[test]
fn parses_cgroup_v2_and_v1_ancestry_limits_and_meminfo() {
    // cgroup v2: parent limits tighter than leaf -> tightest ancestor wins.
    let v2_root = TempDir::new().expect("v2 root");
    write_file(
        &v2_root.path().join("proc/self/cgroup"),
        "0::/kubepods/pod1/container1\n",
    );
    write_file(
        &v2_root.path().join("sys/fs/cgroup/kubepods/memory.max"),
        "2147483648\n",
    );
    write_file(
        &v2_root
            .path()
            .join("sys/fs/cgroup/kubepods/pod1/container1/memory.max"),
        "4294967296\n",
    );
    write_file(
        &v2_root
            .path()
            .join("sys/fs/cgroup/kubepods/pod1/container1/cpu.max"),
        "150000 100000\n",
    );
    let v2_limits = read_cgroup_limits_from_root(v2_root.path());
    assert_eq!(v2_limits.memory_bytes, Some(2_147_483_648));
    assert_eq!(v2_limits.cpu_millicores, Some(1_500));
    assert_eq!(format_bytes(2_147_483_648), "2 GiB");
    assert_eq!(format_millicores(1_500), "1.5 cores");
    assert_eq!(format_millicores(1_000), "1 core");

    // cgroup v1: memory + cpu quota/period.
    let v1_root = TempDir::new().expect("v1 root");
    write_file(
        &v1_root.path().join("proc/self/cgroup"),
        "2:memory:/docker/abc\n3:cpu,cpuacct:/docker/abc\n",
    );
    write_file(
        &v1_root
            .path()
            .join("sys/fs/cgroup/memory/docker/abc/memory.limit_in_bytes"),
        "1073741824\n",
    );
    write_file(
        &v1_root
            .path()
            .join("sys/fs/cgroup/cpu,cpuacct/docker/abc/cpu.cfs_quota_us"),
        "200000\n",
    );
    write_file(
        &v1_root
            .path()
            .join("sys/fs/cgroup/cpu,cpuacct/docker/abc/cpu.cfs_period_us"),
        "100000\n",
    );
    let v1_limits = read_cgroup_limits_from_root(v1_root.path());
    assert_eq!(v1_limits.memory_bytes, Some(1_073_741_824));
    assert_eq!(v1_limits.cpu_millicores, Some(2_000));

    // /proc/meminfo parsing.
    let mem = parse_linux_meminfo_total_bytes("MemTotal:       16384000 kB\nMemFree: 100 kB\n");
    assert_eq!(mem, Some(16_384_000 * 1024));
}

#[test]
fn bounded_workspace_tree_multi_root_and_synthetic_first_turn_user_placement() {
    let sandbox = TempDir::new().expect("tempdir");
    let repo_primary = sandbox.path().join("primary");
    let repo_extra = sandbox.path().join("extra-workspace");
    fs::create_dir_all(repo_primary.join(".git")).expect("git primary");
    fs::create_dir_all(repo_extra.join(".git")).expect("git extra");

    // Deliberately leave an unclosed code fence in AGENTS.md to verify fence closing.
    write_file(
        &repo_primary.join("AGENTS.md"),
        "Primary context\n```rust\nfn unclosed() {}",
    );
    write_file(&repo_extra.join("AGENTS.md"), "Extra workspace context");

    // Populate enough files to exercise per_dir_limit truncation.
    for index in 0..8 {
        write_file(
            &repo_primary.join(format!("src/file_{index:02}.rs")),
            "pub fn item() {}\n",
        );
    }

    let tree = build_workspace_tree(
        &repo_primary,
        WorkspaceTreeConfig {
            max_depth: 3,
            per_dir_limit: 4,
            line_cap: 10,
            max_walk_entries: 100,
        },
    )
    .expect("build workspace tree");
    assert!(tree.truncated);
    assert!(tree.rendered.contains("src/"));
    assert!(tree.rendered.contains("… "));
    assert_eq!(format_unix_secs_utc(0), "1970-01-01 00:00");
    assert_eq!(format_unix_secs_utc(1_700_000_000), "2023-11-14 22:13");

    let ctx =
        DiscoveryContext::with_options(&repo_primary, isolated_options(&sandbox)).expect("ctx");

    // Synthetic first-turn user-message placement fallback + multi-root + workspace tree.
    let built = SystemPromptBuilder::new(ctx.clone())
        .with_environment_facts(fixed_env())
        .with_additional_workspace_roots(vec![repo_extra.clone()])
        .with_include_workspace_tree(true)
        .with_workspace_tree_config(WorkspaceTreeConfig {
            per_dir_limit: 4,
            line_cap: 12,
            ..WorkspaceTreeConfig::default()
        })
        .with_placement(SystemPromptPlacement::SyntheticFirstTurnUser)
        .build()
        .expect("build synthetic prompt");

    assert_eq!(built.messages.len(), 1);
    assert_eq!(built.messages[0].role, MessageRole::User);
    assert!(built.messages[0].is_synthetic);
    assert!(
        built.messages[0]
            .content
            .starts_with("<system-instructions>")
    );
    assert!(
        built.messages[0]
            .content
            .contains("Extra workspace context")
    );
    assert!(built.messages[0].content.contains("<workspace-roots>"));
    assert!(built.messages[0].content.contains("<workspace-tree>"));
    // Unclosed code fence in AGENTS.md was closed before `</file>`.
    assert!(
        built.messages[0]
            .content
            .contains("fn unclosed() {}\n```\n</file>")
    );

    let canonical = built.to_canonical_messages(TurnId::initial(), 1_700_000_000_000);
    assert_eq!(canonical.len(), 1);
    assert_eq!(canonical[0].role, MessageRole::User);
    assert_eq!(canonical[0].entry_id, 1);

    // StaticSystemDynamicUser keeps static prefix in System and dynamic context in synthetic User.
    let split = SystemPromptBuilder::new(ctx.clone())
        .with_environment_facts(fixed_env())
        .with_placement(SystemPromptPlacement::StaticSystemDynamicUser)
        .build()
        .expect("build split placement");
    assert_eq!(split.messages.len(), 2);
    assert_eq!(split.messages[0].role, MessageRole::System);
    assert!(split.messages[0].cacheable_static_prefix);
    assert!(!split.messages[0].is_synthetic);
    assert_eq!(split.messages[1].role, MessageRole::User);
    assert!(split.messages[1].is_synthetic);
    assert!(!split.messages[1].cacheable_static_prefix);

    // DeveloperRole placement emits both static prefix and dynamic context as Developer messages.
    let dev = SystemPromptBuilder::new(ctx)
        .with_environment_facts(fixed_env())
        .with_placement(SystemPromptPlacement::DeveloperRole)
        .build()
        .expect("build developer placement");
    assert_eq!(dev.messages.len(), 2);
    assert_eq!(dev.messages[0].role, MessageRole::Developer);
    assert_eq!(dev.messages[1].role, MessageRole::Developer);
}

#[test]
fn cli_file_overrides_and_subagent_exclude_agents_md_work_end_to_end() {
    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("git");

    write_file(&repo.join("AGENTS.md"), "TOP_LEVEL_AGENTS_ONLY");
    write_file(&repo.join("CLAUDE.md"), "CLAUDE_KEPT_FOR_SUBAGENT");
    write_file(&repo.join("imported-append.md"), "IMPORTED_APPEND_LINE");
    let cli_tpl = repo.join("custom-tpl.md");
    let cli_append = repo.join("custom-append.md");
    write_file(&cli_tpl, "CLI_TEMPLATE_HEADER\n{{personality}}");
    write_file(&cli_append, "APPEND_TOP @imported-append.md");

    let ctx = DiscoveryContext::with_options(&repo, isolated_options(&sandbox)).expect("ctx");

    let built = SystemPromptBuilder::new(ctx)
        .with_environment_facts(fixed_env())
        .with_personality(PersonalityPreset::Default)
        .with_exclude_agents_md(true)
        .with_cli_overrides(CliPromptOverrides {
            system_prompt: None,
            system_prompt_template: Some(OverrideContent::TemplateFile(cli_tpl)),
            append_system_prompt: Some(OverrideContent::LiteralFile(cli_append)),
        })
        .build()
        .expect("build cli file overrides");

    assert_eq!(
        built.override_source,
        SystemPromptOverrideSource::CliTemplate
    );
    assert!(built.static_prefix.contains("CLI_TEMPLATE_HEADER"));
    assert!(
        built
            .static_prefix
            .contains("Evidence-first terse engineer")
    );

    let dynamic = built.dynamic_project_context.as_deref().expect("dynamic");
    assert!(!dynamic.contains("TOP_LEVEL_AGENTS_ONLY"));
    assert!(dynamic.contains("CLAUDE_KEPT_FOR_SUBAGENT"));
    assert!(dynamic.contains("APPEND_TOP IMPORTED_APPEND_LINE"));
}

#[cfg(unix)]
#[test]
fn cli_append_file_via_non_canonical_parent_expands_workspace_at_imports() {
    use std::os::unix::fs::symlink;

    let sandbox = TempDir::new().expect("tempdir");
    let real_parent = sandbox.path().join("real-parent");
    let real_repo = real_parent.join("repo");
    fs::create_dir_all(real_repo.join(".git")).expect("git");

    let alias_parent = sandbox.path().join("alias-parent");
    symlink(&real_parent, &alias_parent).expect("create parent alias symlink");

    write_file(&real_repo.join("imported.md"), "NON_CANON_IMPORT_EXPANDED");
    write_file(
        &real_repo.join("custom-append.md"),
        "HEADER @imported.md FOOTER",
    );
    let outside_append = sandbox.path().join("outside-append.md");
    write_file(&outside_append, "OUTSIDE @imported.md");

    let ctx = DiscoveryContext::with_options(&real_repo, isolated_options(&sandbox)).expect("ctx");

    // Passing the append file via a non-canonical parent path (like `/var/folders/...` on macOS
    // or 8.3 short paths on Windows) must still recognize workspace containment and expand imports.
    let non_canon_append = alias_parent.join("repo").join("custom-append.md");
    let built = SystemPromptBuilder::new(ctx.clone())
        .with_environment_facts(fixed_env())
        .with_cli_overrides(CliPromptOverrides {
            append_system_prompt: Some(OverrideContent::LiteralFile(non_canon_append)),
            ..CliPromptOverrides::default()
        })
        .build()
        .expect("build with non-canonical append path");
    let dynamic = built.dynamic_project_context.as_deref().expect("dynamic");
    assert!(
        dynamic.contains("HEADER NON_CANON_IMPORT_EXPANDED FOOTER"),
        "expected @import expansion for non-canonical in-workspace path, got: {dynamic}"
    );

    // Passing an append file outside the workspace must NOT expand workspace @imports.
    let built_outside = SystemPromptBuilder::new(ctx)
        .with_environment_facts(fixed_env())
        .with_cli_overrides(CliPromptOverrides {
            append_system_prompt: Some(OverrideContent::LiteralFile(outside_append)),
            ..CliPromptOverrides::default()
        })
        .build()
        .expect("build with outside append path");
    let outside_dynamic = built_outside
        .dynamic_project_context
        .as_deref()
        .expect("outside dynamic");
    assert!(outside_dynamic.contains("OUTSIDE @imported.md"));
    assert!(!outside_dynamic.contains("NON_CANON_IMPORT_EXPANDED"));
}

#[test]
fn cgroup_parser_rejects_traversal_controllers_and_reads_bounded_sysfs() {
    let fixture = TempDir::new().expect("fixture");
    // Place rogue limit files outside `sys/fs/cgroup` and point crafted controller strings at them.
    write_file(
        &fixture
            .path()
            .join("sys/fs/rogue,memory/memory.limit_in_bytes"),
        "1048576\n",
    );
    write_file(
        &fixture.path().join("proc/self/cgroup"),
        "2:../rogue,memory:/\n3:/etc/passwd,cpu:/\n4:cpu\\evil,cpu:/\n",
    );
    let limits = read_cgroup_limits_from_root(fixture.path());
    assert_eq!(limits.memory_bytes, None);
    assert_eq!(limits.cpu_millicores, None);

    // Oversized `/proc/self/cgroup` beyond the 16 KiB bound must be truncated before allocating
    // unbounded memory so lines placed past 16 KiB are never read.
    let bounded_root = TempDir::new().expect("bounded root");
    let mut padded = "#".repeat(20 * 1024);
    padded.push_str("\n0::/kubepods\n");
    write_file(&bounded_root.path().join("proc/self/cgroup"), &padded);
    write_file(
        &bounded_root
            .path()
            .join("sys/fs/cgroup/kubepods/memory.max"),
        "2147483648\n",
    );
    let bounded_limits = read_cgroup_limits_from_root(bounded_root.path());
    assert_eq!(bounded_limits.memory_bytes, None);
}

#[test]
fn invalid_nonexistent_and_symlinked_additional_workspace_roots_do_not_leak() {
    let sandbox = TempDir::new().expect("tempdir");
    let primary = sandbox.path().join("primary");
    let valid_extra = sandbox.path().join("valid-extra");
    let not_a_dir = sandbox.path().join("plain-file.txt");
    fs::create_dir_all(primary.join(".git")).expect("git primary");
    fs::create_dir_all(valid_extra.join(".git")).expect("git extra");
    write_file(&not_a_dir, "file content");

    let nonexistent = sandbox.path().join("does-not-exist");
    let relative = std::path::PathBuf::from("relative/root");

    #[cfg(unix)]
    let (bad_roots, symlink_root) = {
        use std::os::unix::fs::symlink;
        let target = sandbox.path().join("symlink-target");
        fs::create_dir_all(&target).expect("create target");
        let link = sandbox.path().join("symlink-root");
        symlink(&target, &link).expect("create symlink root");
        (vec![relative, nonexistent, not_a_dir, link.clone()], link)
    };
    #[cfg(not(unix))]
    let bad_roots = vec![relative, nonexistent, not_a_dir];

    let ctx = DiscoveryContext::with_options(&primary, isolated_options(&sandbox)).expect("ctx");

    for no_context_files in [false, true] {
        let built = SystemPromptBuilder::new(ctx.clone())
            .with_environment_facts(fixed_env())
            .with_no_context_files(no_context_files)
            .with_additional_workspace_roots(bad_roots.clone())
            .build()
            .expect("build with invalid roots");

        let dynamic = built.dynamic_project_context.as_deref().expect("dynamic");
        assert!(
            !dynamic.contains("<workspace-roots>"),
            "invalid roots must not leak into <workspace-roots> (no_context_files={no_context_files}): {dynamic}"
        );
        assert!(
            built.warnings.len() >= bad_roots.len(),
            "expected warnings for every rejected root, got: {:?}",
            built.warnings
        );
        #[cfg(unix)]
        assert!(!dynamic.contains(&symlink_root.to_string_lossy().into_owned()));
    }

    // Valid additional root is canonicalized before display (CS-48).
    let canonical_extra = oms_platform_user::canonicalize(&valid_extra)
        .expect("canonicalize valid_extra")
        .to_string_lossy()
        .replace('\\', "/");
    let built_valid = SystemPromptBuilder::new(ctx)
        .with_environment_facts(fixed_env())
        .with_additional_workspace_roots(vec![valid_extra])
        .build()
        .expect("build with valid extra root");
    let dynamic_valid = built_valid
        .dynamic_project_context
        .as_deref()
        .expect("dynamic valid");
    assert!(dynamic_valid.contains("<workspace-roots>"));
    assert!(dynamic_valid.contains(&canonical_extra));
}

#[test]
fn system_prompt_builder_filters_restricted_imports_in_system_append_and_agents_files() {
    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("create .git");

    write_file(&repo.join("secrets/one.md"), "SECRET_ONE_DO_NOT_LEAK");
    write_file(&repo.join("private/four.md"), "PRIVATE_FOUR_DO_NOT_LEAK");
    write_file(&repo.join("docs/allowed.md"), "ALLOWED_DOC_CONTENT");
    write_file(
        &repo.join(".oms/SYSTEM.md"),
        "System override body.\n@../secrets/one.md\n@../private/four.md\n@../docs/allowed.md\n",
    );
    write_file(
        &repo.join(".oms/APPEND_SYSTEM.md"),
        "Append override body.\n@../secrets/one.md\n@../private/four.md\n@../docs/allowed.md\n",
    );
    write_file(
        &repo.join("AGENTS.md"),
        "Repo rules.\n@private/four.md\n@secrets/one.md\n@docs/allowed.md\n",
    );

    let ctx = DiscoveryContext::with_options(&repo, isolated_options(&sandbox)).expect("ctx");
    let restricted = vec!["secrets".to_owned(), "Private".to_owned()];

    let built = SystemPromptBuilder::new(ctx.clone())
        .with_environment_facts(fixed_env())
        .with_restricted_paths(restricted.clone())
        .build()
        .expect("build with restricted paths");

    let dynamic = built.dynamic_project_context.as_deref().expect("dynamic");
    assert!(
        !built.static_prefix.contains("SECRET_ONE_DO_NOT_LEAK")
            && !built.static_prefix.contains("PRIVATE_FOUR_DO_NOT_LEAK"),
        ".oms/SYSTEM.md leaked restricted @import into static_prefix: {}",
        built.static_prefix
    );
    assert!(
        !dynamic.contains("SECRET_ONE_DO_NOT_LEAK")
            && !dynamic.contains("PRIVATE_FOUR_DO_NOT_LEAK"),
        ".oms/APPEND_SYSTEM.md or AGENTS.md leaked restricted @import into dynamic context: {dynamic}"
    );
    assert!(
        built.static_prefix.contains("ALLOWED_DOC_CONTENT"),
        ".oms/SYSTEM.md non-restricted import should still expand"
    );
    assert!(
        dynamic.contains("ALLOWED_DOC_CONTENT"),
        ".oms/APPEND_SYSTEM.md and AGENTS.md non-restricted imports should still expand"
    );
    assert!(
        built
            .warnings
            .iter()
            .any(|warning| warning.starts_with("SYSTEM.md @import ")
                && warning.contains("restricted_paths")),
        "expected SYSTEM.md restricted_paths warning, got: {:?}",
        built.warnings
    );
    assert!(
        built
            .warnings
            .iter()
            .any(|warning| warning.contains("APPEND_SYSTEM.md")
                && warning.contains("restricted_paths")),
        "expected APPEND_SYSTEM.md restricted_paths warning, got: {:?}",
        built.warnings
    );
    assert!(
        built
            .warnings
            .iter()
            .any(|warning| warning.contains("AGENTS.md") && warning.contains("restricted_paths")),
        "expected AGENTS.md restricted_paths warning, got: {:?}",
        built.warnings
    );

    // CLI append file inside workspace must also enforce restricted_paths on its `@import`s.
    let cli_append = repo.join("docs/cli_append.md");
    write_file(
        &cli_append,
        "CLI append.\n@../secrets/one.md\n@../private/four.md\n@../docs/allowed.md\n",
    );
    let built_cli = SystemPromptBuilder::new(ctx.clone())
        .with_environment_facts(fixed_env())
        .with_restricted_paths(restricted)
        .with_cli_overrides(CliPromptOverrides {
            append_system_prompt: Some(OverrideContent::LiteralFile(cli_append)),
            ..CliPromptOverrides::default()
        })
        .build()
        .expect("build with cli append and restricted paths");
    let cli_dynamic = built_cli
        .dynamic_project_context
        .as_deref()
        .expect("cli dynamic");
    assert!(
        !cli_dynamic.contains("SECRET_ONE_DO_NOT_LEAK")
            && !cli_dynamic.contains("PRIVATE_FOUR_DO_NOT_LEAK"),
        "CLI append leaked restricted @import: {cli_dynamic}"
    );
    assert!(cli_dynamic.contains("ALLOWED_DOC_CONTENT"));

    // Restricting `.oms` itself (case-insensitively) skips `.oms/SYSTEM.md` and
    // `.oms/APPEND_SYSTEM.md` unread with warnings.
    let built_restricted_dot_oms = SystemPromptBuilder::new(ctx)
        .with_environment_facts(fixed_env())
        .with_restricted_paths(vec![".OMS".to_owned()])
        .build()
        .expect("build with .OMS restricted");
    assert_eq!(
        built_restricted_dot_oms.override_source,
        SystemPromptOverrideSource::BundledDefault
    );
    assert!(
        !built_restricted_dot_oms
            .static_prefix
            .contains("System override body.")
    );
    assert!(
        !built_restricted_dot_oms
            .dynamic_project_context
            .as_deref()
            .unwrap_or_default()
            .contains("Append override body.")
    );
    assert!(
        built_restricted_dot_oms
            .warnings
            .iter()
            .any(|warning| warning.contains("restricted_paths")),
        "expected warning when .oms overrides are restricted: {:?}",
        built_restricted_dot_oms.warnings
    );
}

#[test]
fn workspace_tree_leaves_out_restricted_entries() {
    let sandbox = TempDir::new().expect("tempdir");
    let app = sandbox.path().join("repo/app");
    fs::create_dir_all(sandbox.path().join("repo/.git")).expect("create .git");
    write_file(&app.join("Secrets/customer-list.md"), "x");
    write_file(&app.join("src/visible.rs"), "x");

    // The entry is relative to the repository, the tree starts at the folder below it.
    let ctx = DiscoveryContext::with_options(&app, isolated_options(&sandbox)).expect("ctx");
    let built = SystemPromptBuilder::new(ctx)
        .with_environment_facts(fixed_env())
        .with_restricted_paths(vec!["app/secrets".to_owned()])
        .with_include_workspace_tree(true)
        .build()
        .expect("build");
    let dynamic = built.dynamic_project_context.expect("dynamic");
    assert!(dynamic.contains("visible.rs"), "{dynamic}");
    assert!(!dynamic.contains("Secrets"), "{dynamic}");
    assert!(!dynamic.contains("customer-list"), "{dynamic}");
}

#[test]
fn explicit_override_files_obey_restricted_paths() {
    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("create .git");
    write_file(&repo.join("secrets/prompt.md"), "SECRET_PROMPT");
    write_file(&repo.join("docs/prompt.md"), "PUBLIC_PROMPT");

    let ctx = DiscoveryContext::with_options(&repo, isolated_options(&sandbox)).expect("ctx");
    let builder = SystemPromptBuilder::new(ctx)
        .with_environment_facts(fixed_env())
        .with_restricted_paths(vec!["secrets".to_owned()]);
    let build_with = |cli_overrides: CliPromptOverrides| {
        builder.clone().with_cli_overrides(cli_overrides).build()
    };

    for path in [
        repo.join("secrets/prompt.md"),
        repo.join("docs/../secrets/prompt.md"),
    ] {
        let file = Some(OverrideContent::LiteralFile(path.clone()));
        for cli_overrides in [
            CliPromptOverrides {
                system_prompt: file.clone(),
                ..CliPromptOverrides::default()
            },
            CliPromptOverrides {
                system_prompt_template: file.clone(),
                ..CliPromptOverrides::default()
            },
            CliPromptOverrides {
                append_system_prompt: file.clone(),
                ..CliPromptOverrides::default()
            },
        ] {
            let result = build_with(cli_overrides);
            assert!(
                matches!(
                    result,
                    Err(ContextDiscoveryError::PathConfinementViolation { .. })
                ),
                "{}: {result:?}",
                path.display()
            );
        }

        let built = builder
            .clone()
            .with_model("some-model")
            .with_model_overrides(vec![ModelPromptOverride {
                model_pattern: "some-model".to_owned(),
                content: OverrideContent::LiteralFile(path),
            }])
            .build()
            .expect("a model override is optional");
        assert_eq!(
            built.override_source,
            SystemPromptOverrideSource::BundledDefault
        );
        assert!(!built.static_prefix.contains("SECRET_PROMPT"));
    }

    let allowed = build_with(CliPromptOverrides {
        system_prompt: Some(OverrideContent::LiteralFile(
            repo.join("secrets/../docs/prompt.md"),
        )),
        ..CliPromptOverrides::default()
    })
    .expect("build with an allowed file");
    assert!(allowed.static_prefix.contains("PUBLIC_PROMPT"));
}

#[test]
fn user_level_prompt_files_skills_and_rules_obey_restricted_paths() {
    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("create .git");
    let options = isolated_options(&sandbox);
    let agent_dir = options.agent_dir.clone().expect("agent dir");
    write_file(
        &agent_dir.join("SYSTEM_TEMPLATE.md"),
        "USER_SECRET system {{personality}} {{skills}} {{generic_rules}} {{domain_rules}}",
    );
    write_file(&agent_dir.join("APPEND_SYSTEM.md"), "USER_SECRET append");
    write_file(&agent_dir.join("PERSONALITY.md"), "USER_SECRET personality");
    write_file(
        &repo.join(".oms/skills/hidden/SKILL.md"),
        "---\nname: hidden\ndescription: PROJECT_SECRET skill\n---\nBody.\n",
    );
    write_file(
        &repo.join(".oms/rules/hidden.md"),
        "---\nalwaysApply: true\n---\nPROJECT_SECRET rule\n",
    );

    let ctx = DiscoveryContext::with_options(&repo, options).expect("ctx");
    let skills = discover_skills(&ctx, &SkillDiscoveryConfig::default()).skills;
    let rules = discover_rules(&ctx, &RuleDiscoveryConfig::default()).rules;
    let build_with = |restricted_paths: Vec<String>| {
        SystemPromptBuilder::new(ctx.clone())
            .with_environment_facts(fixed_env())
            .with_skills(skills.clone())
            .with_generic_rules(rules.clone())
            .with_domain_rules(rules.clone())
            .with_restricted_paths(restricted_paths)
            .build()
            .expect("build")
            .blocks
            .join("\n")
    };

    let open = build_with(Vec::new());
    for expected in [
        "USER_SECRET system",
        "USER_SECRET append",
        "USER_SECRET personality",
        "PROJECT_SECRET skill",
        "PROJECT_SECRET rule",
    ] {
        assert!(open.contains(expected), "missing `{expected}` in {open}");
    }

    let closed = build_with(vec![
        agent_dir.to_string_lossy().into_owned(),
        ".oms".to_owned(),
    ]);
    assert!(!closed.contains("USER_SECRET"), "{closed}");
    assert!(!closed.contains("PROJECT_SECRET"), "{closed}");
}

#[test]
fn additional_roots_inside_the_workspace_obey_its_restricted_paths() {
    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    let secrets = repo.join("secrets");
    let nested = repo.join("nested");
    for root in [&repo, &secrets, &nested] {
        fs::create_dir_all(root.join(".git")).expect("create .git");
    }
    write_file(&secrets.join("AGENTS.md"), "RESTRICTED_ROOT");
    write_file(&nested.join("private/key.md"), "RESTRICTED_IMPORT");
    write_file(
        &nested.join("AGENTS.md"),
        "NESTED_GUIDANCE\n@private/key.md\n",
    );

    let ctx = DiscoveryContext::with_options(&repo, isolated_options(&sandbox)).expect("ctx");
    let built = SystemPromptBuilder::new(ctx)
        .with_environment_facts(fixed_env())
        .with_restricted_paths(vec!["secrets".to_owned(), "nested/private".to_owned()])
        .with_additional_workspace_roots(vec![secrets, nested])
        .build()
        .expect("build");
    let dynamic = built.dynamic_project_context.expect("dynamic");
    assert!(dynamic.contains("NESTED_GUIDANCE"), "{dynamic}");
    assert!(!dynamic.contains("RESTRICTED"), "{dynamic}");
    assert!(!dynamic.contains("repo/secrets"), "{dynamic}");
}

#[test]
fn an_additional_root_keeps_spaces_in_restricted_names() {
    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    let nested = repo.join(" nested");
    for root in [&repo, &nested] {
        fs::create_dir_all(root.join(".git")).expect("create .git");
    }
    write_file(&nested.join("private/key.md"), "RESTRICTED_IMPORT");
    write_file(&nested.join("AGENTS.md"), "GUIDANCE\n@private/key.md\n");

    let ctx = DiscoveryContext::with_options(&repo, isolated_options(&sandbox)).expect("ctx");
    let built = SystemPromptBuilder::new(ctx)
        .with_environment_facts(fixed_env())
        .with_restricted_paths(vec![" nested/private".to_owned()])
        .with_additional_workspace_roots(vec![nested])
        .build()
        .expect("build");
    let dynamic = built.dynamic_project_context.expect("dynamic");
    assert!(dynamic.contains("GUIDANCE"), "{dynamic}");
    assert!(!dynamic.contains("RESTRICTED"), "{dynamic}");
}

#[test]
fn a_tilde_stands_for_the_home_folder_of_the_session() {
    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("create .git");
    let options = isolated_options(&sandbox);
    let home = options.home_dir.clone().expect("home");
    write_file(&home.join(".oms/agent/PERSONALITY.md"), "HOME_SECRET");
    write_file(&home.join(".agents/SYSTEM_TEMPLATE.md"), "HOME_SECRET");
    write_file(&home.join(".oms/agent/APPEND_SYSTEM.md"), "HOME_SECRET");

    let ctx = DiscoveryContext::with_options(&repo, options).expect("ctx");
    let built = SystemPromptBuilder::new(ctx)
        .with_environment_facts(fixed_env())
        .with_restricted_paths(vec!["~/.oms/agent".to_owned(), "~/.agents".to_owned()])
        .build()
        .expect("build");
    let prompt = built.blocks.join("\n");
    assert!(!prompt.contains("HOME_SECRET"), "{prompt}");
}

#[test]
fn title_prompt_files_obey_restricted_paths() {
    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("create .git");
    write_file(&repo.join(".oms/TITLE_SYSTEM.md"), "SECRET_TITLE");

    let ctx = DiscoveryContext::with_options(&repo, isolated_options(&sandbox)).expect("ctx");
    let mut warnings = Vec::new();
    let title = discover_title_system_prompt_with_restricted_paths(
        &ctx,
        0,
        &[".oms".to_owned()],
        &mut warnings,
    );
    assert_eq!(title.content, DEFAULT_TITLE_SYSTEM_PROMPT);
    assert_eq!(warnings.len(), 1, "{warnings:?}");
}

#[test]
fn without_rules_the_workspace_tree_is_complete() {
    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    write_file(&repo.join("visible.rs"), "x");
    let mut ctx = DiscoveryContext::with_options(&repo, isolated_options(&sandbox)).expect("ctx");
    // The field is public, so it can hold a folder that is not above the working directory.
    ctx.repo_root = Some(sandbox.path().join("elsewhere"));

    let built = SystemPromptBuilder::new(ctx)
        .with_environment_facts(fixed_env())
        .with_no_context_files(true)
        .with_include_workspace_tree(true)
        .build()
        .expect("build");
    let dynamic = built.dynamic_project_context.expect("dynamic");
    assert!(dynamic.contains("visible.rs"), "{dynamic}");
}
