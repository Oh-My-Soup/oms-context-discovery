//! Integration tests for `[P0-10]` Project Context File Discovery and Recursive `@import`.

use std::fs;

use oms_context_discovery::{
    AtImportConfig, AtImportWarning, ContextDiscoveryConfig, ContextDiscoveryError,
    ContextSourceKind, DEFAULT_MAX_FILE_BYTES, DiscoveryContext, DiscoveryContextOptions,
    MAX_NESTED_AGENTS_MD, RestrictedPathMatcher, SkillDiscoveryConfig, discover_project_context,
    discover_skills, expand_at_imports, expand_at_imports_with_restricted_paths, resolve_skill_uri,
};
use oms_platform_user::canonicalize;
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

#[test]
fn walk_up_stops_strictly_at_git_directory_root() {
    let sandbox = TempDir::new().expect("tempdir");
    let home = sandbox.path().join("home");
    let workspace_parent = home.join("workspace");
    let repo = workspace_parent.join("repo");
    let nested = repo.join("crates").join("app");

    fs::create_dir_all(repo.join(".git")).expect("create .git dir");
    fs::create_dir_all(&nested).expect("create nested dir");

    write_file(&home.join("AGENTS.md"), "HOME_LEAK_MUST_NOT_LOAD");
    write_file(
        &workspace_parent.join("AGENTS.md"),
        "ABOVE_REPO_MUST_NOT_LOAD",
    );
    write_file(&repo.join("AGENTS.md"), "REPO_ROOT_AGENTS");
    write_file(&nested.join("AGENTS.md"), "NESTED_APP_AGENTS");

    let ctx = DiscoveryContext::with_options(
        &nested,
        DiscoveryContextOptions {
            home_dir: Some(home.clone()),
            agent_dir: Some(home.join(".oms").join("agent")),
            extra_ceilings: vec![sandbox.path().to_path_buf()],
            ..DiscoveryContextOptions::default()
        },
    )
    .expect("build discovery context");

    assert_eq!(
        ctx.repo_root.as_deref(),
        Some(canonicalize(&repo).expect("canon").as_path())
    );

    let discovered = discover_project_context(&ctx, &ContextDiscoveryConfig::default())
        .expect("discover context");
    let combined: String = discovered
        .files
        .iter()
        .map(|file| file.content.as_str())
        .collect::<Vec<_>>()
        .join("\n");

    assert!(combined.contains("REPO_ROOT_AGENTS"));
    assert!(combined.contains("NESTED_APP_AGENTS"));
    assert!(!combined.contains("ABOVE_REPO_MUST_NOT_LOAD"));
    assert!(!combined.contains("HOME_LEAK_MUST_NOT_LOAD"));

    // Farthest ancestor (repo root, depth 2) appears before cwd (depth 0).
    assert_eq!(discovered.files.len(), 2);
    assert_eq!(discovered.files[0].content.trim(), "REPO_ROOT_AGENTS");
    assert_eq!(discovered.files[1].content.trim(), "NESTED_APP_AGENTS");
}

#[test]
fn walk_up_stops_strictly_at_git_worktree_file_and_jj_root() {
    let sandbox = TempDir::new().expect("tempdir");

    // Git worktree `.git` regular file case.
    let wt_parent = sandbox.path().join("wt_parent");
    let wt_repo = wt_parent.join("worktree");
    let wt_sub = wt_repo.join("src");
    fs::create_dir_all(&wt_sub).expect("create worktree sub");
    write_file(&wt_parent.join("AGENTS.md"), "ABOVE_WORKTREE_FORBIDDEN");
    write_file(&wt_repo.join(".git"), "gitdir: /some/real/git/dir\n");
    write_file(&wt_repo.join("AGENTS.md"), "WORKTREE_ROOT_CONTEXT");

    let wt_ctx =
        DiscoveryContext::with_options(&wt_sub, isolated_options(&sandbox)).expect("worktree ctx");
    let wt_found =
        discover_project_context(&wt_ctx, &ContextDiscoveryConfig::default()).expect("discover");
    assert_eq!(wt_found.files.len(), 1);
    assert_eq!(wt_found.files[0].content.trim(), "WORKTREE_ROOT_CONTEXT");

    // Jujutsu `.jj` directory case.
    let jj_parent = sandbox.path().join("jj_parent");
    let jj_repo = jj_parent.join("jj-repo");
    let jj_sub = jj_repo.join("pkg");
    fs::create_dir_all(jj_repo.join(".jj")).expect("create .jj");
    fs::create_dir_all(&jj_sub).expect("create jj sub");
    write_file(&jj_parent.join("AGENTS.md"), "ABOVE_JJ_FORBIDDEN");
    write_file(&jj_repo.join("AGENTS.md"), "JJ_ROOT_CONTEXT");

    let jj_ctx =
        DiscoveryContext::with_options(&jj_sub, isolated_options(&sandbox)).expect("jj ctx");
    let jj_found =
        discover_project_context(&jj_ctx, &ContextDiscoveryConfig::default()).expect("discover");
    assert_eq!(jj_found.files.len(), 1);
    assert_eq!(jj_found.files[0].content.trim(), "JJ_ROOT_CONTEXT");
}

#[test]
fn walk_up_without_vcs_root_never_escapes_into_home_or_temp_ceiling() {
    let sandbox = TempDir::new().expect("tempdir");
    let synthetic_home = sandbox.path().join("synthetic_home");
    let scratch = synthetic_home.join("scratch").join("deep");
    fs::create_dir_all(&scratch).expect("create scratch");

    write_file(&synthetic_home.join("AGENTS.md"), "HOME_AGENTS_FORBIDDEN");
    write_file(
        &synthetic_home.join(".oms").join("AGENTS.md"),
        "HOME_OMS_FORBIDDEN",
    );
    write_file(&scratch.join("CLAUDE.md"), "SCRATCH_LOCAL_CLAUDE");

    let ctx = DiscoveryContext::with_options(
        &scratch,
        DiscoveryContextOptions {
            home_dir: Some(synthetic_home.clone()),
            extra_ceilings: vec![sandbox.path().to_path_buf()],
            ..DiscoveryContextOptions::default()
        },
    )
    .expect("scratch ctx");

    assert!(ctx.repo_root.is_none());
    let discovered =
        discover_project_context(&ctx, &ContextDiscoveryConfig::default()).expect("discover");
    assert_eq!(discovered.files.len(), 1);
    assert_eq!(discovered.files[0].content.trim(), "SCRATCH_LOCAL_CLAUDE");

    // When cwd IS home itself, zero project context files are loaded.
    let home_ctx = DiscoveryContext::with_options(
        &synthetic_home,
        DiscoveryContextOptions {
            home_dir: Some(synthetic_home.clone()),
            extra_ceilings: vec![sandbox.path().to_path_buf()],
            ..DiscoveryContextOptions::default()
        },
    )
    .expect("home ctx");
    let home_found =
        discover_project_context(&home_ctx, &ContextDiscoveryConfig::default()).expect("discover");
    assert_eq!(home_found.files.len(), 0);
}

#[test]
fn discovers_builtin_config_dirs_additive_extra_files_and_nested_agents_md() {
    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("create .git");

    write_file(&repo.join("AGENTS.md"), "Root AGENTS policy.");
    write_file(&repo.join("CLAUDE.md"), "Root CLAUDE policy.");
    write_file(&repo.join(".oms").join("AGENTS.md"), "OMS config policy.");
    write_file(
        &repo.join(".claude").join("CLAUDE.md"),
        "Claude config policy.",
    );
    write_file(
        &repo.join(".agents").join("AGENTS.md"),
        "Agents config policy.",
    );
    write_file(&repo.join("AGENTS.local.md"), "Local additive override.");
    write_file(&repo.join(".gitignore"), "ignored_dir/\n");
    write_file(
        &repo.join("packages").join("api").join("AGENTS.md"),
        "API subpackage instructions",
    );
    write_file(
        &repo.join("packages").join("web").join("AGENTS.md"),
        "Web subpackage instructions",
    );
    write_file(
        &repo.join("ignored_dir").join("AGENTS.md"),
        "Ignored subpackage instructions",
    );

    let ctx = DiscoveryContext::with_options(&repo, isolated_options(&sandbox)).expect("repo ctx");

    let config = ContextDiscoveryConfig {
        extra_files: vec!["AGENTS.local.md".to_owned()],
        ..ContextDiscoveryConfig::default()
    };
    let discovered = discover_project_context(&ctx, &config).expect("discover context");

    assert_eq!(discovered.files.len(), 6);
    assert!(
        discovered
            .files
            .iter()
            .any(|file| file.source_kind == ContextSourceKind::ExtraContextFile && file.additive)
    );
    assert_eq!(
        discovered.nested_agents_md,
        vec![
            "packages/api/AGENTS.md".to_owned(),
            "packages/web/AGENTS.md".to_owned(),
        ]
    );

    // Invalid extra filename containing path traversal is rejected fail-closed.
    let bad_config = ContextDiscoveryConfig {
        extra_files: vec!["../secret.md".to_owned()],
        ..ContextDiscoveryConfig::default()
    };
    let err = discover_project_context(&ctx, &bad_config).expect_err("must reject traversal");
    assert!(matches!(
        err,
        ContextDiscoveryError::InvalidConfiguration {
            field: "extra_files",
            ..
        }
    ));
}

#[test]
fn deduplicates_ancestor_file_when_closer_file_contains_its_paragraph_blocks() {
    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    let sub = repo.join("sub");
    fs::create_dir_all(repo.join(".git")).expect("create .git");
    fs::create_dir_all(&sub).expect("create sub");

    write_file(
        &repo.join("AGENTS.md"),
        "Shared paragraph one.\n\nShared paragraph two.",
    );
    write_file(
        &sub.join("AGENTS.md"),
        "Local header.\n\nShared paragraph one.\n\nShared paragraph two.\n\nLocal footer.",
    );

    let ctx = DiscoveryContext::with_options(&sub, isolated_options(&sandbox)).expect("sub ctx");

    let discovered =
        discover_project_context(&ctx, &ContextDiscoveryConfig::default()).expect("discover");
    assert_eq!(discovered.files.len(), 1);
    assert!(discovered.files[0].content.contains("Local header."));
}

#[test]
fn at_import_expands_nested_files_and_skips_code_fences_inline_code_and_emails() {
    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("create .git");

    write_file(&repo.join("docs").join("shared.md"), "SHARED_CONTENT");
    write_file(&repo.join("docs").join("my notes.md"), "SPACE_PATH_CONTENT");
    write_file(
        &repo.join("sub").join("child.md"),
        "CHILD_START @../docs/shared.md CHILD_END",
    );
    let root_agents = repo.join("AGENTS.md");
    let root_text = "\
Intro email user@example.com and git@github.com:org/repo stay intact.
See @sub/child.md.
Also @docs/my\\ notes.md!
Inline `@docs/shared.md` and ``@docs/shared.md`` must stay literal.
```markdown
@docs/shared.md
```
~~~text
@sub/child.md
~~~
";
    write_file(&root_agents, root_text);

    let expanded = expand_at_imports(root_text, &root_agents, &repo, AtImportConfig::default())
        .expect("expand imports");

    assert!(expanded.content.contains("user@example.com"));
    assert!(expanded.content.contains("git@github.com:org/repo"));
    assert!(
        expanded
            .content
            .contains("See CHILD_START SHARED_CONTENT CHILD_END.")
    );
    assert!(expanded.content.contains("Also SPACE_PATH_CONTENT!"));
    assert!(
        expanded
            .content
            .contains("Inline `@docs/shared.md` and ``@docs/shared.md``")
    );
    assert!(
        expanded
            .content
            .contains("```markdown\n@docs/shared.md\n```")
    );
    assert!(expanded.content.contains("~~~text\n@sub/child.md\n~~~"));
    assert_eq!(expanded.expansions, 3);
    assert_eq!(expanded.warnings.len(), 0);
}

#[test]
fn at_import_enforces_max_depth_cycle_detection_and_byte_bounds() {
    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("create .git");

    // Depth chain of 7 files (0 -> 1 -> 2 -> 3 -> 4 -> 5 -> 6): max_depth 5 stops at level 5.
    write_file(&repo.join("f1.md"), "L1 @f2.md");
    write_file(&repo.join("f2.md"), "L2 @f3.md");
    write_file(&repo.join("f3.md"), "L3 @f4.md");
    write_file(&repo.join("f4.md"), "L4 @f5.md");
    write_file(&repo.join("f5.md"), "L5 @f6.md");
    write_file(&repo.join("f6.md"), "L6_BEYOND_DEPTH");
    let entry = repo.join("AGENTS.md");
    write_file(&entry, "L0 @f1.md");

    let depth_res = expand_at_imports("L0 @f1.md", &entry, &repo, AtImportConfig::default())
        .expect("expand depth chain");
    assert!(depth_res.content.contains("L5 @f6.md"));
    assert!(!depth_res.content.contains("L6_BEYOND_DEPTH"));
    assert!(depth_res.warnings.iter().any(|warning| matches!(
        warning,
        AtImportWarning::MaxDepthReached { max_depth: 5, .. }
    )));

    // Cycle detection: a -> b -> a breaks cleanly; diamond a -> (b, c) -> leaf expands both.
    write_file(&repo.join("cycle_a.md"), "A @cycle_b.md");
    write_file(&repo.join("cycle_b.md"), "B @cycle_a.md");
    let cycle_res = expand_at_imports("ROOT @cycle_a.md", &entry, &repo, AtImportConfig::default())
        .expect("expand cycle");
    assert!(cycle_res.content.contains("ROOT A B @cycle_a.md"));
    assert!(
        cycle_res
            .warnings
            .iter()
            .any(|warning| matches!(warning, AtImportWarning::CycleDetected { .. }))
    );

    write_file(&repo.join("leaf.md"), "LEAF_OK");
    write_file(&repo.join("left.md"), "L: @leaf.md");
    write_file(&repo.join("right.md"), "R: @leaf.md");
    let diamond = expand_at_imports(
        "@left.md and @right.md",
        &entry,
        &repo,
        AtImportConfig::default(),
    )
    .expect("expand diamond");
    assert_eq!(diamond.content, "L: LEAF_OK and R: LEAF_OK");

    // Total byte bound CS-37.
    write_file(&repo.join("huge.md"), &"X".repeat(2_048));
    let bounded = expand_at_imports(
        "Start @huge.md End",
        &entry,
        &repo,
        AtImportConfig {
            max_total_bytes: 128,
            ..AtImportConfig::default()
        },
    )
    .expect("expand bounded");
    assert_eq!(bounded.content, "Start @huge.md End");
    assert!(bounded.warnings.iter().any(|warning| matches!(
        warning,
        AtImportWarning::TotalBytesLimitExceeded {
            max_total_bytes: 128,
            ..
        }
    )));
}

#[test]
fn at_import_blocks_workspace_escapes_and_home_tilde() {
    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("create .git");
    let outside = sandbox.path().join("secret.txt");
    write_file(&outside, "TOP_SECRET_OUTSIDE_DATA");
    let entry = repo.join("AGENTS.md");

    let text = format!(
        "Rel @../secret.txt\nTilde @~/.ssh/config\nAbs @{}\n",
        outside.display()
    );
    let result = expand_at_imports(&text, &entry, &repo, AtImportConfig::default())
        .expect("expand with escapes");

    assert!(!result.content.contains("TOP_SECRET_OUTSIDE_DATA"));
    assert!(result.content.contains("@../secret.txt"));
    assert!(result.content.contains("@~/.ssh/config"));
    assert!(
        result
            .warnings
            .iter()
            .filter(|warning| matches!(warning, AtImportWarning::OutsideWorkspace { .. }))
            .count()
            >= 2
    );
}

#[cfg(unix)]
#[test]
fn context_discovery_and_at_import_block_symlinks_escaping_workspace() {
    use std::os::unix::fs::symlink;

    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("create .git");

    let outside = sandbox.path().join("outside_secret.md");
    write_file(&outside, "SYMLINK_LEAK_PAYLOAD");

    // Symlinked AGENTS.md pointing outside repo.
    symlink(&outside, repo.join("AGENTS.md")).expect("symlink AGENTS.md");
    // Real CLAUDE.md importing a symlink pointing outside repo.
    symlink(&outside, repo.join("link.md")).expect("symlink link.md");
    write_file(&repo.join("CLAUDE.md"), "Check @link.md safely.");

    let ctx = DiscoveryContext::with_options(&repo, isolated_options(&sandbox)).expect("repo ctx");

    let discovered =
        discover_project_context(&ctx, &ContextDiscoveryConfig::default()).expect("discover");
    assert_eq!(discovered.files.len(), 1);
    assert!(discovered.files[0].content.contains("@link.md"));
    assert!(
        !discovered
            .files
            .iter()
            .any(|file| file.content.contains("SYMLINK_LEAK_PAYLOAD"))
    );
    assert!(
        discovered
            .warnings
            .iter()
            .any(|warning| warning.contains("AGENTS.md") || warning.contains("link.md"))
    );
}

#[cfg(unix)]
#[test]
fn at_import_blocks_symlinked_intermediate_directory_escape() {
    use std::os::unix::fs::symlink;

    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    let outside_dir = sandbox.path().join("outside_dir");
    fs::create_dir_all(repo.join(".git")).expect("create .git");
    write_file(&outside_dir.join("secret.md"), "DIR_SYMLINK_SECRET");
    symlink(&outside_dir, repo.join("linked_dir")).expect("symlink dir");

    let entry = repo.join("AGENTS.md");
    let expanded = expand_at_imports(
        "Read @linked_dir/secret.md here",
        &entry,
        &repo,
        AtImportConfig::default(),
    )
    .expect("expand");

    assert!(!expanded.content.contains("DIR_SYMLINK_SECRET"));
    assert!(expanded.content.contains("@linked_dir/secret.md"));
    assert!(
        expanded
            .warnings
            .iter()
            .any(|warning| matches!(warning, AtImportWarning::SymlinkOrConfinementBlocked { .. }))
    );
}

#[test]
fn at_import_enforces_expansion_count_cap_and_extra_files_dedupe_against_builtins() {
    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("create .git");
    write_file(&repo.join("tiny.md"), "OK");
    write_file(&repo.join("AGENTS.md"), "Single canonical agents file");

    let entry = repo.join("AGENTS.md");
    let capped = expand_at_imports(
        "@tiny.md @tiny.md @tiny.md",
        &entry,
        &repo,
        AtImportConfig {
            max_expansions: 2,
            ..AtImportConfig::default()
        },
    )
    .expect("expand with cap");
    assert_eq!(capped.content, "OK OK @tiny.md");
    assert_eq!(capped.expansions, 2);
    assert!(capped.warnings.iter().any(|warning| matches!(
        warning,
        AtImportWarning::ExpansionLimitExceeded {
            max_expansions: 2,
            ..
        }
    )));

    // Specifying `AGENTS.md` in `extra_files` does not duplicate the already-loaded canonical path.
    let ctx = DiscoveryContext::with_options(&repo, isolated_options(&sandbox)).expect("ctx");
    let discovered = discover_project_context(
        &ctx,
        &ContextDiscoveryConfig {
            extra_files: vec!["AGENTS.md".to_owned()],
            ..ContextDiscoveryConfig::default()
        },
    )
    .expect("discover");
    assert_eq!(discovered.files.len(), 1);
}

#[test]
fn exclude_agents_md_filters_before_containment_deduplication() {
    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    let sub = repo.join("sub");
    fs::create_dir_all(repo.join(".git")).expect("create .git");
    fs::create_dir_all(&sub).expect("create sub");

    write_file(&repo.join("CLAUDE.md"), "Shared ancestor Claude guidance.");
    write_file(
        &sub.join("AGENTS.md"),
        "Local agents intro.\n\nShared ancestor Claude guidance.\n\nLocal agents footer.",
    );

    let ctx = DiscoveryContext::with_options(&sub, isolated_options(&sandbox)).expect("ctx");

    // With AGENTS.md enabled, closer AGENTS.md contains ancestor CLAUDE.md and deduplicates it.
    let with_agents =
        discover_project_context(&ctx, &ContextDiscoveryConfig::default()).expect("discover");
    assert_eq!(with_agents.files.len(), 1);
    assert!(with_agents.files[0].content.contains("Local agents intro."));

    // With exclude_agents_md enabled (subagents), AGENTS.md is filtered BEFORE deduplication so
    // ancestor CLAUDE.md is preserved instead of being dropped.
    let subagent = discover_project_context(
        &ctx,
        &ContextDiscoveryConfig {
            exclude_agents_md: true,
            ..ContextDiscoveryConfig::default()
        },
    )
    .expect("discover subagent");
    assert_eq!(subagent.files.len(), 1);
    assert_eq!(
        subagent.files[0].content.trim(),
        "Shared ancestor Claude guidance."
    );
}

#[test]
fn at_import_with_restricted_paths_blocks_direct_transitive_and_case_variant_targets() {
    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("create .git");

    write_file(&repo.join("private/four.md"), "PRIVATE_CASE_SECRET_444");
    write_file(&repo.join("secrets/one.md"), "SECRETS_DIR_SECRET_111");
    write_file(&repo.join("secrets2/allowed.md"), "SIBLING_ALLOWED_222");
    write_file(
        &repo.join("docs/public.md"),
        "PUBLIC_DOC_TEXT\n@../private/four.md\n",
    );
    let entry = repo.join("AGENTS.md");
    let canonical_private_file = canonicalize(&repo.join("private/four.md"))
        .expect("canonicalize private file")
        .to_string_lossy()
        .replace('\\', "/");
    let canonical_private_token = canonical_private_file
        .strip_prefix("//?/")
        .unwrap_or(&canonical_private_file)
        .replace(' ', "\\ ");
    let root_text = format!(
        "Intro\n@private/four.md\n@secrets/one.md\n@docs/public.md\n@secrets2/allowed.md\n@{canonical_private_token}\n"
    );
    write_file(&entry, &root_text);

    let restricted = vec!["Private".to_owned(), "Secrets".to_owned()];
    let expanded = expand_at_imports_with_restricted_paths(
        &root_text,
        &entry,
        &repo,
        AtImportConfig::default(),
        &restricted,
    )
    .expect("expand with restricted paths");

    assert!(
        !expanded.content.contains("PRIVATE_CASE_SECRET_444"),
        "case-variant restricted file leaked: {}",
        expanded.content
    );
    assert!(
        !expanded.content.contains("SECRETS_DIR_SECRET_111"),
        "restricted secrets file leaked: {}",
        expanded.content
    );
    assert!(expanded.content.contains("PUBLIC_DOC_TEXT"));
    assert!(expanded.content.contains("SIBLING_ALLOWED_222"));

    let restricted_warnings: Vec<&str> = expanded
        .warnings
        .iter()
        .filter_map(|warning| match warning {
            AtImportWarning::RestrictedPath { rel_path, .. } => Some(rel_path.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(
        restricted_warnings.len(),
        4,
        "expected 4 RestrictedPath warnings (direct private, direct secrets, transitive private, absolute private), got: {:?}",
        expanded.warnings
    );
}

#[test]
fn discover_project_context_filters_restricted_files_imports_and_nested_agents_md() {
    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("create .git");

    write_file(&repo.join("private/four.md"), "PRIVATE_SECRET_BODY");
    write_file(&repo.join("secrets/AGENTS.md"), "RESTRICTED_NESTED_AGENTS");
    write_file(&repo.join("public/AGENTS.md"), "PUBLIC_NESTED_AGENTS");
    write_file(&repo.join("docs/guide.md"), "PUBLIC_GUIDE");
    write_file(
        &repo.join("AGENTS.md"),
        "# Repo\n@private/four.md\n@docs/guide.md\n",
    );

    let ctx = DiscoveryContext::with_options(&repo, isolated_options(&sandbox)).expect("ctx");
    let discovered = discover_project_context(
        &ctx,
        &ContextDiscoveryConfig {
            restricted_paths: vec!["Private".to_owned(), "Secrets".to_owned()],
            ..ContextDiscoveryConfig::default()
        },
    )
    .expect("discover with restricted paths");

    assert_eq!(discovered.files.len(), 1);
    assert!(discovered.files[0].content.contains("PUBLIC_GUIDE"));
    assert!(!discovered.files[0].content.contains("PRIVATE_SECRET_BODY"));
    assert!(
        discovered
            .warnings
            .iter()
            .any(|warning| warning.contains("restricted_paths")),
        "expected restricted_paths warning, got: {:?}",
        discovered.warnings
    );
    assert_eq!(
        discovered.nested_agents_md,
        vec!["public/AGENTS.md".to_owned()],
        "restricted nested AGENTS.md must be omitted"
    );

    // When `cwd` itself is inside a restricted directory (even with differing case), its own
    // AGENTS.md must be skipped unread with a warning.
    let restricted_cwd_ctx =
        DiscoveryContext::with_options(repo.join("secrets"), isolated_options(&sandbox))
            .expect("restricted cwd ctx");
    let from_restricted = discover_project_context(
        &restricted_cwd_ctx,
        &ContextDiscoveryConfig {
            restricted_paths: vec!["Secrets".to_owned()],
            ..ContextDiscoveryConfig::default()
        },
    )
    .expect("discover from restricted cwd");
    assert!(
        !from_restricted
            .files
            .iter()
            .any(|file| file.content.contains("RESTRICTED_NESTED_AGENTS")),
        "context file inside restricted directory must never be loaded"
    );
    assert!(
        from_restricted
            .warnings
            .iter()
            .any(|warning| warning.contains("restricted_paths")),
        "expected warning for skipped context file: {:?}",
        from_restricted.warnings
    );
}

#[test]
fn restricted_paths_fail_closed_on_parent_traversal_and_match_absolute_case_variants() {
    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("create .git");
    write_file(&repo.join("private/four.md"), "ABS_PRIVATE_SECRET");
    write_file(&repo.join("docs/public.md"), "PUBLIC_CONTENT");
    let entry = repo.join("AGENTS.md");
    let text = "@private/four.md\n@docs/public.md\n";
    write_file(&entry, text);

    // Absolute restricted path with different segment casing blocks `@private/four.md` while
    // allowing `@docs/public.md`.
    let abs_private = repo.join("Private").to_string_lossy().into_owned();
    let abs_res = expand_at_imports_with_restricted_paths(
        text,
        &entry,
        &repo,
        AtImportConfig::default(),
        &[abs_private],
    )
    .expect("expand with absolute restricted path");
    assert!(!abs_res.content.contains("ABS_PRIVATE_SECRET"));
    assert!(abs_res.content.contains("PUBLIC_CONTENT"));
    assert!(
        abs_res
            .warnings
            .iter()
            .any(|warning| matches!(warning, AtImportWarning::RestrictedPath { .. }))
    );

    // Uncomparable `..` entry fails closed across every import.
    let traversal_res = expand_at_imports_with_restricted_paths(
        text,
        &entry,
        &repo,
        AtImportConfig::default(),
        &["../outside".to_owned()],
    )
    .expect("expand with traversal restricted entry");
    assert!(!traversal_res.content.contains("ABS_PRIVATE_SECRET"));
    assert!(!traversal_res.content.contains("PUBLIC_CONTENT"));
    assert_eq!(traversal_res.expansions, 0);
}

fn restricts(entry: &str, rel_path: &str) -> bool {
    let root = std::env::temp_dir().join("oms-restricted-matcher-root");
    RestrictedPathMatcher::new(&root, &[entry.to_owned()]).is_restricted_relative(rel_path)
}

#[test]
fn an_entry_restricts_at_least_what_its_text_can_mean() {
    for (entry, path) in [
        ("**/secrets", "secrets/one.md"),
        ("**/secrets", "a/b/secrets/one.md"),
        ("**/*.pem", "root.pem"),
        ("{secrets/a,private/b}", "secrets/a"),
        ("docs/{a,../secrets}", "secrets/a"),
        ("docs/**/keys", "docs/a/b/keys/one.md"),
        ("app/[id]", "app/[id]/page.md"),
        // Not a pattern, but a name that starts with a space.
        (" private", " private/one.md"),
        (" private", "private/one.md"),
    ] {
        assert!(restricts(entry, path), "`{entry}` must restrict `{path}`");
    }
}

#[test]
fn a_wildcard_entry_matches_names_and_not_whole_folders() {
    for (entry, restricted, open) in [
        ("*.env", "prod.env", "AGENTS.md"),
        ("*.env", "deploy/PROD.env", "deploy/readme.md"),
        (".env*", ".env.local/x", ".oms/SYSTEM.md"),
        ("*.{env,pem}", "keys/root.pem", "keys/readme.md"),
        ("config/*.env", "config/prod.env", "config/readme.md"),
        (
            "docs/private-?.md",
            "docs/private-1.md",
            "docs/private-10.md",
        ),
        ("docs/**/keys", "docs/keys", "docs/readme.md"),
        ("docs/**.env", "docs/a/prod.env", "docs/readme.md"),
        ("docs/a**b", "docs/a1/x/b", "docs/readme.md"),
        ("app/[id]/key.md", "app/[id]/key.md", "app/[id]/page.md"),
        ("app/[id]/key.md", "app/i/key.md", "app/users/key.md"),
        ("log[!a]", "logB", "loga"),
        ("a[b", "a[b/x", "ab"),
        // An accent can be a character of its own.
        ("caf?.md", "cafe\u{301}.md", "tea.md"),
        // Malformed, so it is not certain what it matches.
        ("docs/[*", "docs/x", "src/x"),
    ] {
        assert!(restricts(entry, restricted), "`{entry}`: `{restricted}`");
        assert!(!restricts(entry, open), "`{entry}` must leave `{open}`");
    }
}

#[cfg(windows)]
#[test]
fn windows_entries_without_a_certain_drive_restrict_everything() {
    for entry in [
        "/secrets",
        r"\secrets",
        "~/C:/secrets",
        r"\\server\share\secrets",
    ] {
        assert!(restricts(entry, "public/readme.md"), "{entry}");
    }
}

#[cfg(windows)]
#[test]
fn a_pattern_finds_the_other_windows_names_of_a_file() {
    for path in ["prod.env.", "prod.env ", "prod.env::$DATA", "PROD~1.ENV"] {
        assert!(restricts("*.env", path), "{path}");
    }
}

#[test]
fn paths_that_cannot_be_compared_count_as_restricted() {
    for path in [
        "a/../secrets/one.md",
        "secrets\\one.md",
        "secrets\0/one.md",
        "/repo/secrets/one.md",
    ] {
        assert!(restricts("secrets", path), "{path:?}");
    }
    assert!(!restricts("secrets", "./public//readme.md"));

    // Without an absolute root nothing says whether the file is below the absolute entry.
    let entry = std::env::temp_dir().join("secrets");
    let matcher = RestrictedPathMatcher::new(
        std::path::Path::new("no-such-relative-root"),
        &[entry.to_string_lossy().into_owned()],
    );
    assert!(matcher.is_restricted_relative("secrets/one.md"));
}

/// Link the folder `parent/name` to `target`. A junction needs no special rights on Windows.
fn link_folder(target: &std::path::Path, parent: &std::path::Path, name: &str) {
    let target = canonicalize(target).expect("canonicalize target");
    let link = canonicalize(parent)
        .expect("canonicalize parent")
        .join(name);

    #[cfg(unix)]
    std::os::unix::fs::symlink(target, link).expect("create symlink");

    #[cfg(windows)]
    {
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .args([link, target])
            .stdout(std::process::Stdio::null())
            .status()
            .expect("run mklink");
        assert!(status.success(), "mklink failed: {status}");
    }
}

#[test]
fn a_restricted_link_restricts_the_folder_it_points_to() {
    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    write_file(&repo.join("data/real/key.md"), "LINKED_SECRET");
    write_file(&repo.join("data/public.md"), "PUBLIC_DATA");
    link_folder(&repo.join("data/real"), &repo, "secrets");

    let expanded = expand_at_imports_with_restricted_paths(
        "@data/real/key.md @data/public.md",
        &repo.join("AGENTS.md"),
        &repo,
        AtImportConfig::default(),
        &["secrets".to_owned()],
    )
    .expect("expand");
    assert_eq!(expanded.content, "@data/real/key.md PUBLIC_DATA");
}

#[test]
fn no_link_leads_from_a_skill_to_a_restricted_file() {
    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("create .git");
    let skill = repo.join(".oms/skills/helper");
    write_file(
        &skill.join("SKILL.md"),
        "---\ndescription: Helps\n---\nBody.",
    );
    write_file(&skill.join("private/key.txt"), "KEY");
    write_file(&repo.join("secrets/key.txt"), "KEY");
    // One restricted name is a link into the skill, and one link leads out of the skill.
    link_folder(&skill.join("private"), &repo, "vault");
    link_folder(&repo.join("secrets"), &skill, "shared");

    let ctx = DiscoveryContext::with_options(&repo, isolated_options(&sandbox)).expect("ctx");
    let skills = discover_skills(&ctx, &SkillDiscoveryConfig::default()).skills;
    let restricted = RestrictedPathMatcher::new(
        ctx.workspace_root(),
        &["vault".to_owned(), "secrets".to_owned()],
    );
    for uri in [
        "skill://helper/private/key.txt",
        "skill://helper/shared/key.txt",
    ] {
        let result = resolve_skill_uri(uri, &skills, &restricted, DEFAULT_MAX_FILE_BYTES);
        assert!(
            matches!(
                result,
                Err(ContextDiscoveryError::PathConfinementViolation { .. })
            ),
            "{uri}: {result:?}"
        );
    }
    resolve_skill_uri(
        "skill://helper",
        &skills,
        &restricted,
        DEFAULT_MAX_FILE_BYTES,
    )
    .expect("a skill that is not restricted");
}

#[test]
fn a_link_is_found_by_every_spelling_of_its_entry() {
    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    write_file(&repo.join("vault/key.md"), "LINKED_SECRET");
    fs::create_dir_all(repo.join("links")).expect("create folder");
    link_folder(&repo.join("vault"), &repo.join("links"), "caf\u{e9}");

    for entry in [
        "links/cafe\u{301}",
        "links/c*",
        "LINKS/*/key.md",
        "l*/caf\u{e9}/**/key.md",
    ] {
        let expanded = expand_at_imports_with_restricted_paths(
            "@vault/key.md",
            &repo.join("AGENTS.md"),
            &repo,
            AtImportConfig::default(),
            &[entry.to_owned()],
        )
        .expect("expand");
        assert_eq!(expanded.content, "@vault/key.md", "{entry}");
    }
}

#[test]
fn failed_imports_are_bounded_per_document() {
    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    write_file(&repo.join("present.md"), "PRESENT");
    let text = format!("{}@present.md", "@missing.md ".repeat(5_000));

    let expanded = expand_at_imports(
        &text,
        &repo.join("AGENTS.md"),
        &repo,
        AtImportConfig::default(),
    )
    .expect("expand");
    assert_eq!(expanded.content, text);
    assert!(
        expanded.warnings.len() < 1_000,
        "{} warnings",
        expanded.warnings.len()
    );
    assert!(matches!(
        expanded.warnings.last(),
        Some(AtImportWarning::ExpansionLimitExceeded { .. })
    ));
}

#[test]
fn restricted_nested_agents_files_do_not_use_up_the_limit() {
    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("create .git");
    for number in 0..=MAX_NESTED_AGENTS_MD {
        write_file(&repo.join(format!("hidden/{number}/AGENTS.md")), "x");
    }
    write_file(&repo.join("open/AGENTS.md"), "x");

    let ctx = DiscoveryContext::with_options(&repo, isolated_options(&sandbox)).expect("ctx");
    let discovered = discover_project_context(
        &ctx,
        &ContextDiscoveryConfig {
            restricted_paths: vec!["hidden".to_owned()],
            ..ContextDiscoveryConfig::default()
        },
    )
    .expect("discover");
    assert_eq!(discovered.nested_agents_md, ["open/AGENTS.md"]);
}
