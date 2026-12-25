//! Integration tests for `[P0-12]` Rules Discovery, Bucketing, Bundled Defaults,
//! and Confined `rule://<name>` URI Resolution.

use std::fs;

use oms_context_discovery::{
    BUILTIN_RULE_SOURCES, BucketRulesOptions, ContextDiscoveryError, DiscoveryContext,
    DiscoveryContextOptions, RestrictedPathMatcher, RuleDiscoveryConfig, RuleInterruptMode,
    RuleProvider, RuleRepeatMode, bucket_rules, discover_rules, format_domain_rules_section,
    format_generic_rules_section, resolve_rule_uri,
};
#[cfg(unix)]
use oms_context_discovery::{DiscoveryLevel, Rule, parse_rule_markdown};
use regex::RegexBuilder;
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
fn restricted_rules_are_not_loaded_and_cannot_be_read() {
    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("create .git");
    write_file(&repo.join(".oms/rules/secret.md"), "SECRET");
    write_file(&repo.join(".oms/rules/open.md"), "OPEN");
    write_file(&repo.join(".oms/RULES.md"), "STICKY");

    let ctx = DiscoveryContext::with_options(&repo, isolated_options(&sandbox)).expect("ctx");
    let restricted_paths = vec![
        ".oms/rules/secret.md".to_owned(),
        ".oms/RULES.md".to_owned(),
    ];
    let restricted = RestrictedPathMatcher::new(ctx.workspace_root(), &restricted_paths);

    let discovered = discover_rules(
        &ctx,
        &RuleDiscoveryConfig {
            restricted_paths,
            ..RuleDiscoveryConfig::default()
        },
    );
    let from_disk: Vec<&str> = discovered
        .rules
        .iter()
        .filter(|rule| rule.source_path.is_some())
        .map(|rule| rule.name.as_str())
        .collect();
    assert_eq!(from_disk, ["open"]);

    // The resolver decides on its own, also if a caller hands it every rule.
    let every_rule = discover_rules(&ctx, &RuleDiscoveryConfig::default()).rules;
    for uri in ["rule://secret", "rule://RULES@project"] {
        let result = resolve_rule_uri(uri, &every_rule, &restricted);
        assert!(
            matches!(
                result,
                Err(ContextDiscoveryError::PathConfinementViolation { .. })
            ),
            "{uri}: {result:?}"
        );
    }
    for uri in ["rule://open", "rule://sec-path-confinement"] {
        resolve_rule_uri(uri, &every_rule, &restricted).expect(uri);
    }
}

#[test]
fn discovers_rules_parses_frontmatter_and_overrides_bundled_defaults() {
    let sandbox = TempDir::new().expect("tempdir");
    let home = sandbox.path().join("home");
    let agent_dir = home.join(".oms").join("agent");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("create .git");

    // Project TTSR rule with full frontmatter fields.
    write_file(
        &repo.join(".oms/rules/no-println.md"),
        "---\nenabled: true\ndescription: Avoid println in library crates\ncondition: \"println!\"\nscope: \"tool:edit(*.rs), tool:write(*.rs)\"\nagents: [main, \"worker-*\"]\ninterruptMode: tool-only\nrepeatMode: after-gap\n---\nUse structured tracing instead of `println!`.",
    );
    // Disabled rule MUST be omitted during discovery.
    write_file(
        &repo.join(".oms/rules/disabled-rule.md"),
        "---\nenabled: false\ndescription: Should not load\n---\nDisabled body.",
    );
    // Project always-apply rule.
    write_file(
        &repo.join(".agents/rules/always-clean.md"),
        "---\nalwaysApply: true\ndescription: Always keep code clean\n---\nAlways keep functions cohesive and bounded.",
    );
    // Sticky .oms/RULES.md is forced alwaysApply even without frontmatter.
    write_file(
        &repo.join(".oms/RULES.md"),
        "Sticky project invariant: fail closed on invalid input.",
    );
    // On-demand domain rule.
    write_file(
        &repo.join(".agents/rules/sql-migrations.md"),
        "---\ndescription: SQLite migration conventions\nglobs:\n  - \"migrations/*.sql\"\n---\nEvery migration must be idempotent and transactional.",
    );
    // Override a bundled default rule (`rs-box-leak`) at project level.
    write_file(
        &repo.join(".oms/rules/rs-box-leak.md"),
        "---\ndescription: Project custom Box::leak policy\ncondition: \"Box::leak\"\nscope: \"tool:edit(*.rs)\"\n---\nCustom project Box::leak body.",
    );
    // Condition shorthand using file glob (`*.go`) infers edit/write scope + catch-all `.*`.
    write_file(
        &agent_dir.join("rules/go-shorthand.md"),
        "---\ncondition: \"*.go\"\n---\nFollow Go formatting conventions.",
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

    let discovered = discover_rules(&ctx, &RuleDiscoveryConfig::default());

    assert!(
        !discovered
            .rules
            .iter()
            .any(|rule| rule.name == "disabled-rule")
    );

    let no_println = discovered
        .rules
        .iter()
        .find(|rule| rule.name == "no-println")
        .expect("no-println");
    assert_eq!(no_println.interrupt_mode, Some(RuleInterruptMode::ToolOnly));
    assert_eq!(no_println.repeat_mode, Some(RuleRepeatMode::AfterGap));
    assert_eq!(
        no_println.scope,
        vec!["tool:edit(*.rs)", "tool:write(*.rs)"]
    );
    assert_eq!(no_println.agents, vec!["main", "worker-*"]);

    // Bundled `rs-box-leak` was overridden by project native rule.
    let box_leak = discovered
        .rules
        .iter()
        .find(|rule| rule.name == "rs-box-leak")
        .expect("rs-box-leak");
    assert_eq!(box_leak.provider, RuleProvider::Native);
    assert_eq!(box_leak.content, "Custom project Box::leak body.");

    // Sticky `.oms/RULES.md` loaded as `RULES@project` with `always_apply == true`.
    let sticky = discovered
        .rules
        .iter()
        .find(|rule| rule.name == "RULES@project")
        .expect("sticky RULES@project");
    assert!(sticky.always_apply);

    // Glob shorthand condition inferred scope + `.*`.
    let go_short = discovered
        .rules
        .iter()
        .find(|rule| rule.name == "go-shorthand")
        .expect("go-shorthand");
    assert_eq!(go_short.condition, vec![".*"]);
    assert_eq!(go_short.scope, vec!["tool:edit(*.go)", "tool:write(*.go)"]);
}

#[test]
fn bucket_rules_separates_buckets_filters_agents_and_deduplicates_against_agents_md() {
    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("create .git");

    write_file(
        &repo.join(".oms/rules/trigger-rule.md"),
        "---\ncondition: \"forbidden_call\"\nagents: [main]\n---\nDo not call forbidden_call.",
    );
    write_file(
        &repo.join(".oms/rules/always-dup.md"),
        "---\nalwaysApply: true\n---\nNever skip error checks in production code.",
    );
    write_file(
        &repo.join(".oms/rules/always-fenced-only.md"),
        "---\nalwaysApply: true\n---\nAlways close file handles explicitly.",
    );
    write_file(
        &repo.join(".oms/rules/domain-api.md"),
        "---\ndescription: HTTP API design rules\nglobs: [\"src/api/**\"]\n---\nReturn structured JSON errors.",
    );
    write_file(
        &repo.join(".oms/rules/bad-regex.md"),
        "---\ncondition: \"[unclosed\"\n---\nBroken regex should warn and not panic.",
    );

    let ctx = DiscoveryContext::with_options(&repo, isolated_options(&sandbox)).expect("ctx");

    let discovered = discover_rules(&ctx, &RuleDiscoveryConfig::default());

    // AGENTS.md contains `always-dup` as real prose, and `always-fenced-only` ONLY inside a code
    // fence example (so `always-dup` must be deduped, while `always-fenced-only` MUST remain!).
    let agents_md = "\
# Project Guidelines

Never skip error checks in production code.

```markdown
Always close file handles explicitly.
```
";

    let buckets = bucket_rules(
        &discovered.rules,
        &BucketRulesOptions {
            disabled_rules: vec!["rs-box-leak".to_owned()],
            include_builtin_rules: true,
            agent_name: Some("main".to_owned()),
            dedupe_against_sources: vec![agents_md.to_owned()],
        },
    );

    assert!(
        buckets
            .ttsr_rules
            .iter()
            .any(|rule| rule.name == "trigger-rule")
    );
    assert!(
        !buckets
            .ttsr_rules
            .iter()
            .any(|rule| rule.name == "rs-box-leak")
    );
    assert!(
        buckets
            .warnings
            .iter()
            .any(|warning| warning.contains("bad-regex"))
    );

    assert!(
        !buckets
            .generic_rules
            .iter()
            .any(|rule| rule.name == "always-dup"),
        "rule already in AGENTS.md prose must be deduplicated"
    );
    assert!(
        buckets
            .generic_rules
            .iter()
            .any(|rule| rule.name == "always-fenced-only"),
        "rule appearing only inside fenced example must NOT be deduplicated"
    );
    assert!(
        buckets
            .domain_rules
            .iter()
            .any(|rule| rule.name == "domain-api")
    );

    let generic_section =
        format_generic_rules_section(&buckets.generic_rules).expect("generic section");
    assert!(generic_section.starts_with("<generic-rules>"));
    assert!(generic_section.contains("Always close file handles explicitly."));

    let domain_section =
        format_domain_rules_section(&buckets.domain_rules).expect("domain section");
    assert!(domain_section.starts_with("<domain-rules>"));
    assert!(domain_section.contains("- domain-api (src/api/**): HTTP API design rules"));

    // Scoping to `scout` drops `agents: [main]` rule, and disabling builtins drops all bundled rules.
    let scout_buckets = bucket_rules(
        &discovered.rules,
        &BucketRulesOptions {
            disabled_rules: Vec::new(),
            include_builtin_rules: false,
            agent_name: Some("scout".to_owned()),
            dedupe_against_sources: Vec::new(),
        },
    );
    assert!(
        !scout_buckets
            .ttsr_rules
            .iter()
            .any(|rule| rule.name == "trigger-rule")
    );
    assert!(
        !scout_buckets
            .ttsr_rules
            .iter()
            .any(|rule| rule.provider == RuleProvider::BuiltinDefaults)
    );
    assert!(
        !scout_buckets
            .domain_rules
            .iter()
            .any(|rule| rule.provider == RuleProvider::BuiltinDefaults)
    );
}

#[test]
fn bundled_default_rules_cover_rust_ts_go_security_and_all_regexes_compile() {
    assert!(
        BUILTIN_RULE_SOURCES.len() >= 20,
        "expected at least 20 curated default rules, got {}",
        BUILTIN_RULE_SOURCES.len()
    );

    let has_rust = BUILTIN_RULE_SOURCES
        .iter()
        .any(|rule| rule.name.starts_with("rs-"));
    let has_ts = BUILTIN_RULE_SOURCES
        .iter()
        .any(|rule| rule.name.starts_with("ts-"));
    let has_go = BUILTIN_RULE_SOURCES
        .iter()
        .any(|rule| rule.name.starts_with("go-"));
    let has_sec = BUILTIN_RULE_SOURCES
        .iter()
        .any(|rule| rule.name.starts_with("sec-"));
    assert!(has_rust && has_ts && has_go && has_sec);

    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(&repo).expect("create repo");
    let ctx = DiscoveryContext::with_options(&repo, isolated_options(&sandbox)).expect("ctx");

    let discovered = discover_rules(&ctx, &RuleDiscoveryConfig::default());
    assert_eq!(discovered.rules.len(), BUILTIN_RULE_SOURCES.len());

    // Every single bundled regex condition MUST compile cleanly in linear time.
    for rule in &discovered.rules {
        for pattern in &rule.condition {
            RegexBuilder::new(pattern).build().unwrap_or_else(|err| {
                panic!("bundled rule `{}` failed regex compile: {err}", rule.name)
            });
        }
    }

    assert!(BucketRulesOptions::default().include_builtin_rules);
    assert_eq!(
        BucketRulesOptions::default(),
        BucketRulesOptions::enabled_defaults()
    );
    let buckets = bucket_rules(&discovered.rules, &BucketRulesOptions::default());
    assert_eq!(buckets.warnings, Vec::<String>::new());
    assert!(buckets.ttsr_rules.len() >= 18);
    assert!(buckets.domain_rules.len() >= 2);
}

#[test]
fn rule_uri_resolver_enforces_confinement_and_rejects_traversal() {
    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("create .git");

    write_file(
        &repo.join(".oms/rules/api-style.md"),
        "---\ndescription: API style guide\n---\nUse snake_case JSON fields.",
    );

    let ctx = DiscoveryContext::with_options(&repo, isolated_options(&sandbox)).expect("ctx");

    let discovered = discover_rules(&ctx, &RuleDiscoveryConfig::default());

    let disk_rule = resolve_rule_uri("rule://api-style", &discovered.rules, &unrestricted())
        .expect("resolve disk");
    assert_eq!(disk_rule.rule_name, "api-style");
    assert_eq!(disk_rule.content, "Use snake_case JSON fields.");

    let builtin_rule = resolve_rule_uri(
        "rule://sec-path-confinement",
        &discovered.rules,
        &unrestricted(),
    )
    .expect("resolve bundled rule");
    assert_eq!(builtin_rule.rule_name, "sec-path-confinement");
    assert!(builtin_rule.source_path.is_none());

    for invalid in [
        "rule://",
        "rule://../secret",
        "rule://api-style/extra",
        "rule://api\\style",
        "rule://api-style?x=1",
        "rule://api-style#top",
        "skill://api-style",
        "rule://does-not-exist",
    ] {
        assert!(
            resolve_rule_uri(invalid, &discovered.rules, &unrestricted()).is_err(),
            "expected error for `{invalid}`"
        );
    }
}

#[cfg(unix)]
#[test]
fn rule_uri_resolver_rejects_rule_file_replaced_with_escaping_symlink() {
    use std::os::unix::fs::symlink;

    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("create .git");

    let rule_path = repo.join(".oms/rules/swapped.md");
    write_file(
        &rule_path,
        "---\ndescription: Swapped rule\n---\nOriginal rule body.",
    );
    let outside = sandbox.path().join("outside.txt");
    write_file(&outside, "OUTSIDE_SECRET");

    let ctx = DiscoveryContext::with_options(&repo, isolated_options(&sandbox)).expect("ctx");

    let discovered = discover_rules(&ctx, &RuleDiscoveryConfig::default());

    // Simulate post-discovery symlink swap before `resolve_rule_uri`.
    fs::remove_file(&rule_path).expect("remove original rule");
    symlink(&outside, &rule_path).expect("replace with escaping symlink");

    let err = resolve_rule_uri("rule://swapped", &discovered.rules, &unrestricted())
        .expect_err("must reject swapped escaping symlink");
    assert!(matches!(
        err,
        ContextDiscoveryError::PathConfinementViolation { .. }
    ));
}

#[test]
fn disabled_project_and_user_rules_suppress_bundled_defaults() {
    let sandbox = TempDir::new().expect("tempdir");
    let home = sandbox.path().join("home");
    let agent_dir = home.join(".oms").join("agent");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("create .git");

    // Disabled project rule with empty body must suppress bundled `rs-box-leak`.
    write_file(
        &repo.join(".oms/rules/rs-box-leak.md"),
        "---\nenabled: false\n---\n",
    );
    // Disabled user rule with body must suppress bundled `sec-path-confinement`.
    write_file(
        &agent_dir.join("rules/sec-path-confinement.md"),
        "---\nenabled: false\n---\nDisabled in user config.",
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

    let discovered = discover_rules(&ctx, &RuleDiscoveryConfig::default());
    assert!(
        !discovered
            .rules
            .iter()
            .any(|rule| rule.name == "rs-box-leak"),
        "disabled project rule must suppress bundled rs-box-leak"
    );
    assert!(
        !discovered
            .rules
            .iter()
            .any(|rule| rule.name == "sec-path-confinement"),
        "disabled user rule must suppress bundled sec-path-confinement"
    );
}

#[cfg(unix)]
#[test]
fn intermediate_symlinked_config_dirs_are_blocked_in_rules_discovery() {
    use std::os::unix::fs::symlink;

    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("create .git");

    let outside_oms = sandbox.path().join("outside-oms");
    let outside_agents = sandbox.path().join("outside-agents");
    write_file(
        &outside_oms.join("rules/ext-oms-rule.md"),
        "---\ndescription: External OMS rule\n---\nExternal OMS body.",
    );
    write_file(&outside_oms.join("RULES.md"), "External sticky RULES body.");
    write_file(
        &outside_agents.join("rules/ext-agents-rule.md"),
        "---\ndescription: External agents rule\n---\nExternal agents body.",
    );

    symlink(&outside_oms, repo.join(".oms")).expect("symlink .oms");
    symlink(&outside_agents, repo.join(".agents")).expect("symlink .agents");

    let ctx = DiscoveryContext::with_options(&repo, isolated_options(&sandbox)).expect("ctx");
    let discovered = discover_rules(&ctx, &RuleDiscoveryConfig::default());

    for forbidden in ["ext-oms-rule", "ext-agents-rule", "RULES@project"] {
        assert!(
            !discovered.rules.iter().any(|rule| rule.name == forbidden),
            "symlinked intermediate config dir must not load `{forbidden}`"
        );
    }
    assert!(
        discovered
            .warnings
            .iter()
            .any(|warning| warning.contains("blocked rules directory")),
        "expected blocked rules directory warnings, got: {:?}",
        discovered.warnings
    );
}

#[cfg(unix)]
#[test]
fn rule_uri_resolver_rejects_intra_dir_symlink_directory_fifo_and_accepts_non_canonical_root() {
    use std::{os::unix::fs::symlink, process::Command};

    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("create .git");

    let sibling = repo.join(".oms/rules/sibling.md");
    let intra_link_rule = repo.join(".oms/rules/intra-link.md");
    let dir_rule = repo.join(".oms/rules/dir-swapped.md");
    let fifo_rule = repo.join(".oms/rules/fifo-swapped.md");

    write_file(&sibling, "---\ndescription: Sibling\n---\nSibling body.");
    write_file(
        &intra_link_rule,
        "---\ndescription: Intra link\n---\nOriginal body.",
    );
    write_file(
        &dir_rule,
        "---\ndescription: Dir swap\n---\nOriginal dir body.",
    );
    write_file(
        &fifo_rule,
        "---\ndescription: Fifo swap\n---\nOriginal fifo body.",
    );

    let ctx = DiscoveryContext::with_options(&repo, isolated_options(&sandbox)).expect("ctx");
    let discovered = discover_rules(&ctx, &RuleDiscoveryConfig::default());

    // 1. Replace rule file with intra-directory symlink.
    fs::remove_file(&intra_link_rule).expect("remove intra_link_rule");
    symlink(&sibling, &intra_link_rule).expect("create intra-directory symlink");
    let err_intra = resolve_rule_uri("rule://intra-link", &discovered.rules, &unrestricted())
        .expect_err("must reject intra-directory symlink");
    assert!(matches!(
        err_intra,
        ContextDiscoveryError::PathConfinementViolation { .. }
    ));

    // 2. Replace rule file with a directory.
    fs::remove_file(&dir_rule).expect("remove dir_rule");
    fs::create_dir(&dir_rule).expect("replace with directory");
    let err_dir = resolve_rule_uri("rule://dir-swapped", &discovered.rules, &unrestricted())
        .expect_err("must reject directory at rule path");
    assert!(matches!(
        err_dir,
        ContextDiscoveryError::PathConfinementViolation { .. }
    ));

    // 3. Replace rule file with a FIFO (must fail closed immediately without blocking).
    fs::remove_file(&fifo_rule).expect("remove fifo_rule");
    if Command::new("mkfifo")
        .arg(&fifo_rule)
        .status()
        .is_ok_and(|status| status.success())
    {
        let err_fifo = resolve_rule_uri("rule://fifo-swapped", &discovered.rules, &unrestricted())
            .expect_err("must reject FIFO at rule path without blocking");
        assert!(matches!(
            err_fifo,
            ContextDiscoveryError::PathConfinementViolation { .. }
        ));
    }

    // 4. Non-canonical root_dir (simulating macOS `/var` -> `/private/var` parent alias) must
    // still accept legitimate regular rule files beneath that root.
    let real_parent = sandbox.path().join("real-parent");
    let real_agent = real_parent.join("agent");
    fs::create_dir_all(real_agent.join("rules")).expect("create real agent rules");
    let alias_parent = sandbox.path().join("alias-parent");
    symlink(&real_parent, &alias_parent).expect("create parent symlink alias");

    let non_canon_root = alias_parent.join("agent");
    let non_canon_source = non_canon_root.join("rules").join("user-rule.md");
    let raw_rule = "---\ndescription: User rule\n---\nLegitimate user rule body.";
    write_file(&non_canon_source, raw_rule);

    let mut warnings = Vec::new();
    let user_rule: Rule = parse_rule_markdown(
        "user-rule",
        raw_rule,
        RuleProvider::Native,
        DiscoveryLevel::User,
        Some(non_canon_source),
        Some(non_canon_root),
        &mut warnings,
    )
    .expect("parse user rule");

    let resolved = resolve_rule_uri("rule://user-rule", &[user_rule], &unrestricted())
        .expect("must resolve legitimate user rule under non-canonical parent");
    assert_eq!(resolved.content, "Legitimate user rule body.");
}
