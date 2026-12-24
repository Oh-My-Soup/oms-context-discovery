//! Integration tests for `[P0-12]` Rules Discovery, Bucketing, Bundled Defaults,
//! and Confined `rule://<name>` URI Resolution.

use std::fs;

use oms_context_discovery::{
    BUILTIN_RULE_SOURCES, BucketRulesOptions, ContextDiscoveryError, DiscoveryContext,
    DiscoveryContextOptions, RuleDiscoveryConfig, RuleInterruptMode, RuleProvider, RuleRepeatMode,
    bucket_rules, discover_rules, format_domain_rules_section, format_generic_rules_section,
    resolve_rule_uri,
};
use regex::RegexBuilder;
use tempfile::TempDir;

fn write_file(path: &std::path::Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(path, content).expect("write fixture file");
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

    let ctx = DiscoveryContext::with_options(
        &repo,
        DiscoveryContextOptions {
            extra_ceilings: vec![sandbox.path().to_path_buf()],
            ..DiscoveryContextOptions::default()
        },
    )
    .expect("ctx");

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
    let ctx = DiscoveryContext::with_options(
        sandbox.path(),
        DiscoveryContextOptions {
            include_temp_ceilings: Some(false),
            ..DiscoveryContextOptions::default()
        },
    )
    .expect("ctx");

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

    let buckets = bucket_rules(&discovered.rules, &BucketRulesOptions::enabled_defaults());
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

    let ctx = DiscoveryContext::with_options(
        &repo,
        DiscoveryContextOptions {
            extra_ceilings: vec![sandbox.path().to_path_buf()],
            ..DiscoveryContextOptions::default()
        },
    )
    .expect("ctx");

    let discovered = discover_rules(&ctx, &RuleDiscoveryConfig::default());

    let disk_rule = resolve_rule_uri("rule://api-style", &discovered.rules).expect("resolve disk");
    assert_eq!(disk_rule.rule_name, "api-style");
    assert_eq!(disk_rule.content, "Use snake_case JSON fields.");

    let builtin_rule = resolve_rule_uri("rule://sec-path-confinement", &discovered.rules)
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
            resolve_rule_uri(invalid, &discovered.rules).is_err(),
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

    let ctx = DiscoveryContext::with_options(
        &repo,
        DiscoveryContextOptions {
            extra_ceilings: vec![sandbox.path().to_path_buf()],
            ..DiscoveryContextOptions::default()
        },
    )
    .expect("ctx");

    let discovered = discover_rules(&ctx, &RuleDiscoveryConfig::default());

    // Simulate post-discovery symlink swap before `resolve_rule_uri`.
    fs::remove_file(&rule_path).expect("remove original rule");
    symlink(&outside, &rule_path).expect("replace with escaping symlink");

    let err = resolve_rule_uri("rule://swapped", &discovered.rules)
        .expect_err("must reject swapped escaping symlink");
    assert!(matches!(
        err,
        ContextDiscoveryError::PathConfinementViolation { .. }
    ));
}
