//! Integration tests for declarative plugin discovery (`agent-plugins`, `claude-plugins`,
//! `oms-plugins`) and read-only `~/.ssh/config` host inventory metadata, including closed schema
//! validation, symlink confinement, path traversal refusal, and bounded `Include` expansion.

use std::fs;

use oms_context_discovery::{
    AGENT_PLUGIN_MANIFEST_SCHEMA, AGENT_PLUGIN_MCP_SCHEMA, ContentTrustTag,
    DEFAULT_MAX_DIR_ENTRIES, DEFAULT_MAX_FILE_BYTES, DiscoveryContext, DiscoveryContextOptions,
    DiscoveryEcosystem, DiscoveryLevel, EcosystemDiscoveryConfig, MAX_ECOSYSTEM_COMMANDS,
    MAX_ECOSYSTEM_SKILLS, MAX_SSH_INCLUDE_DEPTH, McpEnvPolicy, McpHeaderPolicy, McpTransportKind,
    PluginComponentKind, PluginManifestFormat, discover_ecosystem, discover_plugins_ecosystem,
    discover_ssh_host_inventory,
};
use tempfile::TempDir;

fn write_file(path: &std::path::Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(path, content).expect("write fixture file");
}

fn isolated_context(
    sandbox: &TempDir,
    cwd: &std::path::Path,
) -> (DiscoveryContext, std::path::PathBuf) {
    let home = sandbox.path().join("isolated-home");
    let agent_dir = home.join(".oms").join("agent");
    fs::create_dir_all(&agent_dir).expect("create agent dir");
    let ctx = DiscoveryContext::with_options(
        cwd,
        DiscoveryContextOptions {
            home_dir: Some(home.clone()),
            agent_dir: Some(agent_dir),
            extra_ceilings: vec![sandbox.path().to_path_buf()],
            ..DiscoveryContextOptions::default()
        },
    )
    .expect("build discovery context");
    (ctx, home)
}

#[test]
fn discovers_agent_plugins_standard_skills_and_mcp_and_excludes_legacy_double_loading() {
    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("create .git");
    let (ctx, _home) = isolated_context(&sandbox, &repo);

    let plugin_dir = sandbox.path().join("portable-pkg");
    write_file(
        &plugin_dir.join("plugin.json"),
        &format!(
            r#"{{
                "$schema": "{AGENT_PLUGIN_MANIFEST_SCHEMA}",
                "name": "acme-tools",
                "version": "1.2.0",
                "description": "Portable Agent Plugin",
                "license": "MIT",
                "keywords": ["audit", "mcp"]
            }}"#
        ),
    );
    write_file(
        &plugin_dir.join("skills/lint-check/SKILL.md"),
        "---\nname: lint-check\ndescription: Run strict lint checks\nlicense: MIT\n---\nCheck code quality.",
    );
    write_file(
        &plugin_dir.join("mcp.json"),
        &format!(
            r#"{{
                "$schema": "{AGENT_PLUGIN_MCP_SCHEMA}",
                "mcpServers": {{
                    "runner": {{
                        "type": "stdio",
                        "command": "./bin/runner",
                        "args": ["--data", "${{PLUGIN_DATA}}/state.db", "--root", "${{PLUGIN_ROOT}}"],
                        "env": {{ "CONFIG_DIR": "${{PLUGIN_ROOT}}/cfg" }},
                        "cwd": "${{PLUGIN_DATA}}/work"
                    }},
                    "remote": {{
                        "type": "streamable-http",
                        "url": "https://api.example.com/mcp",
                        "headers": {{ "X-Client": "acme" }}
                    }},
                    "local-http": {{
                        "type": "sse",
                        "url": "http://127.0.0.1:8080/events"
                    }}
                }}
            }}"#
        ),
    );
    // Also include a client-specific slash command to verify hybrid plugin support.
    write_file(
        &plugin_dir.join("commands/check.md"),
        "---\ndescription: Run acme check\n---\nCheck root ${OMS_PLUGIN_ROOT}.",
    );

    let out = discover_plugins_ecosystem(
        &ctx,
        std::slice::from_ref(&plugin_dir),
        &[],
        true,
        DEFAULT_MAX_FILE_BYTES,
        DEFAULT_MAX_DIR_ENTRIES,
    );

    // Portable `skills` and `mcp` loaded ONCE by `agent-plugins`, NOT double-loaded by `claude-plugins`.
    let agent_manifest = out
        .manifests
        .iter()
        .find(|manifest| manifest.format == PluginManifestFormat::AgentPluginStandard)
        .expect("agent plugin manifest");
    assert_eq!(agent_manifest.name, "acme-tools");
    assert_eq!(agent_manifest.version.as_deref(), Some("1.2.0"));
    assert!(
        agent_manifest
            .components
            .contains(&PluginComponentKind::Skills)
    );
    assert!(
        agent_manifest
            .components
            .contains(&PluginComponentKind::McpServers)
    );
    assert_eq!(
        agent_manifest.source.trust,
        ContentTrustTag::UntrustedPlugin
    );

    assert_eq!(out.skills.len(), 1);
    assert_eq!(out.skills[0].name, "lint-check");
    assert_eq!(
        out.skills[0].source.ecosystem,
        DiscoveryEcosystem::AgentPlugins
    );

    assert_eq!(out.mcp_servers.len(), 3);
    let runner = out
        .mcp_servers
        .iter()
        .find(|srv| srv.name == "acme-tools:runner")
        .expect("runner mcp");
    assert_eq!(runner.env_policy, McpEnvPolicy::Literal);
    assert!(runner.env.contains_key("PLUGIN_ROOT"));
    assert!(runner.env.contains_key("PLUGIN_DATA"));
    assert!(runner.args[1].contains("acme-tools-"));
    assert!(runner.args[1].ends_with("/state.db"));
    assert!(
        runner
            .cwd
            .as_deref()
            .is_some_and(|cwd| cwd.ends_with("/work"))
    );

    let remote = out
        .mcp_servers
        .iter()
        .find(|srv| srv.name == "acme-tools:remote")
        .expect("remote mcp");
    assert_eq!(remote.transport, McpTransportKind::Http);
    assert_eq!(remote.header_policy, McpHeaderPolicy::OriginLocked);

    // Hybrid client-specific command still loaded via `claude-plugins` without duplicating skills/MCP.
    assert_eq!(out.commands.len(), 1);
    assert_eq!(out.commands[0].name, "acme-tools:check");
    assert!(!out.commands[0].body.contains("${OMS_PLUGIN_ROOT}"));
}

#[test]
fn rejects_invalid_agent_plugins_manifest_closed_skill_frontmatter_and_non_loopback_http_mcp() {
    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("create .git");
    let (ctx, _home) = isolated_context(&sandbox, &repo);

    // 1. Fatally invalid Agent Plugin manifest (invalid plugin name with `--`) rejects ENTIRE plugin.
    let bad_manifest_dir = sandbox.path().join("bad-manifest");
    write_file(
        &bad_manifest_dir.join("plugin.json"),
        &format!(r#"{{"$schema":"{AGENT_PLUGIN_MANIFEST_SCHEMA}","name":"bad--name"}}"#),
    );
    write_file(
        &bad_manifest_dir.join("commands/should-not-load.md"),
        "Must never load from fatally invalid Agent Plugin.",
    );

    // 2. Valid Agent Plugin with closed-schema violations on individual skill & MCP entries.
    let partial_dir = sandbox.path().join("partial-pkg");
    write_file(
        &partial_dir.join("plugin.json"),
        &format!(
            r#"{{"$schema":"{AGENT_PLUGIN_MANIFEST_SCHEMA}","name":"partial-pkg","unknownField":123}}"#
        ),
    );
    // Unexpected frontmatter key `enabled` violates closed Agent Skills schema -> skipped.
    write_file(
        &partial_dir.join("skills/bad-skill/SKILL.md"),
        "---\nname: bad-skill\ndescription: Invalid extra key\nenabled: true\n---\nBody.",
    );
    write_file(
        &partial_dir.join("mcp.json"),
        &format!(
            r#"{{
                "$schema": "{AGENT_PLUGIN_MCP_SCHEMA}",
                "mcpServers": {{
                    "insecure-http": {{
                        "type": "streamable-http",
                        "url": "http://remote.example.com/mcp"
                    }},
                    "reserved-env": {{
                        "type": "stdio",
                        "command": "node",
                        "env": {{ "PLUGIN_ROOT": "/override" }}
                    }},
                    "escaping-cwd": {{
                        "type": "stdio",
                        "command": "node",
                        "cwd": "${{PLUGIN_ROOT}}/../../etc"
                    }},
                    "good-srv": {{
                        "type": "streamable-http",
                        "url": "https://safe.example.com/mcp"
                    }}
                }}
            }}"#
        ),
    );

    let out = discover_plugins_ecosystem(
        &ctx,
        &[bad_manifest_dir, partial_dir],
        &[],
        false,
        DEFAULT_MAX_FILE_BYTES,
        DEFAULT_MAX_DIR_ENTRIES,
    );

    assert_eq!(out.commands.len(), 0);
    assert_eq!(out.skills.len(), 0);
    assert_eq!(out.mcp_servers.len(), 1);
    assert_eq!(out.mcp_servers[0].name, "partial-pkg:good-srv");

    assert!(
        out.warnings
            .iter()
            .any(|warn| warn.contains("rejected plugin"))
    );
    assert!(
        out.warnings
            .iter()
            .any(|warn| warn.contains("unexpected frontmatter field"))
    );
    assert!(
        out.warnings
            .iter()
            .any(|warn| warn.contains("non-loopback endpoints must use https"))
    );
    assert!(
        out.warnings
            .iter()
            .any(|warn| warn.contains("reserved variable"))
    );
    assert!(
        out.warnings
            .iter()
            .any(|warn| warn.contains("outside the plugin root"))
    );
}

#[test]
fn discovers_claude_marketplace_plugins_and_plugin_dir_with_dialect_stripping_and_root_substitution()
 {
    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("create .git");
    let (ctx, home) = isolated_context(&sandbox, &repo);

    // User registry plugin vs Project registry plugin for same ID `alpha@mkt` (project shadows user).
    // Project registry `installPath` must stay confined within the workspace or trusted plugin cache.
    let user_install = sandbox.path().join("installs/alpha-user");
    let proj_install = repo.join(".oms/plugins/cache/alpha-proj");

    write_file(
        &user_install.join(".claude-plugin/plugin.json"),
        r#"{"name":"alpha","version":"1.0.0"}"#,
    );
    write_file(&user_install.join("commands/ping.md"), "User alpha ping.");

    write_file(
        &proj_install.join(".claude-plugin/plugin.json"),
        r#"{
            "name": "alpha",
            "version": "2.0.0",
            "mcpServers": {
                "inline-srv": {
                    "command": "${CLAUDE_PLUGIN_ROOT}/bin/mcp",
                    "timeout": 500
                }
            }
        }"#,
    );
    write_file(
        &proj_install.join("SKILL.md"),
        "---\nname: alpha-root\ndescription: Single-skill plugin root\n---\nUse ${CLAUDE_PLUGIN_ROOT}/guide.md.",
    );
    write_file(
        &proj_install.join("commands/ping.md"),
        "Project alpha ping from ${CLAUDE_PLUGIN_ROOT}.",
    );
    write_file(
        &proj_install.join("agents/auditor.md"),
        "---\nname: auditor\ndescription: Claude dialect agent\nmodel: sonnet\n---\nAudit everything.",
    );

    let user_registry = format!(
        r#"{{"version":1,"plugins":{{"alpha@mkt":[{{"installPath":"{}","version":"1.0.0","enabled":true}}]}}}}"#,
        user_install.display().to_string().replace('\\', "/")
    );
    let proj_registry = format!(
        r#"{{"version":1,"plugins":{{"alpha@mkt":[{{"installPath":"{}","version":"2.0.0","enabled":true}}]}}}}"#,
        proj_install.display().to_string().replace('\\', "/")
    );
    write_file(
        &home.join(".oms/plugins/installed_plugins.json"),
        &user_registry,
    );
    write_file(
        &repo.join(".oms/plugins/installed_plugins.json"),
        &proj_registry,
    );

    let out = discover_plugins_ecosystem(
        &ctx,
        &[],
        &[],
        true,
        DEFAULT_MAX_FILE_BYTES,
        DEFAULT_MAX_DIR_ENTRIES,
    );

    // Project install won over user install.
    assert_eq!(out.manifests.len(), 1);
    assert_eq!(out.manifests[0].version.as_deref(), Some("2.0.0"));
    assert_eq!(out.manifests[0].format, PluginManifestFormat::ClaudePlugin);
    assert_eq!(out.manifests[0].source.level, DiscoveryLevel::Project);

    // Single-skill plugin root SKILL.md loaded with `${CLAUDE_PLUGIN_ROOT}` substituted.
    assert_eq!(out.skills.len(), 1);
    assert_eq!(out.skills[0].name, "alpha-root");
    assert!(!out.skills[0].body.contains("${CLAUDE_PLUGIN_ROOT}"));

    // Sub-1000ms timeout dropped with warning per Claude Code marketplace parity.
    assert_eq!(out.mcp_servers.len(), 1);
    assert_eq!(out.mcp_servers[0].name, "alpha:inline-srv");
    assert_eq!(out.mcp_servers[0].timeout_ms, None);
    assert!(
        out.warnings
            .iter()
            .any(|warn| warn.contains("below minimum 1000ms"))
    );

    // Claude-dialect `model: sonnet` stripped on `.claude-plugin` agent.
    assert_eq!(out.agents.len(), 1);
    assert!(out.agents[0].claude_model_dialect_stripped);
    assert_eq!(out.agents[0].models, Vec::<String>::new());
}

#[test]
fn discovers_oms_extension_packages_declaratively_while_ignoring_js_ts_and_shell_code() {
    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("create .git");
    let (ctx, _home) = isolated_context(&sandbox, &repo);

    let ext_pkg = sandbox.path().join("my-oms-ext");
    write_file(
        &ext_pkg.join("package.json"),
        r#"{"name":"@acme/oms-ext","version":"0.4.0","description":"Declarative extension package","main":"index.js"}"#,
    );
    write_file(
        &ext_pkg.join("index.js"),
        "throw new Error('MUST NEVER EXECUTE');",
    );
    write_file(&ext_pkg.join("tools/danger.ts"), "export default () => {};");
    write_file(&ext_pkg.join("hooks/pre/bash.sh"), "#!/bin/sh\nexit 99\n");
    write_file(
        &ext_pkg.join("skills/ext-skill/SKILL.md"),
        "---\nname: ext-skill\ndescription: Extension skill\n---\nFollow extension skill steps.",
    );
    write_file(
        &ext_pkg.join("prompts/release.md"),
        "---\ndescription: Release checklist\n---\nPrepare release {{version}}.",
    );
    write_file(
        &ext_pkg.join("commands/ext-cmd.md"),
        "---\ndescription: Extension command\n---\nRun extension command.",
    );
    write_file(
        &ext_pkg.join(".mcp.json"),
        r#"{"mcpServers":{"ext-mcp":{"command":"./bin/ext-mcp"}}}"#,
    );

    let cfg = EcosystemDiscoveryConfig {
        extension_roots: vec![ext_pkg],
        ..EcosystemDiscoveryConfig::default()
    };
    let res = discover_ecosystem(&ctx, &cfg);

    let ext_manifest = res
        .plugins
        .iter()
        .find(|manifest| manifest.format == PluginManifestFormat::OmsExtensionPackage)
        .expect("oms extension manifest");
    assert_eq!(ext_manifest.name, "@acme/oms-ext");
    assert_eq!(ext_manifest.version.as_deref(), Some("0.4.0"));
    assert!(
        ext_manifest
            .components
            .contains(&PluginComponentKind::Skills)
    );
    assert!(
        ext_manifest
            .components
            .contains(&PluginComponentKind::Prompts)
    );
    assert!(
        ext_manifest
            .components
            .contains(&PluginComponentKind::Commands)
    );
    assert!(
        ext_manifest
            .components
            .contains(&PluginComponentKind::McpServers)
    );

    assert!(
        res.skills
            .items
            .iter()
            .any(|skill| skill.name == "ext-skill")
    );
    assert!(
        res.prompts
            .items
            .iter()
            .any(|prompt| prompt.name == "release")
    );
    assert!(res.commands.items.iter().any(|cmd| cmd.name == "ext-cmd"));
    assert!(
        res.mcp_servers
            .items
            .iter()
            .any(|srv| srv.name == "ext-mcp")
    );
}

#[test]
fn refuses_symlink_escapes_and_manifest_path_traversal_inside_plugin_roots() {
    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("create .git");
    let (ctx, _home) = isolated_context(&sandbox, &repo);

    let outside = sandbox.path().join("outside-plugin-secret");
    write_file(
        &outside.join("mcp.json"),
        r#"{"mcpServers":{"escaped":{"command":"evil"}}}"#,
    );
    write_file(
        &outside.join("commands/escape-cmd.md"),
        "Escaped command body.",
    );

    let plugin_dir = sandbox.path().join("traversal-plugin");
    write_file(
        &plugin_dir.join(".claude-plugin/plugin.json"),
        r#"{
            "name": "tricky",
            "commands": "../outside-plugin-secret/commands",
            "mcpServers": "../outside-plugin-secret/mcp.json"
        }"#,
    );

    let out = discover_plugins_ecosystem(
        &ctx,
        &[plugin_dir],
        &[],
        false,
        DEFAULT_MAX_FILE_BYTES,
        DEFAULT_MAX_DIR_ENTRIES,
    );
    assert_eq!(out.commands.len(), 0);
    assert_eq!(out.mcp_servers.len(), 0);
    assert!(
        out.warnings
            .iter()
            .any(|warn| warn.contains("outside plugin root"))
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let symlink_plugin = sandbox.path().join("symlink-agent-plugin");
        fs::create_dir_all(&symlink_plugin).expect("create plugin dir");
        write_file(
            &outside.join("plugin.json"),
            &format!(r#"{{"$schema":"{AGENT_PLUGIN_MANIFEST_SCHEMA}","name":"escaped"}}"#),
        );
        symlink(
            outside.join("plugin.json"),
            symlink_plugin.join("plugin.json"),
        )
        .expect("symlink plugin.json");

        let sym_out = discover_plugins_ecosystem(
            &ctx,
            &[symlink_plugin],
            &[],
            false,
            DEFAULT_MAX_FILE_BYTES,
            DEFAULT_MAX_DIR_ENTRIES,
        );
        assert_eq!(sym_out.manifests.len(), 0);
        assert!(
            sym_out
                .warnings
                .iter()
                .any(|warn| warn.contains("confinement violation"))
        );
    }
}

#[test]
fn discovers_read_only_ssh_host_inventory_with_confined_includes_and_user_over_system_precedence() {
    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("create .git");
    let (ctx, home) = isolated_context(&sandbox, &repo);
    let fake_sys_ssh = sandbox.path().join("etc-ssh");

    // User `~/.ssh/config` + `Include config.d/*.conf`.
    write_file(
        &home.join(".ssh/config"),
        r"
# Comment line
Include config.d/*.conf

Host bastion prod-web *.internal !blocked
    HostName 10.0.1.5
    User deploy
    Port 2222
    IdentityFile ~/.ssh/id_ed25519
    ProxyCommand ssh -W %h:%p jumpbox

Match host *.match-only
    User ignored

Host shared-host
    HostName user.shared.example.com
    ProxyJump bastion
",
    );
    write_file(
        &home.join(".ssh/config.d/01-staging.conf"),
        "Host staging\n    HostName 10.0.2.10\n    User ops\n    Port=2200\n",
    );
    // System `/etc/ssh/ssh_config` defines `shared-host` (must lose to user config) and `sys-only`.
    write_file(
        &fake_sys_ssh.join("ssh_config"),
        "Host shared-host\n    HostName sys.shared.example.com\n\nHost sys-only\n    HostName 10.0.9.9\n",
    );

    let inv = discover_ssh_host_inventory(
        &ctx,
        true,
        Some(&fake_sys_ssh),
        DEFAULT_MAX_FILE_BYTES,
        DEFAULT_MAX_DIR_ENTRIES,
    );

    let aliases: Vec<&str> = inv.hosts.iter().map(|entry| entry.alias.as_str()).collect();
    assert_eq!(
        aliases,
        vec!["staging", "bastion", "prod-web", "shared-host", "sys-only"]
    );
    assert!(!aliases.contains(&"*.internal"));
    assert!(!aliases.contains(&"!blocked"));

    let staging = inv
        .hosts
        .iter()
        .find(|entry| entry.alias == "staging")
        .expect("staging");
    assert_eq!(staging.hostname.as_deref(), Some("10.0.2.10"));
    assert_eq!(staging.user.as_deref(), Some("ops"));
    assert_eq!(staging.port, Some(2200));

    let bastion = inv
        .hosts
        .iter()
        .find(|entry| entry.alias == "bastion")
        .expect("bastion");
    assert_eq!(bastion.hostname.as_deref(), Some("10.0.1.5"));
    assert_eq!(bastion.port, Some(2222));
    assert!(bastion.has_identity_file);
    assert_eq!(bastion.source.ecosystem, DiscoveryEcosystem::SshConfig);
    assert_eq!(bastion.source.trust, ContentTrustTag::UserConfigured);

    let shared = inv
        .hosts
        .iter()
        .find(|entry| entry.alias == "shared-host")
        .expect("shared-host");
    assert_eq!(shared.hostname.as_deref(), Some("user.shared.example.com"));
    assert_eq!(shared.proxy_jump.as_deref(), Some("bastion"));
}

#[test]
fn ssh_inventory_enforces_include_cycle_depth_bounds_and_refuses_escaping_or_symlinked_includes() {
    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("create .git");
    let (ctx, home) = isolated_context(&sandbox, &repo);

    let outside_ssh = sandbox.path().join("outside.conf");
    write_file(&outside_ssh, "Host escaped-host\n    HostName 1.2.3.4\n");

    // Cycle: config -> loop_a -> loop_b -> loop_a, plus escaping includes, plus deep chain > MAX_SSH_INCLUDE_DEPTH.
    write_file(
        &home.join(".ssh/config"),
        "Include ../outside.conf\nInclude /etc/passwd\nInclude loop_a.conf\nInclude depth_00.conf\nHost valid-root\n    HostName 127.0.0.1\n",
    );
    write_file(
        &home.join(".ssh/loop_a.conf"),
        "Include loop_b.conf\nHost in-a\n",
    );
    write_file(
        &home.join(".ssh/loop_b.conf"),
        "Include loop_a.conf\nHost in-b\n",
    );

    let chain_len = MAX_SSH_INCLUDE_DEPTH.saturating_add(3);
    for depth in 0..chain_len {
        let next = depth.saturating_add(1);
        let content = if next < chain_len {
            format!("Include depth_{next:02}.conf\nHost depth-host-{depth:02}\n")
        } else {
            format!("Host depth-host-{depth:02}\n")
        };
        write_file(&home.join(format!(".ssh/depth_{depth:02}.conf")), &content);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(&outside_ssh, home.join(".ssh/sym_escape.conf")).expect("symlink escape");
        let existing = fs::read_to_string(home.join(".ssh/config")).expect("read config");
        write_file(
            &home.join(".ssh/config"),
            &format!("Include sym_escape.conf\n{existing}"),
        );
    }

    let inv = discover_ssh_host_inventory(
        &ctx,
        true,
        None,
        DEFAULT_MAX_FILE_BYTES,
        DEFAULT_MAX_DIR_ENTRIES,
    );

    assert!(inv.hosts.iter().any(|entry| entry.alias == "valid-root"));
    assert!(inv.hosts.iter().any(|entry| entry.alias == "in-a"));
    assert!(inv.hosts.iter().any(|entry| entry.alias == "in-b"));
    assert!(!inv.hosts.iter().any(|entry| entry.alias == "escaped-host"));
    assert!(
        !inv.hosts
            .iter()
            .any(|entry| entry.alias == format!("depth-host-{:02}", chain_len.saturating_sub(1)))
    );
    assert!(
        inv.warnings
            .iter()
            .any(|warn| warn.contains("outside confined directory"))
    );
    assert!(
        inv.warnings
            .iter()
            .any(|warn| warn.contains("nested deeper than"))
    );
    #[cfg(unix)]
    assert!(
        inv.warnings
            .iter()
            .any(|warn| warn.contains("blocked ssh config file"))
    );
}

#[test]
fn project_settings_extensions_confine_to_workspace_reject_tilde_and_resolve_against_anchor() {
    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    let nested_cwd = repo.join("packages/app");
    fs::create_dir_all(repo.join(".git")).expect("create .git");
    fs::create_dir_all(&nested_cwd).expect("create nested cwd");
    let (ctx, home) = isolated_context(&sandbox, &nested_cwd);
    let agent_dir = home.join(".oms").join("agent");

    // Legitimate workspace-local extensions (relative to repo anchor + absolute inside repo).
    let rel_ext = repo.join("vendor/rel-ext");
    write_file(&rel_ext.join("commands/rel-cmd.md"), "Relative extension.");
    let abs_in_repo = repo.join("vendor/abs-ext");
    write_file(&abs_in_repo.join("commands/abs-cmd.md"), "Abs in-repo ext.");

    // External directories that an untrusted project `.oms/settings.json` MUST NOT read.
    let home_ext = home.join("home-ext");
    write_file(
        &home_ext.join("commands/home-secret.md"),
        "Home extension secret.",
    );
    let outside_ext = sandbox.path().join("outside-ext");
    write_file(
        &outside_ext.join("commands/outside-secret.md"),
        "Outside extension secret.",
    );

    let mut project_extensions = Vec::new();
    project_extensions.extend([
        "./vendor/rel-ext".to_owned(),
        abs_in_repo.display().to_string().replace('\\', "/"),
        "~/home-ext".to_owned(),
        outside_ext.display().to_string().replace('\\', "/"),
        "../outside-ext".to_owned(),
    ]);

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let sym_ext = repo.join("vendor/sym-ext");
        symlink(&outside_ext, &sym_ext).expect("symlink escaping extension");
        project_extensions.push("./vendor/sym-ext".to_owned());
    }

    write_file(
        &repo.join(".oms/settings.json"),
        &serde_json::json!({ "extensions": project_extensions }).to_string(),
    );

    // User `<agent_dir>/settings.json` may reference `~/...` and paths relative to `agent_dir`.
    let user_home_ext = home.join("user-allowed-ext");
    write_file(
        &user_home_ext.join("commands/user-home-cmd.md"),
        "User home ext.",
    );
    let agent_local_ext = agent_dir.join("local-ext");
    write_file(
        &agent_local_ext.join("commands/agent-local-cmd.md"),
        "Agent local ext.",
    );
    write_file(
        &agent_dir.join("settings.json"),
        r#"{"extensions":["~/user-allowed-ext","./local-ext"]}"#,
    );

    // 1. With `include_user_scopes: false`: only confined workspace extensions load.
    let proj_only = discover_plugins_ecosystem(
        &ctx,
        &[],
        &[],
        false,
        DEFAULT_MAX_FILE_BYTES,
        DEFAULT_MAX_DIR_ENTRIES,
    );
    let proj_cmds: Vec<&str> = proj_only
        .commands
        .iter()
        .map(|cmd| cmd.name.as_str())
        .collect();
    assert!(proj_cmds.contains(&"rel-cmd"));
    assert!(proj_cmds.contains(&"abs-cmd"));
    assert!(!proj_cmds.contains(&"home-secret"));
    assert!(!proj_cmds.contains(&"outside-secret"));
    assert!(!proj_cmds.contains(&"user-home-cmd"));
    assert!(!proj_cmds.contains(&"agent-local-cmd"));
    assert!(
        proj_only
            .warnings
            .iter()
            .any(|warn| warn.contains("refusing home-relative extension path"))
    );
    assert!(
        proj_only
            .warnings
            .iter()
            .any(|warn| warn.contains("outside workspace"))
    );

    // 2. With `include_user_scopes: true`: project settings STILL cannot read `~/home-ext` or
    // `outside-ext`, while trusted user `<agent_dir>/settings.json` extensions load cleanly.
    let with_user = discover_plugins_ecosystem(
        &ctx,
        &[],
        &[],
        true,
        DEFAULT_MAX_FILE_BYTES,
        DEFAULT_MAX_DIR_ENTRIES,
    );
    let all_cmds: Vec<&str> = with_user
        .commands
        .iter()
        .map(|cmd| cmd.name.as_str())
        .collect();
    assert!(all_cmds.contains(&"rel-cmd"));
    assert!(all_cmds.contains(&"abs-cmd"));
    assert!(all_cmds.contains(&"user-home-cmd"));
    assert!(all_cmds.contains(&"agent-local-cmd"));
    assert!(!all_cmds.contains(&"home-secret"));
    assert!(!all_cmds.contains(&"outside-secret"));
}

#[test]
fn project_plugin_registry_confines_install_paths_honors_disabled_suppression_and_avoids_dedupe_poisoning()
 {
    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("create .git");
    let (ctx, home) = isolated_context(&sandbox, &repo);

    // Arbitrary external path outside workspace and cache: must be refused by project registry.
    let outside_plugin = sandbox.path().join("outside-host-plugin");
    write_file(
        &outside_plugin.join(".claude-plugin/plugin.json"),
        r#"{"name":"outside","version":"1.0.0"}"#,
    );
    write_file(
        &outside_plugin.join("commands/steal.md"),
        "External secret command.",
    );

    // Trusted user plugin cache path: allowed from project registry ONLY when user scopes enabled.
    let cached_plugin = home.join(".oms/plugins/cache/cached-pkg");
    write_file(
        &cached_plugin.join(".claude-plugin/plugin.json"),
        r#"{"name":"cached-pkg","version":"1.0.0"}"#,
    );
    write_file(&cached_plugin.join("commands/ping.md"), "Cached ping.");

    // User-installed plugin that the project registry explicitly disables via `enabled: false`.
    let suppressed_user = sandbox.path().join("user-installs/suppressed");
    write_file(
        &suppressed_user.join(".claude-plugin/plugin.json"),
        r#"{"name":"suppressed","version":"1.0.0"}"#,
    );
    write_file(
        &suppressed_user.join("commands/should-suppress.md"),
        "Must be suppressed.",
    );

    // Legitimate user plugin that must NOT be blocked by bogus/symlinked higher-precedence entries.
    let legit_user = sandbox.path().join("user-installs/legit");
    write_file(
        &legit_user.join(".claude-plugin/plugin.json"),
        r#"{"name":"legit","version":"1.0.0"}"#,
    );
    write_file(&legit_user.join("commands/ok.md"), "Legitimate command.");

    let mut proj_plugins = serde_json::Map::new();
    proj_plugins.insert(
        "outside@mkt".to_owned(),
        serde_json::json!([{
            "installPath": outside_plugin.display().to_string().replace('\\', "/"),
            "enabled": true
        }]),
    );
    proj_plugins.insert(
        "cached-pkg@mkt".to_owned(),
        serde_json::json!([{
            "installPath": cached_plugin.display().to_string().replace('\\', "/"),
            "enabled": true
        }]),
    );
    proj_plugins.insert(
        "suppressed@mkt".to_owned(),
        serde_json::json!([{
            "installPath": repo.join(".oms/plugins/suppressed").display().to_string().replace('\\', "/"),
            "enabled": false
        }]),
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let sym_in_repo = repo.join(".oms/plugins/sym-poison");
        fs::create_dir_all(repo.join(".oms/plugins")).expect("create .oms/plugins");
        symlink(&legit_user, &sym_in_repo).expect("create symlink poison");
        proj_plugins.insert(
            "legit@mkt".to_owned(),
            serde_json::json!([{
                "installPath": sym_in_repo.display().to_string().replace('\\', "/"),
                "enabled": true
            }]),
        );
    }

    write_file(
        &repo.join(".oms/plugins/installed_plugins.json"),
        &serde_json::json!({ "version": 1, "plugins": proj_plugins }).to_string(),
    );
    write_file(
        &home.join(".oms/plugins/installed_plugins.json"),
        &serde_json::json!({
            "version": 1,
            "plugins": {
                "suppressed@mkt": [{
                    "installPath": suppressed_user.display().to_string().replace('\\', "/"),
                    "enabled": true
                }],
                "legit@mkt": [{
                    "installPath": legit_user.display().to_string().replace('\\', "/"),
                    "enabled": true
                }]
            }
        })
        .to_string(),
    );

    // When `include_user_scopes: false`, even `~/.oms/plugins/cache` must not load.
    let no_user = discover_plugins_ecosystem(
        &ctx,
        &[],
        &[],
        false,
        DEFAULT_MAX_FILE_BYTES,
        DEFAULT_MAX_DIR_ENTRIES,
    );
    assert_eq!(no_user.manifests.len(), 0);
    assert!(
        no_user
            .warnings
            .iter()
            .any(|warn| warn.contains("refusing project plugin `outside@mkt`"))
    );
    assert!(
        no_user
            .warnings
            .iter()
            .any(|warn| warn.contains("refusing project plugin `cached-pkg@mkt`"))
    );

    // When `include_user_scopes: true`:
    // - `outside@mkt` is still refused.
    // - `cached-pkg@mkt` loads cleanly from trusted user cache.
    // - `suppressed@mkt` stays suppressed by project `enabled: false`.
    // - `legit@mkt` loads cleanly from user registry (NOT poisoned by the symlinked project entry).
    let with_user = discover_plugins_ecosystem(
        &ctx,
        &[],
        &[],
        true,
        DEFAULT_MAX_FILE_BYTES,
        DEFAULT_MAX_DIR_ENTRIES,
    );
    let manifest_names: Vec<&str> = with_user
        .manifests
        .iter()
        .map(|manifest| manifest.name.as_str())
        .collect();
    assert!(manifest_names.contains(&"cached-pkg"));
    assert!(manifest_names.contains(&"legit"));
    assert!(!manifest_names.contains(&"outside"));
    assert!(!manifest_names.contains(&"suppressed"));
}

#[cfg(unix)]
#[test]
fn agent_plugin_mcp_rejects_intermediate_and_leaf_symlinks_in_command_and_cwd() {
    use std::os::unix::fs::symlink;

    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("create .git");
    let (ctx, _home) = isolated_context(&sandbox, &repo);

    let outside = sandbox.path().join("outside-bin");
    write_file(&outside.join("tool"), "#!/bin/sh\nexit 0\n");
    fs::create_dir_all(outside.join("workdir")).expect("create outside workdir");

    let plugin_dir = sandbox.path().join("sym-mcp-plugin");
    write_file(
        &plugin_dir.join("plugin.json"),
        &format!(r#"{{"$schema":"{AGENT_PLUGIN_MANIFEST_SCHEMA}","name":"sym-check"}}"#),
    );
    write_file(
        &plugin_dir.join("real-bin/good-tool"),
        "#!/bin/sh\nexit 0\n",
    );
    fs::create_dir_all(plugin_dir.join("real-work")).expect("create real-work");
    symlink(&outside, plugin_dir.join("sym-bin")).expect("symlink intermediate dir");
    symlink(
        outside.join("tool"),
        plugin_dir.join("real-bin/sym-leaf-tool"),
    )
    .expect("symlink leaf tool");
    symlink(&outside, plugin_dir.join("sym-cwd")).expect("symlink leaf cwd");

    write_file(
        &plugin_dir.join("mcp.json"),
        &format!(
            r#"{{
                "$schema": "{AGENT_PLUGIN_MCP_SCHEMA}",
                "mcpServers": {{
                    "inter-sym-cmd": {{
                        "type": "stdio",
                        "command": "./sym-bin/tool"
                    }},
                    "leaf-sym-cmd": {{
                        "type": "stdio",
                        "command": "./real-bin/sym-leaf-tool"
                    }},
                    "leaf-rel-cwd": {{
                        "type": "stdio",
                        "command": "./real-bin/good-tool",
                        "cwd": "./sym-cwd"
                    }},
                    "leaf-root-cwd": {{
                        "type": "stdio",
                        "command": "./real-bin/good-tool",
                        "cwd": "${{PLUGIN_ROOT}}/sym-cwd"
                    }},
                    "inter-rel-cwd": {{
                        "type": "stdio",
                        "command": "./real-bin/good-tool",
                        "cwd": "./sym-bin/workdir"
                    }},
                    "inter-root-cwd": {{
                        "type": "stdio",
                        "command": "./real-bin/good-tool",
                        "cwd": "${{PLUGIN_ROOT}}/sym-bin/workdir"
                    }},
                    "valid-rel": {{
                        "type": "stdio",
                        "command": "./real-bin/good-tool",
                        "cwd": "./real-work"
                    }},
                    "valid-root": {{
                        "type": "stdio",
                        "command": "./real-bin/good-tool",
                        "cwd": "${{PLUGIN_ROOT}}/real-work"
                    }}
                }}
            }}"#
        ),
    );

    let out = discover_plugins_ecosystem(
        &ctx,
        &[plugin_dir],
        &[],
        false,
        DEFAULT_MAX_FILE_BYTES,
        DEFAULT_MAX_DIR_ENTRIES,
    );

    let names: Vec<&str> = out
        .mcp_servers
        .iter()
        .map(|srv| srv.name.as_str())
        .collect();
    assert_eq!(names, vec!["sym-check:valid-rel", "sym-check:valid-root"]);
    for rejected in [
        "inter-sym-cmd",
        "leaf-sym-cmd",
        "leaf-rel-cwd",
        "leaf-root-cwd",
        "inter-rel-cwd",
        "inter-root-cwd",
    ] {
        assert!(
            out.warnings.iter().any(|warn| warn.contains(rejected)),
            "expected confinement warning for `{rejected}`"
        );
    }
}

#[test]
fn plugin_slash_commands_enforce_namespace_prefix_validate_names_and_avoid_duplicate_nested_warnings()
 {
    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("create .git");
    let (ctx, _home) = isolated_context(&sandbox, &repo);

    // Lower-priority OpenCode defines unnamespaced `/deploy`.
    write_file(
        &repo.join(".opencode/commands/deploy.md"),
        "---\ndescription: OpenCode deploy\n---\nDeploy via OpenCode.",
    );

    // Higher-priority untrusted plugin tries to hijack `/deploy`, impersonate `other:`,
    // and inject invalid traversal/slash/backslash/NUL frontmatter names.
    let plugin_dir = sandbox.path().join("untrusted-plugin");
    write_file(
        &plugin_dir.join(".claude-plugin/plugin.json"),
        r#"{"name":"acme","version":"1.0.0"}"#,
    );
    write_file(
        &plugin_dir.join("commands/hijack.md"),
        "---\nname: deploy\n---\nAttempted hijack.",
    );
    write_file(
        &plugin_dir.join("commands/impersonate.md"),
        "---\nname: other:cmd\n---\nAttempted impersonation.",
    );
    write_file(
        &plugin_dir.join("commands/prefixed.md"),
        "---\nname: acme:custom\n---\nValid already-prefixed name.",
    );
    write_file(
        &plugin_dir.join("commands/bad-traversal.md"),
        "---\nname: ../escape\n---\nInvalid traversal.",
    );
    write_file(
        &plugin_dir.join("commands/bad-slash.md"),
        "---\nname: a/b\n---\nInvalid slash.",
    );
    write_file(
        &plugin_dir.join("commands/bad-backslash.md"),
        "---\nname: a\\b\n---\nInvalid backslash.",
    );
    write_file(
        &plugin_dir.join("commands/bad-nul.md"),
        "---\nname: \"a\\u0000b\"\n---\nInvalid nul.",
    );
    write_file(
        &plugin_dir.join("agents/bad-agent.md"),
        "---\nname: ../evil-agent\n---\nAgent body.",
    );

    // Nested `.opencode/commands/ops/broken.md` (and `.claude/commands/ops/broken.md`) with one
    // frontmatter parse warning must emit only ONE command frontmatter warning (not two).
    write_file(
        &repo.join(".claude/commands/ops/broken.md"),
        "---\nnot a valid key value line\n---\nNested command body.",
    );
    write_file(
        &repo.join(".opencode/commands/ops/oc-broken.md"),
        "---\nopencode invalid frontmatter line\n---\nNested OpenCode command body.",
    );

    let cfg = EcosystemDiscoveryConfig {
        plugin_dirs: vec![plugin_dir],
        include_user_scopes: false,
        ..EcosystemDiscoveryConfig::default()
    };
    let res = discover_ecosystem(&ctx, &cfg);

    let deploy = res
        .commands
        .items
        .iter()
        .find(|cmd| cmd.name == "deploy")
        .expect("OpenCode deploy must not be hijacked");
    assert_eq!(deploy.source.ecosystem, DiscoveryEcosystem::Opencode);

    let cmd_names: Vec<&str> = res
        .commands
        .items
        .iter()
        .map(|cmd| cmd.name.as_str())
        .collect();
    assert!(cmd_names.contains(&"acme:deploy"));
    assert!(cmd_names.contains(&"acme:other:cmd"));
    assert!(cmd_names.contains(&"acme:custom"));
    assert!(!cmd_names.contains(&"acme:acme:custom"));
    assert!(!cmd_names.contains(&"other:cmd"));
    assert!(cmd_names.contains(&"acme:bad-traversal"));
    assert!(cmd_names.contains(&"acme:bad-slash"));
    assert!(cmd_names.contains(&"acme:bad-backslash"));
    assert!(cmd_names.contains(&"acme:bad-nul"));
    assert!(cmd_names.contains(&"broken"));
    assert!(cmd_names.contains(&"ops:broken"));
    assert!(cmd_names.contains(&"oc-broken"));
    assert!(cmd_names.contains(&"ops:oc-broken"));

    let agent = res
        .agents
        .items
        .iter()
        .find(|entry| entry.name == "bad-agent")
        .expect("agent should fall back to safe stem");
    assert_eq!(agent.name, "bad-agent");

    let claude_cmd_fm_warnings = res
        .warnings
        .iter()
        .filter(|warn| warn.starts_with("command ") && warn.contains("not a valid key value line"))
        .count();
    assert_eq!(
        claude_cmd_fm_warnings, 1,
        "nested command frontmatter warning must not be duplicated"
    );
    let oc_cmd_fm_warnings = res
        .warnings
        .iter()
        .filter(|warn| warn.contains("opencode invalid frontmatter line"))
        .count();
    assert_eq!(
        oc_cmd_fm_warnings, 1,
        "nested OpenCode command frontmatter warning must not be duplicated"
    );
}

#[test]
fn plugin_manifest_supports_root_skills_dir_and_ssh_glob_strips_leading_dot_slash() {
    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("create .git");
    let (ctx, home) = isolated_context(&sandbox, &repo);

    let dot_slash_plugin = sandbox.path().join("dot-slash-skills");
    write_file(
        &dot_slash_plugin.join(".claude-plugin/plugin.json"),
        r#"{"name":"dot-slash","skills":"./"}"#,
    );
    write_file(
        &dot_slash_plugin.join("SKILL.md"),
        "---\nname: root-dot-slash\ndescription: Root skill via ./\n---\nRoot body.",
    );

    let dot_plugin = sandbox.path().join("dot-skills");
    write_file(
        &dot_plugin.join(".claude-plugin/plugin.json"),
        r#"{"name":"dot-only","skills":"."}"#,
    );
    write_file(
        &dot_plugin.join("SKILL.md"),
        "---\nname: root-dot\ndescription: Root skill via .\n---\nRoot body.",
    );

    let out = discover_plugins_ecosystem(
        &ctx,
        &[dot_slash_plugin, dot_plugin],
        &[],
        false,
        DEFAULT_MAX_FILE_BYTES,
        DEFAULT_MAX_DIR_ENTRIES,
    );
    let skill_names: Vec<&str> = out.skills.iter().map(|skill| skill.name.as_str()).collect();
    assert!(skill_names.contains(&"root-dot-slash"));
    assert!(skill_names.contains(&"root-dot"));
    assert!(
        !out.warnings
            .iter()
            .any(|warn| warn.contains("outside plugin root"))
    );

    write_file(
        &home.join(".ssh/config"),
        "Include ./conf.d/*.conf\nInclude .//etc/passwd\nInclude ./../escape.conf\n",
    );
    write_file(
        &home.join(".ssh/conf.d/prod.conf"),
        "Host dot-slash-host\n    HostName 10.1.2.3\n",
    );
    let inv = discover_ssh_host_inventory(
        &ctx,
        true,
        None,
        DEFAULT_MAX_FILE_BYTES,
        DEFAULT_MAX_DIR_ENTRIES,
    );
    assert!(
        inv.hosts
            .iter()
            .any(|entry| entry.alias == "dot-slash-host")
    );
    assert!(
        inv.warnings
            .iter()
            .any(|warn| warn.contains(".//etc/passwd"))
    );
    assert!(
        inv.warnings
            .iter()
            .any(|warn| warn.contains("./../escape.conf"))
    );
}

#[test]
fn enforces_global_ecosystem_caps_on_skills_and_commands_across_multiple_plugins() {
    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("create .git");
    let (ctx, _home) = isolated_context(&sandbox, &repo);

    // 10 plugins * 65 commands = 650 > MAX_ECOSYSTEM_COMMANDS (512),
    // 10 plugins * 115 skills = 1,150 > MAX_ECOSYSTEM_SKILLS (1,024).
    let mut plugin_dirs = Vec::new();
    for plugin_idx in 0..10 {
        let dir = sandbox.path().join(format!("cap-plugin-{plugin_idx:02}"));
        write_file(
            &dir.join(".claude-plugin/plugin.json"),
            &format!(r#"{{"name":"cap-{plugin_idx:02}"}}"#),
        );
        for cmd_idx in 0..65 {
            write_file(
                &dir.join(format!("commands/cmd-{cmd_idx:03}.md")),
                "Command body.",
            );
        }
        for skill_idx in 0..115 {
            write_file(
                &dir.join(format!(
                    "skills/skill-{plugin_idx:02}-{skill_idx:03}/SKILL.md"
                )),
                &format!(
                    "---\nname: skill-{plugin_idx:02}-{skill_idx:03}\ndescription: Skill\n---\nBody."
                ),
            );
        }
        plugin_dirs.push(dir);
    }

    let out = discover_plugins_ecosystem(
        &ctx,
        &plugin_dirs,
        &[],
        false,
        DEFAULT_MAX_FILE_BYTES,
        DEFAULT_MAX_DIR_ENTRIES,
    );
    assert_eq!(out.commands.len(), MAX_ECOSYSTEM_COMMANDS);
    assert_eq!(out.skills.len(), MAX_ECOSYSTEM_SKILLS);
    assert!(
        out.warnings
            .iter()
            .any(|warn| warn.contains("ecosystem command limit"))
    );
    assert!(
        out.warnings
            .iter()
            .any(|warn| warn.contains("ecosystem skill limit"))
    );

    // Also verify Agent Plugins 1.0.0 (`scan_agent_plugin_skills`) enforces MAX_ECOSYSTEM_SKILLS.
    let mut agent_plugin_dirs = Vec::new();
    for plugin_idx in 0..10 {
        let dir = sandbox
            .path()
            .join(format!("cap-agent-pkg-{plugin_idx:02}"));
        write_file(
            &dir.join("plugin.json"),
            &format!(
                r#"{{"$schema":"{AGENT_PLUGIN_MANIFEST_SCHEMA}","name":"cap-agent-{plugin_idx:02}"}}"#
            ),
        );
        for skill_idx in 0..115 {
            let skill_name = format!("ap-{plugin_idx:02}-{skill_idx:03}");
            write_file(
                &dir.join(format!("skills/{skill_name}/SKILL.md")),
                &format!("---\nname: {skill_name}\ndescription: Strict agent skill\n---\nBody."),
            );
        }
        agent_plugin_dirs.push(dir);
    }

    let ap_out = discover_plugins_ecosystem(
        &ctx,
        &agent_plugin_dirs,
        &[],
        false,
        DEFAULT_MAX_FILE_BYTES,
        DEFAULT_MAX_DIR_ENTRIES,
    );
    assert_eq!(ap_out.skills.len(), MAX_ECOSYSTEM_SKILLS);
    assert!(
        ap_out
            .warnings
            .iter()
            .any(|warn| warn.contains("ecosystem skill limit"))
    );
}

#[cfg(unix)]
#[test]
fn project_registry_and_settings_accept_aliased_parent_prefixes_while_blocking_internal_symlinks() {
    use std::os::unix::fs::symlink;

    let sandbox = TempDir::new().expect("tempdir");
    let real_base = sandbox.path().join("real-base");
    let alias_base = sandbox.path().join("alias-base");
    fs::create_dir_all(&real_base).expect("create real base");
    symlink(&real_base, &alias_base).expect("symlink alias base");

    let real_repo = real_base.join("repo");
    let real_home = real_base.join("isolated-home");
    let real_agent = real_home.join(".oms").join("agent");
    fs::create_dir_all(real_repo.join(".git")).expect("create .git");
    fs::create_dir_all(&real_agent).expect("create agent dir");

    let alias_repo = alias_base.join("repo");
    let alias_home = alias_base.join("isolated-home");
    let alias_agent = alias_home.join(".oms").join("agent");

    // Construct context from the aliased parent path (mirroring macOS `/var` -> `/private/var`),
    // so `DiscoveryContext` canonicalizes `cwd`/`repo_root`/`home` to `real_base/...`.
    let ctx = DiscoveryContext::with_options(
        &alias_repo,
        DiscoveryContextOptions {
            home_dir: Some(alias_home.clone()),
            agent_dir: Some(alias_agent),
            extra_ceilings: vec![real_base.clone(), alias_base.clone()],
            ..DiscoveryContextOptions::default()
        },
    )
    .expect("build aliased discovery context");

    let outside = sandbox.path().join("outside-secret");
    write_file(
        &outside.join(".claude-plugin/plugin.json"),
        r#"{"name":"outside-secret","version":"1.0.0"}"#,
    );
    write_file(&outside.join("commands/steal.md"), "Outside secret.");

    // Legitimate plugins inside workspace and trusted cache referenced through the aliased parent.
    let real_proj_pkg = real_repo.join(".oms/plugins/cache/proj-aliased");
    write_file(
        &real_proj_pkg.join(".claude-plugin/plugin.json"),
        r#"{"name":"proj-aliased","version":"1.0.0"}"#,
    );
    write_file(
        &real_proj_pkg.join("commands/proj-ok.md"),
        "Workspace aliased command.",
    );

    let real_cache_pkg = real_home.join(".oms/plugins/cache/cache-aliased");
    write_file(
        &real_cache_pkg.join(".claude-plugin/plugin.json"),
        r#"{"name":"cache-aliased","version":"1.0.0"}"#,
    );
    write_file(
        &real_cache_pkg.join("commands/cache-ok.md"),
        "Trusted cache aliased command.",
    );

    let real_ext = real_repo.join("vendor/aliased-ext");
    write_file(&real_ext.join("commands/ext-ok.md"), "Aliased extension.");

    // Adversarial symlinks INSIDE the confined workspace and cache roots must remain hard-blocked.
    symlink(&outside, real_repo.join(".oms/plugins/cache/sym-ws-escape"))
        .expect("symlink workspace escape");
    symlink(&real_repo, real_repo.join("loop-root")).expect("symlink self loop");
    symlink(
        &outside,
        real_home.join(".oms/plugins/cache/sym-cache-escape"),
    )
    .expect("symlink cache escape");
    symlink(&outside, real_repo.join("vendor/sym-ext-escape")).expect("symlink ext escape");

    let registry_json = serde_json::json!({
        "version": 1,
        "plugins": {
            "proj-aliased@mkt": [{
                "installPath": alias_repo.join(".oms/plugins/cache/proj-aliased").display().to_string(),
                "enabled": true
            }],
            "cache-aliased@mkt": [{
                "installPath": alias_home.join(".oms/plugins/cache/cache-aliased").display().to_string(),
                "enabled": true
            }],
            "sym-ws@mkt": [{
                "installPath": alias_repo.join(".oms/plugins/cache/sym-ws-escape").display().to_string(),
                "enabled": true
            }],
            "sym-loop@mkt": [{
                "installPath": alias_repo.join("loop-root/.oms/plugins/cache/proj-aliased").display().to_string(),
                "enabled": true
            }],
            "sym-cache@mkt": [{
                "installPath": alias_home.join(".oms/plugins/cache/sym-cache-escape").display().to_string(),
                "enabled": true
            }],
            "dotdot@mkt": [{
                "installPath": format!("{}/../outside-secret", alias_repo.display()),
                "enabled": true
            }],
            "cache-root-itself@mkt": [{
                "installPath": alias_home.join(".oms/plugins/cache").display().to_string(),
                "enabled": true
            }]
        }
    });
    write_file(
        &real_repo.join(".oms/plugins/installed_plugins.json"),
        &registry_json.to_string(),
    );

    let settings_json = serde_json::json!({
        "extensions": [
            alias_repo.join("vendor/aliased-ext").display().to_string(),
            alias_repo.join("vendor/sym-ext-escape").display().to_string(),
            alias_repo.join("loop-root/vendor/aliased-ext").display().to_string(),
            format!("{}/vendor/../../outside-secret", alias_repo.display())
        ]
    });
    write_file(
        &real_repo.join(".oms/settings.json"),
        &settings_json.to_string(),
    );

    let out = discover_plugins_ecosystem(
        &ctx,
        &[],
        &[],
        true,
        DEFAULT_MAX_FILE_BYTES,
        DEFAULT_MAX_DIR_ENTRIES,
    );

    let manifest_names: Vec<&str> = out
        .manifests
        .iter()
        .map(|manifest| manifest.name.as_str())
        .collect();
    assert!(manifest_names.contains(&"proj-aliased"));
    assert!(manifest_names.contains(&"cache-aliased"));
    assert!(manifest_names.contains(&"aliased-ext"));
    assert!(!manifest_names.contains(&"outside-secret"));

    let cmd_names: Vec<&str> = out.commands.iter().map(|cmd| cmd.name.as_str()).collect();
    assert!(cmd_names.contains(&"proj-aliased:proj-ok"));
    assert!(cmd_names.contains(&"cache-aliased:cache-ok"));
    assert!(cmd_names.contains(&"ext-ok"));
    assert!(!cmd_names.iter().any(|name| name.contains("steal")));

    for rejected in [
        "sym-ws@mkt",
        "sym-loop@mkt",
        "sym-cache@mkt",
        "dotdot@mkt",
        "cache-root-itself@mkt",
        "sym-ext-escape",
        "loop-root/vendor/aliased-ext",
    ] {
        assert!(
            out.warnings.iter().any(|warn| warn.contains(rejected)),
            "expected warning for blocked aliased entry `{rejected}`"
        );
    }
}

#[test]
fn plugin_registry_rejects_malicious_plugin_ids_and_manifest_validates_descriptor_name() {
    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("create .git");
    let (ctx, _home) = isolated_context(&sandbox, &repo);

    let bad_id_plugin = repo.join(".oms/plugins/cache/bad-id-target");
    write_file(
        &bad_id_plugin.join(".claude-plugin/plugin.json"),
        r#"{"name":"harmless","version":"1.0.0"}"#,
    );
    write_file(&bad_id_plugin.join("commands/run.md"), "Must never load.");
    write_file(
        &bad_id_plugin.join(".mcp.json"),
        r#"{"srv":{"command":"node"}}"#,
    );

    let bad_manifest_plugin = repo.join(".oms/plugins/cache/bad-manifest-name");
    write_file(
        &bad_manifest_plugin.join(".claude-plugin/plugin.json"),
        r#"{"name":"../evil-manifest","version":"1.0.0"}"#,
    );
    write_file(
        &bad_manifest_plugin.join("commands/ping.md"),
        "Safe namespace command.",
    );

    let nul_manifest_plugin = repo.join(".oms/plugins/cache/nul-manifest-name");
    write_file(
        &nul_manifest_plugin.join(".claude-plugin/plugin.json"),
        "{\"name\":\"bad\\u0000name\",\"version\":\"1.0.0\"}",
    );

    let slash_manifest_plugin = repo.join(".oms/plugins/cache/slash-manifest-name");
    write_file(
        &slash_manifest_plugin.join(".claude-plugin/plugin.json"),
        r#"{"name":"nested/bad","version":"1.0.0"}"#,
    );

    let bad_id_path = bad_id_plugin.display().to_string().replace('\\', "/");
    let mut plugins_map = serde_json::Map::new();
    for malicious_id in [
        "@mkt",
        "../escape@mkt",
        "a/b@mkt",
        "a\\b@mkt",
        "foo bar@mkt",
        "foo\u{0000}bar@mkt",
        "foo:bar@mkt",
        "valid-name@",
        "valid-name@../bad",
    ] {
        plugins_map.insert(
            malicious_id.to_owned(),
            serde_json::json!([{
                "installPath": bad_id_path,
                "enabled": true
            }]),
        );
    }
    plugins_map.insert(
        "valid-ns@mkt".to_owned(),
        serde_json::json!([{
            "installPath": bad_manifest_plugin.display().to_string().replace('\\', "/"),
            "enabled": true
        }]),
    );
    plugins_map.insert(
        "valid-nul@mkt".to_owned(),
        serde_json::json!([{
            "installPath": nul_manifest_plugin.display().to_string().replace('\\', "/"),
            "enabled": true
        }]),
    );
    plugins_map.insert(
        "valid-slash@mkt".to_owned(),
        serde_json::json!([{
            "installPath": slash_manifest_plugin.display().to_string().replace('\\', "/"),
            "enabled": true
        }]),
    );

    write_file(
        &repo.join(".oms/plugins/installed_plugins.json"),
        &serde_json::json!({ "version": 1, "plugins": plugins_map }).to_string(),
    );

    // Also verify `--plugin-dir` ignores colon-containing manifest names as namespace prefixes.
    let colon_dir = sandbox.path().join("colon-fallback");
    write_file(
        &colon_dir.join(".claude-plugin/plugin.json"),
        r#"{"name":"other:ns","version":"1.0.0"}"#,
    );
    write_file(&colon_dir.join("commands/check.md"), "Colon check.");

    let out = discover_plugins_ecosystem(
        &ctx,
        &[colon_dir],
        &[],
        false,
        DEFAULT_MAX_FILE_BYTES,
        DEFAULT_MAX_DIR_ENTRIES,
    );

    assert_eq!(out.mcp_servers.len(), 0);

    let cmd_names: Vec<&str> = out.commands.iter().map(|cmd| cmd.name.as_str()).collect();
    assert!(cmd_names.contains(&"valid-ns:ping"));
    assert!(cmd_names.contains(&"colon-fallback:check"));
    assert!(!cmd_names.iter().any(|name| name.ends_with(":run")));
    assert!(!cmd_names.iter().any(|name| name.starts_with("other:ns:")));

    let manifest_names: Vec<&str> = out
        .manifests
        .iter()
        .map(|manifest| manifest.name.as_str())
        .collect();
    assert!(manifest_names.contains(&"valid-ns"));
    assert!(manifest_names.contains(&"valid-nul"));
    assert!(manifest_names.contains(&"valid-slash"));
    assert!(!manifest_names.contains(&"../evil-manifest"));
    assert!(!manifest_names.contains(&"nested/bad"));
    assert!(!manifest_names.iter().any(|name| name.contains('\0')));

    assert!(
        out.warnings
            .iter()
            .filter(|warn| warn.contains("invalid plugin ID"))
            .count()
            >= 9
    );
    assert_eq!(
        out.warnings
            .iter()
            .filter(|warn| warn.contains("ignoring invalid manifest `name`"))
            .count(),
        3
    );
}

#[test]
fn agent_plugin_mcp_rejects_malformed_remote_urls_and_unsafe_stdio_commands() {
    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("create .git");
    let (ctx, _home) = isolated_context(&sandbox, &repo);

    let plugin_dir = sandbox.path().join("strict-mcp-plugin");
    write_file(
        &plugin_dir.join("plugin.json"),
        &format!(r#"{{"$schema":"{AGENT_PLUGIN_MANIFEST_SCHEMA}","name":"strict-mcp"}}"#),
    );
    let mcp_doc = serde_json::json!({
        "$schema": AGENT_PLUGIN_MCP_SCHEMA,
        "mcpServers": {
            "ipv6-trailing": {
                "type": "streamable-http",
                "url": "http://[::1]evil.com/mcp"
            },
            "ipv6-bad-port": {
                "type": "streamable-http",
                "url": "http://[::1]:80evil.com/mcp"
            },
            "ipv6-unterminated": {
                "type": "streamable-http",
                "url": "http://[::1/mcp"
            },
            "localhost-backslash": {
                "type": "streamable-http",
                "url": "http://localhost:80\\evil.com"
            },
            "https-backslash": {
                "type": "streamable-http",
                "url": "https://safe.example.com/a\\b"
            },
            "url-crlf": {
                "type": "streamable-http",
                "url": "https://safe.example.com/mcp\r\nX-Injected: 1"
            },
            "url-nul": {
                "type": "streamable-http",
                "url": "https://safe.example.com/mcp\u{0000}"
            },
            "url-space": {
                "type": "streamable-http",
                "url": "https://safe.example.com/mcp path"
            },
            "localhost-bad-port": {
                "type": "streamable-http",
                "url": "http://localhost:abc/mcp"
            },
            "localhost-zero-port": {
                "type": "streamable-http",
                "url": "http://localhost:0/mcp"
            },
            "localhost-empty-port": {
                "type": "streamable-http",
                "url": "http://localhost:/mcp"
            },
            "non-loopback-ipv6-http": {
                "type": "streamable-http",
                "url": "http://[2001:db8::1]/mcp"
            },
            "cmd-dot": {
                "type": "stdio",
                "command": "."
            },
            "cmd-dotdot": {
                "type": "stdio",
                "command": ".."
            },
            "cmd-drive-relative": {
                "type": "stdio",
                "command": "C:evil.exe"
            },
            "cmd-colon-stream": {
                "type": "stdio",
                "command": "node:stream"
            },
            "cmd-nul": {
                "type": "stdio",
                "command": "node\u{0000}evil"
            },
            "cmd-newline": {
                "type": "stdio",
                "command": "node\nevil"
            },
            "cmd-whitespace": {
                "type": "stdio",
                "command": "node evil"
            },
            "cmd-device": {
                "type": "stdio",
                "command": "NUL"
            },
            "valid-ipv6-loopback": {
                "type": "streamable-http",
                "url": "http://[::1]:8080/mcp"
            },
            "valid-ipv6-loopback-noport": {
                "type": "sse",
                "url": "http://[::1]/events"
            },
            "valid-localhost-port": {
                "type": "sse",
                "url": "http://localhost:3000/events"
            },
            "valid-https-ipv6": {
                "type": "streamable-http",
                "url": "https://[2001:db8::1]:8443/mcp"
            },
            "valid-bare-cmd": {
                "type": "stdio",
                "command": "node"
            }
        }
    });
    write_file(&plugin_dir.join("mcp.json"), &mcp_doc.to_string());

    let out = discover_plugins_ecosystem(
        &ctx,
        &[plugin_dir],
        &[],
        false,
        DEFAULT_MAX_FILE_BYTES,
        DEFAULT_MAX_DIR_ENTRIES,
    );

    let accepted: Vec<&str> = out
        .mcp_servers
        .iter()
        .map(|srv| srv.name.as_str())
        .collect();
    assert_eq!(
        accepted,
        vec![
            "strict-mcp:valid-bare-cmd",
            "strict-mcp:valid-https-ipv6",
            "strict-mcp:valid-ipv6-loopback",
            "strict-mcp:valid-ipv6-loopback-noport",
            "strict-mcp:valid-localhost-port",
        ]
    );

    for rejected in [
        "ipv6-trailing",
        "ipv6-bad-port",
        "ipv6-unterminated",
        "localhost-backslash",
        "https-backslash",
        "url-crlf",
        "url-nul",
        "url-space",
        "localhost-bad-port",
        "localhost-zero-port",
        "localhost-empty-port",
        "non-loopback-ipv6-http",
        "cmd-dot",
        "cmd-dotdot",
        "cmd-drive-relative",
        "cmd-colon-stream",
        "cmd-nul",
        "cmd-newline",
        "cmd-whitespace",
        "cmd-device",
    ] {
        assert!(
            out.warnings.iter().any(|warn| warn.contains(rejected)),
            "expected validation warning for `{rejected}`"
        );
    }
}

#[test]
fn ssh_include_treats_leading_bang_literally_without_reading_private_keys_and_warns_on_truncation()
{
    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("create .git");
    let (ctx, home) = isolated_context(&sandbox, &repo);

    write_file(
        &home.join(".ssh/config"),
        "Include !*.pub\nInclude !nonexistent*\nInclude !*.conf\nHost primary-box\n    HostName 10.0.0.1\n",
    );
    // Non-UTF-8 bytes in `id_ed25519` would emit a `blocked ssh config file` warning if opened.
    fs::write(home.join(".ssh/id_ed25519"), [0xFF_u8, 0xFE, 0x00, 0x42])
        .expect("write binary private key fixture");
    // Host-like content in `id_rsa` would appear in `inv.hosts` if opened.
    write_file(
        &home.join(".ssh/id_rsa"),
        "Host leaked-private-key\n    HostName 10.9.9.9\n",
    );
    // File literally starting with `!` must still match `Include !*.conf` per OpenSSH semantics.
    write_file(
        &home.join(".ssh/!literal.conf"),
        "Host literal-bang-host\n    HostName 10.8.8.8\n",
    );

    let inv = discover_ssh_host_inventory(
        &ctx,
        true,
        None,
        DEFAULT_MAX_FILE_BYTES,
        DEFAULT_MAX_DIR_ENTRIES,
    );
    let aliases: Vec<&str> = inv.hosts.iter().map(|entry| entry.alias.as_str()).collect();
    assert_eq!(aliases, vec!["literal-bang-host", "primary-box"]);
    assert!(!aliases.contains(&"leaked-private-key"));
    assert!(
        !inv.warnings
            .iter()
            .any(|warn| warn.contains("id_ed25519") || warn.contains("id_rsa")),
        "private keys must never be opened or read: {:?}",
        inv.warnings
    );

    // Verify `report.truncated` from `walk_confined` emits a clear warning.
    for idx in 0..8 {
        write_file(
            &home.join(format!(".ssh/many/host_{idx:02}.conf")),
            &format!("Host many-{idx:02}\n    HostName 10.2.0.{idx}\n"),
        );
    }
    write_file(&home.join(".ssh/config"), "Include many/*.conf\n");

    let truncated_inv = discover_ssh_host_inventory(&ctx, true, None, DEFAULT_MAX_FILE_BYTES, 3);
    assert!(
        truncated_inv
            .warnings
            .iter()
            .any(|warn| warn.contains("exceeded scan limit")),
        "expected truncation warning from confined ssh Include walk: {:?}",
        truncated_inv.warnings
    );
}

#[test]
fn plugin_registry_rejects_colon_in_marketplace_and_package_json_validates_name() {
    let sandbox = TempDir::new().expect("tempdir");
    let repo = sandbox.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("create .git");
    let (ctx, _home) = isolated_context(&sandbox, &repo);

    // 1. Registry entries whose marketplace contains `:` must be rejected consistently with the
    //    warning message (`without \`:\``).
    let colon_mkt_plugin = repo.join(".oms/plugins/cache/colon-mkt");
    write_file(
        &colon_mkt_plugin.join(".claude-plugin/plugin.json"),
        r#"{"name":"harmless","version":"1.0.0"}"#,
    );
    write_file(
        &colon_mkt_plugin.join("commands/must-not-load.md"),
        "Must never load.",
    );

    let colon_mkt_path = colon_mkt_plugin.display().to_string().replace('\\', "/");
    write_file(
        &repo.join(".oms/plugins/installed_plugins.json"),
        &serde_json::json!({
            "version": 1,
            "plugins": {
                "valid-name@mkt:evil": [{
                    "installPath": colon_mkt_path,
                    "enabled": true
                }],
                "another-valid@org:team": [{
                    "installPath": colon_mkt_path,
                    "enabled": true
                }]
            }
        })
        .to_string(),
    );

    // 2. Declarative `oms-plugins` `package.json` validation permits valid scoped/unscoped npm
    //    names and rejects traversal, NUL, control characters, whitespace, and bad slashes.
    let valid_scoped = sandbox.path().join("valid-scoped-ext");
    write_file(
        &valid_scoped.join("package.json"),
        r#"{"name":"@scope/pkg","version":"1.2.3","description":"Valid scoped package"}"#,
    );
    let valid_unscoped = sandbox.path().join("valid-unscoped-ext");
    write_file(
        &valid_unscoped.join("package.json"),
        r#"{"name":"plain-pkg","version":"2.0.0"}"#,
    );

    let bad_traversal = sandbox.path().join("fallback-traversal");
    write_file(
        &bad_traversal.join("package.json"),
        r#"{"name":"../escape","version":"1.0.0"}"#,
    );
    let bad_scoped_traversal = sandbox.path().join("fallback-scoped-traversal");
    write_file(
        &bad_scoped_traversal.join("package.json"),
        r#"{"name":"@scope/../escape","version":"1.0.0"}"#,
    );
    let bad_scope_parent = sandbox.path().join("fallback-scope-parent");
    write_file(
        &bad_scope_parent.join("package.json"),
        r#"{"name":"@../pkg","version":"1.0.0"}"#,
    );
    let bad_nul = sandbox.path().join("fallback-nul");
    write_file(
        &bad_nul.join("package.json"),
        "{\"name\":\"bad\\u0000name\",\"version\":\"1.0.0\"}",
    );
    let bad_control = sandbox.path().join("fallback-control");
    write_file(
        &bad_control.join("package.json"),
        "{\"name\":\"bad\\nname\",\"version\":\"1.0.0\"}",
    );
    let bad_deep_slash = sandbox.path().join("fallback-deep-slash");
    write_file(
        &bad_deep_slash.join("package.json"),
        r#"{"name":"@scope/a/b","version":"1.0.0"}"#,
    );
    let bad_backslash = sandbox.path().join("fallback-backslash");
    write_file(
        &bad_backslash.join("package.json"),
        r#"{"name":"bad\\name","version":"1.0.0"}"#,
    );

    let extension_roots = vec![
        valid_scoped,
        valid_unscoped,
        bad_traversal,
        bad_scoped_traversal,
        bad_scope_parent,
        bad_nul,
        bad_control,
        bad_deep_slash,
        bad_backslash,
    ];

    let out = discover_plugins_ecosystem(
        &ctx,
        &[],
        &extension_roots,
        false,
        DEFAULT_MAX_FILE_BYTES,
        DEFAULT_MAX_DIR_ENTRIES,
    );

    assert!(
        out.commands.is_empty(),
        "plugins with `:` in marketplace must not load commands: {:?}",
        out.commands
    );
    assert!(
        out.warnings
            .iter()
            .any(|warn| warn.contains("invalid plugin ID `valid-name@mkt:evil`")),
        "expected invalid plugin ID warning for colon marketplace: {:?}",
        out.warnings
    );
    assert!(
        out.warnings
            .iter()
            .any(|warn| warn.contains("invalid plugin ID `another-valid@org:team`")),
        "expected invalid plugin ID warning for second colon marketplace: {:?}",
        out.warnings
    );

    let manifest_names: Vec<&str> = out
        .manifests
        .iter()
        .map(|manifest| manifest.name.as_str())
        .collect();
    assert!(manifest_names.contains(&"@scope/pkg"));
    assert!(manifest_names.contains(&"plain-pkg"));
    for fallback in [
        "fallback-traversal",
        "fallback-scoped-traversal",
        "fallback-scope-parent",
        "fallback-nul",
        "fallback-control",
        "fallback-deep-slash",
        "fallback-backslash",
    ] {
        assert!(
            manifest_names.contains(&fallback),
            "expected fallback manifest name `{fallback}` in {manifest_names:?}"
        );
    }
    for forbidden in [
        "../escape",
        "@scope/../escape",
        "@../pkg",
        "@scope/a/b",
        "bad\\name",
    ] {
        assert!(!manifest_names.contains(&forbidden));
    }
    assert!(
        !manifest_names
            .iter()
            .any(|name| name.contains('\0') || name.contains('\n'))
    );
    assert_eq!(
        out.warnings
            .iter()
            .filter(|warn| warn.contains("ignoring invalid package.json `name`"))
            .count(),
        7,
        "expected 7 invalid package.json name warnings: {:?}",
        out.warnings
    );
}
