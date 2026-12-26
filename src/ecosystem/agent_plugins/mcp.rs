//! Closed Agent Plugins 1.0.0 `mcp.json` schema parser & confinement validator
//! (`CS-34`, `CS-37`, `CS-48`, `CS-54`, `R19`).

use std::{
    collections::{BTreeMap, BTreeSet},
    net::{Ipv4Addr, Ipv6Addr},
    path::Path,
};

use oms_platform_fs_safe::{EntryKind, FsSafeError, SafeDir, validate_relative_path};

use crate::{
    ecosystem::{
        agent_plugins::{
            AGENT_PLUGIN_MCP_SCHEMA, AgentPluginLoadContext, expand_agent_plugin_vars,
        },
        types::{
            DiscoveryEcosystem, DiscoverySource, MAX_ECOSYSTEM_MCP_SERVERS, McpEnvPolicy,
            McpHeaderPolicy, McpServerDescriptor, McpTransportKind,
        },
    },
    fs_utils::{ConfinedDirRef, SafeTextRead, forward_slash_display, join_fs_rel},
};

const STDIO_FIELDS: &[&str] = &["type", "command", "args", "env", "cwd"];
const REMOTE_FIELDS: &[&str] = &["type", "url", "headers"];
const RESERVED_ENV_NAMES: &[&str] = &["PLUGIN_ROOT", "PLUGIN_DATA"];

pub(super) fn load_agent_plugin_mcp(
    load_ctx: &AgentPluginLoadContext<'_>,
    out_mcps: &mut Vec<McpServerDescriptor>,
    warnings: &mut Vec<String>,
) {
    let plugin_name = &load_ctx.manifest.name;
    let raw = match load_ctx
        .safe_root
        .read_utf8("mcp.json", load_ctx.limits.max_file_bytes)
    {
        SafeTextRead::Missing => return,
        SafeTextRead::Blocked { reason } => {
            warnings.push(format!(
                "[agent-plugins] `{plugin_name}`: blocked mcp.json: {reason}"
            ));
            return;
        }
        SafeTextRead::Loaded { content, truncated } => {
            if truncated {
                warnings.push(format!(
                    "[agent-plugins] `{plugin_name}`: MCP disabled: mcp.json exceeded {} bytes",
                    load_ctx.limits.max_file_bytes
                ));
                return;
            }
            content
        }
    };

    let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&raw) else {
        warnings.push(format!(
            "[agent-plugins] `{plugin_name}`: MCP disabled: mcp.json is not valid JSON"
        ));
        return;
    };
    let Some(obj) = parsed.as_object() else {
        warnings.push(format!(
            "[agent-plugins] `{plugin_name}`: MCP disabled: mcp.json must be a JSON object"
        ));
        return;
    };
    if obj.get("$schema").and_then(serde_json::Value::as_str) != Some(AGENT_PLUGIN_MCP_SCHEMA) {
        warnings.push(format!(
            "[agent-plugins] `{plugin_name}`: MCP disabled: mcp.json $schema must be {AGENT_PLUGIN_MCP_SCHEMA}"
        ));
        return;
    }
    for key in obj.keys() {
        if key != "$schema" && key != "mcpServers" {
            warnings.push(format!(
                "[agent-plugins] `{plugin_name}`: MCP disabled: mcp.json has unknown top-level field `{key}`"
            ));
            return;
        }
    }
    let Some(servers) = obj.get("mcpServers").and_then(serde_json::Value::as_object) else {
        warnings.push(format!(
            "[agent-plugins] `{plugin_name}`: MCP disabled: `mcpServers` must be an object"
        ));
        return;
    };

    let root_str = forward_slash_display(load_ctx.root_dir);
    let data_str = forward_slash_display(load_ctx.plugin_data_dir);
    let mut source = DiscoverySource::new(
        DiscoveryEcosystem::AgentPlugins,
        load_ctx.level,
        load_ctx.root_dir.join("mcp.json"),
    )
    .with_plugin(plugin_name.as_str(), load_ctx.root_dir.to_path_buf());
    if let Some(orig) = load_ctx.origin {
        source = source.with_origin(orig);
    }

    for (server_name, raw_cfg) in servers {
        if out_mcps.len() >= MAX_ECOSYSTEM_MCP_SERVERS {
            break;
        }
        let Some(cfg) = raw_cfg.as_object() else {
            warnings.push(format!(
                "[agent-plugins] `{plugin_name}`: skipping MCP server `{server_name}`: must be an object"
            ));
            continue;
        };
        let parsed_server = match cfg.get("type").and_then(serde_json::Value::as_str) {
            Some("stdio") => {
                parse_agent_plugin_stdio(load_ctx, &root_str, &data_str, server_name, cfg, &source)
            }
            Some("streamable-http") => parse_agent_plugin_remote(
                plugin_name,
                server_name,
                McpTransportKind::Http,
                cfg,
                &source,
            ),
            Some("sse") => parse_agent_plugin_remote(
                plugin_name,
                server_name,
                McpTransportKind::Sse,
                cfg,
                &source,
            ),
            other => Err(format!("unknown transport type `{other:?}`")),
        };

        match parsed_server {
            Ok(descriptor) => out_mcps.push(descriptor),
            Err(reason) => warnings.push(format!(
                "[agent-plugins] `{plugin_name}`: skipping MCP server `{server_name}`: {reason}"
            )),
        }
    }
}

fn parse_agent_plugin_stdio(
    load_ctx: &AgentPluginLoadContext<'_>,
    root_str: &str,
    data_str: &str,
    server_name: &str,
    cfg: &serde_json::Map<String, serde_json::Value>,
    source: &DiscoverySource,
) -> Result<McpServerDescriptor, String> {
    let safe_root = load_ctx.safe_root;
    let root_dir = load_ctx.root_dir;
    let plugin_data_dir = load_ctx.plugin_data_dir;
    let plugin_name = &load_ctx.manifest.name;

    for key in cfg.keys() {
        if !STDIO_FIELDS.contains(&key.as_str()) {
            return Err(format!("unknown field `{key}`"));
        }
    }
    let command = cfg
        .get("command")
        .and_then(serde_json::Value::as_str)
        .filter(|val| !val.is_empty())
        .ok_or_else(|| "`command` must be a non-empty string".to_owned())?;
    if command.chars().any(char::is_control) {
        return Err("`command` must not contain control characters".to_owned());
    }

    let resolved_command = if let Some(rel) = command.strip_prefix("./") {
        let components = validate_relative_path(rel)
            .map_err(|_| "`command` resolves outside the plugin root".to_owned())?;
        let normalized_rel = components.join("/");
        verify_confined_relative_target(safe_root, &normalized_rel, "command", false)?;
        forward_slash_display(&join_fs_rel(root_dir, &normalized_rel))
    } else {
        validate_bare_agent_plugin_command(command)?;
        command.to_owned()
    };

    let mut expanded_args = Vec::new();
    if let Some(raw_args) = cfg.get("args") {
        let arr = raw_args
            .as_array()
            .ok_or_else(|| "`args` must be an array of strings".to_owned())?;
        for item in arr {
            let arg_str = item
                .as_str()
                .ok_or_else(|| "`args` must be an array of strings".to_owned())?;
            expanded_args.push(expand_agent_plugin_vars(arg_str, root_str, data_str));
        }
    }

    let mut env = BTreeMap::new();
    if let Some(raw_env) = cfg.get("env") {
        let env_obj = raw_env
            .as_object()
            .ok_or_else(|| "`env` must be an object of strings".to_owned())?;
        for (key, val) in env_obj {
            if RESERVED_ENV_NAMES.contains(&key.as_str()) {
                return Err(format!("`env` must not set reserved variable `{key}`"));
            }
            let val_str = val
                .as_str()
                .ok_or_else(|| format!("`env.{key}` must be a string"))?;
            env.insert(
                key.clone(),
                expand_agent_plugin_vars(val_str, root_str, data_str),
            );
        }
    }
    env.insert("PLUGIN_ROOT".to_owned(), root_str.to_owned());
    env.insert("PLUGIN_DATA".to_owned(), data_str.to_owned());

    let resolved_cwd = match cfg.get("cwd") {
        None => root_str.to_owned(),
        Some(raw_cwd) => {
            let cwd_str = raw_cwd
                .as_str()
                .ok_or_else(|| "`cwd` must be a string".to_owned())?;
            validate_and_resolve_agent_plugin_cwd(safe_root, cwd_str, root_dir, plugin_data_dir)?
        }
    };

    Ok(McpServerDescriptor {
        name: format!("{plugin_name}:{server_name}"),
        enabled: None,
        timeout_ms: None,
        request_id_format: None,
        instructions: None,
        platforms: Vec::new(),
        transport: McpTransportKind::Stdio,
        command: Some(resolved_command),
        args: expanded_args,
        cwd: Some(resolved_cwd),
        env,
        env_var_refs: Vec::new(),
        env_policy: McpEnvPolicy::Literal,
        env_literal_keys: Vec::new(),
        url: None,
        headers: BTreeMap::new(),
        header_env_refs: BTreeMap::new(),
        header_policy: McpHeaderPolicy::Declarative,
        auth: None,
        oauth: None,
        source: source.clone(),
    })
}

fn validate_and_resolve_agent_plugin_cwd(
    safe_root: ConfinedDirRef<'_>,
    raw_cwd: &str,
    root_dir: &Path,
    data_dir: &Path,
) -> Result<String, String> {
    if raw_cwd == "${PLUGIN_ROOT}" {
        return Ok(forward_slash_display(root_dir));
    }
    if raw_cwd == "${PLUGIN_DATA}" {
        verify_optional_data_root(data_dir, None)?;
        return Ok(forward_slash_display(data_dir));
    }
    if let Some(sub) = raw_cwd.strip_prefix("${PLUGIN_ROOT}/") {
        let components = validate_relative_path(sub)
            .map_err(|_| "`cwd` resolves outside the plugin root".to_owned())?;
        let normalized_rel = components.join("/");
        verify_confined_relative_target(safe_root, &normalized_rel, "cwd", true)?;
        return Ok(forward_slash_display(&join_fs_rel(
            root_dir,
            &normalized_rel,
        )));
    }
    if let Some(sub) = raw_cwd.strip_prefix("${PLUGIN_DATA}/") {
        let components = validate_relative_path(sub)
            .map_err(|_| "`cwd` resolves outside the plugin data directory".to_owned())?;
        let normalized_rel = components.join("/");
        verify_optional_data_root(data_dir, Some(&normalized_rel))?;
        return Ok(forward_slash_display(&join_fs_rel(
            data_dir,
            &normalized_rel,
        )));
    }
    if let Some(sub) = raw_cwd.strip_prefix("./") {
        let components = validate_relative_path(sub)
            .map_err(|_| "`cwd` resolves outside the plugin root".to_owned())?;
        let normalized_rel = components.join("/");
        verify_confined_relative_target(safe_root, &normalized_rel, "cwd", true)?;
        return Ok(forward_slash_display(&join_fs_rel(
            root_dir,
            &normalized_rel,
        )));
    }
    Err(
        "`cwd` must be plugin-relative or rooted at `${PLUGIN_ROOT}` or `${PLUGIN_DATA}`"
            .to_owned(),
    )
}

fn verify_optional_data_root(data_dir: &Path, rel_subpath: Option<&str>) -> Result<(), String> {
    match SafeDir::open(data_dir) {
        Ok(safe_data) => {
            if let Some(sub) = rel_subpath {
                verify_confined_relative_target(
                    ConfinedDirRef::from(&safe_data),
                    sub,
                    "cwd",
                    true,
                )?;
            }
            Ok(())
        }
        Err(FsSafeError::NotFound { .. }) => Ok(()),
        Err(FsSafeError::SymlinkBlocked { .. }) => {
            Err("`cwd` traverses a symlink outside confinement".to_owned())
        }
        Err(error) => Err(format!("`cwd` failed confinement check: {error}")),
    }
}

fn verify_confined_relative_target(
    safe_root: ConfinedDirRef<'_>,
    normalized_rel: &str,
    field_name: &str,
    expect_dir: bool,
) -> Result<(), String> {
    match safe_root.stat_entry(normalized_rel) {
        Ok(entry_info) => {
            if entry_info.kind == EntryKind::Symlink {
                return Err(format!("`{field_name}` cannot be a symlink"));
            }
            if expect_dir && entry_info.kind != EntryKind::Directory {
                return Err(format!("`{field_name}` must resolve to a directory"));
            }
            if !expect_dir && entry_info.kind == EntryKind::Directory {
                return Err(format!("`{field_name}` cannot be a directory"));
            }
            Ok(())
        }
        Err(FsSafeError::NotFound { .. }) => Ok(()),
        Err(FsSafeError::SymlinkBlocked { .. }) => Err(format!(
            "`{field_name}` traverses a symlink outside confinement"
        )),
        Err(FsSafeError::PathEscape { .. }) => {
            Err(format!("`{field_name}` escapes the confined root"))
        }
        Err(error) => Err(format!("`{field_name}` failed confinement check: {error}")),
    }
}

fn parse_agent_plugin_remote(
    plugin_name: &str,
    server_name: &str,
    transport: McpTransportKind,
    cfg: &serde_json::Map<String, serde_json::Value>,
    source: &DiscoverySource,
) -> Result<McpServerDescriptor, String> {
    for key in cfg.keys() {
        if !REMOTE_FIELDS.contains(&key.as_str()) {
            return Err(format!("unknown field `{key}`"));
        }
    }
    let url = cfg
        .get("url")
        .and_then(serde_json::Value::as_str)
        .filter(|val| !val.is_empty())
        .ok_or_else(|| "`url` must be a non-empty string".to_owned())?;
    validate_agent_plugin_remote_url(url)?;

    let mut headers = BTreeMap::new();
    if let Some(raw_headers) = cfg.get("headers") {
        let header_obj = raw_headers
            .as_object()
            .ok_or_else(|| "`headers` must be an object of strings".to_owned())?;
        let mut seen_lower = BTreeSet::new();
        for (name, val) in header_obj {
            if !is_rfc9110_token(name) {
                return Err(format!("invalid header name `{name}`"));
            }
            let val_str = val
                .as_str()
                .ok_or_else(|| format!("header `{name}` value must be a string"))?;
            if val_str.contains(['\0', '\r', '\n']) {
                return Err(format!("header `{name}` value contains control characters"));
            }
            if !seen_lower.insert(name.to_ascii_lowercase()) {
                return Err(format!("duplicate header name `{name}`"));
            }
            headers.insert(name.clone(), val_str.to_owned());
        }
    }

    Ok(McpServerDescriptor {
        name: format!("{plugin_name}:{server_name}"),
        enabled: None,
        timeout_ms: None,
        request_id_format: None,
        instructions: None,
        platforms: Vec::new(),
        transport,
        command: None,
        args: Vec::new(),
        cwd: None,
        env: BTreeMap::new(),
        env_var_refs: Vec::new(),
        env_policy: McpEnvPolicy::Declarative,
        env_literal_keys: Vec::new(),
        url: Some(url.to_owned()),
        headers,
        header_env_refs: BTreeMap::new(),
        header_policy: McpHeaderPolicy::OriginLocked,
        auth: None,
        oauth: None,
        source: source.clone(),
    })
}

fn validate_bare_agent_plugin_command(command: &str) -> Result<(), String> {
    if command
        .chars()
        .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err("`command` must not contain control characters or whitespace".to_owned());
    }
    if command.contains(':') {
        return Err("`command` must not contain drive prefixes or colons".to_owned());
    }
    let components = validate_relative_path(command).map_err(|_| {
        "`command` must be a bare executable name or a plugin-relative `./` path".to_owned()
    })?;
    if components.len() != 1 {
        return Err(
            "`command` must be a bare executable name or a plugin-relative `./` path".to_owned(),
        );
    }
    Ok(())
}

fn validate_agent_plugin_remote_url(raw_url: &str) -> Result<(), String> {
    if raw_url
        .chars()
        .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err("url must not contain control characters or whitespace".to_owned());
    }
    if raw_url.contains('\\') {
        return Err("url must not contain backslashes".to_owned());
    }
    if raw_url.contains('#') {
        return Err("url must not contain a fragment".to_owned());
    }
    let (is_http, after_scheme) = if let Some(rest) = raw_url.strip_prefix("https://") {
        (false, rest)
    } else if let Some(rest) = raw_url.strip_prefix("http://") {
        (true, rest)
    } else {
        return Err("url must use http or https".to_owned());
    };
    let authority = after_scheme.split(['/', '?']).next().unwrap_or("");
    if authority.is_empty() {
        return Err("url is missing a host".to_owned());
    }
    if authority.contains('@') {
        return Err("url must not contain user information".to_owned());
    }
    let host = parse_url_authority_host(authority)?;
    if is_http && !is_loopback_host(host) {
        return Err("non-loopback endpoints must use https".to_owned());
    }
    Ok(())
}

fn parse_url_authority_host(authority: &str) -> Result<&str, String> {
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some(close_idx) = after_open.find(']') else {
            return Err("url has unterminated IPv6 host".to_owned());
        };
        let ipv6_inner = after_open.get(..close_idx).unwrap_or("");
        if ipv6_inner.parse::<Ipv6Addr>().is_err() {
            return Err("url has invalid IPv6 host".to_owned());
        }
        let host = authority.get(..close_idx.saturating_add(2)).unwrap_or("");
        let trailing = authority.get(close_idx.saturating_add(2)..).unwrap_or("");
        if !trailing.is_empty() {
            let Some(port_str) = trailing.strip_prefix(':') else {
                return Err(
                    "url authority contains unexpected characters after IPv6 host".to_owned(),
                );
            };
            validate_url_port(port_str)?;
        }
        return Ok(host);
    }

    if authority.contains('[') || authority.contains(']') {
        return Err("url host contains invalid brackets".to_owned());
    }

    let host = match authority.split_once(':') {
        Some((host_part, port_str)) => {
            validate_url_port(port_str)?;
            host_part
        }
        None => authority,
    };

    if host.is_empty() {
        return Err("url is missing a host".to_owned());
    }
    if host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
        || !host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.'))
    {
        return Err("url contains invalid host characters".to_owned());
    }
    Ok(host)
}

fn validate_url_port(port_str: &str) -> Result<(), String> {
    if port_str.is_empty() || !port_str.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("url contains invalid port".to_owned());
    }
    let port = port_str
        .parse::<u16>()
        .map_err(|_| "url port out of range".to_owned())?;
    if port == 0 {
        return Err("url port must be non-zero".to_owned());
    }
    Ok(())
}

fn is_loopback_host(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    if lower == "localhost" {
        return true;
    }
    if let Some(ipv6_inner) = lower
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
    {
        return ipv6_inner
            .parse::<Ipv6Addr>()
            .is_ok_and(|addr| addr.is_loopback());
    }
    lower
        .parse::<Ipv4Addr>()
        .is_ok_and(|addr| addr.is_loopback())
}

fn is_rfc9110_token(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}
