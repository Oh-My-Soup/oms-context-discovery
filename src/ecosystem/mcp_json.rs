//! Declarative `.mcp.json` / `mcp.json` discovery and shared MCP server descriptor parser
//! (`CS-34`, `CS-37`, `CS-54`, `R19`).
//!
//! Strictly declarative:
//! - NEVER executes commands or harvests live host environment secrets.
//! - Extracts `${VAR}` / `${VAR:-default}` references declaratively into `env_var_refs`.
//! - Enforces strict bounds and fail-closed validation on every field.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use oms_platform_fs_safe::validate_relative_path;

use crate::{
    ecosystem::{
        scan::{ScanLimits, SourceSpec, open_anchor_or_warn, substitute_plugin_root_vars},
        types::{
            DiscoveryEcosystem, DiscoverySource, MAX_ECOSYSTEM_MCP_SERVERS, McpAuthDescriptor,
            McpAuthKind, McpEnvPolicy, McpHeaderPolicy, McpOAuthDescriptor, McpServerDescriptor,
            McpTransportKind,
        },
    },
    fs_utils::{
        ConfinedDirRef, DiscoveryContext, DiscoveryLevel, SafeTextRead, forward_slash_display,
        join_fs_rel,
    },
};

/// Known OS platform tags accepted in MCP server `platforms` lists.
const KNOWN_MCP_PLATFORMS: &[&str] = &[
    "aix", "android", "cygwin", "darwin", "freebsd", "haiku", "linux", "netbsd", "openbsd",
    "sunos", "win32",
];

/// Options controlling [`parse_mcp_server_map`] behavior across providers.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct McpParseOptions<'scope> {
    /// Optional plugin name prefix (`<plugin>:<server>`).
    pub(super) name_prefix: Option<&'scope str>,
    /// Optional plugin root path for `${CLAUDE_PLUGIN_ROOT}` / `${OMS_PLUGIN_ROOT}` substitution.
    pub(super) plugin_root_sub: Option<&'scope str>,
    /// Optional base directory for resolving relative stdio `command`/`cwd` entries.
    pub(super) stdio_base_dir: Option<&'scope Path>,
    /// Optional minimum timeout in ms (Claude Code marketplace enforces 1000ms minimum).
    pub(super) min_timeout_ms: Option<u64>,
}

/// Discover declarative MCP servers from native `.oms/[.]mcp.json`, user `<agent_dir>/[.]mcp.json`,
/// and standalone project root `.mcp.json` / `mcp.json`.
pub(super) fn discover_native_and_standalone_mcp_json(
    ctx: &DiscoveryContext,
    include_oms: bool,
    include_standalone: bool,
    include_user_scopes: bool,
    limits: ScanLimits,
    out: &mut Vec<McpServerDescriptor>,
    warnings: &mut Vec<String>,
) {
    let ancestors = ctx.project_ancestors();

    if include_oms {
        for ancestor in &ancestors {
            let Some(safe_anchor) = open_anchor_or_warn(&ancestor.dir, "project", warnings) else {
                continue;
            };
            let spec = SourceSpec {
                anchor_dir: &ancestor.dir,
                ecosystem: DiscoveryEcosystem::Oms,
                level: DiscoveryLevel::Project,
                origin: None,
                plugin_name: None,
                plugin_root: None,
                limits,
            };
            for rel_file in [".oms/mcp.json", ".oms/.mcp.json"] {
                load_mcp_json_file(
                    &safe_anchor,
                    &spec,
                    rel_file,
                    false,
                    McpParseOptions::default(),
                    out,
                    warnings,
                );
            }
        }

        if include_user_scopes {
            if let Some(ref agent_dir) = ctx.agent_dir {
                if let Some(safe_anchor) = open_anchor_or_warn(agent_dir, "oms agent", warnings) {
                    let spec = SourceSpec {
                        anchor_dir: agent_dir,
                        ecosystem: DiscoveryEcosystem::Oms,
                        level: DiscoveryLevel::User,
                        origin: None,
                        plugin_name: None,
                        plugin_root: None,
                        limits,
                    };
                    for rel_file in ["mcp.json", ".mcp.json"] {
                        load_mcp_json_file(
                            &safe_anchor,
                            &spec,
                            rel_file,
                            false,
                            McpParseOptions::default(),
                            out,
                            warnings,
                        );
                    }
                }
            }
        }
    }

    if include_standalone {
        for ancestor in &ancestors {
            let Some(safe_anchor) = open_anchor_or_warn(&ancestor.dir, "project", warnings) else {
                continue;
            };
            let spec = SourceSpec {
                anchor_dir: &ancestor.dir,
                ecosystem: DiscoveryEcosystem::McpJson,
                level: DiscoveryLevel::Project,
                origin: None,
                plugin_name: None,
                plugin_root: None,
                limits,
            };
            for rel_file in ["mcp.json", ".mcp.json"] {
                load_mcp_json_file(
                    &safe_anchor,
                    &spec,
                    rel_file,
                    false,
                    McpParseOptions::default(),
                    out,
                    warnings,
                );
            }
        }
    }
}

/// Read and parse a single confined MCP JSON file beneath `safe_anchor`.
///
/// Returns `true` if the file existed and contributed at least one server descriptor.
pub(super) fn load_mcp_json_file<'a>(
    safe_anchor: impl Into<ConfinedDirRef<'a>>,
    spec: &SourceSpec<'_>,
    rel_file: &str,
    allow_flat_map: bool,
    parse_opts: McpParseOptions<'_>,
    out: &mut Vec<McpServerDescriptor>,
    warnings: &mut Vec<String>,
) -> bool {
    let safe_anchor = safe_anchor.into();
    let full_path = join_fs_rel(spec.anchor_dir, rel_file);
    let content = match safe_anchor.read_utf8(rel_file, spec.limits.max_file_bytes) {
        SafeTextRead::Missing => return false,
        SafeTextRead::Blocked { reason } => {
            warnings.push(format!(
                "blocked MCP config `{}`: {reason}",
                full_path.display()
            ));
            return false;
        }
        SafeTextRead::Loaded { content, truncated } => {
            if truncated {
                warnings.push(format!(
                    "skipping truncated MCP config `{}` (exceeded {} byte limit)",
                    full_path.display(),
                    spec.limits.max_file_bytes
                ));
                return false;
            }
            content
        }
    };

    let parsed: serde_json::Value = match serde_json::from_str(&content) {
        Ok(value) => value,
        Err(error) => {
            warnings.push(format!(
                "invalid JSON in MCP config `{}`: {error}",
                full_path.display()
            ));
            return false;
        }
    };
    let Some(root_obj) = parsed.as_object() else {
        warnings.push(format!(
            "MCP config `{}` must be a JSON object",
            full_path.display()
        ));
        return false;
    };

    let server_map = if let Some(nested) = root_obj.get("mcpServers") {
        let Some(obj) = nested.as_object() else {
            warnings.push(format!(
                "MCP config `{}` has non-object `mcpServers` field",
                full_path.display()
            ));
            return false;
        };
        obj
    } else if allow_flat_map {
        root_obj
    } else {
        return false;
    };

    let before = out.len();
    let source = spec.build_source(full_path);
    parse_mcp_server_map(server_map, &source, parse_opts, out, warnings);
    out.len() > before
}

/// Parse a `mcpServers` JSON object map into declarative [`McpServerDescriptor`] entries.
pub(super) fn parse_mcp_server_map(
    server_map: &serde_json::Map<String, serde_json::Value>,
    source: &DiscoverySource,
    opts: McpParseOptions<'_>,
    out: &mut Vec<McpServerDescriptor>,
    warnings: &mut Vec<String>,
) {
    for (raw_name, raw_cfg) in server_map {
        if out.len() >= MAX_ECOSYSTEM_MCP_SERVERS {
            warnings.push(format!(
                "MCP server limit ({MAX_ECOSYSTEM_MCP_SERVERS}) reached; skipping remaining entries"
            ));
            break;
        }
        let server_name = raw_name.trim();
        if server_name.is_empty() {
            continue;
        }
        let Some(cfg) = raw_cfg.as_object() else {
            warnings.push(format!(
                "skipping MCP server `{server_name}` in `{}`: entry must be a JSON object",
                source.display_path
            ));
            continue;
        };

        let Some(descriptor) = parse_single_mcp_server(server_name, cfg, source, opts, warnings)
        else {
            continue;
        };
        out.push(descriptor);
    }
}

fn parse_single_mcp_server(
    raw_name: &str,
    cfg: &serde_json::Map<String, serde_json::Value>,
    source: &DiscoverySource,
    opts: McpParseOptions<'_>,
    warnings: &mut Vec<String>,
) -> Option<McpServerDescriptor> {
    let namespaced = match opts.name_prefix {
        Some(prefix) => format!("{prefix}:{raw_name}"),
        None => raw_name.to_owned(),
    };

    let enabled = parse_optional_bool(cfg.get("enabled"), &namespaced, "enabled", warnings);
    let timeout_ms = parse_optional_timeout(
        cfg.get("timeout"),
        &namespaced,
        opts.min_timeout_ms,
        warnings,
    );
    let request_id_format =
        parse_request_id_format(cfg.get("requestIdFormat"), &namespaced, warnings);
    let instructions = parse_optional_bool(
        cfg.get("instructions"),
        &namespaced,
        "instructions",
        warnings,
    );
    let platforms = parse_platforms(cfg.get("platforms"), &namespaced, warnings);

    let raw_command = cfg
        .get("command")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|val| !val.is_empty())
        .map(|val| maybe_sub_root(val, opts.plugin_root_sub));

    let raw_cwd = cfg
        .get("cwd")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|val| !val.is_empty())
        .map(|val| maybe_sub_root(val, opts.plugin_root_sub));

    let raw_url = cfg
        .get("url")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|val| !val.is_empty())
        .map(ToOwned::to_owned);

    let explicit_transport = cfg
        .get("type")
        .and_then(serde_json::Value::as_str)
        .and_then(parse_transport_kind);

    let transport = match explicit_transport {
        Some(kind) => kind,
        None if raw_url.is_some() => McpTransportKind::Http,
        None if raw_command.is_some() => McpTransportKind::Stdio,
        None => {
            warnings.push(format!(
                "skipping MCP server `{namespaced}` in `{}`: missing `command` or `url`",
                source.display_path
            ));
            return None;
        }
    };

    match transport {
        McpTransportKind::Stdio if raw_command.is_none() => {
            warnings.push(format!(
                "skipping MCP server `{namespaced}` in `{}`: stdio transport requires `command`",
                source.display_path
            ));
            return None;
        }
        McpTransportKind::Http | McpTransportKind::Sse if raw_url.is_none() => {
            warnings.push(format!(
                "skipping MCP server `{namespaced}` in `{}`: remote transport requires `url`",
                source.display_path
            ));
            return None;
        }
        McpTransportKind::Stdio | McpTransportKind::Http | McpTransportKind::Sse => {}
    }

    let args = parse_string_array(cfg.get("args"), opts.plugin_root_sub);

    let (env, env_literal_keys) = parse_env_map(
        cfg.get("env"),
        opts.plugin_root_sub,
        &namespaced,
        source,
        warnings,
    )?;

    let headers = parse_string_map(cfg.get("headers"), None);
    let auth = parse_auth_descriptor(cfg.get("auth"));
    let oauth = parse_oauth_descriptor(cfg.get("oauth"));

    let mut env_refs = BTreeSet::new();
    if let Some(ref cmd) = raw_command {
        collect_env_var_refs(cmd, &mut env_refs);
    }
    for arg in &args {
        collect_env_var_refs(arg, &mut env_refs);
    }
    if let Some(ref cwd) = raw_cwd {
        collect_env_var_refs(cwd, &mut env_refs);
    }
    for value in env.values() {
        collect_env_var_refs(value, &mut env_refs);
    }
    if let Some(ref url) = raw_url {
        collect_env_var_refs(url, &mut env_refs);
    }
    for value in headers.values() {
        collect_env_var_refs(value, &mut env_refs);
    }

    let (command, cwd) = match opts.stdio_base_dir {
        Some(base_dir) => (
            raw_command.map(|cmd| resolve_relative_stdio_command(&cmd, base_dir)),
            raw_cwd.map(|dir| resolve_relative_stdio_cwd(&dir, base_dir)),
        ),
        None => (raw_command, raw_cwd),
    };

    Some(McpServerDescriptor {
        name: namespaced,
        enabled,
        timeout_ms,
        request_id_format,
        instructions,
        platforms,
        transport,
        command,
        args,
        cwd,
        env,
        env_var_refs: env_refs.into_iter().collect(),
        env_policy: McpEnvPolicy::Declarative,
        env_literal_keys,
        url: raw_url,
        headers,
        header_env_refs: BTreeMap::new(),
        header_policy: McpHeaderPolicy::Declarative,
        auth,
        oauth,
        source: source.clone(),
    })
}

fn maybe_sub_root(value: &str, plugin_root_sub: Option<&str>) -> String {
    match plugin_root_sub {
        Some(root) => substitute_plugin_root_vars(value, root),
        None => value.to_owned(),
    }
}

/// Resolve a relative `./` or path-containing stdio `command` against `base_dir` while leaving
/// bare executable names (e.g. `"npx"`, `"uvx"`) untouched.
pub(super) fn resolve_relative_stdio_command(token: &str, base_dir: &Path) -> String {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let path = Path::new(trimmed);
    if path.is_absolute() {
        return forward_slash_display(path);
    }
    if !trimmed.contains('/') && !trimmed.contains('\\') && !trimmed.starts_with('.') {
        return trimmed.to_owned();
    }
    resolve_relative_stdio_cwd(trimmed, base_dir)
}

/// Resolve any relative stdio `cwd` (including bare subdirectory names like `"srv"`) against
/// `base_dir`, failing closed by leaving escaping paths untouched.
pub(super) fn resolve_relative_stdio_cwd(token: &str, base_dir: &Path) -> String {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let path = Path::new(trimmed);
    if path.is_absolute() {
        return forward_slash_display(path);
    }
    let stripped = trimmed.strip_prefix("./").unwrap_or(trimmed);
    if stripped == "." || stripped.is_empty() {
        return forward_slash_display(base_dir);
    }
    if validate_relative_path(stripped).is_ok() {
        let joined = join_fs_rel(base_dir, stripped);
        forward_slash_display(&joined)
    } else {
        trimmed.to_owned()
    }
}

/// Collect declarative `${VAR}`, `${VAR:-default}`, and `{env:VAR}` variable references without
/// reading live host process environment values (`CS-54`, `R19`).
pub(super) fn collect_env_var_refs(text: &str, out: &mut BTreeSet<String>) {
    let mut cursor: usize = 0;
    while cursor < text.len() {
        let rest = text.get(cursor..).unwrap_or("");
        if let Some(after_dollar) = rest.strip_prefix("${") {
            if let Some(close_idx) = after_dollar.find('}') {
                let inner = after_dollar.get(..close_idx).unwrap_or("");
                let var_name = inner
                    .split_once(":-")
                    .or_else(|| inner.split_once('-'))
                    .map_or(inner, |(name, _)| name)
                    .trim();
                if is_valid_env_var_name(var_name)
                    && !matches!(
                        var_name,
                        "CLAUDE_PLUGIN_ROOT" | "OMS_PLUGIN_ROOT" | "PLUGIN_ROOT" | "PLUGIN_DATA"
                    )
                {
                    out.insert(var_name.to_owned());
                }
                cursor = cursor
                    .saturating_add(2)
                    .saturating_add(close_idx)
                    .saturating_add(1);
                continue;
            }
        }
        if let Some(after_env) = rest.strip_prefix("{env:") {
            if let Some(close_idx) = after_env.find('}') {
                let var_name = after_env.get(..close_idx).unwrap_or("").trim();
                if is_valid_env_var_name(var_name) {
                    out.insert(var_name.to_owned());
                }
                cursor = cursor
                    .saturating_add("{env:".len())
                    .saturating_add(close_idx)
                    .saturating_add(1);
                continue;
            }
        }
        if let Some(ch) = rest.chars().next() {
            cursor = cursor.saturating_add(ch.len_utf8());
        } else {
            break;
        }
    }
}

fn is_valid_env_var_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
        && name
            .chars()
            .next()
            .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
}

fn parse_transport_kind(raw: &str) -> Option<McpTransportKind> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "stdio" | "local" => Some(McpTransportKind::Stdio),
        "http" | "streamable-http" | "remote" => Some(McpTransportKind::Http),
        "sse" => Some(McpTransportKind::Sse),
        _ => None,
    }
}

fn parse_optional_bool(
    value: Option<&serde_json::Value>,
    server_name: &str,
    field: &str,
    warnings: &mut Vec<String>,
) -> Option<bool> {
    let val = value?;
    if val.is_null() {
        return None;
    }
    if let Some(flag) = val.as_bool() {
        return Some(flag);
    }
    if let Some(text) = val.as_str() {
        match text.trim().to_ascii_lowercase().as_str() {
            "true" | "1" => return Some(true),
            "false" | "0" => return Some(false),
            _ => {}
        }
    }
    warnings.push(format!(
        "MCP server `{server_name}`: ignoring invalid `{field}` value"
    ));
    None
}

fn parse_optional_timeout(
    value: Option<&serde_json::Value>,
    server_name: &str,
    min_timeout_ms: Option<u64>,
    warnings: &mut Vec<String>,
) -> Option<u64> {
    let val = value?;
    if val.is_null() {
        return None;
    }
    let parsed = if let Some(num) = val.as_u64() {
        Some(num)
    } else if let Some(text) = val.as_str() {
        text.trim().parse::<u64>().ok()
    } else {
        None
    };

    let Some(ms) = parsed else {
        warnings.push(format!(
            "MCP server `{server_name}`: ignoring invalid `timeout` value"
        ));
        return None;
    };
    if let Some(min_ms) = min_timeout_ms {
        if ms < min_ms {
            warnings.push(format!(
                "MCP server `{server_name}`: ignoring timeout {ms}ms below minimum {min_ms}ms"
            ));
            return None;
        }
    }
    Some(ms)
}

fn parse_request_id_format(
    value: Option<&serde_json::Value>,
    server_name: &str,
    warnings: &mut Vec<String>,
) -> Option<String> {
    let val = value?;
    if val.is_null() {
        return None;
    }
    if let Some(text) = val.as_str() {
        if text == "string" || text == "number" {
            return Some(text.to_owned());
        }
    }
    warnings.push(format!(
        "MCP server `{server_name}`: ignoring invalid `requestIdFormat` value"
    ));
    None
}

fn parse_platforms(
    value: Option<&serde_json::Value>,
    server_name: &str,
    warnings: &mut Vec<String>,
) -> Vec<String> {
    let Some(val) = value else {
        return Vec::new();
    };
    if val.is_null() {
        return Vec::new();
    }
    let Some(arr) = val.as_array() else {
        warnings.push(format!(
            "MCP server `{server_name}`: ignoring non-array `platforms` value"
        ));
        return Vec::new();
    };
    let mut out = Vec::with_capacity(arr.len());
    for entry in arr {
        let Some(platform) = entry.as_str() else {
            warnings.push(format!(
                "MCP server `{server_name}`: ignoring invalid `platforms` entry"
            ));
            return Vec::new();
        };
        if !KNOWN_MCP_PLATFORMS.contains(&platform) {
            warnings.push(format!(
                "MCP server `{server_name}`: ignoring unknown platform `{platform}`"
            ));
            return Vec::new();
        }
        out.push(platform.to_owned());
    }
    out
}

fn parse_string_array(
    value: Option<&serde_json::Value>,
    plugin_root_sub: Option<&str>,
) -> Vec<String> {
    let Some(arr) = value.and_then(serde_json::Value::as_array) else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(serde_json::Value::as_str)
        .map(|item| maybe_sub_root(item, plugin_root_sub))
        .collect()
}

fn parse_env_map(
    value: Option<&serde_json::Value>,
    plugin_root_sub: Option<&str>,
    server_name: &str,
    source: &DiscoverySource,
    warnings: &mut Vec<String>,
) -> Option<(BTreeMap<String, String>, Vec<String>)> {
    let Some(val) = value else {
        return Some((BTreeMap::new(), Vec::new()));
    };
    let Some(map) = val.as_object() else {
        warnings.push(format!(
            "skipping MCP server `{server_name}` in `{}`: malformed `env` (expected object)",
            source.display_path
        ));
        return None;
    };
    let mut env = BTreeMap::new();
    let mut literal_keys = Vec::new();
    for (key, item) in map {
        let Some(raw_val) = item.as_str() else {
            warnings.push(format!(
                "skipping MCP server `{server_name}` in `{}`: non-string `env.{key}`",
                source.display_path
            ));
            return None;
        };
        let substituted = maybe_sub_root(raw_val, plugin_root_sub);
        if substituted != raw_val {
            literal_keys.push(key.clone());
        }
        env.insert(key.clone(), substituted);
    }
    Some((env, literal_keys))
}

pub(super) fn parse_string_map(
    value: Option<&serde_json::Value>,
    plugin_root_sub: Option<&str>,
) -> BTreeMap<String, String> {
    let Some(map) = value.and_then(serde_json::Value::as_object) else {
        return BTreeMap::new();
    };
    let mut out = BTreeMap::new();
    for (key, item) in map {
        if let Some(raw_val) = item.as_str() {
            out.insert(key.clone(), maybe_sub_root(raw_val, plugin_root_sub));
        }
    }
    out
}

fn parse_auth_descriptor(value: Option<&serde_json::Value>) -> Option<McpAuthDescriptor> {
    let map = value?.as_object()?;
    let kind = match map.get("type").and_then(serde_json::Value::as_str)? {
        "oauth" => McpAuthKind::OAuth,
        "apikey" => McpAuthKind::ApiKey,
        _ => return None,
    };
    Some(McpAuthDescriptor {
        kind,
        credential_id: get_opt_str(map, "credentialId"),
        token_url: get_opt_str(map, "tokenUrl"),
        client_id: get_opt_str(map, "clientId"),
        client_secret: get_opt_str(map, "clientSecret"),
        resource: get_opt_str(map, "resource"),
    })
}

pub(super) fn parse_oauth_descriptor(
    value: Option<&serde_json::Value>,
) -> Option<McpOAuthDescriptor> {
    let map = value?.as_object()?;
    let callback_port = map
        .get("callbackPort")
        .and_then(serde_json::Value::as_u64)
        .and_then(|port| u16::try_from(port).ok());
    let descriptor = McpOAuthDescriptor {
        client_id: get_opt_str(map, "clientId"),
        client_secret: get_opt_str(map, "clientSecret"),
        scope: get_opt_str(map, "scope"),
        redirect_uri: get_opt_str(map, "redirectUri"),
        callback_port,
        callback_path: get_opt_str(map, "callbackPath"),
        prompt: get_opt_str(map, "prompt"),
    };
    if descriptor == McpOAuthDescriptor::default() {
        None
    } else {
        Some(descriptor)
    }
}

fn get_opt_str(map: &serde_json::Map<String, serde_json::Value>, key: &str) -> Option<String> {
    map.get(key)
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|val| !val.is_empty())
        .map(ToOwned::to_owned)
}
