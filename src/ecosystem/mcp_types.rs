//! Declarative MCP server descriptors, semantic connection equivalence, and secret-redacting
//! `Debug`/`Display` implementations (`[P1-08]`, `CS-54`, `R19`).

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use serde::{Deserialize, Serialize};

use crate::ecosystem::{
    redaction::{
        REDACTED_SECRET_SENTINEL, redact_args_for_display, redact_string_for_display,
        redact_url_for_display,
    },
    types::DiscoverySource,
};

/// MCP server transport kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpTransportKind {
    /// Local subprocess speaking JSON-RPC over stdin/stdout.
    Stdio,
    /// Streamable HTTP transport.
    Http,
    /// Server-Sent Events transport.
    Sse,
}

/// Policy governing how MCP `env` values should be interpreted at connection time.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpEnvPolicy {
    /// Standard declarative env map (values may contain placeholder references).
    #[default]
    Declarative,
    /// Agent Plugins 1.0.0 §9.2 literal package data (never re-expanded).
    Literal,
}

/// Policy governing how MCP HTTP headers should be handled at connection time.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpHeaderPolicy {
    /// Standard declarative HTTP headers.
    #[default]
    Declarative,
    /// Agent Plugins 1.0.0 §7.2.1 literal headers pinned to the configured origin.
    OriginLocked,
}

/// Declarative MCP authentication scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpAuthKind {
    /// OAuth 2.0 authentication.
    OAuth,
    /// API key authentication.
    ApiKey,
}

/// Declarative MCP auth configuration (redacts secrets in `Debug`, `CS-54`, `R19`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpAuthDescriptor {
    /// Authentication scheme (`oauth` or `apikey`).
    pub kind: McpAuthKind,
    /// Optional credential handle/identifier reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<String>,
    /// Optional OAuth token URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_url: Option<String>,
    /// Optional OAuth client ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// Optional client secret (ALWAYS redacted in `Debug`, `CS-54`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    /// Optional OAuth resource indicator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
}

impl fmt::Debug for McpAuthDescriptor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("McpAuthDescriptor")
            .field("kind", &self.kind)
            .field("credential_id", &self.credential_id)
            .field(
                "token_url",
                &self.token_url.as_deref().map(redact_url_for_display),
            )
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self
                    .client_secret
                    .as_ref()
                    .map(|_| REDACTED_SECRET_SENTINEL),
            )
            .field(
                "resource",
                &self.resource.as_deref().map(redact_string_for_display),
            )
            .finish()
    }
}

/// Declarative MCP OAuth configuration (redacts `client_secret` in `Debug`, `CS-54`, `R19`).
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpOAuthDescriptor {
    /// OAuth client ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// OAuth client secret (ALWAYS redacted in `Debug`, `CS-54`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    /// Optional OAuth scope string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// Optional redirect URI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_uri: Option<String>,
    /// Optional local callback port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callback_port: Option<u16>,
    /// Optional callback HTTP path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callback_path: Option<String>,
    /// Optional OAuth prompt parameter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt: Option<String>,
}

impl fmt::Debug for McpOAuthDescriptor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("McpOAuthDescriptor")
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self
                    .client_secret
                    .as_ref()
                    .map(|_| REDACTED_SECRET_SENTINEL),
            )
            .field("scope", &self.scope)
            .field(
                "redirect_uri",
                &self.redirect_uri.as_deref().map(redact_url_for_display),
            )
            .field("callback_port", &self.callback_port)
            .field("callback_path", &self.callback_path)
            .field("prompt", &self.prompt)
            .finish()
    }
}

/// Declarative MCP server descriptor discovered from `.mcp.json`, `.claude`, `.codex`,
/// `opencode.json[c]`, or plugins.
///
/// Implements hand-written `Debug` and `Display` that ALWAYS redact `env` values, `headers`
/// values, `auth`/`oauth` secrets, and URL credentials/queries (`CS-54`, `R19`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpServerDescriptor {
    /// Server identifier (optionally namespaced as `<plugin>:<server>` for plugin providers).
    pub name: String,
    /// Optional explicit enable/disable toggle (`Some(false)` suppresses lower-priority entries).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Optional connection/tool timeout in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    /// Optional JSON-RPC request ID encoding (`"string"` or `"number"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id_format: Option<String>,
    /// Optional toggle controlling whether server instructions are included in prompts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instructions: Option<bool>,
    /// Optional target platform allowlist (e.g. `["linux", "darwin"]`).
    #[serde(default)]
    pub platforms: Vec<String>,
    /// Resolved transport kind (`stdio`, `http`, or `sse`).
    pub transport: McpTransportKind,
    /// Executable command for `stdio` transport (never executed by discovery).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// Command arguments for `stdio` transport.
    #[serde(default)]
    pub args: Vec<String>,
    /// Optional working directory for `stdio` transport.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    /// Declarative environment map (values redacted in `Debug`/`Display`, `CS-54`).
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Declarative environment variable names referenced without harvesting live host secrets.
    #[serde(default)]
    pub env_var_refs: Vec<String>,
    /// Policy controlling whether `env` values are literal package data.
    #[serde(default)]
    pub env_policy: McpEnvPolicy,
    /// Specific `env` keys whose values are already finalized literal package data.
    #[serde(default)]
    pub env_literal_keys: Vec<String>,
    /// Remote endpoint URL for `http` / `sse` transport.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Declarative HTTP headers (values redacted in `Debug`/`Display`, `CS-54`).
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Declarative `Header-Name -> ENV_VAR` references (e.g. Codex `env_http_headers` / bearer).
    #[serde(default)]
    pub header_env_refs: BTreeMap<String, String>,
    /// Policy controlling whether headers are origin-locked literal package data.
    #[serde(default)]
    pub header_policy: McpHeaderPolicy,
    /// Optional auth configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<McpAuthDescriptor>,
    /// Optional OAuth configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth: Option<McpOAuthDescriptor>,
    /// Explicit provenance and trust classification (`R13`).
    pub source: DiscoverySource,
}

impl fmt::Debug for McpServerDescriptor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_env: BTreeMap<&str, &str> = self
            .env
            .keys()
            .map(|key| (key.as_str(), REDACTED_SECRET_SENTINEL))
            .collect();
        let redacted_headers: BTreeMap<&str, &str> = self
            .headers
            .keys()
            .map(|key| (key.as_str(), REDACTED_SECRET_SENTINEL))
            .collect();
        let redacted_url = self.url.as_deref().map(redact_url_for_display);
        let redacted_command = self.command.as_deref().map(redact_string_for_display);
        let redacted_args = redact_args_for_display(&self.args);

        formatter
            .debug_struct("McpServerDescriptor")
            .field("name", &self.name)
            .field("enabled", &self.enabled)
            .field("timeout_ms", &self.timeout_ms)
            .field("request_id_format", &self.request_id_format)
            .field("instructions", &self.instructions)
            .field("platforms", &self.platforms)
            .field("transport", &self.transport)
            .field("command", &redacted_command)
            .field("args", &redacted_args)
            .field("cwd", &self.cwd)
            .field("env", &redacted_env)
            .field("env_var_refs", &self.env_var_refs)
            .field("env_policy", &self.env_policy)
            .field("env_literal_keys", &self.env_literal_keys)
            .field("url", &redacted_url)
            .field("headers", &redacted_headers)
            .field("header_env_refs", &self.header_env_refs)
            .field("header_policy", &self.header_policy)
            .field("auth", &self.auth)
            .field("oauth", &self.oauth)
            .field("source", &self.source)
            .finish()
    }
}

impl fmt::Display for McpServerDescriptor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let endpoint = match self.transport {
            McpTransportKind::Stdio => self
                .command
                .as_deref()
                .map_or_else(|| "<missing-command>".to_owned(), redact_string_for_display),
            McpTransportKind::Http | McpTransportKind::Sse => self
                .url
                .as_deref()
                .map_or_else(|| "<missing-url>".to_owned(), redact_url_for_display),
        };
        write!(
            formatter,
            "mcp:{} ({:?} -> {}, provider={})",
            self.name, self.transport, endpoint, self.source.provider_id
        )
    }
}

/// Compare two [`McpServerDescriptor`] entries by their effective connection target so aliased
/// definitions pointing to the exact same endpoint can be deduplicated cleanly.
pub fn is_same_mcp_connection(left: &McpServerDescriptor, right: &McpServerDescriptor) -> bool {
    if left.auth != right.auth || left.oauth != right.oauth {
        return false;
    }
    let left_req_fmt = left.request_id_format.as_deref().unwrap_or("number");
    let right_req_fmt = right.request_id_format.as_deref().unwrap_or("number");
    if left_req_fmt != right_req_fmt {
        return false;
    }
    if left.transport != right.transport {
        return false;
    }
    match left.transport {
        McpTransportKind::Stdio => {
            let left_literals = effective_literal_env_keys(left);
            let right_literals = effective_literal_env_keys(right);
            left.command == right.command
                && left.args == right.args
                && left.env == right.env
                && left.env_var_refs == right.env_var_refs
                && left_literals == right_literals
                && left.cwd == right.cwd
        }
        McpTransportKind::Http | McpTransportKind::Sse => {
            left.url == right.url
                && left.headers == right.headers
                && left.header_env_refs == right.header_env_refs
        }
    }
}

fn effective_literal_env_keys(server: &McpServerDescriptor) -> BTreeSet<&str> {
    match server.env_policy {
        McpEnvPolicy::Literal => server.env.keys().map(String::as_str).collect(),
        McpEnvPolicy::Declarative => server.env_literal_keys.iter().map(String::as_str).collect(),
    }
}
