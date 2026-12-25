//! Read-only `OpenSSH` host inventory discovery (`~/.ssh/config` and optional system config)
//! (`[P1-08]`, `CS-34`, `CS-37`, `CS-48`, `CS-54`).
//!
//! Security guarantees:
//! - Strictly read-only metadata inventory via `SafeDir` and `walk_confined` (refuses symlinked
//!   `~/.ssh`, symlinked `config`, and any `Include` directive escaping the confined `.ssh` root).
//! - Enforces `OpenSSH`'s `Include` nesting limit ([`MAX_SSH_INCLUDE_DEPTH`] = 16), total file
//!   budget ([`MAX_SSH_INCLUDE_FILES`] = 64), and cycle detection.
//! - Skips wildcard (`*`, `?`, `[`), negated (`!`), and `Match` stanzas.
//! - NEVER reads private key material (`IdentityFile` records only a boolean presence flag) and
//!   NEVER executes `ProxyCommand`, `LocalCommand`, or `RemoteCommand`.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use oms_platform_fs_safe::{
    EntryKind, SafeDir, WalkConfig, glob_match, validate_relative_path, walk_confined,
};

use crate::{
    ecosystem::{
        scan::{ScanLimits, open_anchor_or_warn},
        types::{DiscoveryEcosystem, DiscoverySource, MAX_SSH_HOSTS, SshHostInventoryEntry},
    },
    fs_utils::{
        DiscoveryContext, DiscoveryLevel, SafeTextRead, join_fs_rel, list_confined_subdir,
        read_confined_utf8,
    },
};

/// Maximum `Include` nesting depth matching `OpenSSH`'s `READCONF_MAX_DEPTH` (`CS-37`).
pub const MAX_SSH_INCLUDE_DEPTH: usize = 16;

/// Maximum distinct `ssh_config` files opened in a single inventory pass (`CS-37`).
pub const MAX_SSH_INCLUDE_FILES: usize = 64;

/// Maximum walk depth beneath `~/.ssh` when resolving `Include` glob patterns (`CS-37`).
const MAX_SSH_INCLUDE_WALK_DEPTH: usize = 6;

/// Output of read-only SSH host inventory discovery.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SshInventoryResult {
    /// Concrete `Host` aliases in config order (first definition wins).
    pub hosts: Vec<SshHostInventoryEntry>,
    /// Non-fatal warnings (blocked symlinks, escaped includes, depth/file caps).
    pub warnings: Vec<String>,
}

/// Discover read-only SSH host aliases from `~/.ssh/config` and an optional system config
/// directory (e.g. `/etc/ssh` when explicitly opted in).
pub(super) fn discover_ssh_inventory(
    ctx: &DiscoveryContext,
    include_user_ssh: bool,
    system_ssh_dir: Option<&Path>,
    limits: ScanLimits,
) -> SshInventoryResult {
    let mut state = SshScanState {
        hosts: BTreeMap::new(),
        host_order: Vec::new(),
        warnings: Vec::new(),
        files_scanned: 0,
        limits,
    };

    if include_user_ssh {
        if let Some(ref home_dir) = ctx.home {
            scan_user_ssh_root(home_dir, &mut state);
        }
    }

    if let Some(sys_dir) = system_ssh_dir {
        scan_ssh_dir_root(sys_dir, "ssh_config", &mut state);
    }

    let hosts = state
        .host_order
        .into_iter()
        .filter_map(|alias| state.hosts.remove(&alias))
        .collect();

    SshInventoryResult {
        hosts,
        warnings: state.warnings,
    }
}

struct SshScanState {
    hosts: BTreeMap<String, SshHostInventoryEntry>,
    host_order: Vec<String>,
    warnings: Vec<String>,
    files_scanned: usize,
    limits: ScanLimits,
}

fn scan_user_ssh_root(home_dir: &Path, state: &mut SshScanState) {
    let Some(safe_home) = open_anchor_or_warn(home_dir, "home", &mut state.warnings) else {
        return;
    };
    // Verify `.ssh` itself is a real non-symlink directory beneath `$HOME`.
    match list_confined_subdir(&safe_home, ".ssh", 1) {
        Ok(Some(_)) => {}
        Ok(None) => return,
        Err(reason) => {
            state.warnings.push(format!(
                "blocked ssh config directory `{}`: {reason}",
                join_fs_rel(home_dir, ".ssh").display()
            ));
            return;
        }
    }
    let ssh_dir = join_fs_rel(home_dir, ".ssh");
    scan_ssh_dir_root(&ssh_dir, "config", state);
}

fn scan_ssh_dir_root(ssh_dir: &Path, entry_file: &str, state: &mut SshScanState) {
    let Some(safe_ssh_dir) = open_anchor_or_warn(ssh_dir, "ssh", &mut state.warnings) else {
        return;
    };
    let mut visited = BTreeSet::new();
    scan_ssh_file(&safe_ssh_dir, ssh_dir, entry_file, 0, &mut visited, state);
}

fn scan_ssh_file(
    safe_ssh_dir: &SafeDir,
    ssh_dir: &Path,
    rel_file: &str,
    depth: usize,
    visited: &mut BTreeSet<String>,
    state: &mut SshScanState,
) {
    let Some(normalized_rel) = normalize_confined_ssh_rel(rel_file) else {
        state.warnings.push(format!(
            "refusing ssh Include outside confined directory `{}`: `{rel_file}`",
            ssh_dir.display()
        ));
        return;
    };
    if !visited.insert(normalized_rel.clone()) {
        return;
    }
    if state.files_scanned >= MAX_SSH_INCLUDE_FILES {
        state.warnings.push(format!(
            "ssh config include file limit ({MAX_SSH_INCLUDE_FILES}) reached; skipping `{normalized_rel}`"
        ));
        return;
    }
    state.files_scanned = state.files_scanned.saturating_add(1);

    let full_path = join_fs_rel(ssh_dir, &normalized_rel);
    let content =
        match read_confined_utf8(safe_ssh_dir, &normalized_rel, state.limits.max_file_bytes) {
            SafeTextRead::Missing => return,
            SafeTextRead::Blocked { reason } => {
                state.warnings.push(format!(
                    "blocked ssh config file `{}`: {reason}",
                    full_path.display()
                ));
                return;
            }
            SafeTextRead::Loaded { content, truncated } => {
                if truncated {
                    state.warnings.push(format!(
                        "ssh config file `{}` exceeded {} byte limit and was truncated",
                        full_path.display(),
                        state.limits.max_file_bytes
                    ));
                }
                content
            }
        };

    let source = DiscoverySource::new(
        DiscoveryEcosystem::SshConfig,
        DiscoveryLevel::User,
        full_path,
    );

    let mut active_hosts: Vec<String> = Vec::new();

    for raw_line in content.lines() {
        let Some((keyword, rest)) = parse_ssh_directive(raw_line) else {
            continue;
        };
        let lower_kw = keyword.to_ascii_lowercase();

        match lower_kw.as_str() {
            "host" => {
                active_hosts.clear();
                for alias in split_ssh_args(rest) {
                    if is_wildcard_or_negated_host(&alias) {
                        continue;
                    }
                    if state.hosts.len() >= MAX_SSH_HOSTS && !state.hosts.contains_key(&alias) {
                        continue;
                    }
                    if !state.hosts.contains_key(&alias) {
                        state.host_order.push(alias.clone());
                        state.hosts.insert(
                            alias.clone(),
                            SshHostInventoryEntry {
                                alias: alias.clone(),
                                hostname: None,
                                user: None,
                                port: None,
                                proxy_jump: None,
                                has_identity_file: false,
                                source: source.clone(),
                            },
                        );
                    }
                    active_hosts.push(alias);
                }
            }
            "match" => {
                // `Match` stanzas do not name a concrete single host.
                active_hosts.clear();
            }
            "include" => {
                if depth >= MAX_SSH_INCLUDE_DEPTH {
                    state.warnings.push(format!(
                        "ssh Include nested deeper than {MAX_SSH_INCLUDE_DEPTH} levels in `{}`",
                        source.display_path
                    ));
                    continue;
                }
                for include_arg in split_ssh_args(rest) {
                    let targets = resolve_confined_include_targets(
                        safe_ssh_dir,
                        ssh_dir,
                        &include_arg,
                        state.limits.max_entries_per_dir,
                        &mut state.warnings,
                    );
                    for target_rel in targets {
                        scan_ssh_file(
                            safe_ssh_dir,
                            ssh_dir,
                            &target_rel,
                            depth.saturating_add(1),
                            visited,
                            state,
                        );
                    }
                }
            }
            "hostname" => {
                if let Some(value) = split_ssh_args(rest).into_iter().next() {
                    for alias in &active_hosts {
                        if let Some(entry) = state.hosts.get_mut(alias) {
                            if entry.hostname.is_none() {
                                entry.hostname = Some(value.clone());
                            }
                        }
                    }
                }
            }
            "user" => {
                if let Some(value) = split_ssh_args(rest).into_iter().next() {
                    for alias in &active_hosts {
                        if let Some(entry) = state.hosts.get_mut(alias) {
                            if entry.user.is_none() {
                                entry.user = Some(value.clone());
                            }
                        }
                    }
                }
            }
            "port" => {
                if let Some(port_num) = split_ssh_args(rest)
                    .into_iter()
                    .next()
                    .and_then(|val| val.parse::<u16>().ok())
                {
                    for alias in &active_hosts {
                        if let Some(entry) = state.hosts.get_mut(alias) {
                            if entry.port.is_none() {
                                entry.port = Some(port_num);
                            }
                        }
                    }
                }
            }
            "proxyjump" => {
                if let Some(value) = split_ssh_args(rest).into_iter().next() {
                    for alias in &active_hosts {
                        if let Some(entry) = state.hosts.get_mut(alias) {
                            if entry.proxy_jump.is_none() {
                                entry.proxy_jump = Some(value.clone());
                            }
                        }
                    }
                }
            }
            "identityfile" if !split_ssh_args(rest).is_empty() => {
                for alias in &active_hosts {
                    if let Some(entry) = state.hosts.get_mut(alias) {
                        entry.has_identity_file = true;
                    }
                }
            }
            // Deliberately ignore ProxyCommand, LocalCommand, RemoteCommand, etc.
            _ => {}
        }
    }
}

fn resolve_confined_include_targets(
    safe_ssh_dir: &SafeDir,
    ssh_dir: &Path,
    raw_arg: &str,
    max_entries: usize,
    warnings: &mut Vec<String>,
) -> Vec<String> {
    let trimmed = raw_arg.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut normalized = trimmed.strip_prefix("~/.ssh/").unwrap_or(trimmed);
    while let Some(rest) = normalized.strip_prefix("./") {
        normalized = rest;
    }

    // Reject absolute paths, empty/dot patterns, and parent traversal fail-closed (`CS-34`).
    if normalized.is_empty()
        || normalized == "."
        || normalized.starts_with('/')
        || normalized.starts_with('\\')
        || normalized.starts_with('~')
        || normalized.contains("..")
        || normalized.contains('\\')
    {
        warnings.push(format!(
            "refusing ssh Include outside confined directory `{}`: `{raw_arg}`",
            ssh_dir.display()
        ));
        return Vec::new();
    }

    if !contains_glob_chars(normalized) {
        let Some(rel) = normalize_confined_ssh_rel(normalized) else {
            warnings.push(format!(
                "refusing invalid ssh Include path `{raw_arg}` under `{}`",
                ssh_dir.display()
            ));
            return Vec::new();
        };
        return vec![rel];
    }

    // Confined glob scan beneath `~/.ssh` using `walk_confined` (never follows symlinks).
    let walk_cfg = WalkConfig {
        max_depth: MAX_SSH_INCLUDE_WALK_DEPTH,
        max_entries,
        follow_symlinks: false,
        include_hidden: false,
        exclude_patterns: Vec::new(),
        respect_gitignore_names: false,
    };
    let report = match walk_confined(safe_ssh_dir, &walk_cfg) {
        Ok(walk_report) => walk_report,
        Err(error) => {
            warnings.push(format!(
                "failed confined walk for ssh Include `{raw_arg}` under `{}`: {error}",
                ssh_dir.display()
            ));
            return Vec::new();
        }
    };
    if report.truncated {
        warnings.push(format!(
            "ssh Include glob `{raw_arg}` under `{}` exceeded scan limit; truncating listing",
            ssh_dir.display()
        ));
    }

    // OpenSSH `Include` treats a leading `!` literally, whereas `glob_match` treats leading `!`
    // as whole-pattern negation (which would match private keys like `id_ed25519` / `id_rsa`).
    let glob_pattern = if normalized.starts_with('!') {
        format!("\\{normalized}")
    } else {
        normalized.to_owned()
    };

    let mut matched = Vec::new();
    for entry in report.entries {
        match entry.file_type {
            EntryKind::File if glob_match(&glob_pattern, &entry.rel_path) => {
                matched.push(entry.rel_path);
            }
            EntryKind::Symlink if glob_match(&glob_pattern, &entry.rel_path) => {
                warnings.push(format!(
                    "skipping symlinked ssh Include target `{}` under `{}`",
                    entry.rel_path,
                    ssh_dir.display()
                ));
            }
            EntryKind::File | EntryKind::Directory | EntryKind::Symlink | EntryKind::Other => {}
        }
    }
    matched.sort();
    matched
}

fn normalize_confined_ssh_rel(raw: &str) -> Option<String> {
    let mut stripped = raw.trim();
    while let Some(rest) = stripped.strip_prefix("./") {
        stripped = rest;
    }
    let components = validate_relative_path(stripped).ok()?;
    if components.is_empty() {
        return None;
    }
    Some(components.join("/"))
}

fn contains_glob_chars(text: &str) -> bool {
    text.contains('*') || text.contains('?') || text.contains('[')
}

fn is_wildcard_or_negated_host(pattern: &str) -> bool {
    pattern.is_empty()
        || pattern.starts_with('!')
        || pattern.contains('*')
        || pattern.contains('?')
        || pattern.contains('[')
}

fn parse_ssh_directive(raw_line: &str) -> Option<(&str, &str)> {
    let trimmed = raw_line.trim_start();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let kw_len = trimmed.bytes().take_while(u8::is_ascii_alphabetic).count();
    if kw_len == 0 {
        return None;
    }
    let keyword = trimmed.get(..kw_len)?;
    let after_kw = trimmed.get(kw_len..)?;
    let after_ws = after_kw.trim_start_matches([' ', '\t']);
    if after_ws.len() == after_kw.len() && !after_ws.starts_with('=') {
        return None;
    }
    let rest = after_ws.strip_prefix('=').map_or(after_ws, |after_eq| {
        after_eq.trim_start_matches([' ', '\t'])
    });
    Some((keyword, rest))
}

fn split_ssh_args(rest: &str) -> Vec<String> {
    let chars: Vec<char> = rest.chars().collect();
    let mut args = Vec::new();
    let mut index: usize = 0;

    while index < chars.len() {
        while index < chars.len() && chars.get(index).is_some_and(|ch| *ch == ' ' || *ch == '\t') {
            index = index.saturating_add(1);
        }
        let Some(&ch) = chars.get(index) else {
            break;
        };
        if ch == '#' {
            break;
        }
        if ch == '"' || ch == '\'' {
            let quote = ch;
            index = index.saturating_add(1);
            let mut token = String::new();
            while let Some(&inner) = chars.get(index) {
                index = index.saturating_add(1);
                if inner == quote {
                    break;
                }
                token.push(inner);
            }
            if !token.is_empty() {
                args.push(token);
            }
        } else {
            let mut token = String::new();
            while let Some(&inner) = chars.get(index) {
                if inner == ' ' || inner == '\t' || inner == '"' || inner == '\'' {
                    break;
                }
                token.push(inner);
                index = index.saturating_add(1);
            }
            if token.starts_with('#') {
                break;
            }
            if !token.is_empty() {
                args.push(token);
            }
        }
    }

    args
}
