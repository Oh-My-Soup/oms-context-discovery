//! Plugin and extension root enumeration across explicit `--plugin-dir` roots,
//! `installed_plugins.json` registries, and configured extension directories
//! (`CS-34`, `CS-37`, `CS-48`).

use std::{
    collections::BTreeSet,
    path::{Component, Path, PathBuf},
    sync::Arc,
};

use oms_platform_fs_safe::{
    FsSafeError, SafeDir, WorkspaceBoundary, WorkspacePathError, normalize_without_parent,
    slash_text, validate_relative_path,
};
use oms_platform_user::canonicalize;

use crate::{
    ecosystem::{
        plugins::{MAX_PLUGIN_ROOTS, PluginDiscoveryOptions},
        scan::{is_valid_command_or_agent_name, open_anchor_or_warn},
    },
    fs_utils::{
        ConfinedDir, ConfinedDirRef, DiscoveryContext, DiscoveryLevel, SafeTextRead,
        canonical_dedupe_key, join_fs_rel, normalize_comparison_path, read_confined_utf8,
    },
};

/// Upper bound on registry entries inspected across a single `installed_plugins.json` (`CS-37`).
const MAX_REGISTRY_ENTRIES_INSPECTED: usize = MAX_PLUGIN_ROOTS.saturating_mul(8);

/// Upper bound on candidate path components inspected during ancestor prefix matching (`CS-37`).
const MAX_CANDIDATE_PATH_COMPONENTS: usize = 256;

pub(super) struct CandidatePluginRoot {
    pub(super) path: PathBuf,
    pub(super) confined: ConfinedDir,
    pub(super) plugin_id: Option<String>,
    pub(super) plugin_name: String,
    pub(super) version: Option<String>,
    pub(super) level: DiscoveryLevel,
    pub(super) origin: String,
    pub(super) from_marketplace: bool,
    pub(super) from_extension: bool,
}

struct RootCollectionState {
    seen_paths: BTreeSet<PathBuf>,
    seen_plugin_ids: BTreeSet<String>,
    ordered: Vec<CandidatePluginRoot>,
}

struct RegistryLoadSpec<'scope> {
    safe_anchor: &'scope SafeDir,
    anchor_dir: &'scope Path,
    rel_path: &'scope str,
    forced_level: DiscoveryLevel,
    include_user_scopes: bool,
    max_file_bytes: usize,
}

struct SettingsExtSpec<'scope> {
    safe_anchor: &'scope Arc<SafeDir>,
    anchor_dir: &'scope Path,
    rel_path: &'scope str,
    level: DiscoveryLevel,
    max_file_bytes: usize,
}

pub(super) fn collect_candidate_roots(
    ctx: &DiscoveryContext,
    opts: &PluginDiscoveryOptions<'_>,
    warnings: &mut Vec<String>,
) -> Vec<CandidatePluginRoot> {
    let mut root_state = RootCollectionState {
        seen_paths: BTreeSet::new(),
        seen_plugin_ids: BTreeSet::new(),
        ordered: Vec::new(),
    };

    // 1. Explicit `--plugin-dir` roots (highest precedence for marketplace/agent plugins).
    for dir in opts.plugin_dirs {
        if root_state.ordered.len() >= MAX_PLUGIN_ROOTS {
            break;
        }
        let Some(safe_root) = open_anchor_or_warn(dir, "plugin root", warnings) else {
            continue;
        };
        let confined = ConfinedDir::from_safe_dir(safe_root);
        let key = canonical_dedupe_key(dir);
        if !root_state.seen_paths.insert(key) {
            continue;
        }
        let fallback_name = dir
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| is_valid_plugin_namespace(name))
            .map_or_else(|| "plugin".to_owned(), ToOwned::to_owned);
        let plugin_name = probe_manifest_name(confined.as_ref(), opts.limits.max_file_bytes)
            .unwrap_or(fallback_name);
        let synthetic_id = format!("{plugin_name}@__local__");
        root_state.seen_plugin_ids.insert(synthetic_id.clone());
        root_state.ordered.push(CandidatePluginRoot {
            path: dir.clone(),
            confined,
            plugin_id: Some(synthetic_id),
            plugin_name,
            version: None,
            level: DiscoveryLevel::Project,
            origin: "plugin-dir".to_owned(),
            from_marketplace: true,
            from_extension: false,
        });
    }

    // 2. Project `.oms/plugins/installed_plugins.json` (shadows user installs of same plugin ID).
    for ancestor in ctx.project_ancestors() {
        if root_state.ordered.len() >= MAX_PLUGIN_ROOTS {
            break;
        }
        let Some(safe_ancestor) = open_anchor_or_warn(&ancestor.dir, "project", warnings) else {
            continue;
        };
        let reg_spec = RegistryLoadSpec {
            safe_anchor: &safe_ancestor,
            anchor_dir: &ancestor.dir,
            rel_path: ".oms/plugins/installed_plugins.json",
            forced_level: DiscoveryLevel::Project,
            include_user_scopes: opts.include_user_scopes,
            max_file_bytes: opts.limits.max_file_bytes,
        };
        if load_registry_file(ctx, &reg_spec, &mut root_state, warnings) {
            break;
        }
    }

    // 3. User `~/.oms/plugins/installed_plugins.json`.
    if opts.include_user_scopes {
        if let Some(ref home_dir) = ctx.home {
            if let Some(safe_home) = open_anchor_or_warn(home_dir, "home", warnings) {
                let reg_spec = RegistryLoadSpec {
                    safe_anchor: &safe_home,
                    anchor_dir: home_dir,
                    rel_path: ".oms/plugins/installed_plugins.json",
                    forced_level: DiscoveryLevel::User,
                    include_user_scopes: opts.include_user_scopes,
                    max_file_bytes: opts.limits.max_file_bytes,
                };
                let _ = load_registry_file(ctx, &reg_spec, &mut root_state, warnings);
            }
        }
    }

    // 4. Explicit `extension_roots` (`oms-plugins` + `agent-plugins`).
    for dir in opts.extension_roots {
        push_extension_root(
            dir,
            DiscoveryLevel::User,
            "extension-root",
            &mut root_state,
            warnings,
        );
    }

    // 5. Configured `extensions: [...]` arrays in project `.oms/settings.json` & user settings.
    for ancestor in ctx.project_ancestors() {
        if root_state.ordered.len() >= MAX_PLUGIN_ROOTS {
            break;
        }
        if let Some(safe_ancestor) = open_anchor_or_warn(&ancestor.dir, "project", warnings) {
            let shared_anchor = Arc::new(safe_ancestor);
            let ext_spec = SettingsExtSpec {
                safe_anchor: &shared_anchor,
                anchor_dir: &ancestor.dir,
                rel_path: ".oms/settings.json",
                level: DiscoveryLevel::Project,
                max_file_bytes: opts.limits.max_file_bytes,
            };
            let roots = read_settings_extension_paths(ctx, &ext_spec, warnings);
            for (ext_path, confined) in roots {
                push_confined_extension_root(
                    ext_path,
                    confined,
                    DiscoveryLevel::Project,
                    "settings-extensions",
                    &mut root_state,
                );
            }
        }
    }
    if opts.include_user_scopes {
        if let Some(ref agent_dir) = ctx.agent_dir {
            if let Some(safe_agent) = open_anchor_or_warn(agent_dir, "agent", warnings) {
                let shared_agent = Arc::new(safe_agent);
                let ext_spec = SettingsExtSpec {
                    safe_anchor: &shared_agent,
                    anchor_dir: agent_dir,
                    rel_path: "settings.json",
                    level: DiscoveryLevel::User,
                    max_file_bytes: opts.limits.max_file_bytes,
                };
                let roots = read_settings_extension_paths(ctx, &ext_spec, warnings);
                for (ext_path, confined) in roots {
                    push_confined_extension_root(
                        ext_path,
                        confined,
                        DiscoveryLevel::User,
                        "settings-extensions",
                        &mut root_state,
                    );
                }
            }
        }
    }

    root_state.ordered
}

fn push_extension_root(
    dir: &Path,
    level: DiscoveryLevel,
    origin: &str,
    state: &mut RootCollectionState,
    warnings: &mut Vec<String>,
) {
    if state.ordered.len() >= MAX_PLUGIN_ROOTS {
        return;
    }
    // Verify `SafeDir::open` BEFORE inserting into `seen_paths` so symlinked or bogus entries
    // never poison deduplication for legitimate roots (`CS-48`).
    let Some(safe_root) = open_anchor_or_warn(dir, "extension root", warnings) else {
        return;
    };
    push_confined_extension_root(
        dir.to_path_buf(),
        ConfinedDir::from_safe_dir(safe_root),
        level,
        origin,
        state,
    );
}

fn push_confined_extension_root(
    dir: PathBuf,
    confined: ConfinedDir,
    level: DiscoveryLevel,
    origin: &str,
    state: &mut RootCollectionState,
) {
    if state.ordered.len() >= MAX_PLUGIN_ROOTS {
        return;
    }
    let key = canonical_dedupe_key(&dir);
    if !state.seen_paths.insert(key) {
        return;
    }
    let name = dir.file_name().map_or_else(
        || "extension".to_owned(),
        |val| val.to_string_lossy().into_owned(),
    );
    state.ordered.push(CandidatePluginRoot {
        path: dir,
        confined,
        plugin_id: None,
        plugin_name: name,
        version: None,
        level,
        origin: origin.to_owned(),
        from_marketplace: false,
        from_extension: true,
    });
}

fn load_registry_file(
    ctx: &DiscoveryContext,
    spec: &RegistryLoadSpec<'_>,
    state: &mut RootCollectionState,
    warnings: &mut Vec<String>,
) -> bool {
    let full_path = join_fs_rel(spec.anchor_dir, spec.rel_path);
    let content = match read_confined_utf8(spec.safe_anchor, spec.rel_path, spec.max_file_bytes) {
        SafeTextRead::Missing => return false,
        SafeTextRead::Blocked { reason } => {
            warnings.push(format!(
                "blocked plugin registry `{}`: {reason}",
                full_path.display()
            ));
            return false;
        }
        SafeTextRead::Loaded { content, truncated } => {
            if truncated {
                warnings.push(format!(
                    "skipping truncated plugin registry `{}`",
                    full_path.display()
                ));
                return false;
            }
            content
        }
    };

    let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&content) else {
        warnings.push(format!(
            "failed to parse plugin registry `{}`",
            full_path.display()
        ));
        return true;
    };
    let Some(root_obj) = parsed.as_object() else {
        warnings.push(format!(
            "plugin registry `{}` must be a JSON object",
            full_path.display()
        ));
        return true;
    };
    let Some(plugins_obj) = root_obj
        .get("plugins")
        .and_then(serde_json::Value::as_object)
    else {
        warnings.push(format!(
            "plugin registry `{}` missing `plugins` object",
            full_path.display()
        ));
        return true;
    };

    let mut inspected: usize = 0;
    for (plugin_id, raw_entries) in plugins_obj {
        if state.ordered.len() >= MAX_PLUGIN_ROOTS || inspected >= MAX_REGISTRY_ENTRIES_INSPECTED {
            break;
        }
        let Some((plugin_name, marketplace)) = plugin_id.rsplit_once('@') else {
            warnings.push(format!(
                "invalid plugin ID `{plugin_id}` (missing `@marketplace`) in `{}`",
                full_path.display()
            ));
            continue;
        };
        if !is_valid_plugin_namespace(plugin_name) || !is_valid_plugin_namespace(marketplace) {
            warnings.push(format!(
                "invalid plugin ID `{plugin_id}` in `{}`: plugin name and marketplace must be valid non-empty identifiers without `:`",
                full_path.display()
            ));
            continue;
        }
        if state.seen_plugin_ids.contains(plugin_id) {
            continue;
        }
        let Some(entries) = raw_entries.as_array() else {
            continue;
        };

        let mut saw_disabled = false;
        let mut claimed_plugin = false;

        for entry in entries {
            if state.ordered.len() >= MAX_PLUGIN_ROOTS
                || inspected >= MAX_REGISTRY_ENTRIES_INSPECTED
            {
                break;
            }
            inspected = inspected.saturating_add(1);
            let Some(entry_obj) = entry.as_object() else {
                continue;
            };
            if entry_obj
                .get("enabled")
                .and_then(serde_json::Value::as_bool)
                == Some(false)
            {
                saw_disabled = true;
                continue;
            }
            let Some(install_path_str) = entry_obj
                .get("installPath")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|val| !val.is_empty())
            else {
                warnings.push(format!(
                    "plugin `{plugin_id}` entry missing `installPath` in `{}`",
                    full_path.display()
                ));
                continue;
            };
            let install_path = PathBuf::from(install_path_str);
            if !install_path.is_absolute() {
                warnings.push(format!(
                    "plugin `{plugin_id}` installPath `{install_path_str}` must be absolute"
                ));
                continue;
            }

            let (resolved_path, confined) = if spec.forced_level == DiscoveryLevel::Project {
                match resolve_project_registry_install_path(
                    ctx,
                    spec.anchor_dir,
                    spec.include_user_scopes,
                    &install_path,
                ) {
                    Ok(resolved) => resolved,
                    Err(reason) => {
                        warnings.push(format!(
                            "refusing project plugin `{plugin_id}` installPath `{install_path_str}`: {reason}"
                        ));
                        continue;
                    }
                }
            } else {
                match SafeDir::open(&install_path) {
                    Ok(safe_dir) => (install_path, ConfinedDir::from_safe_dir(safe_dir)),
                    Err(error) => {
                        warnings.push(format!(
                            "blocked plugin `{plugin_id}` installPath `{install_path_str}`: {error}"
                        ));
                        continue;
                    }
                }
            };

            // Verify confinement succeeded (above) BEFORE recording `seen_paths` /
            // `seen_plugin_ids` so symlinked or missing entries cannot poison deduplication.
            claimed_plugin = true;
            let dedupe_key = canonical_dedupe_key(&resolved_path);
            if !state.seen_paths.insert(dedupe_key) {
                continue;
            }
            let version = entry_obj
                .get("version")
                .and_then(serde_json::Value::as_str)
                .map(ToOwned::to_owned);
            state.ordered.push(CandidatePluginRoot {
                path: resolved_path,
                confined,
                plugin_id: Some(plugin_id.clone()),
                plugin_name: plugin_name.to_owned(),
                version,
                level: spec.forced_level,
                origin: "oms".to_owned(),
                from_marketplace: true,
                from_extension: false,
            });
        }

        if claimed_plugin || saw_disabled {
            state.seen_plugin_ids.insert(plugin_id.clone());
        }
    }

    true
}

fn read_settings_extension_paths(
    ctx: &DiscoveryContext,
    spec: &SettingsExtSpec<'_>,
    warnings: &mut Vec<String>,
) -> Vec<(PathBuf, ConfinedDir)> {
    let settings_display = join_fs_rel(spec.anchor_dir, spec.rel_path);
    let SafeTextRead::Loaded { content, truncated } = read_confined_utf8(
        spec.safe_anchor.as_ref(),
        spec.rel_path,
        spec.max_file_bytes,
    ) else {
        return Vec::new();
    };
    if truncated {
        warnings.push(format!(
            "skipping truncated settings file `{}` while reading extensions",
            settings_display.display()
        ));
        return Vec::new();
    }
    let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&content) else {
        return Vec::new();
    };
    let Some(ext_arr) = parsed
        .as_object()
        .and_then(|obj| obj.get("extensions"))
        .and_then(serde_json::Value::as_array)
    else {
        return Vec::new();
    };

    let workspace_confinement = ctx.repo_root.as_deref().unwrap_or(spec.anchor_dir);
    let mut out = Vec::new();
    for item in ext_arr.iter().take(MAX_PLUGIN_ROOTS) {
        let Some(raw_str) = item.as_str().map(str::trim).filter(|val| !val.is_empty()) else {
            continue;
        };

        if raw_str == "~" || raw_str.starts_with("~/") || raw_str.starts_with("~\\") {
            if spec.level == DiscoveryLevel::Project {
                warnings.push(format!(
                    "refusing home-relative extension path `{raw_str}` in project settings `{}`",
                    settings_display.display()
                ));
                continue;
            }
            let Some(after_tilde) = raw_str.strip_prefix("~/") else {
                warnings.push(format!(
                    "ignoring invalid home-relative extension path `{raw_str}` in `{}`",
                    settings_display.display()
                ));
                continue;
            };
            let Some(ref home_dir) = ctx.home else {
                continue;
            };
            match resolve_confined_rel_dir_in_root(home_dir, after_tilde) {
                Ok(resolved) => out.push(resolved),
                Err(reason) => warnings.push(format!(
                    "blocked extension path `{raw_str}` in `{}`: {reason}",
                    settings_display.display()
                )),
            }
            continue;
        }

        let candidate = PathBuf::from(raw_str);
        if candidate.is_absolute() {
            if spec.level == DiscoveryLevel::Project {
                match verify_confined_dir_no_symlinks(workspace_confinement, &candidate, true) {
                    Ok(confined) => out.push(confined),
                    Err(ConfinementError::OutsideBoundary) => warnings.push(format!(
                        "refusing project extension path `{raw_str}` outside workspace in `{}`",
                        settings_display.display()
                    )),
                    Err(ConfinementError::Blocked(reason)) => warnings.push(format!(
                        "blocked project extension path `{raw_str}` in `{}`: {reason}",
                        settings_display.display()
                    )),
                }
            } else {
                match SafeDir::open(&candidate) {
                    Ok(safe_dir) => out.push((candidate, ConfinedDir::from_safe_dir(safe_dir))),
                    Err(error) => warnings.push(format!(
                        "blocked extension path `{raw_str}` in `{}`: {error}",
                        settings_display.display()
                    )),
                }
            }
            continue;
        }

        // Relative paths resolve against `anchor_dir` (never `ctx.cwd`) with symlink confinement.
        let cleaned = strip_leading_dot_slash(raw_str);
        let rel_candidate = if cleaned.starts_with('/') {
            cleaned
        } else {
            cleaned.trim_end_matches('/')
        };
        match validate_relative_path(rel_candidate) {
            Ok(parts) => {
                let normalized_rel = parts.join("/");
                match spec.safe_anchor.list_dir_page_bounded(&normalized_rel, 1) {
                    Ok(_) => out.push((
                        join_fs_rel(spec.anchor_dir, &normalized_rel),
                        ConfinedDir::from_shared_anchor_subdir(
                            Arc::clone(spec.safe_anchor),
                            normalized_rel,
                        ),
                    )),
                    Err(error) => warnings.push(format!(
                        "blocked extension path `{raw_str}` in `{}`: {error}",
                        settings_display.display()
                    )),
                }
            }
            Err(error) => warnings.push(format!(
                "refusing invalid extension path `{raw_str}` in `{}`: {error}",
                settings_display.display()
            )),
        }
    }
    out
}

enum ConfinementError {
    OutsideBoundary,
    Blocked(String),
}

fn resolve_project_registry_install_path(
    ctx: &DiscoveryContext,
    anchor_dir: &Path,
    include_user_scopes: bool,
    install_path: &Path,
) -> Result<(PathBuf, ConfinedDir), String> {
    let workspace_root = ctx.repo_root.as_deref().unwrap_or(anchor_dir);
    match verify_confined_dir_no_symlinks(workspace_root, install_path, true) {
        Ok(confined) => return Ok(confined),
        Err(ConfinementError::Blocked(reason)) => return Err(reason),
        Err(ConfinementError::OutsideBoundary) => {}
    }

    if include_user_scopes {
        if let Some(ref home_dir) = ctx.home {
            match verify_trusted_plugin_cache_dir(home_dir, install_path) {
                Ok(confined) => return Ok(confined),
                Err(ConfinementError::Blocked(reason)) => return Err(reason),
                Err(ConfinementError::OutsideBoundary) => {}
            }
        }
    }

    Err("path is outside the project workspace and trusted plugin cache".to_owned())
}

fn verify_trusted_plugin_cache_dir(
    home_dir: &Path,
    candidate: &Path,
) -> Result<(PathBuf, ConfinedDir), ConfinementError> {
    let cache_dir = home_dir.join(".oms").join("plugins").join("cache");
    let relative = relative_beneath_confined_root(&cache_dir, candidate)?;
    if relative.as_os_str().is_empty() {
        return Err(ConfinementError::Blocked(
            "installPath must point to a plugin subdirectory inside the plugin cache".to_owned(),
        ));
    }
    let rel_text = slash_text(&relative)
        .ok_or_else(|| ConfinementError::Blocked("path is not valid UTF-8".to_owned()))?;
    let sub_parts = validate_relative_path(&rel_text)
        .map_err(|error| ConfinementError::Blocked(error.to_string()))?;
    let rel_from_home = format!(".oms/plugins/cache/{}", sub_parts.join("/"));
    let safe_home =
        SafeDir::open(home_dir).map_err(|error| ConfinementError::Blocked(error.to_string()))?;
    safe_home
        .list_dir_page_bounded(&rel_from_home, 1)
        .map_err(|error| ConfinementError::Blocked(error.to_string()))?;
    let resolved_path = join_fs_rel(home_dir, &rel_from_home);
    Ok((
        resolved_path,
        ConfinedDir::from_anchor_subdir(safe_home, rel_from_home),
    ))
}

fn verify_confined_dir_no_symlinks(
    root_dir: &Path,
    candidate: &Path,
    allow_root_itself: bool,
) -> Result<(PathBuf, ConfinedDir), ConfinementError> {
    let relative = relative_beneath_confined_root(root_dir, candidate)?;
    let safe_root =
        SafeDir::open(root_dir).map_err(|error| ConfinementError::Blocked(error.to_string()))?;
    if relative.as_os_str().is_empty() {
        if allow_root_itself {
            return Ok((
                root_dir.to_path_buf(),
                ConfinedDir::from_safe_dir(safe_root),
            ));
        }
        return Err(ConfinementError::Blocked(
            "path must refer to a subdirectory beneath the confined root".to_owned(),
        ));
    }
    let rel_text = slash_text(&relative)
        .ok_or_else(|| ConfinementError::Blocked("path is not valid UTF-8".to_owned()))?;
    let parts = validate_relative_path(&rel_text)
        .map_err(|error| ConfinementError::Blocked(error.to_string()))?;
    let normalized_rel = parts.join("/");
    safe_root
        .list_dir_page_bounded(&normalized_rel, 1)
        .map_err(|error| ConfinementError::Blocked(error.to_string()))?;
    let resolved_path = join_fs_rel(root_dir, &normalized_rel);
    Ok((
        resolved_path,
        ConfinedDir::from_anchor_subdir(safe_root, normalized_rel),
    ))
}

/// Compute the suffix of `candidate` beneath `root_dir`, rejecting `..` and NUL bytes first.
///
/// Falls back to matching the shortest ancestor prefix of `candidate` whose canonical path equals
/// `canonicalize(root_dir)` so non-canonical OS parent prefixes (such as macOS `/var` ->
/// `/private/var` or Windows 8.3 short paths) resolve cleanly while any symlinks beneath `root_dir`
/// stay in the returned suffix and are hard-blocked by `SafeDir`.
fn relative_beneath_confined_root(
    root_dir: &Path,
    candidate: &Path,
) -> Result<PathBuf, ConfinementError> {
    if candidate.to_str().is_some_and(|text| text.contains('\0')) {
        return Err(ConfinementError::Blocked(
            "path must not contain NUL bytes".to_owned(),
        ));
    }
    if !candidate.is_absolute() {
        return Err(ConfinementError::OutsideBoundary);
    }
    let normalized = normalize_without_parent(candidate)
        .map_err(|error| ConfinementError::Blocked(error.to_string()))?;

    let boundary = WorkspaceBoundary::new(root_dir)
        .map_err(|error| ConfinementError::Blocked(error.to_string()))?;
    match boundary.relative_without_io(&normalized) {
        Ok(relative) => return Ok(relative),
        Err(WorkspacePathError::OutsideRoot { .. }) => {}
        Err(error) => return Err(ConfinementError::Blocked(error.to_string())),
    }

    let target_canonical = match canonicalize(root_dir) {
        Ok(resolved) => normalize_comparison_path(&resolved),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(ConfinementError::OutsideBoundary);
        }
        Err(error) => return Err(ConfinementError::Blocked(error.to_string())),
    };

    let components: Vec<Component<'_>> = normalized.components().collect();
    if components.len() > MAX_CANDIDATE_PATH_COMPONENTS {
        return Err(ConfinementError::Blocked(format!(
            "path exceeds maximum component depth of {MAX_CANDIDATE_PATH_COMPONENTS}"
        )));
    }

    let mut prefix_path = PathBuf::new();
    for (idx, component) in components.iter().enumerate() {
        prefix_path.push(component);
        if !prefix_path.has_root() {
            continue;
        }
        match canonicalize(&prefix_path) {
            Ok(canon_prefix) if normalize_comparison_path(&canon_prefix) == target_canonical => {
                let mut relative = PathBuf::new();
                for suffix_component in components.get(idx.saturating_add(1)..).unwrap_or(&[]) {
                    relative.push(suffix_component);
                }
                return Ok(relative);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
            Ok(_) | Err(_) => {}
        }
    }

    Err(ConfinementError::OutsideBoundary)
}

fn is_valid_plugin_namespace(name: &str) -> bool {
    is_valid_command_or_agent_name(name) && !name.contains(':')
}

fn resolve_confined_rel_dir_in_root(
    root_dir: &Path,
    rel: &str,
) -> Result<(PathBuf, ConfinedDir), String> {
    let cleaned = strip_leading_dot_slash(rel);
    let rel_candidate = if cleaned.starts_with('/') {
        cleaned
    } else {
        cleaned.trim_end_matches('/')
    };
    let parts = validate_relative_path(rel_candidate).map_err(|error| error.to_string())?;
    let normalized_rel = parts.join("/");
    let safe_root = SafeDir::open(root_dir).map_err(|error| error.to_string())?;
    match safe_root.list_dir_page_bounded(&normalized_rel, 1) {
        Ok(_) => {
            let resolved_path = join_fs_rel(root_dir, &normalized_rel);
            Ok((
                resolved_path,
                ConfinedDir::from_anchor_subdir(safe_root, normalized_rel),
            ))
        }
        Err(FsSafeError::NotFound { .. }) => Err("directory does not exist".to_owned()),
        Err(error) => Err(error.to_string()),
    }
}

fn strip_leading_dot_slash(raw: &str) -> &str {
    let mut current = raw;
    while let Some(rest) = current.strip_prefix("./") {
        current = rest;
    }
    current
}

fn probe_manifest_name(safe_root: ConfinedDirRef<'_>, max_file_bytes: usize) -> Option<String> {
    for rel in [
        ".oms-plugin/plugin.json",
        ".claude-plugin/plugin.json",
        "plugin.json",
    ] {
        if let SafeTextRead::Loaded { content, truncated } =
            safe_root.read_utf8(rel, max_file_bytes)
        {
            if truncated {
                continue;
            }
            if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&content) {
                if let Some(name) = parsed
                    .as_object()
                    .and_then(|obj| obj.get("name"))
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|val| is_valid_plugin_namespace(val))
                {
                    return Some(name.to_owned());
                }
            }
        }
    }
    None
}
