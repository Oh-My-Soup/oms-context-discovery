//! Plugin and extension root enumeration across explicit `--plugin-dir` roots,
//! `installed_plugins.json` registries, and configured extension directories
//! (`[P1-08]`, `CS-34`, `CS-37`, `CS-48`).

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

use oms_platform_fs_safe::{SafeDir, validate_relative_path};

use crate::{
    ecosystem::{
        plugins::{MAX_PLUGIN_ROOTS, PluginDiscoveryOptions},
        scan::open_anchor_or_warn,
    },
    fs_utils::{
        DiscoveryContext, DiscoveryLevel, SafeTextRead, canonical_dedupe_key, join_fs_rel,
        read_confined_utf8,
    },
};

#[derive(Debug, Clone)]
pub(super) struct CandidatePluginRoot {
    pub path: PathBuf,
    pub plugin_id: Option<String>,
    pub plugin_name: String,
    pub version: Option<String>,
    pub level: DiscoveryLevel,
    pub origin: String,
    pub from_marketplace: bool,
    pub from_extension: bool,
}

struct RootCollectionState {
    seen_paths: BTreeSet<PathBuf>,
    seen_plugin_ids: BTreeSet<String>,
    ordered: Vec<CandidatePluginRoot>,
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
        let key = canonical_dedupe_key(dir);
        if !root_state.seen_paths.insert(key) {
            continue;
        }
        let fallback_name = dir.file_name().map_or_else(
            || "plugin".to_owned(),
            |name| name.to_string_lossy().into_owned(),
        );
        let plugin_name =
            probe_manifest_name(dir, opts.limits.max_file_bytes).unwrap_or(fallback_name);
        let synthetic_id = format!("{plugin_name}@__local__");
        root_state.seen_plugin_ids.insert(synthetic_id.clone());
        root_state.ordered.push(CandidatePluginRoot {
            path: dir.clone(),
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
        if load_registry_file(
            &safe_ancestor,
            &ancestor.dir,
            ".oms/plugins/installed_plugins.json",
            DiscoveryLevel::Project,
            opts.limits.max_file_bytes,
            &mut root_state,
            warnings,
        ) {
            break;
        }
    }

    // 3. User `~/.oms/plugins/installed_plugins.json`.
    if opts.include_user_scopes {
        if let Some(ref home_dir) = ctx.home {
            if let Some(safe_home) = open_anchor_or_warn(home_dir, "home", warnings) {
                let _ = load_registry_file(
                    &safe_home,
                    home_dir,
                    ".oms/plugins/installed_plugins.json",
                    DiscoveryLevel::User,
                    opts.limits.max_file_bytes,
                    &mut root_state,
                    warnings,
                );
            }
        }
    }

    // 4. Explicit `extension_roots` (`oms-plugins` + `agent-plugins`).
    for dir in opts.extension_roots {
        push_extension_root(dir, DiscoveryLevel::User, "extension-root", &mut root_state);
    }

    // 5. Configured `extensions: [...]` arrays in project `.oms/settings.json` & user settings.
    for ancestor in ctx.project_ancestors() {
        if root_state.ordered.len() >= MAX_PLUGIN_ROOTS {
            break;
        }
        if let Some(safe_ancestor) = open_anchor_or_warn(&ancestor.dir, "project", warnings) {
            let paths = read_settings_extension_paths(
                &safe_ancestor,
                &ancestor.dir,
                ".oms/settings.json",
                ctx,
                opts.limits.max_file_bytes,
                warnings,
            );
            for ext_path in paths {
                push_extension_root(
                    &ext_path,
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
                let paths = read_settings_extension_paths(
                    &safe_agent,
                    agent_dir,
                    "settings.json",
                    ctx,
                    opts.limits.max_file_bytes,
                    warnings,
                );
                for ext_path in paths {
                    push_extension_root(
                        &ext_path,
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
) {
    if state.ordered.len() >= MAX_PLUGIN_ROOTS {
        return;
    }
    let key = canonical_dedupe_key(dir);
    if !state.seen_paths.insert(key) {
        return;
    }
    let name = dir.file_name().map_or_else(
        || "extension".to_owned(),
        |val| val.to_string_lossy().into_owned(),
    );
    state.ordered.push(CandidatePluginRoot {
        path: dir.to_path_buf(),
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
    safe_anchor: &SafeDir,
    anchor_dir: &Path,
    rel_path: &str,
    forced_level: DiscoveryLevel,
    max_file_bytes: usize,
    state: &mut RootCollectionState,
    warnings: &mut Vec<String>,
) -> bool {
    let full_path = join_fs_rel(anchor_dir, rel_path);
    let content = match read_confined_utf8(safe_anchor, rel_path, max_file_bytes) {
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

    for (plugin_id, raw_entries) in plugins_obj {
        if state.ordered.len() >= MAX_PLUGIN_ROOTS {
            break;
        }
        let Some((plugin_name, _marketplace)) = plugin_id.rsplit_once('@') else {
            warnings.push(format!(
                "invalid plugin ID `{plugin_id}` (missing `@marketplace`) in `{}`",
                full_path.display()
            ));
            continue;
        };
        if state.seen_plugin_ids.contains(plugin_id) {
            continue;
        }
        let Some(entries) = raw_entries.as_array() else {
            continue;
        };
        for entry in entries {
            if state.ordered.len() >= MAX_PLUGIN_ROOTS {
                break;
            }
            let Some(entry_obj) = entry.as_object() else {
                continue;
            };
            if entry_obj
                .get("enabled")
                .and_then(serde_json::Value::as_bool)
                == Some(false)
            {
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
            let dedupe_key = canonical_dedupe_key(&install_path);
            if !state.seen_paths.insert(dedupe_key) {
                continue;
            }
            state.seen_plugin_ids.insert(plugin_id.clone());
            let version = entry_obj
                .get("version")
                .and_then(serde_json::Value::as_str)
                .map(ToOwned::to_owned);
            state.ordered.push(CandidatePluginRoot {
                path: install_path,
                plugin_id: Some(plugin_id.clone()),
                plugin_name: plugin_name.to_owned(),
                version,
                level: forced_level,
                origin: "oms".to_owned(),
                from_marketplace: true,
                from_extension: false,
            });
        }
    }

    true
}

fn read_settings_extension_paths(
    safe_anchor: &SafeDir,
    anchor_dir: &Path,
    rel_path: &str,
    ctx: &DiscoveryContext,
    max_file_bytes: usize,
    warnings: &mut Vec<String>,
) -> Vec<PathBuf> {
    let SafeTextRead::Loaded { content, truncated } =
        read_confined_utf8(safe_anchor, rel_path, max_file_bytes)
    else {
        return Vec::new();
    };
    if truncated {
        warnings.push(format!(
            "skipping truncated settings file `{}` while reading extensions",
            join_fs_rel(anchor_dir, rel_path).display()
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

    let mut out = Vec::new();
    for item in ext_arr {
        let Some(raw_str) = item.as_str().map(str::trim).filter(|val| !val.is_empty()) else {
            continue;
        };
        if let Some(after_tilde) = raw_str.strip_prefix("~/") {
            if let Some(ref home_dir) = ctx.home {
                if let Ok(parts) = validate_relative_path(after_tilde) {
                    out.push(join_fs_rel(home_dir, &parts.join("/")));
                }
            }
        } else {
            let candidate = PathBuf::from(raw_str);
            if candidate.is_absolute() {
                out.push(candidate);
            } else if let Ok(parts) = validate_relative_path(raw_str.trim_start_matches("./")) {
                out.push(join_fs_rel(&ctx.cwd, &parts.join("/")));
            }
        }
    }
    out
}

fn probe_manifest_name(root_dir: &Path, max_file_bytes: usize) -> Option<String> {
    let safe_root = SafeDir::open(root_dir).ok()?;
    for rel in [
        ".oms-plugin/plugin.json",
        ".claude-plugin/plugin.json",
        "plugin.json",
    ] {
        if let SafeTextRead::Loaded { content, truncated } =
            read_confined_utf8(&safe_root, rel, max_file_bytes)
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
                    .filter(|val| !val.is_empty())
                {
                    return Some(name.to_owned());
                }
            }
        }
    }
    None
}
