//! Agent Plugins 1.0.0 standard validation & confined discovery (`[P1-08]`, `CS-34`, `CS-37`,
//! `CS-48`, `CS-54`, `R13`, `R16`).
//!
//! Implements the closed Agent Plugins 1.0.0 schema for `plugin.json`, `skills/*/SKILL.md`
//! (Agent Skills closed frontmatter schema), and `mcp.json` (in submodule `mcp`).

mod mcp;

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use oms_contracts::ContentDigest;
use oms_platform_fs_safe::{EntryKind, SafeDir};

use self::mcp::load_agent_plugin_mcp;
use crate::{
    ecosystem::{
        scan::ScanLimits,
        types::{
            DiscoveredSkillEntry, DiscoveryEcosystem, DiscoverySource, MAX_ECOSYSTEM_SKILLS,
            McpServerDescriptor, PluginComponentKind, PluginManifestDescriptor,
            PluginManifestFormat,
        },
    },
    fs_utils::{
        DiscoveryLevel, SafeTextRead, join_fs_rel, join_rel_path, list_confined_subdir,
        read_confined_utf8,
    },
};

/// Canonical `plugin.json` `$schema` identifier for Agent Plugins 1.0.0.
pub const AGENT_PLUGIN_MANIFEST_SCHEMA: &str =
    "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json";

/// Canonical `mcp.json` `$schema` identifier for Agent Plugins 1.0.0.
pub const AGENT_PLUGIN_MCP_SCHEMA: &str = "https://agent-plugins.org/schemas/1.0.0/mcp.schema.json";

const AGENT_PLUGIN_SCHEMA_PREFIX: &str = "https://agent-plugins.org/schemas/";

const MANIFEST_FIELDS: &[&str] = &[
    "$schema",
    "name",
    "version",
    "description",
    "author",
    "homepage",
    "repository",
    "license",
    "keywords",
    "extensions",
];

const AUTHOR_FIELDS: &[&str] = &["name", "email", "url"];
const SKILL_ALLOWED_FIELDS: &[&str] = &[
    "name",
    "description",
    "license",
    "allowed-tools",
    "metadata",
    "compatibility",
];

/// Validated portable manifest fields from a root `plugin.json` targeting Agent Plugins 1.0.0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct AgentPluginManifest {
    pub(super) name: String,
    pub(super) version: Option<String>,
    pub(super) description: Option<String>,
    pub(super) homepage: Option<String>,
    pub(super) repository: Option<String>,
    pub(super) license: Option<String>,
    pub(super) keywords: Vec<String>,
}

/// Classification of a plugin root directory against the Agent Plugins 1.0.0 standard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum AgentPluginRootStatus {
    /// Directory does not carry an Agent Plugins `$schema`; legacy providers may inspect it.
    None,
    /// Valid Agent Plugins 1.0.0 package; portable `skills` and `mcp` belong exclusively here.
    Standard {
        manifest: AgentPluginManifest,
        warnings: Vec<String>,
    },
    /// Package claimed Agent Plugins conformance but failed closed validation; reject entirely.
    Invalid { reason: String },
}

/// Context for loading portable components of a validated Agent Plugins 1.0.0 package.
pub(super) struct AgentPluginLoadContext<'scope> {
    pub(super) safe_root: &'scope SafeDir,
    pub(super) root_dir: &'scope Path,
    pub(super) plugin_data_dir: &'scope Path,
    pub(super) level: DiscoveryLevel,
    pub(super) origin: Option<&'scope str>,
    pub(super) plugin_id: Option<&'scope str>,
    pub(super) manifest: &'scope AgentPluginManifest,
    pub(super) limits: ScanLimits,
}

/// Inspect `plugin.json` strictly through `safe_root` without following symlinks.
pub(super) fn classify_agent_plugin_root(
    safe_root: &SafeDir,
    max_file_bytes: usize,
) -> AgentPluginRootStatus {
    let raw = match read_confined_utf8(safe_root, "plugin.json", max_file_bytes) {
        SafeTextRead::Missing => return AgentPluginRootStatus::None,
        SafeTextRead::Blocked { reason } => {
            return AgentPluginRootStatus::Invalid {
                reason: format!("plugin.json confinement violation: {reason}"),
            };
        }
        SafeTextRead::Loaded { content, truncated } => {
            if truncated {
                return AgentPluginRootStatus::Invalid {
                    reason: format!("plugin.json exceeded {max_file_bytes} byte limit"),
                };
            }
            content
        }
    };

    parse_agent_plugin_manifest(&raw)
}

/// Parse and validate a root `plugin.json` against the closed Agent Plugins 1.0.0 manifest schema.
fn parse_agent_plugin_manifest(raw: &str) -> AgentPluginRootStatus {
    let Ok(parsed) = serde_json::from_str::<serde_json::Value>(raw) else {
        return AgentPluginRootStatus::None;
    };
    let Some(obj) = parsed.as_object() else {
        return AgentPluginRootStatus::None;
    };
    let Some(schema) = obj.get("$schema").and_then(serde_json::Value::as_str) else {
        return AgentPluginRootStatus::None;
    };
    if !schema.starts_with(AGENT_PLUGIN_SCHEMA_PREFIX) {
        return AgentPluginRootStatus::None;
    }
    if schema != AGENT_PLUGIN_MANIFEST_SCHEMA {
        return AgentPluginRootStatus::Invalid {
            reason: format!("unsupported Agent Plugins version ($schema: {schema})"),
        };
    }

    let mut warnings = Vec::new();
    for key in obj.keys() {
        if !MANIFEST_FIELDS.contains(&key.as_str()) {
            warnings.push(format!("ignoring unknown plugin.json field `{key}`"));
        }
    }

    let Some(name) = obj.get("name").and_then(serde_json::Value::as_str) else {
        return AgentPluginRootStatus::Invalid {
            reason: "missing or non-string plugin `name`".to_owned(),
        };
    };
    if !is_valid_agent_plugin_name(name) {
        return AgentPluginRootStatus::Invalid {
            reason: format!("invalid plugin name `{name}`"),
        };
    }

    let version = match optional_string_field(obj, "version") {
        Ok(val) => val,
        Err(reason) => return AgentPluginRootStatus::Invalid { reason },
    };
    let description = match optional_string_field(obj, "description") {
        Ok(val) => val,
        Err(reason) => return AgentPluginRootStatus::Invalid { reason },
    };
    let homepage = match optional_string_field(obj, "homepage") {
        Ok(val) => val,
        Err(reason) => return AgentPluginRootStatus::Invalid { reason },
    };
    let repository = match optional_string_field(obj, "repository") {
        Ok(val) => val,
        Err(reason) => return AgentPluginRootStatus::Invalid { reason },
    };
    let license = match optional_string_field(obj, "license") {
        Ok(val) => val,
        Err(reason) => return AgentPluginRootStatus::Invalid { reason },
    };

    let mut keywords = Vec::new();
    if let Some(raw_kw) = obj.get("keywords") {
        let Some(arr) = raw_kw.as_array() else {
            return AgentPluginRootStatus::Invalid {
                reason: "`keywords` must be an array of strings".to_owned(),
            };
        };
        for item in arr {
            let Some(kw) = item.as_str() else {
                return AgentPluginRootStatus::Invalid {
                    reason: "`keywords` must be an array of strings".to_owned(),
                };
            };
            keywords.push(kw.to_owned());
        }
    }

    if let Some(raw_author) = obj.get("author") {
        let Some(author_obj) = raw_author.as_object() else {
            return AgentPluginRootStatus::Invalid {
                reason: "`author` must be an object".to_owned(),
            };
        };
        for (key, val) in author_obj {
            if !AUTHOR_FIELDS.contains(&key.as_str()) {
                return AgentPluginRootStatus::Invalid {
                    reason: format!("unknown `author` field `{key}`"),
                };
            }
            if !val.is_string() {
                return AgentPluginRootStatus::Invalid {
                    reason: format!("`author.{key}` must be a string"),
                };
            }
        }
    }

    if let Some(raw_ext) = obj.get("extensions") {
        if !raw_ext.is_object() {
            warnings.push("ignoring non-object `extensions` field".to_owned());
        }
    }

    AgentPluginRootStatus::Standard {
        manifest: AgentPluginManifest {
            name: name.to_owned(),
            version,
            description,
            homepage,
            repository,
            license,
            keywords,
        },
        warnings,
    }
}

/// Load skills and MCP servers from a validated Agent Plugins 1.0.0 root strictly via `SafeDir`.
pub(super) fn load_agent_plugin_components(
    load_ctx: &AgentPluginLoadContext<'_>,
    out_skills: &mut Vec<DiscoveredSkillEntry>,
    out_mcps: &mut Vec<McpServerDescriptor>,
    out_manifests: &mut Vec<PluginManifestDescriptor>,
    warnings: &mut Vec<String>,
) {
    let mut components = BTreeSet::new();

    let skills_before = out_skills.len();
    scan_agent_plugin_skills(load_ctx, out_skills, warnings);
    if out_skills.len() > skills_before {
        components.insert(PluginComponentKind::Skills);
    }

    let mcps_before = out_mcps.len();
    load_agent_plugin_mcp(load_ctx, out_mcps, warnings);
    if out_mcps.len() > mcps_before {
        components.insert(PluginComponentKind::McpServers);
    }

    let mut source = DiscoverySource::new(
        DiscoveryEcosystem::AgentPlugins,
        load_ctx.level,
        load_ctx.root_dir.join("plugin.json"),
    )
    .with_plugin(
        load_ctx.manifest.name.clone(),
        load_ctx.root_dir.to_path_buf(),
    );
    if let Some(orig) = load_ctx.origin {
        source = source.with_origin(orig);
    }

    out_manifests.push(PluginManifestDescriptor {
        name: load_ctx.manifest.name.clone(),
        plugin_id: load_ctx.plugin_id.map(ToOwned::to_owned),
        version: load_ctx.manifest.version.clone(),
        description: load_ctx.manifest.description.clone(),
        license: load_ctx.manifest.license.clone(),
        homepage: load_ctx.manifest.homepage.clone(),
        repository: load_ctx.manifest.repository.clone(),
        keywords: load_ctx.manifest.keywords.clone(),
        schema_url: Some(AGENT_PLUGIN_MANIFEST_SCHEMA.to_owned()),
        format: PluginManifestFormat::AgentPluginStandard,
        plugin_root: load_ctx.root_dir.to_path_buf(),
        components,
        source,
    });
}

fn scan_agent_plugin_skills(
    load_ctx: &AgentPluginLoadContext<'_>,
    out_skills: &mut Vec<DiscoveredSkillEntry>,
    warnings: &mut Vec<String>,
) {
    if out_skills.len() >= MAX_ECOSYSTEM_SKILLS {
        return;
    }
    let plugin_name = &load_ctx.manifest.name;
    let entries = match list_confined_subdir(
        load_ctx.safe_root,
        "skills",
        load_ctx.limits.max_entries_per_dir,
    ) {
        Ok(Some((list, truncated))) => {
            if truncated {
                warnings.push(format!(
                    "[agent-plugins] `{plugin_name}`: skills/ exceeded {} entries; truncating",
                    load_ctx.limits.max_entries_per_dir
                ));
            }
            list
        }
        Ok(None) => return,
        Err(reason) => {
            warnings.push(format!(
                "[agent-plugins] `{plugin_name}`: blocked skills/: {reason}"
            ));
            return;
        }
    };

    for entry in entries {
        if out_skills.len() >= MAX_ECOSYSTEM_SKILLS {
            warnings.push(format!(
                "ecosystem skill limit ({MAX_ECOSYSTEM_SKILLS}) reached; skipping remaining skills"
            ));
            break;
        }
        if entry.name.starts_with('.') {
            continue;
        }
        if entry.kind == EntryKind::Symlink {
            warnings.push(format!(
                "[agent-plugins] `{plugin_name}`: skipping symlinked skill `{}`",
                entry.name
            ));
            continue;
        }
        if entry.kind != EntryKind::Directory {
            continue;
        }

        let rel_skill_md = join_rel_path(&join_rel_path("skills", &entry.name), "SKILL.md");
        let full_skill_md = join_fs_rel(load_ctx.root_dir, &rel_skill_md);
        let raw = match read_confined_utf8(
            load_ctx.safe_root,
            &rel_skill_md,
            load_ctx.limits.max_file_bytes,
        ) {
            SafeTextRead::Missing => continue,
            SafeTextRead::Blocked { reason } => {
                warnings.push(format!(
                    "[agent-plugins] `{plugin_name}`: skipping skill `{}`: {reason}",
                    entry.name
                ));
                continue;
            }
            SafeTextRead::Loaded { content, truncated } => {
                if truncated {
                    warnings.push(format!(
                        "[agent-plugins] `{plugin_name}`: skipping truncated skill `{}`",
                        entry.name
                    ));
                    continue;
                }
                content
            }
        };

        let (description, body) = match validate_strict_agent_skill(&raw, &entry.name) {
            Ok(parsed) => parsed,
            Err(violation) => {
                warnings.push(format!(
                    "[agent-plugins] `{plugin_name}`: skipping skill `{}`: {violation}",
                    entry.name
                ));
                continue;
            }
        };

        let body_digest = ContentDigest::sha256_of(body.as_bytes());
        let mut source = DiscoverySource::new(
            DiscoveryEcosystem::AgentPlugins,
            load_ctx.level,
            full_skill_md,
        )
        .with_plugin(plugin_name.as_str(), load_ctx.root_dir.to_path_buf());
        if let Some(orig) = load_ctx.origin {
            source = source.with_origin(orig);
        }

        out_skills.push(DiscoveredSkillEntry {
            name: entry.name.clone(),
            description,
            base_dir: join_fs_rel(load_ctx.root_dir, &join_rel_path("skills", &entry.name)),
            contain_root: load_ctx.root_dir.to_path_buf(),
            body,
            body_digest,
            hide: false,
            source,
        });
    }
}

/// Strictly validate `SKILL.md` frontmatter against the closed 6-field Agent Skills schema.
fn validate_strict_agent_skill(raw: &str, dir_name: &str) -> Result<(String, String), String> {
    let normalized = raw.replace("\r\n", "\n").replace('\r', "\n");
    let after_open = normalized
        .strip_prefix("---\n")
        .ok_or_else(|| "missing required YAML frontmatter fence".to_owned())?;
    let mut yaml_lines = Vec::new();
    let mut body_start_line: Option<usize> = None;
    let all_lines: Vec<&str> = after_open.split('\n').collect();
    for (idx, &line) in all_lines.iter().enumerate() {
        if line == "---" || line == "..." {
            body_start_line = Some(idx.saturating_add(1));
            break;
        }
        yaml_lines.push(line);
    }
    let body_idx = body_start_line.ok_or_else(|| "unterminated YAML frontmatter".to_owned())?;
    let body = all_lines
        .get(body_idx..)
        .unwrap_or(&[])
        .join("\n")
        .trim()
        .to_owned();

    let mut fields: BTreeMap<String, String> = BTreeMap::new();
    let mut line_idx: usize = 0;
    while line_idx < yaml_lines.len() {
        let Some(&line) = yaml_lines.get(line_idx) else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            line_idx = line_idx.saturating_add(1);
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(format!("unexpected indented frontmatter line `{trimmed}`"));
        }
        let Some((raw_key, raw_rest)) = line.split_once(':') else {
            return Err(format!("malformed YAML frontmatter line `{trimmed}`"));
        };
        let key = raw_key.trim();
        if !SKILL_ALLOWED_FIELDS.contains(&key) {
            return Err(format!("unexpected frontmatter field `{key}`"));
        }
        let val_part = raw_rest.trim();
        if key == "metadata" && val_part.is_empty() {
            line_idx = line_idx.saturating_add(1);
            while let Some(&sub_line) = yaml_lines.get(line_idx) {
                if sub_line.trim().is_empty() || sub_line.trim().starts_with('#') {
                    line_idx = line_idx.saturating_add(1);
                    continue;
                }
                if !sub_line.starts_with(' ') && !sub_line.starts_with('\t') {
                    break;
                }
                let Some((_, sub_val)) = sub_line.trim().split_once(':') else {
                    return Err("`metadata` entries must be `key: value` strings".to_owned());
                };
                if sub_val.trim().is_empty() {
                    return Err("`metadata` values must be non-empty strings".to_owned());
                }
                line_idx = line_idx.saturating_add(1);
            }
            continue;
        }
        let value = unquote_strict_scalar(val_part)?;
        fields.insert(key.to_owned(), value);
        line_idx = line_idx.saturating_add(1);
    }

    let name = fields
        .get("name")
        .map(String::as_str)
        .map(str::trim)
        .filter(|val| !val.is_empty())
        .ok_or_else(|| "missing required `name`".to_owned())?;
    validate_agent_skill_name(name, dir_name)?;

    let description = fields
        .get("description")
        .map(String::as_str)
        .map(str::trim)
        .filter(|val| !val.is_empty())
        .ok_or_else(|| "missing required `description`".to_owned())?;
    if description.chars().count() > 1_024 {
        return Err("`description` exceeds 1024 characters".to_owned());
    }

    if let Some(compat) = fields.get("compatibility") {
        if compat.chars().count() > 500 {
            return Err("`compatibility` exceeds 500 characters".to_owned());
        }
    }

    Ok((description.to_owned(), body))
}

fn unquote_strict_scalar(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.starts_with('"') {
        serde_json::from_str::<String>(trimmed)
            .map_err(|_| format!("malformed quoted scalar `{trimmed}`"))
    } else if let Some(inner) = trimmed
        .strip_prefix('\'')
        .and_then(|rest| rest.strip_suffix('\''))
    {
        Ok(inner.replace("''", "'"))
    } else if trimmed.starts_with('\'') {
        Err(format!("unterminated single-quoted scalar `{trimmed}`"))
    } else {
        Ok(trimmed.to_owned())
    }
}

fn validate_agent_skill_name(name: &str, dir_name: &str) -> Result<(), String> {
    if name.chars().count() > 64 {
        return Err("`name` exceeds 64 characters".to_owned());
    }
    if name != name.to_lowercase() {
        return Err("`name` must be lowercase".to_owned());
    }
    if name.starts_with('-') || name.ends_with('-') {
        return Err("`name` cannot start or end with a hyphen".to_owned());
    }
    if name.contains("--") {
        return Err("`name` cannot contain consecutive hyphens".to_owned());
    }
    if !name.chars().all(|ch| ch.is_alphanumeric() || ch == '-') {
        return Err(format!("invalid `name` `{name}`"));
    }
    if name != dir_name {
        return Err(format!(
            "`name` `{name}` does not match directory `{dir_name}`"
        ));
    }
    Ok(())
}

/// Single-pass non-recursive substitution for `${PLUGIN_ROOT}` and `${PLUGIN_DATA}`.
fn expand_agent_plugin_vars(input: &str, plugin_root: &str, plugin_data: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut cursor: usize = 0;

    while cursor < input.len() {
        let rest = input.get(cursor..).unwrap_or("");
        if rest.starts_with("${PLUGIN_ROOT}") {
            out.push_str(plugin_root);
            cursor = cursor.saturating_add("${PLUGIN_ROOT}".len());
            continue;
        }
        if rest.starts_with("${PLUGIN_DATA}") {
            out.push_str(plugin_data);
            cursor = cursor.saturating_add("${PLUGIN_DATA}".len());
            continue;
        }
        if let Some(ch) = rest.chars().next() {
            out.push(ch);
            cursor = cursor.saturating_add(ch.len_utf8());
        } else {
            break;
        }
    }
    out
}

/// Deterministic persistent data directory path for an installed Agent Plugin instance.
pub(super) fn compute_agent_plugin_data_dir(
    plugins_base_dir: &Path,
    manifest_name: &str,
    instance_key: &str,
) -> PathBuf {
    let digest = ContentDigest::sha256_of(instance_key.as_bytes());
    let short_hex = digest.as_hex().get(..16).unwrap_or(digest.as_hex());
    plugins_base_dir
        .join("data")
        .join(format!("{manifest_name}-{short_hex}"))
}

fn is_valid_agent_plugin_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 64 {
        return false;
    }
    if name.contains("--") || name.contains("..") {
        return false;
    }
    let bytes = name.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    let Some(&last) = bytes.last() else {
        return false;
    };
    if !is_lower_alnum(first) || !is_lower_alnum(last) {
        return false;
    }
    bytes
        .iter()
        .all(|&byte| is_lower_alnum(byte) || byte == b'.' || byte == b'-')
}

const fn is_lower_alnum(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit()
}

fn optional_string_field(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<Option<String>, String> {
    let Some(val) = obj.get(key) else {
        return Ok(None);
    };
    val.as_str()
        .map(|text| Some(text.to_owned()))
        .ok_or_else(|| format!("`{key}` must be a string"))
}
