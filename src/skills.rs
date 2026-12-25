//! Skills discovery (`SKILL.md`), deterministic collision namespacing, `<skills>` prompt
//! formatting, per-agent allowlist filtering, `/skill:<name>` expansion, and confined
//! `skill://` URI resolution (`[P0-11]`).

pub mod invocation;
pub mod uri;

use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use oms_contracts::ContentDigest;
use oms_platform_fs_safe::{EntryKind, SafeDir, glob_match};
use serde::{Deserialize, Serialize};

pub use self::{
    invocation::{
        ExpandedSkillPrompt, ParsedSkillInvocation, expand_skill_invocation,
        filter_skills_by_allowlist, format_skills_prompt_section, parse_skill_invocation,
    },
    uri::{ResolvedSkillResource, SKILL_URI_SCHEME, resolve_skill_uri},
};
use crate::{
    context::RestrictedPathMatcher,
    frontmatter::{FrontmatterValue, parse_frontmatter},
    fs_utils::{
        DEFAULT_MAX_DIR_ENTRIES, DEFAULT_MAX_FILE_BYTES, DiscoveryContext, DiscoveryLevel,
        SafeTextRead, canonical_dedupe_key, join_fs_rel, join_rel_path, list_confined_subdir,
        open_confined_anchor, read_confined_utf8,
    },
};

/// Maximum number of skills admitted across all discovery roots (`CS-37`).
pub const MAX_DISCOVERED_SKILLS: usize = 1_024;

/// Source provider that supplied a [`Skill`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkillProvider {
    /// `.oms/skills` and `~/.oms/agent/skills`
    Native,
    /// `.claude/skills`
    Claude,
    /// `.codex/skills`
    Codex,
    /// `.opencode/skills`
    Opencode,
    /// `.agents/skills` and `.agent/skills` (project + user)
    Agents,
    /// Explicitly configured custom skill directories
    Custom,
}

impl SkillProvider {
    /// Canonical lowercase provider identifier used in namespaces and diagnostics.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Opencode => "opencode",
            Self::Agents => "agents",
            Self::Custom => "custom",
        }
    }
}

/// Discovery source toggle for [`SkillDiscoveryConfig`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkillSource {
    /// Project `.oms/skills` (walk-up).
    OmsProject,
    /// User `<agent_dir>/skills`.
    OmsUser,
    /// Project `.claude/skills` (walk-up).
    ClaudeProject,
    /// Project `.codex/skills` (walk-up).
    CodexProject,
    /// Project `.opencode/skills` (walk-up).
    OpencodeProject,
    /// Project `.agents/skills` and `.agent/skills` (walk-up).
    AgentsProject,
    /// User `~/.agents/skills` and `~/.agent/skills`.
    AgentsUser,
}

impl SkillSource {
    /// Return the full default set of all built-in skill discovery sources.
    pub fn all() -> BTreeSet<Self> {
        BTreeSet::from([
            Self::OmsProject,
            Self::OmsUser,
            Self::ClaudeProject,
            Self::CodexProject,
            Self::OpencodeProject,
            Self::AgentsProject,
            Self::AgentsUser,
        ])
    }
}

/// A discovered skill backed by a `SKILL.md` file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Skill {
    /// Final registered name (bare `name`, or `<ns>/<name>` / `<ns>/<name>~N` on collision).
    pub name: String,
    /// Original pre-collision frontmatter or directory name.
    pub raw_name: String,
    /// Skill description shown in `<skills>` prompt section.
    pub description: String,
    /// Absolute path to `SKILL.md`.
    pub file_path: PathBuf,
    /// Absolute path to the skill directory containing `SKILL.md`.
    pub base_dir: PathBuf,
    /// Optional plugin/package containment root bounding `skill://` access.
    pub contain_root: Option<PathBuf>,
    /// Provider that supplied this skill.
    pub provider: SkillProvider,
    /// User vs project scope level.
    pub level: DiscoveryLevel,
    /// When `true`, excluded from `<skills>` prompt listing while remaining reachable via
    /// `skill://<name>` and `/skill:<name>`.
    pub hide: bool,
    /// SHA-256 digest of the `SKILL.md` body (frontmatter stripped).
    pub body_digest: ContentDigest,
}

/// Configuration controlling skill discovery sources and filtering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillDiscoveryConfig {
    /// Master enable switch. When `false`, discovery returns an empty list.
    pub enabled: bool,
    /// Enabled built-in skill discovery sources. Default: [`SkillSource::all`].
    pub sources: BTreeSet<SkillSource>,
    /// Additional custom skill directories (outrank provider skills on bare-name collision).
    pub custom_directories: Vec<PathBuf>,
    /// Glob patterns matching skills to exclude (matched against raw and final names).
    pub ignored_skills: Vec<String>,
    /// Glob patterns matching skills to mark hidden (`hide = true`).
    pub manual_skills: Vec<String>,
    /// Optional allowlist of glob patterns; when non-empty, only matching final names are kept.
    pub include_skills: Vec<String>,
    /// Disabled skill names (without `skill:` prefix, or with `skill:` prefix).
    pub disabled_skills: Vec<String>,
    /// Maximum bytes read from a single `SKILL.md` file (`CS-37`).
    pub max_file_bytes: usize,
    /// Maximum subdirectories inspected per skills directory (`CS-37`).
    pub max_entries_per_dir: usize,
    /// Workspace-relative, absolute, or `~`-prefixed paths whose skills must be skipped unread with
    /// a warning (`R13`, `CS-48`).
    pub restricted_paths: Vec<String>,
}

impl Default for SkillDiscoveryConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            sources: SkillSource::all(),
            custom_directories: Vec::new(),
            ignored_skills: Vec::new(),
            manual_skills: Vec::new(),
            include_skills: Vec::new(),
            disabled_skills: Vec::new(),
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_entries_per_dir: DEFAULT_MAX_DIR_ENTRIES,
            restricted_paths: Vec::new(),
        }
    }
}

/// Output of [`discover_skills`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillDiscoveryResult {
    /// Deterministically sorted discovered skills.
    pub skills: Vec<Skill>,
    /// Non-fatal warnings (collisions, skipped invalid names, blocked symlinks).
    pub warnings: Vec<String>,
}

struct ScannedCandidate {
    skill: Skill,
    body: String,
    frontmatter: BTreeMap<String, FrontmatterValue>,
    namespace: String,
    canonical_file: PathBuf,
}

struct AdmittedEntry {
    skill: Skill,
    body: String,
    frontmatter: BTreeMap<String, FrontmatterValue>,
    namespace: String,
}

/// Discover `SKILL.md` skills across all enabled project, user, and custom directories with
/// deterministic collision namespacing (`<ns>/<name>`).
pub fn discover_skills(
    ctx: &DiscoveryContext,
    config: &SkillDiscoveryConfig,
) -> SkillDiscoveryResult {
    if !config.enabled {
        return SkillDiscoveryResult {
            skills: Vec::new(),
            warnings: Vec::new(),
        };
    }

    let ancestors = ctx.project_ancestors();
    let restricted = RestrictedPathMatcher::new(ctx.workspace_root(), &config.restricted_paths);
    let mut warnings = Vec::new();
    let mut candidates = Vec::new();

    if config.sources.contains(&SkillSource::OmsProject) {
        for ancestor in &ancestors {
            scan_skills_dir(
                &SkillScanSpec {
                    anchor_dir: &ancestor.dir,
                    rel_dir: ".oms/skills",
                    provider: SkillProvider::Native,
                    level: DiscoveryLevel::Project,
                    require_description: true,
                    include_self: false,
                    restricted: &restricted,
                    config,
                },
                &mut candidates,
                &mut warnings,
            );
        }
    }
    if config.sources.contains(&SkillSource::OmsUser) {
        if let Some(ref agent_dir) = ctx.agent_dir {
            scan_skills_dir(
                &SkillScanSpec {
                    anchor_dir: agent_dir,
                    rel_dir: "skills",
                    provider: SkillProvider::Native,
                    level: DiscoveryLevel::User,
                    require_description: true,
                    include_self: false,
                    restricted: &restricted,
                    config,
                },
                &mut candidates,
                &mut warnings,
            );
        }
    }
    if config.sources.contains(&SkillSource::ClaudeProject) {
        for ancestor in &ancestors {
            scan_skills_dir(
                &SkillScanSpec {
                    anchor_dir: &ancestor.dir,
                    rel_dir: ".claude/skills",
                    provider: SkillProvider::Claude,
                    level: DiscoveryLevel::Project,
                    require_description: false,
                    include_self: false,
                    restricted: &restricted,
                    config,
                },
                &mut candidates,
                &mut warnings,
            );
        }
    }
    if config.sources.contains(&SkillSource::AgentsProject) {
        for ancestor in &ancestors {
            for rel_dir in [".agent/skills", ".agents/skills"] {
                scan_skills_dir(
                    &SkillScanSpec {
                        anchor_dir: &ancestor.dir,
                        rel_dir,
                        provider: SkillProvider::Agents,
                        level: DiscoveryLevel::Project,
                        require_description: false,
                        include_self: false,
                        restricted: &restricted,
                        config,
                    },
                    &mut candidates,
                    &mut warnings,
                );
            }
        }
    }
    if config.sources.contains(&SkillSource::AgentsUser) {
        if let Some(ref home_dir) = ctx.home {
            for rel_dir in [".agent/skills", ".agents/skills"] {
                scan_skills_dir(
                    &SkillScanSpec {
                        anchor_dir: home_dir,
                        rel_dir,
                        provider: SkillProvider::Agents,
                        level: DiscoveryLevel::User,
                        require_description: false,
                        include_self: false,
                        restricted: &restricted,
                        config,
                    },
                    &mut candidates,
                    &mut warnings,
                );
            }
        }
    }
    if config.sources.contains(&SkillSource::CodexProject) {
        for ancestor in &ancestors {
            scan_skills_dir(
                &SkillScanSpec {
                    anchor_dir: &ancestor.dir,
                    rel_dir: ".codex/skills",
                    provider: SkillProvider::Codex,
                    level: DiscoveryLevel::Project,
                    require_description: false,
                    include_self: false,
                    restricted: &restricted,
                    config,
                },
                &mut candidates,
                &mut warnings,
            );
        }
    }
    if config.sources.contains(&SkillSource::OpencodeProject) {
        for ancestor in &ancestors {
            scan_skills_dir(
                &SkillScanSpec {
                    anchor_dir: &ancestor.dir,
                    rel_dir: ".opencode/skills",
                    provider: SkillProvider::Opencode,
                    level: DiscoveryLevel::Project,
                    require_description: false,
                    include_self: false,
                    restricted: &restricted,
                    config,
                },
                &mut candidates,
                &mut warnings,
            );
        }
    }

    for custom_dir in &config.custom_directories {
        scan_skills_dir(
            &SkillScanSpec {
                anchor_dir: custom_dir,
                rel_dir: "",
                provider: SkillProvider::Custom,
                level: DiscoveryLevel::User,
                require_description: true,
                include_self: true,
                restricted: &restricted,
                config,
            },
            &mut candidates,
            &mut warnings,
        );
    }

    let disabled_set: BTreeSet<String> = config
        .disabled_skills
        .iter()
        .map(|entry| {
            entry
                .strip_prefix("skill:")
                .unwrap_or(entry)
                .trim()
                .to_owned()
        })
        .filter(|entry| !entry.is_empty())
        .collect();

    let mut admitted: BTreeMap<String, AdmittedEntry> = BTreeMap::new();
    let mut seen_canonical: BTreeSet<PathBuf> = BTreeSet::new();

    for candidate in candidates {
        if admitted.len() >= MAX_DISCOVERED_SKILLS {
            warnings.push(format!(
                "skill discovery limit ({MAX_DISCOVERED_SKILLS}) reached; skipping remaining skills"
            ));
            break;
        }
        if disabled_set.contains(&candidate.skill.raw_name)
            || matches_any_glob(&config.ignored_skills, &candidate.skill.raw_name)
        {
            continue;
        }
        if !seen_canonical.insert(candidate.canonical_file.clone()) {
            continue;
        }

        admit_candidate(
            candidate,
            &disabled_set,
            &config.ignored_skills,
            &mut admitted,
            &mut warnings,
        );
    }

    let mut skills: Vec<Skill> = admitted
        .into_values()
        .map(|entry| entry.skill)
        .filter(|skill| {
            config.include_skills.is_empty()
                || matches_any_glob(&config.include_skills, &skill.name)
        })
        .collect();

    if !config.manual_skills.is_empty() {
        for skill in &mut skills {
            if matches_any_glob(&config.manual_skills, &skill.raw_name)
                || matches_any_glob(&config.manual_skills, &skill.name)
            {
                skill.hide = true;
            }
        }
    }

    skills.sort_by(compare_skill_order);

    SkillDiscoveryResult { skills, warnings }
}

struct SkillScanSpec<'scope> {
    anchor_dir: &'scope Path,
    rel_dir: &'scope str,
    provider: SkillProvider,
    level: DiscoveryLevel,
    require_description: bool,
    include_self: bool,
    restricted: &'scope RestrictedPathMatcher,
    config: &'scope SkillDiscoveryConfig,
}

fn scan_skills_dir(
    spec: &SkillScanSpec<'_>,
    candidates: &mut Vec<ScannedCandidate>,
    warnings: &mut Vec<String>,
) {
    let display_dir = join_fs_rel(spec.anchor_dir, spec.rel_dir);
    let safe_anchor = match open_confined_anchor(spec.anchor_dir) {
        Ok(Some(opened)) => opened,
        Ok(None) => return,
        Err(reason) => {
            warnings.push(format!(
                "blocked skills directory `{}`: {reason}",
                display_dir.display()
            ));
            return;
        }
    };
    let entries =
        match list_confined_subdir(&safe_anchor, spec.rel_dir, spec.config.max_entries_per_dir) {
            Ok(Some((list, truncated))) => {
                if truncated {
                    warnings.push(format!(
                        "skills directory `{}` exceeded {} entry limit; truncating listing",
                        display_dir.display(),
                        spec.config.max_entries_per_dir
                    ));
                }
                list
            }
            Ok(None) => return,
            Err(reason) => {
                warnings.push(format!(
                    "blocked skills directory `{}`: {reason}",
                    display_dir.display()
                ));
                return;
            }
        };

    if spec.include_self {
        load_single_skill(spec, &safe_anchor, spec.rel_dir, candidates, warnings);
    }

    for entry in entries {
        if entry.name.starts_with('.') {
            continue;
        }
        if entry.kind != EntryKind::Directory {
            if entry.kind == EntryKind::Symlink {
                warnings.push(format!(
                    "skipping symlinked skill entry `{}` under `{}`",
                    entry.name,
                    display_dir.display()
                ));
            }
            continue;
        }
        let skill_rel_dir = join_rel_path(spec.rel_dir, &entry.name);
        load_single_skill(spec, &safe_anchor, &skill_rel_dir, candidates, warnings);
    }
}

fn load_single_skill(
    spec: &SkillScanSpec<'_>,
    safe_anchor: &SafeDir,
    skill_rel_dir: &str,
    candidates: &mut Vec<ScannedCandidate>,
    warnings: &mut Vec<String>,
) {
    let skill_dir = join_fs_rel(spec.anchor_dir, skill_rel_dir);
    let skill_file_rel = join_rel_path(skill_rel_dir, "SKILL.md");
    let skill_file = skill_dir.join("SKILL.md");
    if spec.restricted.skips(&skill_file, warnings) {
        return;
    }

    let content = match read_confined_utf8(safe_anchor, &skill_file_rel, spec.config.max_file_bytes)
    {
        SafeTextRead::Missing => return,
        SafeTextRead::Blocked { reason } => {
            warnings.push(format!(
                "blocked skill file `{}`: {reason}",
                skill_file.display()
            ));
            return;
        }
        SafeTextRead::Loaded { content, truncated } => {
            if truncated {
                warnings.push(format!(
                    "skill file `{}` exceeded {} bytes and was truncated",
                    skill_file.display(),
                    spec.config.max_file_bytes
                ));
            }
            content
        }
    };

    let parsed = parse_frontmatter(&content);
    for fm_warning in parsed.warnings {
        warnings.push(format!("{}: {fm_warning}", skill_file.display()));
    }

    if parsed
        .fields
        .get("enabled")
        .and_then(FrontmatterValue::as_bool)
        == Some(false)
    {
        return;
    }

    let description = parsed
        .fields
        .get("description")
        .and_then(FrontmatterValue::as_str)
        .map_or("", str::trim)
        .to_owned();
    if spec.require_description && description.is_empty() {
        warnings.push(format!(
            "skipping skill `{}`: missing required `description` frontmatter",
            skill_file.display()
        ));
        return;
    }

    let dir_fallback = skill_dir
        .file_name()
        .map_or_default(|name| name.to_string_lossy().into_owned());
    let raw_name = parsed
        .fields
        .get("name")
        .and_then(FrontmatterValue::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map_or(dir_fallback, ToOwned::to_owned);

    if !is_valid_raw_skill_name(&raw_name) {
        warnings.push(format!(
            "skipping skill with invalid name `{raw_name}` at `{}`",
            skill_file.display()
        ));
        return;
    }

    let hide = parsed
        .fields
        .get("hide")
        .and_then(FrontmatterValue::as_bool)
        .unwrap_or(false)
        || parsed
            .fields
            .get("disableModelInvocation")
            .and_then(FrontmatterValue::as_bool)
            .unwrap_or(false);

    let namespace = derive_skill_namespace(&skill_file, spec.provider);
    let canonical_file = canonical_dedupe_key(&skill_file);
    let body_digest = ContentDigest::sha256_of(parsed.body.as_bytes());

    let skill = Skill {
        name: raw_name.clone(),
        raw_name,
        description,
        file_path: skill_file,
        base_dir: skill_dir,
        contain_root: Some(spec.anchor_dir.to_path_buf()),
        provider: spec.provider,
        level: spec.level,
        hide,
        body_digest,
    };

    candidates.push(ScannedCandidate {
        skill,
        body: parsed.body,
        frontmatter: parsed.fields,
        namespace,
        canonical_file,
    });
}

fn admit_candidate(
    mut candidate: ScannedCandidate,
    disabled_set: &BTreeSet<String>,
    ignored_globs: &[String],
    admitted: &mut BTreeMap<String, AdmittedEntry>,
    warnings: &mut Vec<String>,
) {
    let raw_name = candidate.skill.raw_name.clone();
    let existing_same_raw: Vec<String> = admitted
        .iter()
        .filter(|(_, entry)| entry.skill.raw_name == raw_name)
        .map(|(registered_name, _)| registered_name.clone())
        .collect();

    if existing_same_raw.is_empty() {
        admitted.insert(
            raw_name,
            AdmittedEntry {
                skill: candidate.skill,
                body: candidate.body,
                frontmatter: candidate.frontmatter,
                namespace: candidate.namespace,
            },
        );
        return;
    }

    let identical_names: Vec<String> = existing_same_raw
        .iter()
        .filter(|reg_name| {
            admitted.get(*reg_name).is_some_and(|entry| {
                entry.body == candidate.body && entry.frontmatter == candidate.frontmatter
            })
        })
        .cloned()
        .collect();

    let bare_is_custom = admitted
        .get(&raw_name)
        .is_some_and(|entry| entry.skill.provider == SkillProvider::Custom);
    let candidate_is_custom = candidate.skill.provider == SkillProvider::Custom;

    if admitted.contains_key(&raw_name) && candidate_is_custom && !bare_is_custom {
        if identical_names.contains(&raw_name) {
            for dropped in &identical_names {
                admitted.remove(dropped);
            }
            admitted.insert(
                raw_name,
                AdmittedEntry {
                    skill: candidate.skill,
                    body: candidate.body,
                    frontmatter: candidate.frontmatter,
                    namespace: candidate.namespace,
                },
            );
            return;
        }

        for dropped in &identical_names {
            admitted.remove(dropped);
        }

        if let Some(mut bare_entry) = admitted.remove(&raw_name) {
            let displaced_name = allocate_namespaced_slot(
                &bare_entry.namespace,
                &bare_entry.skill.raw_name,
                admitted,
            );
            warnings.push(format!(
                "skill name collision: `{}` from `{}` is overridden by `{}`; available as `{displaced_name}`",
                bare_entry.skill.raw_name,
                bare_entry.skill.file_path.display(),
                candidate.skill.file_path.display()
            ));
            bare_entry.skill.name.clone_from(&displaced_name);
            if !disabled_set.contains(&displaced_name)
                && !matches_any_glob(ignored_globs, &displaced_name)
            {
                admitted.insert(displaced_name, bare_entry);
            }
        }

        admitted.insert(
            raw_name,
            AdmittedEntry {
                skill: candidate.skill,
                body: candidate.body,
                frontmatter: candidate.frontmatter,
                namespace: candidate.namespace,
            },
        );
        return;
    }

    if !identical_names.is_empty() {
        return;
    }

    let namespaced = allocate_namespaced_slot(&candidate.namespace, &raw_name, admitted);
    if disabled_set.contains(&namespaced) || matches_any_glob(ignored_globs, &namespaced) {
        return;
    }

    let reference_path = existing_same_raw
        .first()
        .and_then(|first_name| admitted.get(first_name))
        .map_or_default(|entry| entry.skill.file_path.display().to_string());
    warnings.push(format!(
        "skill name collision: `{raw_name}` from `{}` differs from `{reference_path}`; available as `{namespaced}`",
        candidate.skill.file_path.display()
    ));

    candidate.skill.name.clone_from(&namespaced);
    admitted.insert(
        namespaced,
        AdmittedEntry {
            skill: candidate.skill,
            body: candidate.body,
            frontmatter: candidate.frontmatter,
            namespace: candidate.namespace,
        },
    );
}

fn allocate_namespaced_slot(
    namespace: &str,
    raw_name: &str,
    admitted: &BTreeMap<String, AdmittedEntry>,
) -> String {
    let base = format!("{namespace}/{raw_name}");
    if !admitted.contains_key(&base) {
        return base;
    }
    let mut suffix: usize = 2;
    loop {
        let candidate = format!("{namespace}/{raw_name}~{suffix}");
        if !admitted.contains_key(&candidate) {
            return candidate;
        }
        suffix = suffix.saturating_add(1);
    }
}

fn derive_skill_namespace(skill_file: &Path, provider: SkillProvider) -> String {
    let segments: Vec<String> = skill_file
        .components()
        .map(|component| component.as_os_str().to_string_lossy().into_owned())
        .collect();

    let skills_idx = segments.iter().rposition(|segment| segment == "skills");
    let raw_root = match skills_idx {
        Some(idx) if idx > 0 => segments.get(idx.saturating_sub(1)).map(String::as_str),
        _ => segments
            .len()
            .checked_sub(3)
            .and_then(|idx| segments.get(idx).map(String::as_str)),
    };

    let Some(root_name) = raw_root else {
        return provider.as_str().to_owned();
    };
    if root_name.is_empty()
        || root_name.starts_with('.')
        || root_name == "agent"
        || root_name == "/"
    {
        return provider.as_str().to_owned();
    }

    let sanitized = sanitize_namespace_token(root_name);
    if sanitized.is_empty() {
        provider.as_str().to_owned()
    } else {
        sanitized
    }
}

fn sanitize_namespace_token(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_dash = false;
    for ch in raw.chars() {
        if ch.is_alphanumeric() || ch == '_' || ch == '-' {
            out.push(ch);
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    out.trim_matches('-').to_owned()
}

fn is_valid_raw_skill_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
        && !name.chars().any(char::is_whitespace)
        && name != "."
        && name != ".."
}

fn matches_any_glob(patterns: &[String], candidate: &str) -> bool {
    patterns
        .iter()
        .any(|pattern| !pattern.is_empty() && glob_match(pattern, candidate))
}

fn compare_skill_order(left: &Skill, right: &Skill) -> Ordering {
    left.name
        .to_lowercase()
        .cmp(&right.name.to_lowercase())
        .then_with(|| left.name.cmp(&right.name))
        .then_with(|| left.file_path.cmp(&right.file_path))
}
