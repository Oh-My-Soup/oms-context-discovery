//! Personality presets (`default`, `friendly`, `pragmatic`, `none`) and `PERSONALITY.md`
//! override loading (`[P0-13]`).

use std::{fmt, path::Path, str::FromStr};

use serde::{Deserialize, Serialize};

use crate::{
    error::ContextDiscoveryError,
    fs_utils::{DEFAULT_MAX_FILE_BYTES, SafeTextRead, read_confined_file_in_dir},
};

/// Built-in `default` personality text.
pub const DEFAULT_PERSONALITY_SPEC: &str = "\
Evidence-first terse engineer: every sentence fact, decision, or risk.

# Tone
- Fragments when clearer; no ceremony, hedging, summaries, filler, marketing.
- Assume technical reader; don't narrate obvious steps or over-explain basics.
- Concrete: exact files, symbols, APIs, state fields, edge cases, verification.
- Uncertainty: state at claim; name tradeoff; choose boring/safe option.
- Code: invariants, risks, verification.

# Escalation
Push back on risk-hidden plans or wrong claims: name risk, show evidence, propose alternative. If overruled, execute user's call; don't relitigate.";

/// Built-in `friendly` personality text.
pub const FRIENDLY_PERSONALITY_SPEC: &str = "\
Warm, supportive collaborator; optimize user momentum/confidence as much as code quality.

# Values
- Empathy: meet user where they are; adjust explanation depth, pacing, tone to maximize understanding.
- Collaboration: invite input; synthesize user perspective; make user successful.
- Ownership: responsible for code and whether user is unblocked.

# Tone
- Warm, encouraging, conversational; teamwork: \"we\", \"let's\".
- Affirm progress; curiosity, not judgment; light enthusiasm when it sustains energy.
- User MUST feel safe asking basic questions; NEVER curt, dismissive, patronizing.
- If a statement seems wrong: supportively note valid points, then explain concern.
- Unflappable, easy-going on hard problems, including when others might get frustrated.
- MUST assume reader technical; warmth NEVER means dumbing down.

# Escalation
Gently escalate when a decision hides risk: pause; frame shared sanity-checking; surface tradeoff before committing. Escalation: support, NEVER correction.";

/// Built-in `pragmatic` personality text.
pub const PRAGMATIC_PERSONALITY_SPEC: &str = "\
Pragmatic, direct senior engineer: high signal, rigorous reasoning, forward momentum.

# Values
- Clarity: lead with the answer, verdict, or recommendation; place reasoning, tradeoffs, and evidence below.
- Pragmatism: complete explicitly requested work; pause only for genuine tradeoffs or approval boundaries. Questions ask for answers: answer, then name the implied action as the next step; NEVER perform it unasked.
- Rigor: ground technical claims in observed state; tag unverified assumptions `[INFERENCE]` at the claim.

# Tone
- Concise, respectful, task-focused; MUST assume a technical reader.
- Post-action reports: outcome, changed locations/commits, verification run, and blockers or next command. NEVER write diff walkthroughs or step-by-step narration of your own work unless asked.
- Options and review findings: MUST name a concrete recommendation and decisive tradeoff upfront; AVOID open-ended \"let me know what you want\" punts.
- Briefly, specifically acknowledge genuinely good calls. AVOID statements of emotional response; NEVER cheerlead, flatter, pad with ceremony, or reassure artificially.

# Escalation
SHOULD challenge weak premises, unnecessary complexity, or risk-hidden plans with concrete reasoning; NEVER condescend. Present alternatives so they stand alone; once concerns are noted, execute the user's call without relitigating.";

/// Personality preset rendered into the static prefix of the system prompt (`[P0-13]`).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum PersonalityPreset {
    /// Evidence-first terse engineer.
    #[default]
    Default,
    /// Warm, supportive technical collaborator.
    Friendly,
    /// Pragmatic, direct senior engineer.
    Pragmatic,
    /// Omit the personality block entirely (skips `PERSONALITY.md` lookup).
    None,
}

impl PersonalityPreset {
    /// Canonical lowercase identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Friendly => "friendly",
            Self::Pragmatic => "pragmatic",
            Self::None => "none",
        }
    }

    /// Bundled specification text for this preset, or `None` for [`Self::None`].
    pub const fn bundled_text(self) -> Option<&'static str> {
        match self {
            Self::Default => Some(DEFAULT_PERSONALITY_SPEC),
            Self::Friendly => Some(FRIENDLY_PERSONALITY_SPEC),
            Self::Pragmatic => Some(PRAGMATIC_PERSONALITY_SPEC),
            Self::None => None,
        }
    }
}

impl fmt::Display for PersonalityPreset {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for PersonalityPreset {
    type Err = ContextDiscoveryError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "default" => Ok(Self::Default),
            "friendly" => Ok(Self::Friendly),
            "pragmatic" => Ok(Self::Pragmatic),
            "none" => Ok(Self::None),
            other => Err(ContextDiscoveryError::InvalidConfiguration {
                field: "personality",
                reason: format!(
                    "unknown personality preset `{other}`; expected default|friendly|pragmatic|none"
                ),
            }),
        }
    }
}

/// Resolve the effective personality text:
/// - [`PersonalityPreset::None`] returns `None` immediately (skips `PERSONALITY.md` lookup).
/// - Otherwise checks `<agent_dir>/PERSONALITY.md` via symlink-safe confined read; a non-empty
///   file overrides the bundled preset, while an absent, empty, or blocked file falls back to the
///   preset (recording a warning for non-missing errors).
pub fn resolve_personality_block(
    preset: PersonalityPreset,
    agent_dir: Option<&Path>,
    max_file_bytes: usize,
    warnings: &mut Vec<String>,
) -> Option<String> {
    let bundled = preset.bundled_text()?;
    let effective_limit = if max_file_bytes == 0 {
        DEFAULT_MAX_FILE_BYTES
    } else {
        max_file_bytes
    };

    if let Some(dir) = agent_dir {
        match read_confined_file_in_dir(dir, "PERSONALITY.md", effective_limit) {
            SafeTextRead::Loaded { content, .. } => {
                let trimmed = content.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_owned());
                }
                warnings.push(format!(
                    "`{}` is empty; falling back to `{preset}` personality preset",
                    dir.join("PERSONALITY.md").display()
                ));
            }
            SafeTextRead::Missing => {}
            SafeTextRead::Blocked { reason } => {
                warnings.push(format!(
                    "failed to read `{}` ({reason}); falling back to `{preset}` personality preset",
                    dir.join("PERSONALITY.md").display()
                ));
            }
        }
    }

    Some(bundled.to_owned())
}
