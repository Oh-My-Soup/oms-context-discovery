//! Unified error types for `oms-context-discovery`.

use std::path::PathBuf;

use oms_platform_fs_safe::{FsSafeError, WorkspacePathError};
use thiserror::Error;

/// Unified error type returned by discovery, URI resolution, and system prompt construction.
#[derive(Debug, Error)]
pub enum ContextDiscoveryError {
    /// Working directory or root path is invalid, relative, or unreadable.
    #[error("invalid directory `{path}`: {reason}")]
    InvalidDirectory { path: PathBuf, reason: String },

    /// An extra context filename or configuration parameter failed validation.
    #[error("invalid configuration `{field}`: {reason}")]
    InvalidConfiguration { field: &'static str, reason: String },

    /// Conflicting system prompt overrides were supplied simultaneously.
    #[error("conflicting system prompt overrides: {reason}")]
    ConflictingOverrides { reason: String },

    /// An explicit system prompt template was empty or invalid.
    #[error("invalid system prompt template `{source_label}`: {reason}")]
    InvalidTemplate {
        source_label: String,
        reason: String,
    },

    /// A `skill://` or `rule://` URI was malformed.
    #[error("invalid internal URI `{uri}`: {reason}")]
    InvalidUri { uri: String, reason: String },

    /// A requested `skill://` URI named an unknown skill.
    #[error("unknown skill `{name}`")]
    UnknownSkill { name: String },

    /// A requested `rule://` URI named an unknown or inactive rule.
    #[error("unknown rule `{name}`")]
    UnknownRule { name: String },

    /// A requested `/prompts:<name>` invocation named an unknown prompt template.
    #[error("unknown prompt template `{name}`")]
    UnknownPromptTemplate { name: String },

    /// A prompt template argument or variable failed validation.
    #[error("invalid prompt argument: {reason}")]
    InvalidPromptArgument { reason: String },

    /// Expanding a prompt template exceeded the configured output byte budget (`CS-37`).
    #[error("prompt expansion for `{target}` exceeded max size of {max_bytes} bytes")]
    ExpansionLimitExceeded { target: String, max_bytes: usize },

    /// A URI or import path attempted to escape its confined root or traverse a blocked symlink.
    #[error("path confinement violation for `{target}`: {reason}")]
    PathConfinementViolation { target: String, reason: String },

    /// A file referenced by a URI or override was not found.
    #[error("resource not found: `{target}`")]
    NotFound { target: String },

    /// A file exceeded the configured maximum byte budget or was not valid UTF-8.
    #[error("unreadable text resource `{target}`: {reason}")]
    UnreadableResource { target: String, reason: String },

    /// Underlying confined filesystem error from `oms-platform-fs-safe`.
    #[error(transparent)]
    FsSafe(#[from] FsSafeError),

    /// Underlying workspace boundary error from `oms-platform-fs-safe`.
    #[error(transparent)]
    WorkspacePath(#[from] WorkspacePathError),
}
