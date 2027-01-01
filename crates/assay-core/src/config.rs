//! Repository configuration (`assay.toml`) with strict unknown-key rejection and monorepo discovery.

use crate::codes::ErrorCode;
use crate::paths::DEFAULT_MAX_FILE_BYTES;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Default maximum stdout/stderr capture size for gates and plugins (`4 MiB`).
pub const DEFAULT_MAX_OUTPUT_BYTES: u64 = 4 * 1024 * 1024;
/// Default MCP token budget (byte/char heuristic).
pub const DEFAULT_MCP_TOKEN_BUDGET: usize = 2000;
/// Hard upper bound for `project.max_file_bytes` (`100 MiB`).
pub const MAX_ALLOWED_FILE_BYTES: u64 = 100 * 1024 * 1024;
/// Hard upper bound for `gates.timeout_ms` (`1 hour`).
pub const MAX_ALLOWED_TIMEOUT_MS: u64 = 3_600_000;
/// Hard upper bound for `gates.max_output_bytes` (`64 MiB`).
pub const MAX_ALLOWED_OUTPUT_BYTES: u64 = 64 * 1024 * 1024;
/// Hard upper bound for `mcp.default_token_budget`.
pub const MAX_ALLOWED_MCP_TOKEN_BUDGET: usize = 100_000;
/// Hard upper bound for `holdout.max_attempts_per_task` (prevents oracle extraction).
pub const MAX_ALLOWED_HOLDOUT_ATTEMPTS: u32 = 20;

/// Configuration parse or validation error.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// TOML syntax or unknown-key error.
    #[error("{code}: invalid assay.toml: {message}")]
    Parse {
        /// Associated stable error code (`AS-E004`).
        code: ErrorCode,
        /// Error detail.
        message: String,
    },
    /// Semantic validation failure.
    #[error("{code}: invalid config value: {message}")]
    Validation {
        /// Associated stable error code (`AS-E004`).
        code: ErrorCode,
        /// Error detail.
        message: String,
    },
}

/// Top-level `assay.toml` configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssayConfig {
    /// Config schema version (`1`).
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    /// Project settings.
    #[serde(default)]
    pub project: ProjectConfig,
    /// Spec discovery settings.
    #[serde(default)]
    pub spec: SpecConfig,
    /// Trace extraction settings.
    #[serde(default)]
    pub trace: TraceConfig,
    /// Spec linting settings.
    #[serde(default)]
    pub lint: LintConfig,
    /// Executable gate runner settings.
    #[serde(default)]
    pub gates: GatesConfig,
    /// Holdout oracle settings.
    #[serde(default)]
    pub holdout: HoldoutConfig,
    /// Author vs verifier independence settings.
    #[serde(default)]
    pub independence: IndependenceConfig,
    /// Built-in MCP server settings.
    #[serde(default)]
    pub mcp: McpConfig,
}

fn default_schema_version() -> u32 {
    1
}

impl Default for AssayConfig {
    fn default() -> Self {
        Self {
            schema_version: 1,
            project: ProjectConfig::default(),
            spec: SpecConfig::default(),
            trace: TraceConfig::default(),
            lint: LintConfig::default(),
            gates: GatesConfig::default(),
            holdout: HoldoutConfig::default(),
            independence: IndependenceConfig::default(),
            mcp: McpConfig::default(),
        }
    }
}

impl AssayConfig {
    /// Parses and validates an `assay.toml` string purely in memory.
    pub fn from_toml_str(input: &str) -> Result<Self, ConfigError> {
        let cfg: Self = toml::from_str(input).map_err(|e| ConfigError::Parse {
            code: ErrorCode::AsE004,
            message: e.to_string(),
        })?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates numeric bounds and safety invariants.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.schema_version != 1 {
            return Err(ConfigError::Validation {
                code: ErrorCode::AsE004,
                message: format!(
                    "unsupported schema_version {} (expected 1)",
                    self.schema_version
                ),
            });
        }
        if self.project.max_file_bytes == 0 || self.project.max_file_bytes > MAX_ALLOWED_FILE_BYTES
        {
            return Err(ConfigError::Validation {
                code: ErrorCode::AsE004,
                message: format!("project.max_file_bytes must be in 1..={MAX_ALLOWED_FILE_BYTES}"),
            });
        }
        if self.gates.timeout_ms == 0 || self.gates.timeout_ms > MAX_ALLOWED_TIMEOUT_MS {
            return Err(ConfigError::Validation {
                code: ErrorCode::AsE004,
                message: format!("gates.timeout_ms must be in 1..={MAX_ALLOWED_TIMEOUT_MS}"),
            });
        }
        if self.gates.max_output_bytes == 0
            || self.gates.max_output_bytes > MAX_ALLOWED_OUTPUT_BYTES
        {
            return Err(ConfigError::Validation {
                code: ErrorCode::AsE004,
                message: format!(
                    "gates.max_output_bytes must be in 1..={MAX_ALLOWED_OUTPUT_BYTES}"
                ),
            });
        }
        if self.mcp.default_token_budget == 0
            || self.mcp.default_token_budget > MAX_ALLOWED_MCP_TOKEN_BUDGET
        {
            return Err(ConfigError::Validation {
                code: ErrorCode::AsE004,
                message: format!(
                    "mcp.default_token_budget must be in 1..={MAX_ALLOWED_MCP_TOKEN_BUDGET}"
                ),
            });
        }
        if self.holdout.max_attempts_per_task == 0
            || self.holdout.max_attempts_per_task > MAX_ALLOWED_HOLDOUT_ATTEMPTS
        {
            return Err(ConfigError::Validation {
                code: ErrorCode::AsE004,
                message: format!(
                    "holdout.max_attempts_per_task must be in 1..={MAX_ALLOWED_HOLDOUT_ATTEMPTS}"
                ),
            });
        }
        Ok(())
    }
}

/// `[project]` configuration section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectConfig {
    /// Human project name.
    #[serde(default = "default_project_name")]
    pub name: String,
    /// Relative root directory.
    #[serde(default = "default_root")]
    pub root: String,
    /// Default owner handle.
    #[serde(default = "default_owner")]
    pub default_owner: String,
    /// Strict CI mode flag.
    #[serde(default)]
    pub strict: bool,
    /// Max readable file size in bytes (`10 MiB` default).
    #[serde(default = "default_max_file_bytes")]
    pub max_file_bytes: u64,
}

fn default_project_name() -> String {
    "assay-project".to_owned()
}
fn default_root() -> String {
    ".".to_owned()
}
fn default_owner() -> String {
    "@maintainers".to_owned()
}
fn default_max_file_bytes() -> u64 {
    DEFAULT_MAX_FILE_BYTES
}

impl Default for ProjectConfig {
    fn default() -> Self {
        Self {
            name: default_project_name(),
            root: default_root(),
            default_owner: default_owner(),
            strict: false,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
        }
    }
}

/// `[spec]` configuration section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpecConfig {
    /// Spec source globs.
    #[serde(default = "default_sources")]
    pub sources: Vec<String>,
    /// Lock file path.
    #[serde(default = "default_lock_file")]
    pub lock_file: String,
    /// Optional glossary file path.
    #[serde(default)]
    pub glossary_file: Option<String>,
    /// Exclude globs (unioned with `.specignore`, both hashed).
    #[serde(default = "default_exclude")]
    pub exclude: Vec<String>,
}

fn default_sources() -> Vec<String> {
    vec!["specs/**/*.toml".to_owned(), "specs/**/*.md".to_owned()]
}
fn default_lock_file() -> String {
    "spec.lock.json".to_owned()
}
fn default_exclude() -> Vec<String> {
    vec![
        "target/**".to_owned(),
        "node_modules/**".to_owned(),
        ".git/**".to_owned(),
    ]
}

impl Default for SpecConfig {
    fn default() -> Self {
        Self {
            sources: default_sources(),
            lock_file: default_lock_file(),
            glossary_file: None,
            exclude: default_exclude(),
        }
    }
}

/// `[trace]` configuration section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TraceConfig {
    /// Implementation trace markers.
    #[serde(default = "default_impl_markers")]
    pub impl_markers: Vec<String>,
    /// Verification trace markers.
    #[serde(default = "default_verify_markers")]
    pub verify_markers: Vec<String>,
    /// Supported languages.
    #[serde(default = "default_languages")]
    pub languages: Vec<String>,
    /// Emit scope-creep finding for untagged public symbols.
    #[serde(default)]
    pub flag_untagged_public_symbols: bool,
}

fn default_impl_markers() -> Vec<String> {
    vec![
        "assay[impl]".to_owned(),
        "spec[impl]".to_owned(),
        "r[impl]".to_owned(),
    ]
}
fn default_verify_markers() -> Vec<String> {
    vec![
        "assay[verify]".to_owned(),
        "spec[verify]".to_owned(),
        "r[verify]".to_owned(),
    ]
}
fn default_languages() -> Vec<String> {
    vec![
        "rust".to_owned(),
        "python".to_owned(),
        "typescript".to_owned(),
        "javascript".to_owned(),
        "go".to_owned(),
        "c".to_owned(),
    ]
}

impl Default for TraceConfig {
    fn default() -> Self {
        Self {
            impl_markers: default_impl_markers(),
            verify_markers: default_verify_markers(),
            languages: default_languages(),
            flag_untagged_public_symbols: false,
        }
    }
}

/// EARS linting strictness mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EarsMode {
    /// Disabled.
    Off,
    /// Critical rules error; others warn (default).
    #[default]
    Tiered,
    /// All EARS violations error.
    Strict,
}

/// `[lint]` configuration section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LintConfig {
    /// EARS lint mode.
    #[serde(default)]
    pub ears: EarsMode,
    /// Check numeric unit parity.
    #[serde(default = "default_true")]
    pub check_units: bool,
    /// Check internal doc links/anchors.
    #[serde(default = "default_true")]
    pub check_doc_links: bool,
}

fn default_true() -> bool {
    true
}

impl Default for LintConfig {
    fn default() -> Self {
        Self {
            ears: EarsMode::Tiered,
            check_units: true,
            check_doc_links: true,
        }
    }
}

/// `[gates]` configuration section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatesConfig {
    /// Must stay false unless explicitly opted in via `--run-gates`.
    #[serde(default)]
    pub allow_exec: bool,
    /// Subprocess timeout in milliseconds.
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    /// Stdout/stderr capture cap in bytes (`4 MiB` default).
    #[serde(default = "default_max_output_bytes")]
    pub max_output_bytes: u64,
    /// Optional quantitative baseline file.
    #[serde(default)]
    pub baseline_file: Option<String>,
}

fn default_timeout_ms() -> u64 {
    60_000
}
fn default_max_output_bytes() -> u64 {
    DEFAULT_MAX_OUTPUT_BYTES
}

impl Default for GatesConfig {
    fn default() -> Self {
        Self {
            allow_exec: false,
            timeout_ms: default_timeout_ms(),
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            baseline_file: None,
        }
    }
}

/// `[holdout]` configuration section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HoldoutConfig {
    /// Enable sealed holdout bundle verification.
    #[serde(default)]
    pub enabled: bool,
    /// Expected SHA-256 of sealed holdout bundle.
    #[serde(default)]
    pub bundle_sha256: String,
    /// Max retries per task to prevent oracle extraction.
    #[serde(default = "default_max_attempts")]
    pub max_attempts_per_task: u32,
    /// Default canary matching is exact case-sensitive; opt-in `true` for case-insensitive.
    #[serde(default)]
    pub canary_case_insensitive: bool,
}

fn default_max_attempts() -> u32 {
    3
}

impl Default for HoldoutConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bundle_sha256: String::new(),
            max_attempts_per_task: default_max_attempts(),
            canary_case_insensitive: false,
        }
    }
}

/// `[independence]` configuration section.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndependenceConfig {
    /// Require separate author and verifier identities.
    #[serde(default)]
    pub require_separate_verifier: bool,
    /// Optional CODEOWNERS path.
    #[serde(default)]
    pub codeowners_file: Option<String>,
}

/// `[mcp]` configuration section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpConfig {
    /// Read-and-verify-only by default.
    #[serde(default)]
    pub allow_mutate: bool,
    /// Default MCP token budget (byte/char heuristic).
    #[serde(default = "default_token_budget")]
    pub default_token_budget: usize,
}

fn default_token_budget() -> usize {
    DEFAULT_MCP_TOKEN_BUDGET
}

impl Default for McpConfig {
    fn default() -> Self {
        Self {
            allow_mutate: false,
            default_token_budget: DEFAULT_MCP_TOKEN_BUDGET,
        }
    }
}

/// Walks upward from `start` to find the nearest `assay.toml`, stopping at a `.git` boundary.
pub fn discover_config(start: &Path) -> Option<PathBuf> {
    let mut cur = start;
    loop {
        let candidate = cur.join("assay.toml");
        if candidate.is_file() {
            return Some(candidate);
        }
        if cur.join(".git").exists() {
            return None;
        }
        cur = cur.parent()?;
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_safe() {
        let cfg = AssayConfig::default();
        assert_eq!(cfg.schema_version, 1);
        assert!(!cfg.gates.allow_exec);
        assert!(!cfg.mcp.allow_mutate);
        assert!(!cfg.holdout.canary_case_insensitive);
        assert_eq!(cfg.project.max_file_bytes, DEFAULT_MAX_FILE_BYTES);
        assert_eq!(cfg.gates.max_output_bytes, DEFAULT_MAX_OUTPUT_BYTES);
        assert_eq!(cfg.mcp.default_token_budget, DEFAULT_MCP_TOKEN_BUDGET);
    }

    #[test]
    fn rejects_unknown_keys_and_zero_bounds() {
        assert!(AssayConfig::from_toml_str("unknown_key = true\n").is_err());
        assert!(AssayConfig::from_toml_str("[project]\nmax_file_bytes = 0\n").is_err());
        assert!(AssayConfig::from_toml_str("[gates]\ntimeout_ms = 0\n").is_err());
        assert!(AssayConfig::from_toml_str("[mcp]\ndefault_token_budget = 0\n").is_err());
        assert!(AssayConfig::from_toml_str("[holdout]\nmax_attempts_per_task = 0\n").is_err());
    }

    #[test]
    fn rejects_excessive_upper_bounds() {
        assert!(AssayConfig::from_toml_str("[project]\nmax_file_bytes = 200000000\n").is_err());
        assert!(AssayConfig::from_toml_str("[gates]\ntimeout_ms = 9000000\n").is_err());
        assert!(AssayConfig::from_toml_str("[gates]\nmax_output_bytes = 100000000\n").is_err());
        assert!(AssayConfig::from_toml_str("[mcp]\ndefault_token_budget = 500000\n").is_err());
        assert!(AssayConfig::from_toml_str("[holdout]\nmax_attempts_per_task = 50\n").is_err());
    }
}
