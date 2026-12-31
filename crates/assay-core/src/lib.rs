#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! `assay-core` — pure data model, canonical normalization & hashing, secret redaction,
//! repository path guard, configuration loader, error-code registry, and three-valued verdict engine.

pub mod codes;
pub mod config;
pub mod id;
pub mod model;
pub mod normalize;
pub mod paths;
pub mod redact;
pub mod verdict;

pub use codes::{ErrorCode, ExitCode};
pub use config::{discover_config, AssayConfig, ConfigError, EarsMode};
pub use id::{Criticality, Disposition, InvalidIdError, Lifecycle, RequirementId};
pub use model::{
    Deferred, Finding, HandoffQuestion, Relations, RepairHint, Requirement, Severity, SourceSpan,
    Tombstone, Waiver, WontHave,
};
pub use normalize::{
    canonical_json, canonical_json_sha256, decode_utf8_strip_bom, normalize_text, sha256_hex,
    NormalizeError,
};
pub use paths::{PathGuardError, RepoPathGuard, DEFAULT_MAX_FILE_BYTES};
pub use redact::redact_secrets;
pub use verdict::{ProofCounts, ProofSplit, Verdict};

/// Returns the crate version string.
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn version_is_non_empty() {
        assert!(!version().is_empty());
    }

    #[test]
    fn error_codes_match_docs_registry() {
        let doc = include_str!("../../../docs/error-codes.md");
        for code in ErrorCode::ALL {
            assert!(
                doc.contains(code.as_str()),
                "docs/error-codes.md missing {code}"
            );
        }
    }
}
