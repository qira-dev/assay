//! Canonical cross-OS golden snapshot verification.

use assay_core::{normalize_text, sha256_hex, ErrorCode, Finding, RepairHint, Severity};

/// Result of comparing normalized output against an expected golden SHA-256.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoldenCheckResult {
    /// True if normalized hash matches.
    pub matched: bool,
    /// Observed SHA-256 after LF + NFC normalization.
    pub actual_sha256: String,
    /// Optional drift finding when mismatched.
    pub finding: Option<Finding>,
}

/// Verifies `actual_text` against `expected_sha256` after canonical LF + NFC normalization.
pub fn verify_golden(name: &str, actual_text: &str, expected_sha256: &str) -> GoldenCheckResult {
    let normalized = normalize_text(actual_text);
    let actual_sha256 = sha256_hex(normalized.as_bytes());
    let matched = actual_sha256.eq_ignore_ascii_case(expected_sha256.trim());
    let finding = if matched {
        None
    } else {
        Some(Finding {
            code: ErrorCode::AsE037,
            severity: Severity::Drift,
            rule_id: None,
            message: format!(
                "Golden snapshot '{name}' drifted (expected {}, observed {})",
                expected_sha256.trim(),
                actual_sha256
            ),
            span: None,
            repair_hint: Some(RepairHint {
                action: format!("review diff and update golden snapshot '{name}' if intentional"),
                file: None,
                symbol: None,
                expected: Some(expected_sha256.trim().to_owned()),
                actual: Some(actual_sha256.clone()),
            }),
            handoff_question: None,
        })
    };
    GoldenCheckResult {
        matched,
        actual_sha256,
        finding,
    }
}
