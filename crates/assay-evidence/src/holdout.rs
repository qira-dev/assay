//! Sealed holdout hash verification, 3-attempt retry cap (`AS-E034`), and canary leak scan
//! (`AS-E035`, exact case-sensitive default with opt-in `case_insensitive = true`, `B16_Q098`).

use assay_core::{sha256_hex, ErrorCode, ExitCode, Finding, RepairHint, Severity};
use serde::{Deserialize, Serialize};

/// Default maximum holdout evaluation attempts per task (`BLUEPRINT.md §5.3`).
pub const DEFAULT_MAX_HOLDOUT_ATTEMPTS: u32 = 3;

/// Canary secret rule used to detect holdout leakage in source/logs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryRule {
    /// Non-secret identifier shown in diagnostics (raw `value` is NEVER echoed).
    pub id: String,
    /// Secret canary token to scan for.
    pub value: String,
    /// Exact case-sensitive match by default (`false`); explicit opt-in `true` (`B16_Q098`).
    #[serde(default)]
    pub case_insensitive: bool,
}

/// Verifies that a sealed holdout bundle matches the expected SHA-256 (`AS-E034`).
pub fn verify_holdout_bundle_hash(
    bundle_bytes: &[u8],
    expected_sha256: &str,
) -> Result<(), Box<Finding>> {
    let actual = sha256_hex(bundle_bytes);
    if actual.eq_ignore_ascii_case(expected_sha256.trim()) {
        Ok(())
    } else {
        Err(Box::new(Finding {
            code: ErrorCode::AsE034,
            severity: Severity::Blocker,
            rule_id: None,
            message: format!(
                "Holdout bundle SHA-256 mismatch (expected {}, observed {})",
                expected_sha256.trim(),
                actual
            ),
            span: None,
            repair_hint: Some(RepairHint {
                action: "provide the authentic sealed holdout bundle matching assay.toml"
                    .to_owned(),
                file: None,
                symbol: None,
                expected: Some(expected_sha256.trim().to_owned()),
                actual: Some(actual),
            }),
            handoff_question: None,
        }))
    }
}

/// Enforces the per-task holdout retry cap (`AS-E034` + `ExitCode::UsageOrWaiver`).
pub fn check_holdout_retry_cap(
    attempts_used: u32,
    max_attempts: u32,
) -> Result<(), (Box<Finding>, ExitCode)> {
    if attempts_used <= max_attempts {
        Ok(())
    } else {
        Err((
            Box::new(Finding {
                code: ErrorCode::AsE034,
                severity: Severity::Blocker,
                rule_id: None,
                message: format!(
                    "Holdout retry cap exceeded ({attempts_used} attempts > max {max_attempts})"
                ),
                span: None,
                repair_hint: Some(RepairHint {
                    action: "escalate to human review; do not probe holdout oracle further"
                        .to_owned(),
                    file: None,
                    symbol: None,
                    expected: Some(format!("<= {max_attempts} attempts")),
                    actual: Some(attempts_used.to_string()),
                }),
                handoff_question: None,
            }),
            ExitCode::UsageOrWaiver,
        ))
    }
}

/// Scans `content` for holdout canary leaks (`AS-E035`), masking raw canary values in diagnostics.
pub fn scan_canaries(content: &str, file: &str, rules: &[CanaryRule]) -> Vec<Finding> {
    let mut findings = Vec::new();
    let lower_content: Option<String> = if rules.iter().any(|r| r.case_insensitive) {
        Some(content.to_lowercase())
    } else {
        None
    };

    for rule in rules {
        if rule.value.is_empty() {
            continue;
        }
        let leaked = if rule.case_insensitive {
            lower_content
                .as_deref()
                .is_some_and(|lc| lc.contains(&rule.value.to_lowercase()))
        } else {
            content.contains(rule.value.as_str())
        };

        if leaked {
            findings.push(Finding {
                code: ErrorCode::AsE035,
                severity: Severity::Blocker,
                rule_id: None,
                message: format!(
                    "Holdout canary leak detected for rule '{}' in '{}' (raw canary masked)",
                    rule.id, file
                ),
                span: None,
                repair_hint: Some(RepairHint {
                    action: "remove leaked holdout token and rotate holdout bundle".to_owned(),
                    file: Some(file.to_owned()),
                    symbol: None,
                    expected: Some("zero holdout canary occurrences".to_owned()),
                    actual: Some(format!("canary '{}' matched [REDACTED]", rule.id)),
                }),
                handoff_question: None,
            });
        }
    }

    findings
}
