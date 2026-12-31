//! Documentation / PR claim parity verifier (`AS-E037`).

use assay_core::{ErrorCode, Finding, RepairHint, Severity};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Claim declared in README/PR/spec to verify against empirical evidence.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Claim {
    /// Human-readable claim label (e.g. `"binary size <= 15 MiB"`).
    pub label: String,
    /// Metric key in measured evidence.
    pub metric: String,
    /// Optional upper bound (`observed <= expected_max`).
    #[serde(default)]
    pub expected_max: Option<f64>,
    /// Optional lower bound (`observed >= expected_min`).
    #[serde(default)]
    pub expected_min: Option<f64>,
    /// Optional exact string expectation (checked against `observed_strings`).
    #[serde(default)]
    pub expected_exact: Option<String>,
}

/// Checks documented claims against measured numeric and string evidence (`AS-E037`).
pub fn check_claims(
    claims: &[Claim],
    observed_metrics: &BTreeMap<String, f64>,
    observed_strings: &BTreeMap<String, String>,
) -> Vec<Finding> {
    let mut findings = Vec::new();

    for claim in claims {
        if let Some(exp_str) = &claim.expected_exact {
            match observed_strings.get(&claim.metric) {
                Some(actual) if actual == exp_str => {}
                other => {
                    findings.push(Finding {
                        code: ErrorCode::AsE037,
                        severity: Severity::Drift,
                        rule_id: None,
                        message: format!(
                            "Claim '{}' mismatch on '{}': expected '{}', observed {:?}",
                            claim.label, claim.metric, exp_str, other
                        ),
                        span: None,
                        repair_hint: Some(RepairHint {
                            action: "update documented claim to match measured output".to_owned(),
                            file: None,
                            symbol: None,
                            expected: Some(exp_str.clone()),
                            actual: other.cloned(),
                        }),
                        handoff_question: None,
                    });
                }
            }
            continue;
        }

        let Some(&actual) = observed_metrics.get(&claim.metric) else {
            findings.push(Finding {
                code: ErrorCode::AsE037,
                severity: Severity::Drift,
                rule_id: None,
                message: format!(
                    "Claim '{}' cannot be verified: metric '{}' missing from evidence",
                    claim.label, claim.metric
                ),
                span: None,
                repair_hint: None,
                handoff_question: None,
            });
            continue;
        };

        if !actual.is_finite() {
            findings.push(Finding {
                code: ErrorCode::AsE037,
                severity: Severity::Drift,
                rule_id: None,
                message: format!(
                    "Claim '{}' has non-finite observed metric '{}'",
                    claim.label, claim.metric
                ),
                span: None,
                repair_hint: None,
                handoff_question: None,
            });
            continue;
        }

        if let Some(max) = claim.expected_max {
            if actual > max {
                findings.push(Finding {
                    code: ErrorCode::AsE037,
                    severity: Severity::Drift,
                    rule_id: None,
                    message: format!(
                        "Claim '{}' violated on '{}': observed {:.3} > claimed max {:.3}",
                        claim.label, claim.metric, actual, max
                    ),
                    span: None,
                    repair_hint: Some(RepairHint {
                        action: "fix regression or update documented claim".to_owned(),
                        file: None,
                        symbol: None,
                        expected: Some(format!("<= {max}")),
                        actual: Some(format!("{actual}")),
                    }),
                    handoff_question: None,
                });
            }
        }

        if let Some(min) = claim.expected_min {
            if actual < min {
                findings.push(Finding {
                    code: ErrorCode::AsE037,
                    severity: Severity::Drift,
                    rule_id: None,
                    message: format!(
                        "Claim '{}' violated on '{}': observed {:.3} < claimed min {:.3}",
                        claim.label, claim.metric, actual, min
                    ),
                    span: None,
                    repair_hint: Some(RepairHint {
                        action: "fix regression or update documented claim".to_owned(),
                        file: None,
                        symbol: None,
                        expected: Some(format!(">= {min}")),
                        actual: Some(format!("{actual}")),
                    }),
                    handoff_question: None,
                });
            }
        }
    }

    findings
}
