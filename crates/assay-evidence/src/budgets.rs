//! Statistical baseline budgets & regression detection (`AS-E038`).

use assay_core::{ErrorCode, Finding, RepairHint, Severity};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Declared numeric budget anchored against a baseline measurement.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BudgetBaseline {
    /// Metric key (e.g. `binary_size_bytes`, `p95_ms`, `peak_rss_kib`).
    pub metric: String,
    /// Baseline reference value.
    pub baseline_value: f64,
    /// Maximum allowed regression percentage (e.g. `10.0` for 10%).
    pub max_regression_pct: f64,
    /// If `true`, higher observed values are regressions (latency, RSS, size).
    /// If `false`, lower observed values are regressions (throughput, coverage).
    pub lower_is_better: bool,
}

/// Evaluates observed metrics against statistical baseline budgets (`AS-E038`).
pub fn check_budgets(
    baselines: &[BudgetBaseline],
    observed: &BTreeMap<String, f64>,
) -> Vec<Finding> {
    let mut findings = Vec::new();

    for b in baselines {
        if !b.baseline_value.is_finite()
            || b.baseline_value <= 0.0
            || !b.max_regression_pct.is_finite()
            || b.max_regression_pct < 0.0
        {
            findings.push(Finding {
                code: ErrorCode::AsE038,
                severity: Severity::Blocker,
                rule_id: None,
                message: format!(
                    "Invalid non-finite or non-positive baseline for '{}'",
                    b.metric
                ),
                span: None,
                repair_hint: None,
                handoff_question: None,
            });
            continue;
        }

        let Some(&actual) = observed.get(&b.metric) else {
            continue;
        };
        if !actual.is_finite() {
            findings.push(Finding {
                code: ErrorCode::AsE038,
                severity: Severity::Blocker,
                rule_id: None,
                message: format!("Observed metric '{}' is non-finite", b.metric),
                span: None,
                repair_hint: None,
                handoff_question: None,
            });
            continue;
        }

        let regression_pct = if b.lower_is_better {
            ((actual - b.baseline_value) / b.baseline_value) * 100.0
        } else {
            ((b.baseline_value - actual) / b.baseline_value) * 100.0
        };

        if regression_pct > b.max_regression_pct {
            findings.push(Finding {
                code: ErrorCode::AsE038,
                severity: Severity::Drift,
                rule_id: None,
                message: format!(
                    "Budget regression on '{}': observed {:.3} vs baseline {:.3} ({:.2}% > max {:.2}%)",
                    b.metric, actual, b.baseline_value, regression_pct, b.max_regression_pct
                ),
                span: None,
                repair_hint: Some(RepairHint {
                    action: format!("optimize '{}' or update baseline with justification", b.metric),
                    file: None,
                    symbol: None,
                    expected: Some(format!("<= {:.2}% regression", b.max_regression_pct)),
                    actual: Some(format!("{regression_pct:.2}%")),
                }),
                handoff_question: None,
            });
        }
    }

    findings
}
