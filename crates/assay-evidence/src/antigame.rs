//! Anti-gaming evidence evaluator: skipped/`#[ignore]`/`xfail` (`AS-E030`),
//! zero-assertion tests (`AS-E031`), flaky retries -> `INCONCLUSIVE` (`B06_Q097`),
//! vanished evidence (`AS-E032`), and git/lock freshness checks.

use crate::envelope::EvidenceEnvelope;
use crate::ingest::{TestCaseResult, TestStatus};
use assay_core::{ErrorCode, Finding, RepairHint, RequirementId, Severity, Verdict};
use std::collections::{BTreeMap, BTreeSet};

/// Aggregated anti-gaming evaluation outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AntiGamingReport {
    /// Resulting three-valued verdict (`Fail > Inconclusive > Pass`).
    pub verdict: Verdict,
    /// Structured findings emitted.
    pub findings: Vec<Finding>,
    /// True if any test exhibited flaky fail-then-pass behavior (`B06_Q097`).
    pub flaky_detected: bool,
}

/// Evaluates test cases and optional prior-run coverage for anti-gaming violations.
pub fn evaluate_antigaming(
    cases: &[TestCaseResult],
    previous_rule_ids: &BTreeSet<RequirementId>,
    current_rule_ids: &BTreeSet<RequirementId>,
    expected_git_sha: Option<&str>,
    expected_lock_sha256: Option<&str>,
    envelope: Option<&EvidenceEnvelope>,
) -> AntiGamingReport {
    let mut findings = Vec::new();
    let mut verdicts = Vec::new();
    let mut flaky_detected = false;

    // Track statuses per unique (classname, name) to detect flaky retries (`B06_Q097`).
    let mut status_by_test: BTreeMap<(Option<&str>, &str), Vec<TestStatus>> = BTreeMap::new();

    for tc in cases {
        status_by_test
            .entry((tc.classname.as_deref(), tc.name.as_str()))
            .or_default()
            .push(tc.status);

        match tc.status {
            TestStatus::Skipped | TestStatus::XFail => {
                verdicts.push(Verdict::Inconclusive);
                findings.push(Finding {
                    code: ErrorCode::AsE030,
                    severity: Severity::WeakEvidence,
                    rule_id: None,
                    message: format!(
                        "Test '{}' was skipped/ignored/xfail; cannot count as PASS",
                        tc.name
                    ),
                    span: None,
                    repair_hint: Some(RepairHint {
                        action: "enable test or add scoped expiring waiver".to_owned(),
                        file: None,
                        symbol: Some(tc.name.clone()),
                        expected: Some("executed passing test".to_owned()),
                        actual: Some(format!("{:?}", tc.status)),
                    }),
                    handoff_question: None,
                });
            }
            TestStatus::Passed if tc.assertions == Some(0) => {
                verdicts.push(Verdict::Inconclusive);
                findings.push(Finding {
                    code: ErrorCode::AsE031,
                    severity: Severity::WeakEvidence,
                    rule_id: None,
                    message: format!(
                        "Test '{}' passed with 0 assertions; zero-assertion test rejected",
                        tc.name
                    ),
                    span: None,
                    repair_hint: Some(RepairHint {
                        action: "add concrete assertions to test".to_owned(),
                        file: None,
                        symbol: Some(tc.name.clone()),
                        expected: Some("assertions > 0".to_owned()),
                        actual: Some("0".to_owned()),
                    }),
                    handoff_question: None,
                });
            }
            TestStatus::Failed | TestStatus::Error => {
                // Deferred until flaky-retry classification below.
            }
            TestStatus::Passed => {
                verdicts.push(Verdict::Pass);
            }
        }
    }

    // Classify failed/flaky tests: fail-then-pass => INCONCLUSIVE (`B06_Q097`), pure fail => FAIL.
    for ((_cls, name), statuses) in status_by_test {
        let had_fail = statuses
            .iter()
            .any(|s| matches!(s, TestStatus::Failed | TestStatus::Error));
        let had_pass = statuses.contains(&TestStatus::Passed);
        if had_fail && had_pass {
            flaky_detected = true;
            verdicts.push(Verdict::Inconclusive);
            findings.push(Finding {
                code: ErrorCode::AsE030,
                severity: Severity::WeakEvidence,
                rule_id: None,
                message: format!(
                    "Test '{name}' failed on an earlier attempt and passed on retry (FLAKY -> INCONCLUSIVE)"
                ),
                span: None,
                repair_hint: Some(RepairHint {
                    action: "eliminate nondeterminism so test passes cleanly on first attempt"
                        .to_owned(),
                    file: None,
                    symbol: Some(name.to_owned()),
                    expected: Some("deterministic first-attempt pass".to_owned()),
                    actual: Some("flaky retry".to_owned()),
                }),
                handoff_question: None,
            });
        } else if had_fail {
            verdicts.push(Verdict::Fail);
        }
    }

    // Vanished evidence check (`AS-E032`): previously verified rule disappeared.
    for prev_id in previous_rule_ids {
        if !current_rule_ids.contains(prev_id) {
            verdicts.push(Verdict::Fail);
            findings.push(Finding {
                code: ErrorCode::AsE032,
                severity: Severity::Blocker,
                rule_id: Some(prev_id.clone()),
                message: format!(
                    "Previously present verification evidence for '{prev_id}' vanished"
                ),
                span: None,
                repair_hint: Some(RepairHint {
                    action: "restore missing verification test or retire requirement via tombstone"
                        .to_owned(),
                    file: None,
                    symbol: None,
                    expected: Some("evidence present".to_owned()),
                    actual: Some("evidence missing".to_owned()),
                }),
                handoff_question: None,
            });
        }
    }

    // Freshness anchor check (`git_sha` + `lock_sha256`).
    if let Some(env) = envelope {
        if let Some(exp_git) = expected_git_sha {
            if env.git_sha != exp_git {
                verdicts.push(Verdict::Inconclusive);
                findings.push(Finding {
                    code: ErrorCode::AsE032,
                    severity: Severity::Stale,
                    rule_id: None,
                    message: format!(
                        "Evidence git_sha '{}' does not match current HEAD '{}'",
                        env.git_sha, exp_git
                    ),
                    span: None,
                    repair_hint: None,
                    handoff_question: None,
                });
            }
        }
        if let Some(exp_lock) = expected_lock_sha256 {
            if env.lock_sha256 != exp_lock {
                verdicts.push(Verdict::Inconclusive);
                findings.push(Finding {
                    code: ErrorCode::AsE032,
                    severity: Severity::Stale,
                    rule_id: None,
                    message: "Evidence lock_sha256 does not match current spec.lock.json"
                        .to_owned(),
                    span: None,
                    repair_hint: None,
                    handoff_question: None,
                });
            }
        }
    }

    let verdict = if verdicts.is_empty() {
        Verdict::Inconclusive
    } else {
        verdicts.into_iter().fold(Verdict::Pass, Verdict::combine)
    };

    AntiGamingReport {
        verdict,
        findings,
        flaky_detected,
    }
}
