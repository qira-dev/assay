//! Lock integrity verification (`AS-E010`) and anti-relaxation gate (`AS-E013`, `AS-E014`).

use crate::diff::{ChangeKind, LockDiff};
use crate::lock::{compute_lock_merkle_root, hash_excludes_list, SpecLock};
use assay_core::{ErrorCode, ExitCode, Finding, Severity};

/// Recomputes `merkle_root` and `excludes_hash` and emits `AS-E010` on any 1-byte tamper.
pub fn verify_lock_integrity(lock: &SpecLock) -> Vec<Finding> {
    let mut findings = Vec::new();

    let expected_excludes_hash = hash_excludes_list(&lock.excludes);
    if expected_excludes_hash != lock.excludes_hash {
        findings.push(Finding {
            code: ErrorCode::AsE010,
            severity: Severity::Blocker,
            rule_id: None,
            message: format!(
                "lock excludes_hash mismatch: expected `{expected_excludes_hash}`, found `{}`",
                lock.excludes_hash
            ),
            span: None,
            repair_hint: None,
            handoff_question: None,
        });
    }

    match compute_lock_merkle_root(lock) {
        Ok(expected_root) => {
            if expected_root != lock.merkle_root {
                findings.push(Finding {
                    code: ErrorCode::AsE010,
                    severity: Severity::Blocker,
                    rule_id: None,
                    message: format!(
                        "lock merkle_root mismatch: expected `{expected_root}`, found `{}`",
                        lock.merkle_root
                    ),
                    span: None,
                    repair_hint: None,
                    handoff_question: None,
                });
            }
        }
        Err(err) => {
            findings.push(Finding {
                code: ErrorCode::AsE010,
                severity: Severity::Blocker,
                rule_id: None,
                message: format!("failed to recompute lock merkle_root: {err}"),
                span: None,
                repair_hint: None,
                handoff_question: None,
            });
        }
    }

    findings
}

/// Enforces anti-relaxation rules (`FORBID-012`, `AS-E013`, `AS-E014`).
///
/// Unauthorized `SecurityDowngrade` or silent `.specignore`/exclude changes fail with
/// `ExitCode::UsageOrWaiver (4)` unless `allow_relax == true` with a non-empty `reason`.
pub fn check_relaxations(
    diff: &LockDiff,
    allow_relax: bool,
    reason: Option<&str>,
) -> (Vec<Finding>, ExitCode) {
    let authorized = allow_relax && reason.map(|r| !r.trim().is_empty()).unwrap_or(false);
    let mut findings = Vec::new();
    let mut blocked = false;

    for entry in &diff.entries {
        if entry.kind != ChangeKind::SecurityDowngrade {
            continue;
        }
        let is_exclude =
            entry.rule_id.is_none() && diff.excludes_changed && entry.summary.contains("exclude");
        let code = if is_exclude {
            ErrorCode::AsE014
        } else {
            ErrorCode::AsE013
        };

        if authorized {
            findings.push(Finding {
                code,
                severity: Severity::Info,
                rule_id: entry.rule_id.clone(),
                message: format!(
                    "authorized relaxation (`{}`): {}",
                    reason.unwrap_or_default().trim(),
                    entry.summary
                ),
                span: None,
                repair_hint: None,
                handoff_question: None,
            });
        } else {
            blocked = true;
            findings.push(Finding {
                code,
                severity: Severity::Blocker,
                rule_id: entry.rule_id.clone(),
                message: format!(
                    "unauthorized relaxation (pass --allow-relax --reason <text>): {}",
                    entry.summary
                ),
                span: None,
                repair_hint: None,
                handoff_question: None,
            });
        }
    }

    let exit = if blocked {
        ExitCode::UsageOrWaiver
    } else {
        ExitCode::Pass
    };
    (findings, exit)
}
