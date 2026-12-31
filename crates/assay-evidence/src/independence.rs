//! Verifier independence checks (`SELF_VERIFIED` -> `AS-E033`).

use crate::envelope::EvidenceEnvelope;
use assay_core::{ErrorCode, Finding, RepairHint, RequirementId, Severity, Verdict};
use std::collections::BTreeSet;

/// Outcome of verifier independence evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndependenceReport {
    /// Resulting verdict (`Inconclusive` under strict mode if self-verified).
    pub verdict: Verdict,
    /// Structured `AS-E033` findings.
    pub findings: Vec<Finding>,
}

/// Checks whether critical/required evidence was verified by an independent actor (`AS-E033`).
pub fn check_independence(
    envelopes: &[EvidenceEnvelope],
    critical_rule_ids: &BTreeSet<RequirementId>,
    require_separate_verifier: bool,
    strict: bool,
) -> IndependenceReport {
    if !require_separate_verifier {
        return IndependenceReport {
            verdict: Verdict::Pass,
            findings: Vec::new(),
        };
    }

    let mut findings = Vec::new();
    let mut has_self_verified = false;

    for env in envelopes {
        let covers_critical = env.rule_ids.iter().any(|id| critical_rule_ids.contains(id));
        if !covers_critical {
            continue;
        }

        let self_verified = match (&env.author, &env.verifier) {
            (Some(a), Some(v)) => a.trim().eq_ignore_ascii_case(v.trim()),
            (_, None) => true,
            (None, Some(v)) => v.trim().is_empty(),
        };

        if self_verified {
            has_self_verified = true;
            let first_rule = env
                .rule_ids
                .iter()
                .find(|id| critical_rule_ids.contains(id))
                .cloned();
            findings.push(Finding {
                code: ErrorCode::AsE033,
                severity: Severity::WeakEvidence,
                rule_id: first_rule,
                message: format!(
                    "SELF_VERIFIED evidence on '{}' (author={:?}, verifier={:?}); separate verifier required",
                    env.os, env.author, env.verifier
                ),
                span: None,
                repair_hint: Some(RepairHint {
                    action: "re-run verification under an independent CI actor or separate reviewer"
                        .to_owned(),
                    file: None,
                    symbol: None,
                    expected: Some("verifier != author".to_owned()),
                    actual: Some(format!("{:?}", env.verifier)),
                }),
                handoff_question: None,
            });
        }
    }

    let verdict = if has_self_verified && strict {
        Verdict::Inconclusive
    } else {
        Verdict::Pass
    };

    IndependenceReport { verdict, findings }
}
