//! Multi-OS evidence bundle merger (`B06_Q098`: missing required OS -> `INCONCLUSIVE`).

use crate::envelope::EvidenceEnvelope;
use assay_core::{ErrorCode, Finding, RepairHint, Severity, Verdict};
use std::collections::BTreeSet;

/// Result of merging cross-OS evidence envelopes.
#[derive(Debug, Clone, PartialEq)]
pub struct MergedEvidence {
    /// Combined verdict (`Fail > Inconclusive > Pass`; missing required OS forces `Inconclusive`).
    pub verdict: Verdict,
    /// Present normalized OS names (lowercase).
    pub present_oses: BTreeSet<String>,
    /// Required OS names missing from the bundle.
    pub missing_oses: Vec<String>,
    /// Merged envelopes sorted deterministically by `(os, timestamp_utc)`.
    pub envelopes: Vec<EvidenceEnvelope>,
    /// Findings emitted during merge (e.g. missing required OS).
    pub findings: Vec<Finding>,
}

/// Merges multi-OS evidence bundles and enforces required OS matrix coverage (`B06_Q098`).
pub fn merge_evidence_bundles(
    envelopes: &[EvidenceEnvelope],
    required_oses: &[String],
) -> MergedEvidence {
    let mut merged = envelopes.to_vec();
    merged.sort_by(|a, b| {
        a.os.to_ascii_lowercase()
            .cmp(&b.os.to_ascii_lowercase())
            .then_with(|| a.timestamp_utc.cmp(&b.timestamp_utc))
    });

    let present_oses: BTreeSet<String> = merged
        .iter()
        .map(|e| e.os.trim().to_ascii_lowercase())
        .collect();

    let mut missing_oses = Vec::new();
    let mut findings = Vec::new();
    let mut verdicts: Vec<Verdict> = merged.iter().map(|e| e.verdict).collect();

    for req_os in required_oses {
        let norm = req_os.trim().to_ascii_lowercase();
        if !norm.is_empty() && !present_oses.contains(&norm) {
            missing_oses.push(norm.clone());
            verdicts.push(Verdict::Inconclusive);
            findings.push(Finding {
                code: ErrorCode::AsE032,
                severity: Severity::WeakEvidence,
                rule_id: None,
                message: format!(
                    "Missing required OS evidence bundle for '{norm}'; verdict downgraded to INCONCLUSIVE"
                ),
                span: None,
                repair_hint: Some(RepairHint {
                    action: format!("upload evidence.jsonl from '{norm}' CI job and re-run merge-evidence"),
                    file: None,
                    symbol: None,
                    expected: Some(format!("evidence for '{norm}'")),
                    actual: Some("missing".to_owned()),
                }),
                handoff_question: None,
            });
        }
    }

    let verdict = if verdicts.is_empty() {
        Verdict::Inconclusive
    } else {
        verdicts.into_iter().fold(Verdict::Pass, Verdict::combine)
    };

    MergedEvidence {
        verdict,
        present_oses,
        missing_oses,
        envelopes: merged,
        findings,
    }
}
