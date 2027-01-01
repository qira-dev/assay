//! Trace coverage, content-hash `STALE` (`AS-E022`), and `STALE_TOMBSTONE` (`AS-E023`) checks.

use crate::extract::{MarkerKind, TraceMarker};
use assay_core::{
    Criticality, Disposition, ErrorCode, Finding, Lifecycle, RepairHint, Requirement,
    RequirementId, Severity, Tombstone,
};
use std::collections::{BTreeMap, BTreeSet};

/// Evaluates trace coverage, pinned-hash staleness (`AS-E022`), and tombstoned references (`AS-E023`).
pub fn check_trace_coverage_and_staleness(
    requirements: &[Requirement],
    tombstones: &[Tombstone],
    markers: &[TraceMarker],
) -> Vec<Finding> {
    let mut findings = Vec::new();

    let req_map: BTreeMap<&RequirementId, &Requirement> =
        requirements.iter().map(|r| (&r.id, r)).collect();
    let tomb_map: BTreeMap<&RequirementId, &Tombstone> =
        tombstones.iter().map(|t| (&t.id, t)).collect();

    let mut impl_covered: BTreeSet<&RequirementId> = BTreeSet::new();
    let mut verify_covered: BTreeSet<&RequirementId> = BTreeSet::new();

    for marker in markers {
        // 1. Tombstoned ID still referenced in code/tests -> AS-E023 BLOCKER.
        if let Some(tomb) = tomb_map.get(&marker.id) {
            let successor_hint = if tomb.superseded_by.is_empty() {
                "remove dead trace marker".to_owned()
            } else {
                let ids: Vec<&str> = tomb.superseded_by.iter().map(|id| id.as_str()).collect();
                format!("update marker to successor {}", ids.join(", "))
            };
            findings.push(Finding {
                code: ErrorCode::AsE023,
                severity: Severity::Blocker,
                rule_id: Some(marker.id.clone()),
                message: format!(
                    "Trace marker references tombstoned requirement '{}' (retired {}: {})",
                    marker.id, tomb.retired_at, tomb.reason
                ),
                span: Some(marker.span.clone()),
                repair_hint: Some(RepairHint {
                    action: successor_hint,
                    file: Some(marker.span.file.clone()),
                    symbol: marker.symbol.clone(),
                    expected: None,
                    actual: Some(marker.id.as_str().to_owned()),
                }),
                handoff_question: None,
            });
            continue;
        }

        // 2. Active requirement coverage & pinned-hash staleness -> AS-E022 STALE.
        if let Some(req) = req_map.get(&marker.id) {
            if !marker.attached {
                findings.push(Finding {
                    code: match marker.kind {
                        MarkerKind::Impl => ErrorCode::AsE020,
                        MarkerKind::Verify => ErrorCode::AsE021,
                    },
                    severity: Severity::WeakEvidence,
                    rule_id: Some(marker.id.clone()),
                    message: format!(
                        "Trace marker for '{}' is detached from any code/test declaration and cannot satisfy coverage",
                        marker.id
                    ),
                    span: Some(marker.span.clone()),
                    repair_hint: Some(RepairHint {
                        action: "attach trace comment directly above or inside an implementation or test declaration".to_owned(),
                        file: Some(marker.span.file.clone()),
                        symbol: None,
                        expected: Some("bound declaration".to_owned()),
                        actual: Some("detached comment".to_owned()),
                    }),
                    handoff_question: None,
                });
            } else if marker.kind == MarkerKind::Verify && !marker.has_assertion {
                findings.push(Finding {
                    code: ErrorCode::AsE031,
                    severity: Severity::WeakEvidence,
                    rule_id: Some(marker.id.clone()),
                    message: format!(
                        "Verify trace marker for '{}' is bound to a declaration with no AST assertion/check",
                        marker.id
                    ),
                    span: Some(marker.span.clone()),
                    repair_hint: Some(RepairHint {
                        action: "add concrete assertion(s) inside the verified test function".to_owned(),
                        file: Some(marker.span.file.clone()),
                        symbol: marker.symbol.clone(),
                        expected: Some("at least 1 assertion/check".to_owned()),
                        actual: Some("0 assertions".to_owned()),
                    }),
                    handoff_question: None,
                });
            } else {
                match marker.kind {
                    MarkerKind::Impl => {
                        impl_covered.insert(&marker.id);
                    }
                    MarkerKind::Verify => {
                        verify_covered.insert(&marker.id);
                    }
                }
            }

            if let Some(pinned) = &marker.pinned_hash {
                let current = req.statement_sha256.to_ascii_lowercase();
                let matches = pinned.len() >= 8 && current.starts_with(pinned.as_str());
                if !matches {
                    findings.push(Finding {
                        code: ErrorCode::AsE022,
                        severity: Severity::Stale,
                        rule_id: Some(marker.id.clone()),
                        message: format!(
                            "Trace marker for '{}' is STALE (pinned @{}, current @{})",
                            marker.id,
                            pinned,
                            current.get(..12).unwrap_or(&current)
                        ),
                        span: Some(marker.span.clone()),
                        repair_hint: Some(RepairHint {
                            action: "re-verify implementation and update pinned hash".to_owned(),
                            file: Some(marker.span.file.clone()),
                            symbol: marker.symbol.clone(),
                            expected: Some(current),
                            actual: Some(pinned.clone()),
                        }),
                        handoff_question: None,
                    });
                }
            }
        }
    }

    // 3. Active required rules missing `impl` (AS-E020) or `verify` (AS-E021).
    for req in requirements {
        if req.lifecycle != Lifecycle::Active || req.kind != Disposition::Required {
            continue;
        }
        let missing_sev = match req.criticality {
            Criticality::Critical => Severity::Blocker,
            Criticality::Normal | Criticality::Low => Severity::Drift,
        };

        if !impl_covered.contains(&req.id) {
            findings.push(Finding {
                code: ErrorCode::AsE020,
                severity: missing_sev,
                rule_id: Some(req.id.clone()),
                message: format!(
                    "Requirement '{}' has no implementation trace marker",
                    req.id
                ),
                span: None,
                repair_hint: Some(RepairHint {
                    action: format!("add comment marker `assay[impl {}]`", req.id),
                    file: None,
                    symbol: None,
                    expected: Some("at least 1 impl marker".to_owned()),
                    actual: Some("0 impl markers".to_owned()),
                }),
                handoff_question: None,
            });
        }

        if !verify_covered.contains(&req.id) {
            findings.push(Finding {
                code: ErrorCode::AsE021,
                severity: missing_sev,
                rule_id: Some(req.id.clone()),
                message: format!("Requirement '{}' has no verification trace marker", req.id),
                span: None,
                repair_hint: Some(RepairHint {
                    action: format!("add test comment marker `assay[verify {}]`", req.id),
                    file: None,
                    symbol: None,
                    expected: Some("at least 1 verify marker".to_owned()),
                    actual: Some("0 verify markers".to_owned()),
                }),
                handoff_question: None,
            });
        }
    }

    findings
}
