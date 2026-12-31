//! Append-only tombstone enforcement preventing requirement ID reuse (`AS-E011`).

use assay_core::{ErrorCode, Finding, Requirement, RequirementId, Severity, Tombstone};
use std::collections::{BTreeMap, BTreeSet};

/// Checks that no requirement reuses a tombstoned ID (`AS-E011`, `Severity::Blocker`).
pub fn check_tombstone_reuse(
    requirements: &[Requirement],
    tombstones: &[Tombstone],
) -> Vec<Finding> {
    let retired: BTreeSet<&RequirementId> = tombstones.iter().map(|t| &t.id).collect();
    let mut findings = Vec::new();
    for req in requirements {
        if retired.contains(&req.id) {
            findings.push(Finding {
                code: ErrorCode::AsE011,
                severity: Severity::Blocker,
                rule_id: Some(req.id.clone()),
                message: format!(
                    "requirement `{}` reuses a tombstoned ID; tombstoned IDs may never be reused",
                    req.id
                ),
                span: None,
                repair_hint: None,
                handoff_question: None,
            });
        }
    }
    findings
}

/// Merges existing append-only tombstones with newly retired tombstones.
///
/// Existing tombstones are never dropped; duplicate entries retain the earliest record.
pub fn merge_tombstones(existing: &[Tombstone], newly_retired: &[Tombstone]) -> Vec<Tombstone> {
    let mut map: BTreeMap<RequirementId, Tombstone> = BTreeMap::new();
    for t in existing {
        map.entry(t.id.clone()).or_insert_with(|| t.clone());
    }
    for t in newly_retired {
        map.entry(t.id.clone()).or_insert_with(|| t.clone());
    }
    map.into_values().collect()
}

/// Detects tombstones present in `base` that were silently deleted from `head`.
pub fn find_dropped_tombstones(base: &[Tombstone], head: &[Tombstone]) -> Vec<RequirementId> {
    let head_ids: BTreeSet<&RequirementId> = head.iter().map(|t| &t.id).collect();
    base.iter()
        .filter(|t| !head_ids.contains(&t.id))
        .map(|t| t.id.clone())
        .collect()
}
