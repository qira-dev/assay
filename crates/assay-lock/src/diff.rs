//! Semantic lock diff classifier (`Editorial`, `Behavioral`, `Breaking`, `SecurityDowngrade`).

use crate::lock::SpecLock;
use crate::tombstone::find_dropped_tombstones;
use assay_core::{Criticality, Disposition, Lifecycle, Requirement, RequirementId};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Classification of a change between two `spec.lock.json` snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    /// Non-semantic metadata edit (title, owner, source anchor).
    Editorial,
    /// Statement or value change on a non-critical rule.
    Behavioral,
    /// Removed active rule or modified critical requirement contract.
    Breaking,
    /// Weakened/removed `FORBID`, criticality downgrade, dropped tombstone, or silent exclude change.
    SecurityDowngrade,
}

/// Single classified diff item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockDiffEntry {
    /// Affected requirement ID, if applicable.
    pub rule_id: Option<RequirementId>,
    /// Change classification.
    pub kind: ChangeKind,
    /// Human-readable summary.
    pub summary: String,
}

/// Complete classified diff between `base` and `head` lockfiles.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockDiff {
    /// Individual requirement/tombstone/exclude change entries.
    pub entries: Vec<LockDiffEntry>,
    /// True when the union of `assay.toml exclude` and `.specignore` changed.
    pub excludes_changed: bool,
    /// True when the security-relevant `assay.toml` config hash changed.
    #[serde(default)]
    pub config_changed: bool,
    /// Tombstones present in `base` that were removed in `head`.
    pub tombstones_dropped: Vec<RequirementId>,
}

/// Compares `base` and `head` lockfiles and classifies every change.
pub fn diff_locks(base: &SpecLock, head: &SpecLock) -> LockDiff {
    let mut diff = LockDiff::default();

    let base_map: BTreeMap<&RequirementId, &Requirement> =
        base.requirements.iter().map(|r| (&r.id, r)).collect();
    let head_map: BTreeMap<&RequirementId, &Requirement> =
        head.requirements.iter().map(|r| (&r.id, r)).collect();
    let head_tombstones: BTreeSet<&RequirementId> = head.tombstones.iter().map(|t| &t.id).collect();

    // Check removed or modified requirements.
    for (id, b) in &base_map {
        match head_map.get(id) {
            None => {
                if b.kind == Disposition::Forbid {
                    diff.entries.push(LockDiffEntry {
                        rule_id: Some((*id).clone()),
                        kind: ChangeKind::SecurityDowngrade,
                        summary: format!("FORBID rule `{id}` was removed"),
                    });
                } else if !head_tombstones.contains(id) {
                    diff.entries.push(LockDiffEntry {
                        rule_id: Some((*id).clone()),
                        kind: ChangeKind::Breaking,
                        summary: format!("requirement `{id}` was removed without a tombstone"),
                    });
                } else {
                    diff.entries.push(LockDiffEntry {
                        rule_id: Some((*id).clone()),
                        kind: ChangeKind::Breaking,
                        summary: format!("requirement `{id}` was retired to tombstones"),
                    });
                }
            }
            Some(h) => {
                classify_modified(b, h, &mut diff.entries);
            }
        }
    }

    // Check newly added requirements.
    for id in head_map.keys() {
        if !base_map.contains_key(id) {
            diff.entries.push(LockDiffEntry {
                rule_id: Some((*id).clone()),
                kind: ChangeKind::Behavioral,
                summary: format!("requirement `{id}` was added"),
            });
        }
    }

    // Check dropped tombstones.
    diff.tombstones_dropped = find_dropped_tombstones(&base.tombstones, &head.tombstones);
    for dropped in &diff.tombstones_dropped {
        diff.entries.push(LockDiffEntry {
            rule_id: Some(dropped.clone()),
            kind: ChangeKind::SecurityDowngrade,
            summary: format!("append-only tombstone `{dropped}` was deleted"),
        });
    }

    // Check excludes / .specignore hash change.
    if base.excludes_hash != head.excludes_hash {
        diff.excludes_changed = true;
        diff.entries.push(LockDiffEntry {
            rule_id: None,
            kind: ChangeKind::SecurityDowngrade,
            summary: "exclude / .specignore union hash changed".to_owned(),
        });
    }

    // Check security-relevant assay.toml config hash change.
    if base.config_hash != head.config_hash {
        diff.config_changed = true;
        diff.entries.push(LockDiffEntry {
            rule_id: None,
            kind: ChangeKind::SecurityDowngrade,
            summary: "security-relevant assay.toml config hash changed".to_owned(),
        });
    }

    diff
}

fn classify_modified(b: &Requirement, h: &Requirement, entries: &mut Vec<LockDiffEntry>) {
    if b.kind == Disposition::Forbid && h.kind != Disposition::Forbid {
        entries.push(LockDiffEntry {
            rule_id: Some(b.id.clone()),
            kind: ChangeKind::SecurityDowngrade,
            summary: format!("FORBID rule `{}` was relaxed to `{:?}`", b.id, h.kind),
        });
        return;
    }

    if b.criticality == Criticality::Critical && h.criticality != Criticality::Critical {
        entries.push(LockDiffEntry {
            rule_id: Some(b.id.clone()),
            kind: ChangeKind::SecurityDowngrade,
            summary: format!(
                "criticality of `{}` downgraded from critical to {:?}",
                b.id, h.criticality
            ),
        });
        return;
    }

    if b.lifecycle == Lifecycle::Active && h.lifecycle != Lifecycle::Active {
        let kind = if b.kind == Disposition::Forbid || b.criticality == Criticality::Critical {
            ChangeKind::SecurityDowngrade
        } else {
            ChangeKind::Breaking
        };
        entries.push(LockDiffEntry {
            rule_id: Some(b.id.clone()),
            kind,
            summary: format!(
                "lifecycle of `{}` changed from active to {:?}",
                b.id, h.lifecycle
            ),
        });
        return;
    }

    if b.kind == Disposition::Required
        && matches!(h.kind, Disposition::WontHave | Disposition::Deferred)
    {
        let kind = if b.criticality == Criticality::Critical {
            ChangeKind::SecurityDowngrade
        } else {
            ChangeKind::Breaking
        };
        entries.push(LockDiffEntry {
            rule_id: Some(b.id.clone()),
            kind,
            summary: format!("required rule `{}` was relaxed to `{:?}`", b.id, h.kind),
        });
        return;
    }

    let base_gates: BTreeSet<&str> = b.gate_ids.iter().map(String::as_str).collect();
    let head_gates: BTreeSet<&str> = h.gate_ids.iter().map(String::as_str).collect();
    if !base_gates.is_subset(&head_gates) {
        let kind = if b.kind == Disposition::Forbid || b.criticality == Criticality::Critical {
            ChangeKind::SecurityDowngrade
        } else {
            ChangeKind::Breaking
        };
        entries.push(LockDiffEntry {
            rule_id: Some(b.id.clone()),
            kind,
            summary: format!("required gate(s) removed from `{}`", b.id),
        });
        return;
    }

    if b.statement_sha256 != h.statement_sha256 || b.values != h.values || base_gates != head_gates
    {
        let kind = if b.kind == Disposition::Forbid {
            ChangeKind::SecurityDowngrade
        } else if b.criticality == Criticality::Critical {
            ChangeKind::Breaking
        } else {
            ChangeKind::Behavioral
        };
        entries.push(LockDiffEntry {
            rule_id: Some(b.id.clone()),
            kind,
            summary: format!(
                "contract statement, values, or gates changed for `{}`",
                b.id
            ),
        });
        return;
    }

    if b.title != h.title || b.owner != h.owner || b.source_anchor != h.source_anchor {
        entries.push(LockDiffEntry {
            rule_id: Some(b.id.clone()),
            kind: ChangeKind::Editorial,
            summary: format!("editorial metadata updated for `{}`", b.id),
        });
    }
}
