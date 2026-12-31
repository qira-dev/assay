//! Core serializable data models shared across all `assay` crates.

use crate::codes::ErrorCode;
use crate::id::{Criticality, Disposition, Lifecycle, RequirementId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Exact source span with UTF-8 byte offsets and 1-based line/column coordinates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceSpan {
    /// Repository-relative POSIX path (`/` separators).
    pub file: String,
    /// Inclusive UTF-8 byte offset.
    pub byte_start: usize,
    /// Exclusive UTF-8 byte offset.
    pub byte_end: usize,
    /// 1-based line number.
    pub line: usize,
    /// 1-based column number (UTF-8 byte offset within line).
    pub column: usize,
}

/// Directed relationships between requirements.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Relations {
    /// Optional parent requirement ID.
    pub parent: Option<RequirementId>,
    /// Dependencies that must pass first.
    #[serde(default)]
    pub depends_on: Vec<RequirementId>,
    /// Mutually exclusive requirement IDs.
    #[serde(default)]
    pub conflicts_with: Vec<RequirementId>,
}

/// Normalized requirement contract stored in `spec.lock.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Requirement {
    /// Monotonic strict-ASCII identifier.
    pub id: RequirementId,
    /// Disposition (`required`, `forbid`, etc.).
    pub kind: Disposition,
    /// Criticality tier.
    pub criticality: Criticality,
    /// Lifecycle state.
    pub lifecycle: Lifecycle,
    /// Owning team or handle.
    pub owner: String,
    /// Short human title.
    pub title: String,
    /// Canonical normalized requirement statement.
    pub statement: String,
    /// SHA-256 of normalized statement.
    pub statement_sha256: String,
    /// Source file path (POSIX relative).
    pub source_file: String,
    /// Optional anchor inside source file.
    pub source_anchor: Option<String>,
    /// Structured typed key-value assertions.
    #[serde(default)]
    pub values: BTreeMap<String, serde_json::Value>,
    /// Requirement graph links.
    #[serde(default)]
    pub relations: Relations,
    /// Linked executable gate IDs.
    #[serde(default)]
    pub gate_ids: Vec<String>,
    /// Replacement IDs when superseded.
    #[serde(default)]
    pub superseded_by: Vec<RequirementId>,
}

/// Permanently excluded non-goal (`WONT_HAVE`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WontHave {
    /// Exclusion identifier (e.g. `WH-001`).
    pub id: String,
    /// Short title.
    pub title: String,
    /// Rationale for exclusion.
    pub rationale: String,
    /// Content hash.
    pub sha256: String,
}

/// Planned future capability (`DEFERRED`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Deferred {
    /// Deferred identifier (e.g. `DEF-001`).
    pub id: String,
    /// Target version label (e.g. `v1.1`).
    pub target_version: String,
    /// Short title.
    pub title: String,
    /// Content hash.
    pub sha256: String,
}

/// Append-only tombstone preventing ID reuse.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tombstone {
    /// Retired requirement ID.
    pub id: RequirementId,
    /// UTC date (`YYYY-MM-DD`).
    pub retired_at: String,
    /// Retirement rationale.
    pub reason: String,
    /// Optional successor IDs.
    #[serde(default)]
    pub superseded_by: Vec<RequirementId>,
    /// Last known content hash before retirement.
    pub last_hash: String,
}

/// Scoped, expiring waiver entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Waiver {
    /// Waiver identifier (e.g. `WV-001`).
    pub id: String,
    /// Target rule ID.
    pub rule_id: RequirementId,
    /// Non-wildcard narrow scope.
    pub scope: String,
    /// Justification.
    pub reason: String,
    /// Approving owner handle.
    pub approver: String,
    /// UTC expiry date (`YYYY-MM-DD`).
    pub expires_at: String,
    /// Content hash.
    pub sha256: String,
}

/// Diagnostic finding severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Hard blocking failure.
    Blocker,
    /// Value/contract drift.
    Drift,
    /// Content-hash mismatch requiring re-verification.
    Stale,
    /// Insufficient proof (`INCONCLUSIVE`).
    WeakEvidence,
    /// Non-blocking informational note.
    Info,
}

/// Actionable deterministic repair suggestion for CLI/JSON/MCP consumers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepairHint {
    /// Short machine-friendly action label.
    pub action: String,
    /// Relevant file path if known.
    pub file: Option<String>,
    /// Relevant symbol name if known.
    pub symbol: Option<String>,
    /// Expected state/value.
    pub expected: Option<String>,
    /// Observed state/value.
    pub actual: Option<String>,
}

/// Human escalation object emitted when deterministic proof cannot decide.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffQuestion {
    /// Related requirement ID.
    pub rule_id: Option<RequirementId>,
    /// Concise decision question.
    pub question: String,
}

/// Structured diagnostic finding shared across CLI, JSON, SARIF, HTML, and MCP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// Stable error code.
    pub code: ErrorCode,
    /// Severity level.
    pub severity: Severity,
    /// Optional related requirement ID.
    pub rule_id: Option<RequirementId>,
    /// Human-readable message (secret-redacted).
    pub message: String,
    /// Optional exact source span.
    pub span: Option<SourceSpan>,
    /// Optional repair guidance.
    pub repair_hint: Option<RepairHint>,
    /// Optional human handoff prompt.
    pub handoff_question: Option<HandoffQuestion>,
}
