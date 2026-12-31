//! Boundary-value checklist audit helper for requirement edge-case coverage.

use assay_core::Requirement;

/// Missing edge-case hint emitted during boundary-value audit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeChecklistHint {
    /// Requirement identifier.
    pub rule_id: String,
    /// Suggested boundary category to specify explicitly.
    pub category: &'static str,
    /// Concise prompt explaining what edge case may be missing.
    pub hint: &'static str,
}

/// Inspects requirements for common unspecified boundary conditions (zero/empty, max/limit, timeout/error).
pub fn audit_boundary_conditions(requirements: &[Requirement]) -> Vec<EdgeChecklistHint> {
    let mut hints = Vec::new();
    for req in requirements {
        let lower = req.statement.to_ascii_lowercase();
        let has_number = lower.chars().any(|c| c.is_ascii_digit());

        let mentions_zero = lower.contains("empty")
            || lower.contains("zero")
            || lower
                .split(|c: char| !c.is_ascii_alphanumeric())
                .any(|w| w == "0");
        if (lower.contains("list") || lower.contains("array") || lower.contains("collection"))
            && !mentions_zero
        {
            hints.push(EdgeChecklistHint {
                rule_id: req.id.as_str().to_owned(),
                category: "empty_input",
                hint: "specify behavior for empty collection / zero items",
            });
        }

        if has_number
            && (lower.contains("limit") || lower.contains("max") || lower.contains("timeout"))
            && !(lower.contains("exceed")
                || lower.contains("reject")
                || lower.contains("error")
                || lower.contains("fail"))
        {
            hints.push(EdgeChecklistHint {
                rule_id: req.id.as_str().to_owned(),
                category: "limit_exceeded",
                hint: "specify exact failure/error behavior when the limit or timeout is exceeded",
            });
        }
    }
    hints
}
