//! Tiered EARS / INCOSE GtWR v4 requirement linter (`off` | `tiered` | `strict`).

use crate::structured::make_finding;
use assay_core::{Criticality, EarsMode, ErrorCode, Finding, Requirement, Severity};

/// Ambiguous / unmeasurable terms flagged by EARS linting.
const VAGUE_TERMS: &[&str] = &[
    "fast",
    "quickly",
    "appropriate",
    "adequate",
    "sufficient",
    "reasonable",
    "flexible",
    "efficient",
    "user-friendly",
    "soon",
    "etc.",
    "and/or",
    "tbd",
    "robust",
    "scalable",
    "gracefully",
    "properly",
];

/// Classified EARS requirement pattern.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EarsPattern {
    /// `The <system> shall ...`
    Ubiquitous,
    /// `When <trigger>, the <system> shall ...`
    EventDriven,
    /// `While <state>, the <system> shall ...`
    StateDriven,
    /// `If <condition>, then the <system> shall ...`
    UnwantedBehavior,
    /// `Where <feature>, the <system> shall ...`
    OptionalFeature,
    /// Statement does not match any standard EARS pattern.
    NonCompliant,
}

/// Classifies a single requirement statement into an EARS pattern.
pub fn classify_ears(statement: &str) -> EarsPattern {
    let lower = statement.trim().to_ascii_lowercase();
    let has_shall = lower.contains(" shall ") || lower.contains(" must ");
    if !has_shall {
        return EarsPattern::NonCompliant;
    }
    if lower.starts_with("when ") {
        EarsPattern::EventDriven
    } else if lower.starts_with("while ") {
        EarsPattern::StateDriven
    } else if lower.starts_with("if ") {
        EarsPattern::UnwantedBehavior
    } else if lower.starts_with("where ") {
        EarsPattern::OptionalFeature
    } else {
        EarsPattern::Ubiquitous
    }
}

/// Lints a slice of requirements according to the configured `EarsMode`.
pub fn lint_ears(requirements: &[Requirement], mode: EarsMode) -> Vec<Finding> {
    if mode == EarsMode::Off {
        return Vec::new();
    }
    let mut findings = Vec::new();
    for req in requirements {
        let severity = match mode {
            EarsMode::Off => continue,
            EarsMode::Strict => Severity::Blocker,
            EarsMode::Tiered => {
                if req.criticality == Criticality::Critical {
                    Severity::Blocker
                } else {
                    Severity::WeakEvidence
                }
            }
        };

        let pattern = classify_ears(&req.statement);
        if pattern == EarsPattern::NonCompliant {
            findings.push(make_finding(
                ErrorCode::AsE005,
                severity,
                Some(req.id.clone()),
                format!(
                    "requirement `{}` does not match an EARS pattern (expected `shall`/`must`)",
                    req.id
                ),
                Some(&req.source_file),
                1,
                1,
            ));
        }

        let lower = req.statement.to_ascii_lowercase();
        for term in VAGUE_TERMS {
            if contains_word(&lower, term) {
                findings.push(make_finding(
                    ErrorCode::AsE005,
                    severity,
                    Some(req.id.clone()),
                    format!(
                        "requirement `{}` uses vague term `{term}`; replace with measurable threshold",
                        req.id
                    ),
                    Some(&req.source_file),
                    1,
                    1,
                ));
            }
        }
    }
    findings
}

fn contains_word(haystack: &str, needle: &str) -> bool {
    let mut start = 0usize;
    while let Some(pos) = haystack[start..].find(needle) {
        let abs = start + pos;
        let before_ok = abs == 0
            || !haystack[..abs]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric());
        let after_idx = abs + needle.len();
        let after_ok = after_idx == haystack.len()
            || !haystack[after_idx..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric());
        if before_ok && after_ok {
            return true;
        }
        start = after_idx;
    }
    false
}
