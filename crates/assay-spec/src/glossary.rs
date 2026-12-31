//! Canonical glossary loader and synonym-drift detector (`AS-E025`).

use crate::structured::make_finding;
use assay_core::{ErrorCode, Finding, Requirement, Severity};
use serde::{Deserialize, Serialize};

/// Canonical glossary definition file (`specs/glossary.toml`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Glossary {
    /// Defined canonical terms.
    #[serde(default)]
    pub terms: Vec<GlossaryTerm>,
}

/// Single canonical term and its forbidden synonyms.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GlossaryTerm {
    /// Approved canonical term.
    pub canonical: String,
    /// Disallowed alternative phrasings.
    #[serde(default)]
    pub forbidden: Vec<String>,
    /// Optional definition string.
    #[serde(default)]
    pub definition: String,
}

impl Glossary {
    /// Parses a `glossary.toml` string.
    pub fn from_toml_str(input: &str) -> Result<Self, String> {
        toml::from_str(input).map_err(|e| format!("invalid glossary.toml: {e}"))
    }

    /// Scans requirements for forbidden synonyms, emitting `AS-E025`.
    pub fn check_drift(&self, requirements: &[Requirement]) -> Vec<Finding> {
        let mut findings = Vec::new();
        for req in requirements {
            let lower = req.statement.to_ascii_lowercase();
            for term in &self.terms {
                for bad in &term.forbidden {
                    let needle = bad.to_ascii_lowercase();
                    if !needle.is_empty() && contains_phrase(&lower, &needle) {
                        findings.push(make_finding(
                            ErrorCode::AsE025,
                            Severity::Drift,
                            Some(req.id.clone()),
                            format!(
                                "glossary drift in `{}`: use canonical `{}` instead of `{bad}`",
                                req.id, term.canonical
                            ),
                            Some(&req.source_file),
                            1,
                            1,
                        ));
                    }
                }
            }
        }
        findings
    }
}

fn contains_phrase(haystack: &str, needle: &str) -> bool {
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
