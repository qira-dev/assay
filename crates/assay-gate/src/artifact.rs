//! Built binary & release artifact auditor (`assay audit-artifact`).

use assay_core::{sha256_hex, ErrorCode, Finding, RepairHint, Severity};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

/// Policy specification for auditing a built artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactAuditSpec {
    /// Maximum allowed file size in bytes (e.g. `15 * 1024 * 1024` for `15 MiB`).
    pub max_bytes: Option<u64>,
    /// Optional expected SHA-256 hash.
    pub expected_sha256: Option<String>,
    /// Forbidden ASCII/UTF-8 markers that must NOT appear in the artifact bytes.
    #[serde(default)]
    pub forbid_bytes: Vec<String>,
}

/// Result of auditing an artifact file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactAuditReport {
    /// Path audited.
    pub path: String,
    /// File size in bytes.
    pub size_bytes: u64,
    /// Observed SHA-256 hex digest.
    pub sha256: String,
    /// True if zero findings were produced.
    pub passed: bool,
    /// Findings emitted.
    pub findings: Vec<Finding>,
}

/// Audits a compiled binary or release archive against size, hash, and forbidden-string rules.
pub fn audit_artifact(
    path: &Path,
    spec: &ArtifactAuditSpec,
) -> std::io::Result<ArtifactAuditReport> {
    let bytes = fs::read(path)?;
    let size_bytes = bytes.len() as u64;
    let sha256 = sha256_hex(&bytes);
    let path_str = path.display().to_string();
    let mut findings = Vec::new();

    if let Some(max) = spec.max_bytes {
        if size_bytes > max {
            findings.push(Finding {
                code: ErrorCode::AsE038,
                severity: Severity::Blocker,
                rule_id: None,
                message: format!(
                    "Artifact '{path_str}' size ({size_bytes} bytes) exceeds budget ({max} bytes)"
                ),
                span: None,
                repair_hint: Some(RepairHint {
                    action: "enable LTO/strip/opt-level=\"s\" or trim dependencies".to_owned(),
                    file: Some(path_str.clone()),
                    symbol: None,
                    expected: Some(format!("<= {max} bytes")),
                    actual: Some(format!("{size_bytes} bytes")),
                }),
                handoff_question: None,
            });
        }
    }

    if let Some(expected) = &spec.expected_sha256 {
        if !sha256.eq_ignore_ascii_case(expected.trim()) {
            findings.push(Finding {
                code: ErrorCode::AsE037,
                severity: Severity::Blocker,
                rule_id: None,
                message: format!(
                    "Artifact '{path_str}' SHA-256 mismatch (expected {}, observed {sha256})",
                    expected.trim()
                ),
                span: None,
                repair_hint: None,
                handoff_question: None,
            });
        }
    }

    for needle in &spec.forbid_bytes {
        if !needle.is_empty()
            && bytes
                .windows(needle.len())
                .any(|window| window == needle.as_bytes())
        {
            findings.push(Finding {
                code: ErrorCode::AsE044,
                severity: Severity::Blocker,
                rule_id: None,
                message: format!(
                    "Artifact '{path_str}' contains forbidden marker (length {} bytes, redacted)",
                    needle.len()
                ),
                span: None,
                repair_hint: Some(RepairHint {
                    action: "remove forbidden dependency/string from release build".to_owned(),
                    file: Some(path_str.clone()),
                    symbol: None,
                    expected: Some("absent".to_owned()),
                    actual: Some("present".to_owned()),
                }),
                handoff_question: None,
            });
        }
    }

    let passed = findings.is_empty();
    Ok(ArtifactAuditReport {
        path: path_str,
        size_bytes,
        sha256,
        passed,
        findings,
    })
}
