#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! `assay-report` — deterministic canonical JSON, SARIF 2.1.0 (UTF-16 columns),
//! PR-ready Markdown, and zero-JS semantic HTML5 report renderers.

pub mod html;
pub mod json;
pub mod markdown;
pub mod sarif;

use assay_core::{
    redact_secrets, Finding, HandoffQuestion, NormalizeError, ProofSplit, RepairHint, Verdict,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

pub use html::{escape_html, render_html, MAX_FINDINGS_PER_GROUP};
pub use json::render_canonical_json;
pub use markdown::{escape_md_table_cell, render_markdown};
pub use sarif::{percent_encode_uri, render_sarif, utf8_col_to_utf16_col};

/// Current report schema version.
pub const REPORT_SCHEMA_VERSION: &str = "1.0.0";

/// Errors produced while rendering reports.
#[derive(Debug, Error)]
pub enum ReportError {
    /// Failed to serialize JSON value.
    #[error("json serialization failed: {0}")]
    Json(#[from] serde_json::Error),
    /// Canonical JSON normalization failed.
    #[error("canonical normalization failed: {0}")]
    Normalize(#[from] NormalizeError),
}

/// Complete verification report consumed by all output renderers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationReport {
    /// Schema version (`1.0.0`).
    pub schema_version: String,
    /// `assay` tool version.
    pub tool_version: String,
    /// Optional git HEAD commit SHA.
    pub commit_sha: Option<String>,
    /// Optional `spec.lock.json` SHA-256 hash.
    pub lock_hash: Option<String>,
    /// Final three-valued verdict.
    pub verdict: Verdict,
    /// Locked process exit code (`0`, `10`, `20`, etc.).
    pub exit_code: i32,
    /// Separated visible vs holdout proof partitions.
    pub proof: ProofSplit,
    /// Structured findings.
    pub findings: Vec<Finding>,
    /// Optional source file lines keyed by repository-relative path for UTF-16 SARIF columns.
    #[serde(skip)]
    pub source_lines: BTreeMap<String, Vec<String>>,
}

impl VerificationReport {
    /// Constructs a new verification report with default schema/tool versions.
    pub fn new(verdict: Verdict, proof: ProofSplit, findings: Vec<Finding>) -> Self {
        Self {
            schema_version: REPORT_SCHEMA_VERSION.to_owned(),
            tool_version: version().to_owned(),
            commit_sha: None,
            lock_hash: None,
            verdict,
            exit_code: verdict.to_exit_code().code(),
            proof,
            findings,
            source_lines: BTreeMap::new(),
        }
    }
}

/// Returns a cloned copy of `report` with all free-text fields secret-redacted.
pub fn redact_report(report: &VerificationReport) -> VerificationReport {
    let mut clean = report.clone();
    for f in &mut clean.findings {
        f.message = redact_secrets(&f.message).0;
        if let Some(hint) = &mut f.repair_hint {
            *hint = RepairHint {
                action: redact_secrets(&hint.action).0,
                file: hint.file.as_ref().map(|s| redact_secrets(s).0),
                symbol: hint.symbol.as_ref().map(|s| redact_secrets(s).0),
                expected: hint.expected.as_ref().map(|s| redact_secrets(s).0),
                actual: hint.actual.as_ref().map(|s| redact_secrets(s).0),
            };
        }
        if let Some(hq) = &mut f.handoff_question {
            *hq = HandoffQuestion {
                rule_id: hq.rule_id.clone(),
                question: redact_secrets(&hq.question).0,
            };
        }
    }
    clean
}

/// Neutralizes spreadsheet formula injection in CSV cells (`=`, `+`, `-`, `@`, `\t`, `\r`).
pub fn neutralize_csv_formula(cell: &str) -> String {
    if matches!(
        cell.as_bytes().first(),
        Some(b'=' | b'+' | b'-' | b'@' | b'\t' | b'\r')
    ) {
        format!("'{cell}")
    } else {
        cell.to_owned()
    }
}

/// Returns the crate version string.
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use assay_core::{ErrorCode, RequirementId, Severity, SourceSpan};

    fn sample_report() -> VerificationReport {
        let mut proof = ProofSplit::default();
        proof.visible.record(Verdict::Pass);
        proof.visible.record(Verdict::Fail);
        proof.holdout.record(Verdict::Inconclusive);

        let finding = Finding {
            code: ErrorCode::AsE020,
            severity: Severity::Blocker,
            rule_id: Some(RequirementId::parse("REQ-001").unwrap()),
            message:
                "Token ghp_abcdefghijklmnopqrstuvwxyz0123456789 leaked | <script>alert(1)</script>"
                    .to_owned(),
            span: Some(SourceSpan {
                file: "src/app.rs".to_owned(),
                byte_start: 0,
                byte_end: 5,
                line: 1,
                column: 11, // 1-based UTF-8 byte col
            }),
            repair_hint: None,
            handoff_question: None,
        };

        let mut report = VerificationReport::new(Verdict::Fail, proof, vec![finding]);
        report.commit_sha = Some("abc123def".to_owned());
        report.lock_hash = Some("deadbeef".to_owned());
        // "😀" = 4 UTF-8 bytes (2 UTF-16 code units), "বাংলা" = 15 UTF-8 bytes (5 UTF-16 units)
        // Line: "a😀b" -> byte 1='a' (u16 1), byte 2..6='😀' (u16 2..4), byte 6='b' (u16 4)
        // Let's use "let x = 😀; ok" where '😀' is at byte index 8 (1-based col 9) and ';' is at byte index 12 (1-based col 13)
        report
            .source_lines
            .insert("src/app.rs".to_owned(), vec!["let 😀 = x;".to_owned()]);
        report
    }

    #[test]
    fn canonical_json_is_deterministic_and_redacted() {
        let report = sample_report();
        let a = render_canonical_json(&report).unwrap();
        let b = render_canonical_json(&report).unwrap();
        assert_eq!(a, b);
        assert!(!a.contains("ghp_abcdefghijklmnopqrstuvwxyz0123456789"));
        assert!(a.contains("[REDACTED]"));
    }

    #[test]
    fn sarif_converts_utf8_bytes_to_utf16_columns() {
        // "let 😀 = x;":
        // 'l'(0) 'e'(1) 't'(2) ' '(3) '😀'(4..8, len_utf16=2) ' '(8) '='(9) ' '(10) 'x'(11)
        // 1-based UTF-8 byte col 11 -> byte index 10 (' ') -> UTF-16 units before byte 10 = 4 + 2 + 1 + 1 = 8 -> 1-based UTF-16 col = 9
        assert_eq!(utf8_col_to_utf16_col("let 😀 = x;", 11), 9);
        // Bengali "কখ" = 6 UTF-8 bytes, 2 UTF-16 code units -> byte col 7 (index 6) -> UTF-16 col 3
        assert_eq!(utf8_col_to_utf16_col("কখg", 7), 3);

        let report = sample_report();
        let sarif_str = render_sarif(&report).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&sarif_str).unwrap();
        assert_eq!(parsed["version"], "2.1.0");
        assert_eq!(
            parsed["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]
                ["startColumn"],
            9
        );
        assert!(!sarif_str.contains("ghp_abcdefghijklmnopqrstuvwxyz0123456789"));
        assert_eq!(
            percent_encode_uri("src/my module/file #1.rs"),
            "src/my%20module/file%20%231.rs"
        );
    }

    #[test]
    fn markdown_keeps_visible_and_holdout_separate_and_escapes_pipes() {
        let report = sample_report();
        let md = render_markdown(&report);
        assert!(md.contains("| Visible Proof | 1 | 1 | 0 | 2 |"));
        assert!(md.contains("| Holdout Proof | 0 | 0 | 1 | 1 |"));
        assert!(md.contains("\\|"));
        assert!(!md.contains("ghp_abcdefghijklmnopqrstuvwxyz0123456789"));
    }

    #[test]
    fn html_is_zero_js_xss_safe_and_caps_500_per_group() {
        let mut report = sample_report();
        // Add 505 Info findings to trigger the 500/group overflow note.
        for i in 0..505 {
            report.findings.push(Finding {
                code: ErrorCode::AsE001,
                severity: Severity::Info,
                rule_id: None,
                message: format!("info finding #{i}"),
                span: None,
                repair_hint: None,
                handoff_question: None,
            });
        }
        let html = render_html(&report);
        assert!(!html.contains("<script"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("default-src 'none'"));
        assert!(html.contains("Showing first 500 of 505 findings in this group (5 omitted)."));
        assert!(!html.contains("ghp_abcdefghijklmnopqrstuvwxyz0123456789"));
    }

    #[test]
    fn csv_formula_neutralization_prefixes_dangerous_cells() {
        assert_eq!(neutralize_csv_formula("=SUM(A1:A2)"), "'=SUM(A1:A2)");
        assert_eq!(neutralize_csv_formula("+1+1"), "'+1+1");
        assert_eq!(neutralize_csv_formula("-2+3"), "'-2+3");
        assert_eq!(neutralize_csv_formula("@cmd"), "'@cmd");
        assert_eq!(neutralize_csv_formula("normal"), "normal");
    }
}
