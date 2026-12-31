//! PR-ready Markdown summary renderer with separate visible and holdout proof partitions.

use crate::{redact_report, VerificationReport};
use assay_core::{Severity, Verdict};
use std::fmt::Write;

/// Escapes Markdown table control characters (`|`, newlines, carriage returns).
pub fn escape_md_table_cell(text: &str) -> String {
    text.replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace('\r', "")
        .replace('\n', " ")
}

const fn verdict_label(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Pass => "PASS",
        Verdict::Fail => "FAIL",
        Verdict::Inconclusive => "INCONCLUSIVE",
    }
}

const fn severity_label(severity: Severity) -> &'static str {
    match severity {
        Severity::Blocker => "blocker",
        Severity::Drift => "drift",
        Severity::Stale => "stale",
        Severity::WeakEvidence => "weak_evidence",
        Severity::Info => "info",
    }
}

/// Renders a secret-redacted PR summary in Markdown.
///
/// Visible proof and holdout proof are always rendered as separate rows and never blended.
pub fn render_markdown(report: &VerificationReport) -> String {
    let clean = redact_report(report);
    let mut out = String::new();

    let _ = writeln!(
        out,
        "# Assay Verification Report — {}\n",
        verdict_label(clean.verdict)
    );
    let _ = writeln!(out, "- **Exit Code:** `{}`", clean.exit_code);
    if let Some(sha) = &clean.commit_sha {
        let _ = writeln!(out, "- **Commit:** `{}`", escape_md_table_cell(sha));
    }
    if let Some(lock_hash) = &clean.lock_hash {
        let _ = writeln!(
            out,
            "- **Lock Hash:** `{}`",
            escape_md_table_cell(lock_hash)
        );
    }

    let _ = writeln!(out, "\n## Proof Split\n");
    let _ = writeln!(out, "| Partition | Pass | Fail | Inconclusive | Total |");
    let _ = writeln!(out, "| --- | ---: | ---: | ---: | ---: |");
    let _ = writeln!(
        out,
        "| Visible Proof | {} | {} | {} | {} |",
        clean.proof.visible.pass,
        clean.proof.visible.fail,
        clean.proof.visible.inconclusive,
        clean.proof.visible.total()
    );
    let _ = writeln!(
        out,
        "| Holdout Proof | {} | {} | {} | {} |",
        clean.proof.holdout.pass,
        clean.proof.holdout.fail,
        clean.proof.holdout.inconclusive,
        clean.proof.holdout.total()
    );

    let _ = writeln!(out, "\n## Findings ({})\n", clean.findings.len());
    if clean.findings.is_empty() {
        let _ = writeln!(out, "No findings reported.");
    } else {
        let _ = writeln!(out, "| Code | Severity | Rule | Location | Message |");
        let _ = writeln!(out, "| --- | --- | --- | --- | --- |");
        for f in &clean.findings {
            let rule = f
                .rule_id
                .as_ref()
                .map(|r| escape_md_table_cell(r.as_str()))
                .unwrap_or_else(|| "-".to_owned());
            let loc = f
                .span
                .as_ref()
                .map(|s| format!("{}:{}:{}", escape_md_table_cell(&s.file), s.line, s.column))
                .unwrap_or_else(|| "-".to_owned());
            let _ = writeln!(
                out,
                "| `{}` | `{}` | {} | `{}` | {} |",
                f.code.as_str(),
                severity_label(f.severity),
                rule,
                loc,
                escape_md_table_cell(&f.message)
            );
        }
    }

    out
}
