//! Zero-JS semantic HTML5 report renderer with strict CSP, WCAG AA contrast,
//! XSS escaping, and 500-findings-per-group overflow protection (`B08_Q097`, `FORBID-011`).

use crate::{redact_report, VerificationReport};
use assay_core::{Finding, Severity, Verdict};
use std::fmt::Write;

/// Maximum findings rendered inline per severity group before overflowing to JSON/SARIF (`B08_Q097`).
pub const MAX_FINDINGS_PER_GROUP: usize = 500;

/// Escapes HTML special characters to prevent XSS injection.
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            other => out.push(other),
        }
    }
    out
}

const fn verdict_label(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Pass => "PASS",
        Verdict::Fail => "FAIL",
        Verdict::Inconclusive => "INCONCLUSIVE",
    }
}

const fn verdict_css(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Pass => "verdict-pass",
        Verdict::Fail => "verdict-fail",
        Verdict::Inconclusive => "verdict-inconclusive",
    }
}

const fn severity_heading(severity: Severity) -> &'static str {
    match severity {
        Severity::Blocker => "Blocker",
        Severity::Drift => "Drift",
        Severity::Stale => "Stale",
        Severity::WeakEvidence => "Weak Evidence",
        Severity::Info => "Info",
    }
}

const SEVERITY_ORDER: [Severity; 5] = [
    Severity::Blocker,
    Severity::Drift,
    Severity::Stale,
    Severity::WeakEvidence,
    Severity::Info,
];

/// Renders a self-contained, zero-JS, semantic HTML5 verification report.
pub fn render_html(report: &VerificationReport) -> String {
    let clean = redact_report(report);
    let mut out = String::new();

    out.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n");
    out.push_str("<meta charset=\"utf-8\">\n");
    out.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    out.push_str("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'\">\n");
    let _ = writeln!(
        out,
        "<title>Assay Verification Report — {}</title>",
        verdict_label(clean.verdict)
    );
    out.push_str(
        "<style>\n\
:root { --bg: #ffffff; --fg: #111827; --muted: #4b5563; --border: #d1d5db; --card: #f9fafb; --pass: #065f46; --fail: #991b1b; --inc: #92400e; }\n\
@media (prefers-color-scheme: dark) { :root { --bg: #0f172a; --fg: #f8fafc; --muted: #cbd5e1; --border: #334155; --card: #1e293b; --pass: #6ee7b7; --fail: #fca5a5; --inc: #fcd34d; } }\n\
@media print { :root { --bg: #ffffff; --fg: #000000; --muted: #374151; --border: #9ca3af; --card: #ffffff; } details { display: block; } }\n\
body { font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--fg); margin: 0; padding: 1.5rem; line-height: 1.5; }\n\
header, main, footer { max-width: 72rem; margin: 0 auto 1.5rem auto; }\n\
.verdict { font-weight: 700; padding: 0.25rem 0.6rem; border-radius: 0.25rem; border: 1px solid currentColor; }\n\
.verdict-pass { color: var(--pass); }\n\
.verdict-fail { color: var(--fail); }\n\
.verdict-inconclusive { color: var(--inc); }\n\
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(16rem, 1fr)); gap: 1rem; }\n\
.card { background: var(--card); border: 1px solid var(--border); border-radius: 0.5rem; padding: 1rem; }\n\
details { background: var(--card); border: 1px solid var(--border); border-radius: 0.5rem; padding: 0.75rem 1rem; margin-bottom: 0.75rem; }\n\
summary { cursor: pointer; font-weight: 600; }\n\
table { width: 100%; border-collapse: collapse; margin-top: 0.75rem; font-size: 0.92rem; }\n\
th, td { border-bottom: 1px solid var(--border); text-align: left; padding: 0.45rem 0.6rem; vertical-align: top; }\n\
code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.88em; }\n\
.overflow-note { color: var(--muted); font-style: italic; margin-top: 0.5rem; }\n\
footer { color: var(--muted); font-size: 0.85rem; border-top: 1px solid var(--border); padding-top: 0.75rem; }\n\
</style>\n</head>\n<body>\n",
    );

    let _ = writeln!(
        out,
        "<header>\n<h1>Assay Verification Report <span class=\"verdict {}\">{}</span></h1>",
        verdict_css(clean.verdict),
        verdict_label(clean.verdict)
    );
    let _ = write!(out, "<p>Exit Code: <code>{}</code>", clean.exit_code);
    if let Some(sha) = &clean.commit_sha {
        let _ = write!(out, " &middot; Commit: <code>{}</code>", escape_html(sha));
    }
    if let Some(lock_hash) = &clean.lock_hash {
        let _ = write!(
            out,
            " &middot; Lock Hash: <code>{}</code>",
            escape_html(lock_hash)
        );
    }
    out.push_str("</p>\n</header>\n<main>\n");

    out.push_str("<section aria-labelledby=\"proof-heading\">\n<h2 id=\"proof-heading\">Proof Split</h2>\n<div class=\"grid\">\n");
    let _ = writeln!(
        out,
        "<div class=\"card\"><h3>Visible Proof</h3><p>Pass: <strong>{}</strong> &middot; Fail: <strong>{}</strong> &middot; Inconclusive: <strong>{}</strong> &middot; Total: <strong>{}</strong></p></div>",
        clean.proof.visible.pass,
        clean.proof.visible.fail,
        clean.proof.visible.inconclusive,
        clean.proof.visible.total()
    );
    let _ = writeln!(
        out,
        "<div class=\"card\"><h3>Holdout Proof</h3><p>Pass: <strong>{}</strong> &middot; Fail: <strong>{}</strong> &middot; Inconclusive: <strong>{}</strong> &middot; Total: <strong>{}</strong></p></div>",
        clean.proof.holdout.pass,
        clean.proof.holdout.fail,
        clean.proof.holdout.inconclusive,
        clean.proof.holdout.total()
    );
    out.push_str("</div>\n</section>\n");

    out.push_str("<section aria-labelledby=\"findings-heading\">\n");
    let _ = writeln!(
        out,
        "<h2 id=\"findings-heading\">Findings ({})</h2>",
        clean.findings.len()
    );

    if clean.findings.is_empty() {
        out.push_str("<p>No findings reported.</p>\n");
    } else {
        for sev in SEVERITY_ORDER {
            let group: Vec<&Finding> = clean
                .findings
                .iter()
                .filter(|f| f.severity == sev)
                .collect();
            if group.is_empty() {
                continue;
            }
            let open_attr = if matches!(sev, Severity::Blocker | Severity::Drift) {
                " open"
            } else {
                ""
            };
            let _ = writeln!(
                out,
                "<details{open_attr}><summary>{} ({})</summary>",
                severity_heading(sev),
                group.len()
            );
            out.push_str("<table><thead><tr><th>Code</th><th>Rule</th><th>Location</th><th>Message</th></tr></thead><tbody>\n");
            for f in group.iter().take(MAX_FINDINGS_PER_GROUP) {
                let rule = f
                    .rule_id
                    .as_ref()
                    .map(|r| escape_html(r.as_str()))
                    .unwrap_or_else(|| "-".to_owned());
                let loc = f
                    .span
                    .as_ref()
                    .map(|s| format!("{}:{}:{}", escape_html(&s.file), s.line, s.column))
                    .unwrap_or_else(|| "-".to_owned());
                let _ = writeln!(
                    out,
                    "<tr><td><code>{}</code></td><td>{}</td><td><code>{}</code></td><td>{}</td></tr>",
                    escape_html(f.code.as_str()),
                    rule,
                    loc,
                    escape_html(&f.message)
                );
            }
            out.push_str("</tbody></table>\n");
            if group.len() > MAX_FINDINGS_PER_GROUP {
                let omitted = group.len() - MAX_FINDINGS_PER_GROUP;
                let _ = writeln!(
                    out,
                    "<p class=\"overflow-note\">Showing first {MAX_FINDINGS_PER_GROUP} of {} findings in this group ({omitted} omitted). Inspect the full JSON or SARIF report for all findings.</p>",
                    group.len()
                );
            }
            out.push_str("</details>\n");
        }
    }

    out.push_str("</section>\n</main>\n");
    let _ = writeln!(
        out,
        "<footer>Generated by assay v{} (schema v{}, static zero-JS HTML).</footer>\n</body>\n</html>",
        escape_html(&clean.tool_version),
        escape_html(&clean.schema_version)
    );
    out
}
