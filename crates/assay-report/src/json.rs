//! Canonical deterministic JSON report renderer.

use crate::{redact_report, ReportError, VerificationReport};
use assay_core::canonical_json;

/// Renders a secret-redacted, canonically sorted JSON report (with trailing newline).
pub fn render_canonical_json(report: &VerificationReport) -> Result<String, ReportError> {
    let clean = redact_report(report);
    let value = serde_json::to_value(&clean)?;
    let mut out = canonical_json(&value)?;
    out.push('\n');
    Ok(out)
}
