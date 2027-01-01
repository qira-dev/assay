//! SARIF 2.1.0 report renderer with 1-based UTF-16 code-unit column conversion (`B11_Q098`).

use crate::{redact_report, ReportError, VerificationReport};
use assay_core::{canonical_json, Severity};
use serde_json::{json, Value};
use std::collections::BTreeSet;

/// Converts a 1-based UTF-8 byte column within `line_text` into a 1-based UTF-16 code-unit column.
///
/// SARIF 2.1.0 specifies `startColumn` in UTF-16 code units (1-based) by default.
/// If `utf8_byte_col_1based` falls past the end of `line_text` or mid-character, it is safely
/// clamped to the nearest valid preceding UTF-8 character boundary.
pub fn utf8_col_to_utf16_col(line_text: &str, utf8_byte_col_1based: usize) -> usize {
    let target_byte = utf8_byte_col_1based.saturating_sub(1);
    let mut utf16_units: usize = 0;
    for (byte_idx, ch) in line_text.char_indices() {
        if byte_idx >= target_byte {
            break;
        }
        utf16_units += ch.len_utf16();
    }
    utf16_units + 1
}

/// Percent-encodes a relative POSIX artifact path into a valid RFC 3986 SARIF URI.
pub fn percent_encode_uri(path: &str) -> String {
    let posix = path.replace('\\', "/");
    let mut out = String::with_capacity(posix.len());
    for byte in posix.as_bytes() {
        let is_unreserved =
            byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'.' | b'_' | b'~' | b'/');
        if is_unreserved {
            out.push(*byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

const fn sarif_level(severity: Severity) -> &'static str {
    match severity {
        Severity::Blocker | Severity::Drift => "error",
        Severity::Stale | Severity::WeakEvidence => "warning",
        Severity::Info => "note",
    }
}

/// Renders a canonical, secret-redacted SARIF 2.1.0 JSON document.
pub fn render_sarif(report: &VerificationReport) -> Result<String, ReportError> {
    let clean = redact_report(report);

    let mut rule_ids = BTreeSet::new();
    for f in &clean.findings {
        rule_ids.insert(f.code.as_str().to_owned());
    }

    let rules: Vec<Value> = rule_ids
        .into_iter()
        .map(|id| {
            json!({
                "id": id,
                "shortDescription": {
                    "text": format!("Assay verification rule {id}")
                }
            })
        })
        .collect();

    let mut results = Vec::with_capacity(clean.findings.len());
    for f in &clean.findings {
        let mut result_obj = json!({
            "ruleId": f.code.as_str(),
            "level": sarif_level(f.severity),
            "message": {
                "text": f.message
            }
        });

        if let Some(span) = &f.span {
            let line = span.line.max(1);
            let utf16_col = report
                .source_lines
                .get(&span.file)
                .and_then(|lines| lines.get(line.saturating_sub(1)))
                .map(|line_text| utf8_col_to_utf16_col(line_text, span.column))
                .unwrap_or_else(|| span.column.max(1));

            if let Some(map) = result_obj.as_object_mut() {
                map.insert(
                    "locations".to_owned(),
                    json!([{
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": percent_encode_uri(&span.file)
                            },
                            "region": {
                                "startLine": line,
                                "startColumn": utf16_col
                            }
                        }
                    }]),
                );
            }
        }

        if let Some(rule_id) = &f.rule_id {
            if let Some(map) = result_obj.as_object_mut() {
                map.insert(
                    "properties".to_owned(),
                    json!({ "requirementId": rule_id.as_str() }),
                );
            }
        }

        results.push(result_obj);
    }

    let sarif = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "assay",
                    "version": clean.tool_version,
                    "informationUri": "https://github.com/qira-dev/assay",
                    "rules": rules
                }
            },
            "results": results
        }]
    });

    let mut out = canonical_json(&sarif)?;
    out.push('\n');
    Ok(out)
}
