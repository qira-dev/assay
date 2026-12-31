//! Untagged public surface / `SCOPE_CREEP` detector (`AS-E028`).

use crate::extract::FileTraceResult;
use assay_core::{ErrorCode, Finding, RepairHint, Severity};

/// Flags publicly exported symbols that lack an adjacent trace marker when enabled (`AS-E028`).
pub fn check_untagged_public_surface(results: &[FileTraceResult], enabled: bool) -> Vec<Finding> {
    if !enabled {
        return Vec::new();
    }

    let mut findings = Vec::new();
    for file_res in results {
        for sym in &file_res.public_symbols {
            if !sym.has_trace_marker {
                findings.push(Finding {
                    code: ErrorCode::AsE028,
                    severity: Severity::Drift,
                    rule_id: None,
                    message: format!(
                        "Untagged public {} '{}' in '{}' lacks a requirement trace marker",
                        sym.kind, sym.name, file_res.file
                    ),
                    span: Some(sym.span.clone()),
                    repair_hint: Some(RepairHint {
                        action: "attach `assay[impl <ID>]` comment or make symbol non-public"
                            .to_owned(),
                        file: Some(file_res.file.clone()),
                        symbol: Some(sym.name.clone()),
                        expected: Some("traced public symbol".to_owned()),
                        actual: Some("untagged public symbol".to_owned()),
                    }),
                    handoff_question: None,
                });
            }
        }
    }
    findings
}
