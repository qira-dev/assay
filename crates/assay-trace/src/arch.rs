//! Architecture layer import rules (`AS-E027`).

use crate::extract::FileTraceResult;
use assay_core::{ErrorCode, Finding, RepairHint, Severity};
use serde::{Deserialize, Serialize};

/// Declarative layer-boundary rule forbidding matching imports inside a directory prefix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchLayerRule {
    /// Human-readable rule label.
    pub name: String,
    /// POSIX path prefix of files governed by this rule (e.g. `crates/assay-core/`).
    pub from_prefix: String,
    /// Forbidden import substrings/modules (e.g. `assay_gate`, `assay_mcp`).
    pub forbid_import_patterns: Vec<String>,
}

/// Checks extracted AST imports against declared architecture layer rules (`AS-E027`).
pub fn check_arch_rules(results: &[FileTraceResult], rules: &[ArchLayerRule]) -> Vec<Finding> {
    let mut findings = Vec::new();
    for file_res in results {
        let norm_file = file_res.file.replace('\\', "/");
        for rule in rules {
            let prefix = rule.from_prefix.replace('\\', "/");
            if !norm_file.starts_with(&prefix) {
                continue;
            }
            for imp in &file_res.imports {
                for pattern in &rule.forbid_import_patterns {
                    if !pattern.is_empty() && imp.spec.contains(pattern.as_str()) {
                        findings.push(Finding {
                            code: ErrorCode::AsE027,
                            severity: Severity::Blocker,
                            rule_id: None,
                            message: format!(
                                "Architecture rule '{}' violated in '{}': forbidden import '{}'",
                                rule.name, norm_file, imp.spec
                            ),
                            span: Some(imp.span.clone()),
                            repair_hint: Some(RepairHint {
                                action: format!("remove forbidden import matching '{pattern}'"),
                                file: Some(norm_file.clone()),
                                symbol: None,
                                expected: Some(format!("no import matching '{pattern}'")),
                                actual: Some(imp.spec.clone()),
                            }),
                            handoff_question: None,
                        });
                    }
                }
            }
        }
    }
    findings
}
