//! Numeric unit extraction and cross-requirement parity verification (`AS-E024`).

use crate::structured::make_finding;
use assay_core::{ErrorCode, Finding, Requirement, RequirementId, Severity};
use regex::Regex;
use std::collections::BTreeMap;
use std::sync::OnceLock;

/// Dimension of a normalized physical quantity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Dimension {
    /// Duration normalized to nanoseconds.
    Time,
    /// Data size normalized to bytes.
    Size,
    /// Percentage normalized to basis points (`100% = 10_000`).
    Percent,
}

/// Extracted numeric measurement converted to a canonical base unit.
#[derive(Debug, Clone, PartialEq)]
pub struct Quantity {
    /// Physical dimension.
    pub dimension: Dimension,
    /// Value normalized to base unit (`ns`, `bytes`, or `percent`).
    pub canonical_value: f64,
    /// Raw matched token (e.g. `"10 MiB"`).
    pub raw: String,
}

/// Extracts all time, size, and percentage quantities from a statement string.
pub fn extract_quantities(text: &str) -> Vec<Quantity> {
    let Some(re) = unit_regex() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for cap in re.captures_iter(text) {
        let Some(num_m) = cap.get(1) else {
            continue;
        };
        let Some(unit_m) = cap.get(2) else {
            continue;
        };
        let Ok(val) = num_m.as_str().replace('_', "").parse::<f64>() else {
            continue;
        };
        if !val.is_finite() {
            continue;
        }
        let unit = unit_m.as_str();
        if let Some((dimension, factor)) = unit_factor(unit) {
            out.push(Quantity {
                dimension,
                canonical_value: val * factor,
                raw: cap
                    .get(0)
                    .map(|m| m.as_str().to_owned())
                    .unwrap_or_default(),
            });
        }
    }
    out
}

/// Checks parity between `values` map entries sharing the same key across requirements (`AS-E024`).
///
/// For example, if `REQ-001` declares `values.timeout = "60s"` and `REQ-002` declares
/// `values.timeout = "30s"`, emits `AS-E024` (`Severity::Drift`).
pub fn check_unit_parity(requirements: &[Requirement]) -> Vec<Finding> {
    let mut seen: BTreeMap<String, (Dimension, f64, RequirementId, String)> = BTreeMap::new();
    let mut findings = Vec::new();

    for req in requirements {
        for (key, val) in &req.values {
            let Some(s) = val.as_str() else {
                continue;
            };
            let qs = extract_quantities(s);
            let Some(q) = qs.first() else {
                continue;
            };
            if let Some((prev_dim, prev_val, prev_id, prev_raw)) = seen.get(key) {
                if *prev_dim == q.dimension && (*prev_val - q.canonical_value).abs() > 1e-6 {
                    findings.push(make_finding(
                        ErrorCode::AsE024,
                        Severity::Drift,
                        Some(req.id.clone()),
                        format!(
                            "unit/value mismatch for `{key}`: `{}` says `{}` while `{prev_id}` says `{prev_raw}`",
                            req.id, q.raw
                        ),
                        Some(&req.source_file),
                        1,
                        1,
                    ));
                }
            } else {
                seen.insert(
                    key.clone(),
                    (
                        q.dimension,
                        q.canonical_value,
                        req.id.clone(),
                        q.raw.clone(),
                    ),
                );
            }
        }
    }
    findings
}

fn unit_factor(unit: &str) -> Option<(Dimension, f64)> {
    match unit {
        "ns" => Some((Dimension::Time, 1.0)),
        "us" | "µs" => Some((Dimension::Time, 1_000.0)),
        "ms" => Some((Dimension::Time, 1_000_000.0)),
        "s" | "sec" | "secs" => Some((Dimension::Time, 1_000_000_000.0)),
        "m" | "min" | "mins" => Some((Dimension::Time, 60.0 * 1_000_000_000.0)),
        "h" | "hr" | "hrs" => Some((Dimension::Time, 3_600.0 * 1_000_000_000.0)),
        "d" | "day" | "days" => Some((Dimension::Time, 86_400.0 * 1_000_000_000.0)),
        "B" => Some((Dimension::Size, 1.0)),
        "KB" => Some((Dimension::Size, 1_000.0)),
        "KiB" => Some((Dimension::Size, 1_024.0)),
        "MB" => Some((Dimension::Size, 1_000_000.0)),
        "MiB" => Some((Dimension::Size, 1_048_576.0)),
        "GB" => Some((Dimension::Size, 1_000_000_000.0)),
        "GiB" => Some((Dimension::Size, 1_073_741_824.0)),
        "TB" => Some((Dimension::Size, 1_000_000_000_000.0)),
        "TiB" => Some((Dimension::Size, 1_099_511_627_776.0)),
        "%" | "percent" => Some((Dimension::Percent, 1.0)),
        _ => None,
    }
}

fn unit_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?P<num>\d+(?:[._]\d+)?)\s*(?P<unit>TiB|GiB|MiB|KiB|TB|GB|MB|KB|B|ns|us|µs|ms|secs|sec|mins|min|hrs|hr|days|day|percent|s|m|h|d|%)")
            .ok()
    })
    .as_ref()
}
