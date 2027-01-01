//! Scoped non-wildcard waiver validation and UTC expiry evaluation (`AS-E036`, `B01_Q045`, `B04_Q098`).

use assay_core::{ErrorCode, ExitCode, Finding, Severity, Waiver};

/// Result of evaluating waivers against a set of rule findings on a given UTC date.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WaiverEvaluation {
    /// Active findings remaining (includes underlying unwaived findings + `AS-E036` for expired waivers).
    pub active_findings: Vec<Finding>,
    /// Findings suppressed by valid, non-expired, non-wildcard waivers.
    pub waived_findings: Vec<Finding>,
    /// True when at least one waiver is expired (`EXIT_USAGE_OR_WAIVER = 4`).
    pub has_expired_waiver: bool,
    /// True when at least one waiver uses a forbidden wildcard scope (`WH-010`).
    pub has_invalid_waiver: bool,
}

impl WaiverEvaluation {
    /// Returns the exit code override required by waiver evaluation, if any.
    pub const fn exit_code_override(&self) -> Option<ExitCode> {
        if self.has_expired_waiver || self.has_invalid_waiver {
            Some(ExitCode::UsageOrWaiver)
        } else {
            None
        }
    }
}

/// Returns today's UTC calendar date as `YYYY-MM-DD` using pure-Rust `SystemTime`
/// (Howard Hinnant's civil-from-days algorithm, zero external dependencies).
pub fn today_utc_date() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}")
}

/// Validates a strict UTC `YYYY-MM-DD` calendar date string.
pub fn is_valid_utc_date(date: &str) -> bool {
    let bytes = date.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return false;
    }
    let Ok(year) = date[0..4].parse::<u32>() else {
        return false;
    };
    let Ok(month) = date[5..7].parse::<u32>() else {
        return false;
    };
    let Ok(day) = date[8..10].parse::<u32>() else {
        return false;
    };
    if year < 1970 || !(1..=12).contains(&month) || day == 0 {
        return false;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if leap {
                29
            } else {
                28
            }
        }
        _ => return false,
    };
    day <= max_day
}

/// Normalizes a relative scope/file path for deterministic waiver matching.
fn normalize_scope_path(raw: &str) -> String {
    let mut s = raw.trim().replace('\\', "/");
    while let Some(stripped) = s.strip_prefix("./") {
        s = stripped.to_owned();
    }
    while s.len() > 1 && s.ends_with('/') {
        s.pop();
    }
    s
}

/// Returns `true` if the waiver scope is a forbidden wildcard, repo-wide root, or traversal (`WH-010`).
pub fn is_wildcard_scope(scope: &str) -> bool {
    let s = scope.trim();
    if s.is_empty()
        || s == "*"
        || s == "**"
        || s == "."
        || s == "./"
        || s == "/"
        || s == "\\"
        || s.eq_ignore_ascii_case("all")
        || s.contains('*')
        || s.contains('?')
        || s.contains('[')
        || s.contains(']')
    {
        return true;
    }
    let norm = normalize_scope_path(s);
    if norm.is_empty() || norm == "." || norm == "/" || norm.starts_with('/') {
        return true;
    }
    norm.split('/').any(|seg| seg == "..")
}

/// Returns `true` when `today_utc > waiver.expires_at` (both validated `YYYY-MM-DD`).
pub fn is_waiver_expired(waiver: &Waiver, today_utc: &str) -> bool {
    if !is_valid_utc_date(&waiver.expires_at) || !is_valid_utc_date(today_utc) {
        return true;
    }
    today_utc > waiver.expires_at.as_str()
}

/// Returns `true` for security/integrity error codes that can never be waived.
fn is_unwaivable_code(code: ErrorCode) -> bool {
    matches!(
        code,
        ErrorCode::AsE010
            | ErrorCode::AsE011
            | ErrorCode::AsE012
            | ErrorCode::AsE013
            | ErrorCode::AsE014
            | ErrorCode::AsE036
            | ErrorCode::AsE040
            | ErrorCode::AsE041
            | ErrorCode::AsE044
    )
}

/// Evaluates waivers against `findings` on `today_utc` (`YYYY-MM-DD`).
///
/// Locked rules:
/// - Wildcard, repo-root, traversal, or incomplete waivers are rejected (`WH-010`, `AS-E013`).
/// - Expired waivers emit `AS-E036` (`EXIT_USAGE_OR_WAIVER = 4`, `B01_Q045`) **and** leave
///   the underlying unwaived rule finding intact (`both_expired_and_rule`, `B04_Q098`).
/// - `FORBID` (`AS-E044`) and lock/security/tamper findings can never be waived (`WH-010`).
pub fn evaluate_waivers(
    waivers: &[Waiver],
    findings: &[Finding],
    today_utc: &str,
) -> WaiverEvaluation {
    let mut eval = WaiverEvaluation::default();
    let mut valid_waivers: Vec<(&Waiver, String)> = Vec::new();

    for w in waivers {
        if is_wildcard_scope(&w.scope) {
            eval.has_invalid_waiver = true;
            eval.active_findings.push(Finding {
                code: ErrorCode::AsE013,
                severity: Severity::Blocker,
                rule_id: Some(w.rule_id.clone()),
                message: format!(
                    "waiver `{}` uses forbidden wildcard/root/traversal scope `{}`",
                    w.id, w.scope
                ),
                span: None,
                repair_hint: None,
                handoff_question: None,
            });
            continue;
        }
        if w.reason.trim().is_empty() || w.approver.trim().is_empty() {
            eval.has_invalid_waiver = true;
            eval.active_findings.push(Finding {
                code: ErrorCode::AsE013,
                severity: Severity::Blocker,
                rule_id: Some(w.rule_id.clone()),
                message: format!(
                    "waiver `{}` must specify non-empty reason and approver",
                    w.id
                ),
                span: None,
                repair_hint: None,
                handoff_question: None,
            });
            continue;
        }
        if is_waiver_expired(w, today_utc) {
            eval.has_expired_waiver = true;
            eval.active_findings.push(Finding {
                code: ErrorCode::AsE036,
                severity: Severity::Blocker,
                rule_id: Some(w.rule_id.clone()),
                message: format!(
                    "waiver `{}` for `{}` expired on {} (today UTC: {today_utc})",
                    w.id, w.rule_id, w.expires_at
                ),
                span: None,
                repair_hint: None,
                handoff_question: None,
            });
            continue;
        }
        valid_waivers.push((w, normalize_scope_path(&w.scope)));
    }

    for f in findings {
        if is_unwaivable_code(f.code) {
            eval.active_findings.push(f.clone());
            continue;
        }
        let matched = valid_waivers.iter().any(|(w, norm_scope)| {
            let rule_ok = f.rule_id.as_ref() == Some(&w.rule_id);
            let scope_ok = f
                .span
                .as_ref()
                .map(|s| {
                    let norm_file = normalize_scope_path(&s.file);
                    norm_file == *norm_scope || norm_file.starts_with(&format!("{norm_scope}/"))
                })
                .unwrap_or(true);
            rule_ok && scope_ok
        });
        if matched {
            eval.waived_findings.push(f.clone());
        } else {
            eval.active_findings.push(f.clone());
        }
    }

    eval
}
