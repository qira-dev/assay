//! Locked exit codes and stable `AS-E001`–`AS-E044` error-code registry.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

/// Locked process exit codes for `assay`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(i32)]
pub enum ExitCode {
    /// All required checks passed (or valid waiver).
    Pass = 0,
    /// One or more `BLOCKER`, `FAIL`, `DRIFT`, `FORBID`, or `STALE_TOMBSTONE` findings.
    Fail = 1,
    /// Zero failures, but one or more `INCONCLUSIVE`, `FLAKY`, or `SELF_VERIFIED` findings.
    Inconclusive = 2,
    /// Spec parse error, EARS error (`--strict`), duplicate/invalid ID, zero specs, or lock schema error.
    SpecError = 3,
    /// Bad CLI arguments, expired waiver, unauthorized lock relaxation, or holdout retry cap exceeded.
    UsageOrWaiver = 4,
    /// Unexpected internal I/O or runtime error.
    Internal = 5,
}

impl ExitCode {
    /// Returns the numeric process exit code (`0`–`5`).
    pub const fn code(self) -> i32 {
        self as i32
    }
}

/// Stable error codes matching `docs/error-codes.md` (`AS-E001`–`AS-E044`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ErrorCode {
    /// Invalid UTF-8, UTF-16/UTF-32 input, or oversized file (`> max_file_bytes`).
    AsE001,
    /// Duplicate requirement ID (including across Markdown and TOML/YAML).
    AsE002,
    /// Invalid requirement ID format.
    AsE003,
    /// Malformed TOML/YAML specification (or YAML depth/alias/custom-tag violation).
    AsE004,
    /// EARS ambiguity violation.
    AsE005,
    /// Lock hash mismatch.
    AsE010,
    /// Reused tombstone ID.
    AsE011,
    /// Unsupported `lock_schema_version`.
    AsE012,
    /// Unauthorized `FORBID` / budget relaxation.
    AsE013,
    /// Silent `.specignore` change.
    AsE014,
    /// Missing `impl` trace.
    AsE020,
    /// Missing `verify` trace.
    AsE021,
    /// `STALE` content hash.
    AsE022,
    /// `STALE_TOMBSTONE` reference.
    AsE023,
    /// Cross-doc numeric/unit mismatch.
    AsE024,
    /// Glossary synonym drift.
    AsE025,
    /// Broken doc link or anchor.
    AsE026,
    /// Architecture import violation.
    AsE027,
    /// Untagged public surface (`SCOPE_CREEP`).
    AsE028,
    /// Skipped or ignored test.
    AsE030,
    /// Zero-assertion test.
    AsE031,
    /// Vanished evidence regression.
    AsE032,
    /// `SELF_VERIFIED` critical rule.
    AsE033,
    /// Holdout hash changed or retry cap exceeded.
    AsE034,
    /// Holdout leak canary triggered.
    AsE035,
    /// Expired waiver (`EXIT_USAGE_OR_WAIVER = 4`).
    AsE036,
    /// Claim-without-log mismatch.
    AsE037,
    /// Quantitative budget regression.
    AsE038,
    /// Path traversal, null byte, symlink escape, or non-regular file.
    AsE040,
    /// Secret detected and redacted.
    AsE041,
    /// Shell wrapper rejected.
    AsE042,
    /// Plugin timeout or protocol error.
    AsE043,
    /// `FORBID` invariant violated.
    AsE044,
}

impl ErrorCode {
    /// Complete ordered list of all defined non-reserved error codes.
    pub const ALL: &'static [ErrorCode] = &[
        Self::AsE001,
        Self::AsE002,
        Self::AsE003,
        Self::AsE004,
        Self::AsE005,
        Self::AsE010,
        Self::AsE011,
        Self::AsE012,
        Self::AsE013,
        Self::AsE014,
        Self::AsE020,
        Self::AsE021,
        Self::AsE022,
        Self::AsE023,
        Self::AsE024,
        Self::AsE025,
        Self::AsE026,
        Self::AsE027,
        Self::AsE028,
        Self::AsE030,
        Self::AsE031,
        Self::AsE032,
        Self::AsE033,
        Self::AsE034,
        Self::AsE035,
        Self::AsE036,
        Self::AsE037,
        Self::AsE038,
        Self::AsE040,
        Self::AsE041,
        Self::AsE042,
        Self::AsE043,
        Self::AsE044,
    ];

    /// Returns the canonical string code (e.g. `"AS-E001"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AsE001 => "AS-E001",
            Self::AsE002 => "AS-E002",
            Self::AsE003 => "AS-E003",
            Self::AsE004 => "AS-E004",
            Self::AsE005 => "AS-E005",
            Self::AsE010 => "AS-E010",
            Self::AsE011 => "AS-E011",
            Self::AsE012 => "AS-E012",
            Self::AsE013 => "AS-E013",
            Self::AsE014 => "AS-E014",
            Self::AsE020 => "AS-E020",
            Self::AsE021 => "AS-E021",
            Self::AsE022 => "AS-E022",
            Self::AsE023 => "AS-E023",
            Self::AsE024 => "AS-E024",
            Self::AsE025 => "AS-E025",
            Self::AsE026 => "AS-E026",
            Self::AsE027 => "AS-E027",
            Self::AsE028 => "AS-E028",
            Self::AsE030 => "AS-E030",
            Self::AsE031 => "AS-E031",
            Self::AsE032 => "AS-E032",
            Self::AsE033 => "AS-E033",
            Self::AsE034 => "AS-E034",
            Self::AsE035 => "AS-E035",
            Self::AsE036 => "AS-E036",
            Self::AsE037 => "AS-E037",
            Self::AsE038 => "AS-E038",
            Self::AsE040 => "AS-E040",
            Self::AsE041 => "AS-E041",
            Self::AsE042 => "AS-E042",
            Self::AsE043 => "AS-E043",
            Self::AsE044 => "AS-E044",
        }
    }

    /// Returns the anchor inside `docs/error-codes.md` for this code's section.
    pub const fn docs_anchor(self) -> &'static str {
        match self {
            Self::AsE001 | Self::AsE002 | Self::AsE003 | Self::AsE004 | Self::AsE005 => {
                "docs/error-codes.md#as-e001as-e009--spec-parse--syntax"
            }
            Self::AsE010 | Self::AsE011 | Self::AsE012 | Self::AsE013 | Self::AsE014 => {
                "docs/error-codes.md#as-e010as-e019--lock-tombstone--tamper"
            }
            Self::AsE020
            | Self::AsE021
            | Self::AsE022
            | Self::AsE023
            | Self::AsE024
            | Self::AsE025
            | Self::AsE026
            | Self::AsE027
            | Self::AsE028 => "docs/error-codes.md#as-e020as-e029--trace-drift--quality",
            Self::AsE030
            | Self::AsE031
            | Self::AsE032
            | Self::AsE033
            | Self::AsE034
            | Self::AsE035
            | Self::AsE036
            | Self::AsE037
            | Self::AsE038 => "docs/error-codes.md#as-e030as-e039--evidence-holdout--waiver",
            Self::AsE040 | Self::AsE041 | Self::AsE042 | Self::AsE043 | Self::AsE044 => {
                "docs/error-codes.md#as-e040as-e049--security--system"
            }
        }
    }
    /// Parses either canonical (`"AS-E020"`) or legacy PascalCase (`"AsE020"`) error codes.
    pub fn parse_str(raw: &str) -> Option<Self> {
        let normalized = raw.trim();
        for &code in Self::ALL {
            if code.as_str() == normalized {
                return Some(code);
            }
        }
        // Legacy v1.6.0 PascalCase deserialize compatibility (e.g. "AsE020" -> "AS-E020").
        if let Some(digits) = normalized.strip_prefix("AsE") {
            let canonical = format!("AS-E{digits}");
            for &code in Self::ALL {
                if code.as_str() == canonical {
                    return Some(code);
                }
            }
        }
        None
    }
}

impl Serialize for ErrorCode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ErrorCode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse_str(&raw)
            .ok_or_else(|| serde::de::Error::custom(format!("unknown assay error code `{raw}`")))
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn json_serializes_canonical_as_e_format_and_accepts_legacy_alias() {
        for &code in ErrorCode::ALL {
            let json = serde_json::to_string(&code).unwrap();
            assert_eq!(json, format!("\"{}\"", code.as_str()));
            let round_trip: ErrorCode = serde_json::from_str(&json).unwrap();
            assert_eq!(round_trip, code);
        }
        let legacy: ErrorCode = serde_json::from_str("\"AsE020\"").unwrap();
        assert_eq!(legacy, ErrorCode::AsE020);
        assert!(serde_json::from_str::<ErrorCode>("\"AS-E999\"").is_err());
    }
}
