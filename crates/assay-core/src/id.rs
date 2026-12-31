//! Strict ASCII requirement identifiers and lifecycle/criticality enums.

use crate::codes::ErrorCode;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;
use thiserror::Error;

/// Error returned when a requirement ID violates `^[A-Z][A-Z0-9]{1,11}-[0-9]{3,6}$`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("{code}: invalid requirement ID `{raw}` (expected strict ASCII `^[A-Z][A-Z0-9]{{1,11}}-[0-9]{{3,6}}$`)")]
pub struct InvalidIdError {
    /// Associated stable error code (`AS-E003`).
    pub code: ErrorCode,
    /// Rejected raw ID string.
    pub raw: String,
}

/// Validated strict-ASCII requirement ID (e.g. `CLI-001`, `LOCK-003`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct RequirementId(String);

impl RequirementId {
    /// Validates and constructs a `RequirementId`.
    pub fn parse(raw: &str) -> Result<Self, InvalidIdError> {
        if is_valid_id(raw) {
            Ok(Self(raw.to_owned()))
        } else {
            Err(InvalidIdError {
                code: ErrorCode::AsE003,
                raw: raw.to_owned(),
            })
        }
    }

    /// Returns the underlying string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Pure ASCII check matching `^[A-Z][A-Z0-9]{1,11}-[0-9]{3,6}$`.
fn is_valid_id(s: &str) -> bool {
    let Some((prefix, digits)) = s.split_once('-') else {
        return false;
    };
    if digits.contains('-') {
        return false;
    }
    let pb = prefix.as_bytes();
    let db = digits.as_bytes();
    if pb.len() < 2 || pb.len() > 12 {
        return false;
    }
    if db.len() < 3 || db.len() > 6 {
        return false;
    }
    if !pb[0].is_ascii_uppercase() {
        return false;
    }
    if !pb[1..]
        .iter()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    {
        return false;
    }
    db.iter().all(u8::is_ascii_digit)
}

impl FromStr for RequirementId {
    type Err = InvalidIdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<String> for RequirementId {
    type Error = InvalidIdError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<RequirementId> for String {
    fn from(id: RequirementId) -> Self {
        id.0
    }
}

impl fmt::Display for RequirementId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Lifecycle state of a requirement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Lifecycle {
    /// Work-in-progress draft rule.
    Draft,
    /// Active enforced rule.
    Active,
    /// Deprecated but not yet removed.
    Deprecated,
    /// Replaced by newer requirement IDs.
    Superseded,
    /// Retired and tombstoned (ID may never be reused).
    Removed,
}

/// Criticality tier of a requirement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Criticality {
    /// Low-risk informational rule.
    Low,
    /// Standard enforced rule.
    Normal,
    /// Safety/security/contract-critical rule.
    Critical,
}

/// Disposition category of a specification item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Disposition {
    /// Must be implemented and verified.
    Required,
    /// Explicitly forbidden invariant.
    Forbid,
    /// Permanently excluded non-goal.
    WontHave,
    /// Planned for a future release track.
    Deferred,
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_ascii_ids() {
        assert!(RequirementId::parse("CLI-001").is_ok());
        assert!(RequirementId::parse("LOCK-003").is_ok());
        assert!(RequirementId::parse("A1-123456").is_ok());
    }

    #[test]
    fn rejects_invalid_or_non_ascii_ids() {
        assert!(RequirementId::parse("cli-001").is_err());
        assert!(RequirementId::parse("CLI001").is_err());
        assert!(RequirementId::parse("A-001").is_err());
        assert!(RequirementId::parse("CLI-12").is_err());
        assert!(RequirementId::parse("CLI-1234567").is_err());
        assert!(RequirementId::parse("CLI-001-2").is_err());
        assert!(RequirementId::parse("СLI-001").is_err()); // Cyrillic C homoglyph
        assert!(RequirementId::parse("CLI\u{200B}-001").is_err()); // zero-width space
    }
}
