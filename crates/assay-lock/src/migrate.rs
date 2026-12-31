//! Lock schema parsing and explicit `--migrate` support (`AS-E012`).

use crate::lock::{compute_lock_merkle_root, LockError, SpecLock, LOCK_SCHEMA_VERSION};
use assay_core::{decode_utf8_strip_bom, ErrorCode};
use serde_json::Value;

/// Parses raw `spec.lock.json` bytes, rejecting `lock_schema_version == 0` or `> 1` with `AS-E012`.
pub fn parse_lock_bytes(bytes: &[u8]) -> Result<SpecLock, LockError> {
    let text = decode_utf8_strip_bom(bytes)?;
    parse_lock_str(text)
}

/// Parses a `spec.lock.json` string with strict schema version checking (`AS-E012`).
pub fn parse_lock_str(input: &str) -> Result<SpecLock, LockError> {
    let raw: Value = serde_json::from_str(input).map_err(|e| LockError::Parse {
        code: ErrorCode::AsE010,
        message: e.to_string(),
    })?;

    let version = raw
        .get("lock_schema_version")
        .and_then(Value::as_u64)
        .ok_or_else(|| LockError::Parse {
            code: ErrorCode::AsE012,
            message: "missing integer `lock_schema_version`".to_owned(),
        })?;

    let version_u32 = u32::try_from(version).unwrap_or(u32::MAX);
    if version_u32 == 0 || version_u32 > LOCK_SCHEMA_VERSION {
        return Err(LockError::UnsupportedSchema {
            code: ErrorCode::AsE012,
            found: version_u32,
            supported: LOCK_SCHEMA_VERSION,
        });
    }

    serde_json::from_value(raw).map_err(|e| LockError::Parse {
        code: ErrorCode::AsE010,
        message: e.to_string(),
    })
}

/// Explicitly migrates a supported lock document to [`LOCK_SCHEMA_VERSION`].
///
/// Rejects future schema versions (`> 1`) with `AS-E012`.
pub fn migrate_lock_str(input: &str) -> Result<SpecLock, LockError> {
    let mut lock = parse_lock_str(input)?;
    lock.lock_schema_version = LOCK_SCHEMA_VERSION;
    lock.merkle_root = compute_lock_merkle_root(&lock)?;
    Ok(lock)
}
