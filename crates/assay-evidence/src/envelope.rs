//! Streaming line-by-line `evidence.jsonl` (`in-toto`-aligned) reader and writer.
//!
//! Enforces a per-line byte cap, strictly UTC (`Z`) RFC 3339 timestamps, LF line endings
//! on all OSes, secret redaction before emission, and rejects malformed trailing lines.

use crate::ingest::TestCaseResult;
use assay_core::{redact_secrets, RequirementId, Verdict};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{BufRead, Write};
use thiserror::Error;

/// Current evidence envelope schema version.
pub const EVIDENCE_SCHEMA_VERSION: u32 = 1;

/// Default maximum bytes per JSONL line (`1 MiB`).
pub const DEFAULT_MAX_LINE_BYTES: usize = 1024 * 1024;

/// `in-toto`-aligned runtime/test evidence record stored in `evidence.jsonl`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvidenceEnvelope {
    /// Envelope schema version (`1`).
    pub schema_version: u32,
    /// Requirement IDs covered by this evidence run.
    #[serde(default)]
    pub rule_ids: Vec<RequirementId>,
    /// Git commit SHA this evidence was produced against.
    pub git_sha: String,
    /// SHA-256 of canonical `spec.lock.json`.
    pub lock_sha256: String,
    /// SHA-256 of the executed command/argv specification.
    pub command_hash: String,
    /// Operating system identifier (e.g. `"linux"`, `"macos"`, `"windows"`).
    pub os: String,
    /// Strictly UTC RFC 3339 timestamp ending with `'Z'` (e.g. `"2026-12-31T19:00:00Z"`).
    pub timestamp_utc: String,
    /// Optional author handle of the code under test.
    #[serde(default)]
    pub author: Option<String>,
    /// Optional verifier handle/actor who ran verification.
    #[serde(default)]
    pub verifier: Option<String>,
    /// True if produced by a sealed holdout bundle (kept strictly separate from visible proof).
    #[serde(default)]
    pub is_holdout: bool,
    /// Three-valued verdict for this evidence entry.
    pub verdict: Verdict,
    /// Total positive assertions recorded.
    pub assertions_count: u64,
    /// Total skipped/ignored/xfail tests recorded.
    pub skipped_count: u64,
    /// Attempt number (`1`-based).
    #[serde(default = "default_attempt")]
    pub attempt: u32,
    /// Structured per-test-case results.
    #[serde(default)]
    pub test_cases: Vec<TestCaseResult>,
    /// Measured numeric metrics (e.g. latency, binary size, peak RSS).
    #[serde(default)]
    pub metrics: BTreeMap<String, f64>,
    /// Optional artifact SHA-256 hash verified by this run.
    #[serde(default)]
    pub artifact_sha256: Option<String>,
}

fn default_attempt() -> u32 {
    1
}

/// Errors emitted when reading or writing `evidence.jsonl`.
#[derive(Debug, Error)]
pub enum EvidenceError {
    #[error("line {line} exceeds max_line_bytes ({max_bytes})")]
    LineTooLong { line: usize, max_bytes: usize },
    #[error("malformed JSONL at line {line}: {message}")]
    MalformedLine { line: usize, message: String },
    #[error(
        "invalid UTC timestamp at line {line}: '{timestamp}' (must be RFC 3339 ending in 'Z')"
    )]
    InvalidUtcTimestamp { line: usize, timestamp: String },
    #[error("non-finite metric '{metric}' at line {line}")]
    NonFiniteMetric { line: usize, metric: String },
    #[error("XML DTD / DOCTYPE forbidden (XXE defense)")]
    XmlDtdForbidden,
    #[error("failed to parse {format} test report: {message}")]
    IngestParse {
        format: &'static str,
        message: String,
    },
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Validates that `ts` is a basic RFC 3339 UTC timestamp ending with `'Z'` (`YYYY-MM-DDTHH:MM:SS[.fff]Z`).
pub fn is_valid_utc_timestamp(ts: &str) -> bool {
    if !ts.ends_with('Z') || ts.len() < 20 {
        return false;
    }
    let bytes = ts.as_bytes();
    bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes[10] == b'T'
        && bytes[13] == b':'
        && bytes[16] == b':'
        && ts
            .get(0..4)
            .is_some_and(|s| s.bytes().all(|b| b.is_ascii_digit()))
        && ts
            .get(5..7)
            .is_some_and(|s| s.bytes().all(|b| b.is_ascii_digit()))
        && ts
            .get(8..10)
            .is_some_and(|s| s.bytes().all(|b| b.is_ascii_digit()))
        && ts
            .get(11..13)
            .is_some_and(|s| s.bytes().all(|b| b.is_ascii_digit()))
        && ts
            .get(14..16)
            .is_some_and(|s| s.bytes().all(|b| b.is_ascii_digit()))
        && ts
            .get(17..19)
            .is_some_and(|s| s.bytes().all(|b| b.is_ascii_digit()))
}

/// Reads `evidence.jsonl` line by line with a strict per-line cap and rejects malformed trailing lines.
pub fn read_jsonl_stream<R: BufRead>(
    mut reader: R,
    max_line_bytes: usize,
) -> Result<Vec<EvidenceEnvelope>, EvidenceError> {
    let mut envelopes = Vec::new();
    let mut buf = Vec::new();
    let mut line_no: usize = 0;

    loop {
        buf.clear();
        let mut read_total = 0usize;
        loop {
            let available = reader.fill_buf()?;
            if available.is_empty() {
                break;
            }
            if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
                let take = nl_pos + 1;
                if read_total + take > max_line_bytes {
                    return Err(EvidenceError::LineTooLong {
                        line: line_no + 1,
                        max_bytes: max_line_bytes,
                    });
                }
                buf.extend_from_slice(&available[..take]);
                reader.consume(take);
                break;
            } else {
                let len = available.len();
                if read_total + len > max_line_bytes {
                    return Err(EvidenceError::LineTooLong {
                        line: line_no + 1,
                        max_bytes: max_line_bytes,
                    });
                }
                buf.extend_from_slice(available);
                reader.consume(len);
                read_total += len;
            }
        }

        if buf.is_empty() {
            break;
        }
        line_no += 1;

        let line_str = std::str::from_utf8(&buf).map_err(|e| EvidenceError::MalformedLine {
            line: line_no,
            message: format!("invalid UTF-8: {e}"),
        })?;
        let trimmed = line_str.trim();
        if trimmed.is_empty() {
            continue;
        }

        let env: EvidenceEnvelope =
            serde_json::from_str(trimmed).map_err(|e| EvidenceError::MalformedLine {
                line: line_no,
                message: e.to_string(),
            })?;

        if !is_valid_utc_timestamp(&env.timestamp_utc) {
            return Err(EvidenceError::InvalidUtcTimestamp {
                line: line_no,
                timestamp: env.timestamp_utc,
            });
        }
        for (k, v) in &env.metrics {
            if !v.is_finite() {
                return Err(EvidenceError::NonFiniteMetric {
                    line: line_no,
                    metric: k.clone(),
                });
            }
        }
        envelopes.push(env);
    }

    Ok(envelopes)
}

/// Writes `EvidenceEnvelope` records as LF-delimited JSONL after redacting secrets.
pub fn write_jsonl_stream<W: Write>(
    mut writer: W,
    envelopes: &[EvidenceEnvelope],
) -> Result<(), EvidenceError> {
    for (idx, env) in envelopes.iter().enumerate() {
        let line_no = idx + 1;
        if !is_valid_utc_timestamp(&env.timestamp_utc) {
            return Err(EvidenceError::InvalidUtcTimestamp {
                line: line_no,
                timestamp: env.timestamp_utc.clone(),
            });
        }
        for (k, v) in &env.metrics {
            if !v.is_finite() {
                return Err(EvidenceError::NonFiniteMetric {
                    line: line_no,
                    metric: k.clone(),
                });
            }
        }

        let mut sanitized = env.clone();
        for tc in &mut sanitized.test_cases {
            if let Some(msg) = &tc.message {
                tc.message = Some(redact_secrets(msg).0);
            }
        }

        let json = serde_json::to_string(&sanitized).map_err(|e| EvidenceError::MalformedLine {
            line: line_no,
            message: e.to_string(),
        })?;
        writer.write_all(json.as_bytes())?;
        writer.write_all(b"\n")?;
    }
    Ok(())
}
