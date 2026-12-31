//! Canonical text normalization (`NFC` + `LF`) and SHA-256 hashing.

use crate::codes::ErrorCode;
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;
use unicode_normalization::UnicodeNormalization;

/// Errors emitted during text decoding or canonical JSON hashing.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum NormalizeError {
    /// Input begins with a UTF-16 or UTF-32 byte-order mark.
    #[error("{code}: unsupported text encoding ({encoding}); expected UTF-8")]
    UnsupportedEncoding {
        /// Associated stable error code (`AS-E001`).
        code: ErrorCode,
        /// Detected encoding label.
        encoding: &'static str,
    },
    /// Input bytes are not valid UTF-8.
    #[error("{code}: invalid UTF-8 input")]
    InvalidUtf8 {
        /// Associated stable error code (`AS-E001`).
        code: ErrorCode,
    },
    /// Canonical JSON contains a non-finite float (`NaN`, `Infinity`, `-Infinity`).
    #[error("{code}: non-finite float is forbidden in canonical JSON")]
    NonFiniteFloat {
        /// Associated stable error code (`AS-E004`).
        code: ErrorCode,
    },
}

/// Decodes raw bytes as UTF-8, rejecting UTF-16/UTF-32 BOMs and stripping a leading UTF-8 BOM.
pub fn decode_utf8_strip_bom(bytes: &[u8]) -> Result<&str, NormalizeError> {
    if bytes.starts_with(&[0x00, 0x00, 0xFE, 0xFF]) {
        return Err(NormalizeError::UnsupportedEncoding {
            code: ErrorCode::AsE001,
            encoding: "UTF-32BE",
        });
    }
    if bytes.starts_with(&[0xFF, 0xFE, 0x00, 0x00]) {
        return Err(NormalizeError::UnsupportedEncoding {
            code: ErrorCode::AsE001,
            encoding: "UTF-32LE",
        });
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        return Err(NormalizeError::UnsupportedEncoding {
            code: ErrorCode::AsE001,
            encoding: "UTF-16BE",
        });
    }
    if bytes.starts_with(&[0xFF, 0xFE]) {
        return Err(NormalizeError::UnsupportedEncoding {
            code: ErrorCode::AsE001,
            encoding: "UTF-16LE",
        });
    }
    let trimmed = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    std::str::from_utf8(trimmed).map_err(|_| NormalizeError::InvalidUtf8 {
        code: ErrorCode::AsE001,
    })
}

/// Normalizes text to `NFC`, converts `\r\n` and `\r` to `\n`, and trims trailing horizontal whitespace per line.
pub fn normalize_text(input: &str) -> String {
    let lf = input.replace("\r\n", "\n").replace('\r', "\n");
    let nfc: String = lf.nfc().collect();
    let lines: Vec<&str> = nfc
        .split('\n')
        .map(|line| line.trim_end_matches([' ', '\t']))
        .collect();
    lines.join("\n")
}

/// Computes lowercase hex-encoded SHA-256 of arbitrary bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(digest)
}

/// Serializes a JSON value with recursively sorted object keys and no insignificant whitespace.
/// Rejects non-finite floats (`NaN`, `Infinity`, `-Infinity`).
pub fn canonical_json(value: &Value) -> Result<String, NormalizeError> {
    let mut out = String::new();
    write_canonical(value, &mut out)?;
    Ok(out)
}

/// Computes lowercase hex-encoded SHA-256 of a canonical JSON serialization.
pub fn canonical_json_sha256(value: &Value) -> Result<String, NormalizeError> {
    let s = canonical_json(value)?;
    Ok(sha256_hex(s.as_bytes()))
}

fn write_canonical(value: &Value, out: &mut String) -> Result<(), NormalizeError> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(f) = n.as_f64() {
                if !f.is_finite() {
                    return Err(NormalizeError::NonFiniteFloat {
                        code: ErrorCode::AsE004,
                    });
                }
            }
            out.push_str(&n.to_string());
        }
        Value::String(s) => {
            let encoded = serde_json::to_string(s).map_err(|_| NormalizeError::NonFiniteFloat {
                code: ErrorCode::AsE004,
            })?;
            out.push_str(&encoded);
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for (i, key) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                let k_enc =
                    serde_json::to_string(key).map_err(|_| NormalizeError::NonFiniteFloat {
                        code: ErrorCode::AsE004,
                    })?;
                out.push_str(&k_enc);
                out.push(':');
                if let Some(v) = map.get(*key) {
                    write_canonical(v, out)?;
                }
            }
            out.push('}');
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn crlf_and_lf_normalize_identically() {
        assert_eq!(
            normalize_text("hello  \r\nworld\t\rline3"),
            normalize_text("hello\nworld\nline3")
        );
    }

    #[test]
    fn nfc_normalization_unifies_combining_marks() {
        let composed = "\u{00E9}"; // é
        let decomposed = "e\u{0301}"; // e + combining acute
        assert_eq!(normalize_text(composed), normalize_text(decomposed));
    }

    #[test]
    fn strips_utf8_bom_and_rejects_utf16() {
        let bom_utf8 = b"\xEF\xBB\xBFhello";
        assert_eq!(decode_utf8_strip_bom(bom_utf8).unwrap(), "hello");
        assert!(decode_utf8_strip_bom(b"\xFF\xFEh\x00").is_err());
        assert!(decode_utf8_strip_bom(b"\xFE\xFF\x00h").is_err());
        assert!(decode_utf8_strip_bom(b"\xFF\xFE\x00\x00").is_err());
        assert!(decode_utf8_strip_bom(b"\x00\x00\xFE\xFF").is_err());
    }

    #[test]
    fn canonical_json_hash_is_key_order_independent() {
        let a = json!({"b": 1, "a": {"y": true, "x": [1, 2]}});
        let b = json!({"a": {"x": [1, 2], "y": true}, "b": 1});
        assert_eq!(
            canonical_json_sha256(&a).unwrap(),
            canonical_json_sha256(&b).unwrap()
        );
    }
}
