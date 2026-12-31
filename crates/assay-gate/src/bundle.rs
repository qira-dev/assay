//! Offline reproducible `.tar.gz` evidence/spec bundle export & `MANIFEST.sha256` verification.

use assay_core::{sha256_hex, ErrorCode};
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use tar::{Archive, Builder, Header};
use thiserror::Error;

/// Name of the SHA-256 manifest file inside every offline bundle.
pub const MANIFEST_FILENAME: &str = "MANIFEST.sha256";

/// Errors emitted during bundle export or verification.
#[derive(Debug, Error)]
pub enum BundleError {
    #[error("{code}: unsafe archive member path '{path}'")]
    UnsafePath { code: ErrorCode, path: String },
    #[error("{code}: bundle missing {MANIFEST_FILENAME}")]
    MissingManifest { code: ErrorCode },
    #[error("{code}: hash mismatch for '{path}' (expected {expected}, observed {actual})")]
    HashMismatch {
        code: ErrorCode,
        path: String,
        expected: String,
        actual: String,
    },
    #[error("{code}: manifest entry '{path}' missing from archive")]
    MissingEntry { code: ErrorCode, path: String },
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Summary returned after verifying an offline bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleVerifyReport {
    /// Verified member count (excluding `MANIFEST.sha256`).
    pub verified_files: usize,
    /// Map of member path -> verified SHA-256.
    pub hashes: BTreeMap<String, String>,
}

fn validate_member_path(path: &str) -> Result<(), BundleError> {
    if path.is_empty()
        || path.starts_with('/')
        || path.starts_with('\\')
        || path.contains('\0')
        || path.split(['/', '\\']).any(|seg| seg == "..")
    {
        return Err(BundleError::UnsafePath {
            code: ErrorCode::AsE040,
            path: path.to_owned(),
        });
    }
    Ok(())
}

/// Exports a deterministic `.tar.gz` bundle containing all entries plus `MANIFEST.sha256`.
pub fn export_offline_bundle(
    entries: &BTreeMap<String, Vec<u8>>,
    out_tar_gz: &Path,
) -> Result<String, BundleError> {
    for path in entries.keys() {
        validate_member_path(path)?;
    }

    let mut manifest = String::new();
    for (path, data) in entries {
        let hash = sha256_hex(data);
        manifest.push_str(&format!("{hash}  {path}\n"));
    }

    let file = File::create(out_tar_gz)?;
    let encoder = GzEncoder::new(file, Compression::default());
    let mut builder = Builder::new(encoder);

    // Write sorted entries with deterministic zeroed metadata.
    for (path, data) in entries {
        append_deterministic(&mut builder, path, data)?;
    }
    append_deterministic(&mut builder, MANIFEST_FILENAME, manifest.as_bytes())?;

    let encoder = builder.into_inner()?;
    encoder.finish()?;

    let archive_bytes = std::fs::read(out_tar_gz)?;
    Ok(sha256_hex(&archive_bytes))
}

fn append_deterministic<W: std::io::Write>(
    builder: &mut Builder<W>,
    path: &str,
    data: &[u8],
) -> std::io::Result<()> {
    let mut header = Header::new_gnu();
    header.set_size(data.len() as u64);
    header.set_mode(0o644);
    header.set_uid(0);
    header.set_gid(0);
    header.set_mtime(0);
    header.set_cksum();
    builder.append_data(&mut header, path, data)
}

/// Verifies an offline `.tar.gz` bundle against its embedded `MANIFEST.sha256`.
pub fn verify_offline_bundle(tar_gz: &Path) -> Result<BundleVerifyReport, BundleError> {
    let file = File::open(tar_gz)?;
    let decoder = GzDecoder::new(file);
    let mut archive = Archive::new(decoder);

    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut manifest_text: Option<String> = None;

    for entry in archive.entries()? {
        let mut entry = entry?;
        let path = entry.path()?.to_string_lossy().replace('\\', "/");
        validate_member_path(&path)?;
        let mut data = Vec::new();
        entry.read_to_end(&mut data)?;
        if path == MANIFEST_FILENAME {
            manifest_text = Some(String::from_utf8_lossy(&data).into_owned());
        } else {
            files.insert(path, data);
        }
    }

    let manifest = manifest_text.ok_or(BundleError::MissingManifest {
        code: ErrorCode::AsE010,
    })?;

    let mut verified = BTreeMap::new();
    for line in manifest.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((expected_hash, member_path)) = trimmed.split_once("  ") else {
            continue;
        };
        let Some(data) = files.get(member_path) else {
            return Err(BundleError::MissingEntry {
                code: ErrorCode::AsE010,
                path: member_path.to_owned(),
            });
        };
        let actual_hash = sha256_hex(data);
        if !actual_hash.eq_ignore_ascii_case(expected_hash) {
            return Err(BundleError::HashMismatch {
                code: ErrorCode::AsE010,
                path: member_path.to_owned(),
                expected: expected_hash.to_owned(),
                actual: actual_hash,
            });
        }
        verified.insert(member_path.to_owned(), actual_hash);
    }

    Ok(BundleVerifyReport {
        verified_files: verified.len(),
        hashes: verified,
    })
}
