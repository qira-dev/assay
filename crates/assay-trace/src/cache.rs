//! Content-addressed AST trace cache under `.assay/cache/`.
//!
//! Keyed by `(file_sha256, grammar_version, options_hash, assay_version)`.
//! Writes atomically via same-directory temp file + `sync_all` + `rename`,
//! and gracefully skips writes on read-only (`:ro`) mounts (`skip_cache_read_only`, `B12_Q099`).

use crate::extract::FileTraceResult;
use assay_core::sha256_hex;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static CACHE_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

const ASSAY_TRACE_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CacheEnvelope {
    assay_version: String,
    options_hash: String,
    result: FileTraceResult,
}

/// Result of attempting to persist a cache entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheWriteOutcome {
    /// Entry was atomically persisted.
    Written,
    /// Cache directory is read-only or not writable; write was gracefully skipped.
    SkippedReadOnly,
}

/// Content-addressed disk cache for `FileTraceResult`.
#[derive(Debug, Clone)]
pub struct TraceCache {
    cache_dir: PathBuf,
}

impl TraceCache {
    /// Creates a cache handle rooted at `<repo_root>/.assay/cache`.
    pub fn for_repo(repo_root: &Path) -> Self {
        Self {
            cache_dir: repo_root.join(".assay").join("cache"),
        }
    }

    /// Creates a cache handle pointing at an explicit directory.
    pub fn new(cache_dir: PathBuf) -> Self {
        Self { cache_dir }
    }

    /// Returns the underlying cache directory path.
    pub fn dir(&self) -> &Path {
        &self.cache_dir
    }

    fn entry_path(&self, file_sha256: &str, grammar_version: &str, options_hash: &str) -> PathBuf {
        let composite = sha256_hex(
            format!("{file_sha256}\0{grammar_version}\0{options_hash}\0{ASSAY_TRACE_VERSION}")
                .as_bytes(),
        );
        self.cache_dir.join(format!("{composite}.json"))
    }

    /// Reads a cached `FileTraceResult` if all composite key components match; treats corrupt or
    /// stale entries as misses.
    pub fn get(
        &self,
        file_sha256: &str,
        grammar_version: &str,
        options_hash: &str,
    ) -> Option<FileTraceResult> {
        let path = self.entry_path(file_sha256, grammar_version, options_hash);
        let bytes = fs::read(path).ok()?;
        let env: CacheEnvelope = serde_json::from_slice(&bytes).ok()?;
        if env.assay_version == ASSAY_TRACE_VERSION
            && env.options_hash == options_hash
            && env.result.file_sha256 == file_sha256
            && env.result.grammar_version == grammar_version
        {
            Some(env.result)
        } else {
            None
        }
    }

    /// Atomically writes a cache entry, gracefully skipping read-only mounts (`B12_Q099`).
    pub fn put(
        &self,
        file_sha256: &str,
        grammar_version: &str,
        options_hash: &str,
        result: &FileTraceResult,
    ) -> std::io::Result<CacheWriteOutcome> {
        if let Err(e) = fs::create_dir_all(&self.cache_dir) {
            if is_read_only_or_permission(&e) {
                return Ok(CacheWriteOutcome::SkippedReadOnly);
            }
            return Err(e);
        }

        let target = self.entry_path(file_sha256, grammar_version, options_hash);
        let seq = CACHE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = self
            .cache_dir
            .join(format!(".cache.tmp.{}.{seq}", std::process::id()));

        let env = CacheEnvelope {
            assay_version: ASSAY_TRACE_VERSION.to_owned(),
            options_hash: options_hash.to_owned(),
            result: result.clone(),
        };
        let payload = serde_json::to_vec(&env)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        let mut f = match opts.open(&tmp) {
            Ok(file) => file,
            Err(e) if is_read_only_or_permission(&e) => {
                return Ok(CacheWriteOutcome::SkippedReadOnly);
            }
            Err(e) => return Err(e),
        };

        if let Err(e) = f.write_all(&payload).and_then(|()| f.sync_all()) {
            drop(f);
            let _ = fs::remove_file(&tmp);
            if is_read_only_or_permission(&e) {
                return Ok(CacheWriteOutcome::SkippedReadOnly);
            }
            return Err(e);
        }
        drop(f);

        if let Err(e) = fs::rename(&tmp, &target) {
            let _ = fs::remove_file(&tmp);
            if is_read_only_or_permission(&e) {
                return Ok(CacheWriteOutcome::SkippedReadOnly);
            }
            return Err(e);
        }

        Ok(CacheWriteOutcome::Written)
    }
}

fn is_read_only_or_permission(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::ReadOnlyFilesystem
    ) || matches!(err.raw_os_error(), Some(13 | 30))
}
