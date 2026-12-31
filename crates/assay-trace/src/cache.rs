//! Content-addressed AST trace cache under `.assay/cache/`.
//!
//! Keyed by `(file_sha256, grammar_version)`. Gracefully skips writes on read-only (`:ro`)
//! mounts without failing `assay check` (`skip_cache_read_only`, `B12_Q099`).

use crate::extract::FileTraceResult;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static CACHE_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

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

    fn entry_path(&self, file_sha256: &str, grammar_version: &str) -> PathBuf {
        let safe_ver: String = grammar_version
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '.' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        self.cache_dir
            .join(format!("{file_sha256}_{safe_ver}.json"))
    }

    /// Reads a cached `FileTraceResult` if present and valid; treats corrupt entries as misses.
    pub fn get(&self, file_sha256: &str, grammar_version: &str) -> Option<FileTraceResult> {
        let path = self.entry_path(file_sha256, grammar_version);
        let bytes = fs::read(path).ok()?;
        let parsed: FileTraceResult = serde_json::from_slice(&bytes).ok()?;
        if parsed.file_sha256 == file_sha256 && parsed.grammar_version == grammar_version {
            Some(parsed)
        } else {
            None
        }
    }

    /// Atomically writes a cache entry, gracefully skipping read-only mounts (`B12_Q099`).
    pub fn put(
        &self,
        file_sha256: &str,
        grammar_version: &str,
        result: &FileTraceResult,
    ) -> std::io::Result<CacheWriteOutcome> {
        if let Err(e) = fs::create_dir_all(&self.cache_dir) {
            if is_read_only_or_permission(&e) {
                return Ok(CacheWriteOutcome::SkippedReadOnly);
            }
            return Err(e);
        }

        let target = self.entry_path(file_sha256, grammar_version);
        let seq = CACHE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = self
            .cache_dir
            .join(format!(".cache.tmp.{}.{seq}", std::process::id()));

        let payload = serde_json::to_vec(result)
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

        if let Err(e) = f.write_all(&payload) {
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
