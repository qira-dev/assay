//! Repository-root containment, symlink-escape, `.env`, special-file, and size guard.
//!
//! `RepoPathGuard` remains inside `assay-core` using `std::path`/`std::fs` (zero subprocess or network access).

use crate::codes::ErrorCode;
use crate::normalize::{decode_utf8_strip_bom, NormalizeError};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use thiserror::Error;

/// Default maximum readable file size (`10 MiB`).
pub const DEFAULT_MAX_FILE_BYTES: u64 = 10 * 1024 * 1024;

/// Errors returned by [`RepoPathGuard`].
#[derive(Debug, Error)]
pub enum PathGuardError {
    /// Path contained a null byte, `..` escape, or resolved outside the repository root.
    #[error("{code}: forbidden path `{path}` ({reason})")]
    Forbidden {
        /// Associated stable error code (`AS-E040`).
        code: ErrorCode,
        /// Rejected path description.
        path: String,
        /// Rejection reason.
        reason: &'static str,
    },
    /// File exceeded `max_file_bytes` or contained invalid UTF-8 / unsupported encoding.
    #[error("{code}: rejected file `{path}` ({reason})")]
    ContentRejected {
        /// Associated stable error code (`AS-E001`).
        code: ErrorCode,
        /// Rejected file path.
        path: String,
        /// Rejection reason.
        reason: String,
    },
    /// Underlying filesystem error.
    #[error("{code}: I/O error on `{path}`: {source}")]
    Io {
        /// Associated stable error code (`AS-E040`).
        code: ErrorCode,
        /// Target path.
        path: String,
        /// Source I/O error.
        source: std::io::Error,
    },
}

/// Enforces repository-root containment and safe file reads.
#[derive(Debug, Clone)]
pub struct RepoPathGuard {
    root: PathBuf,
    max_file_bytes: u64,
}

impl RepoPathGuard {
    /// Creates a new guard anchored at `root` with `max_file_bytes` cap.
    pub fn new(root: &Path, max_file_bytes: u64) -> Result<Self, PathGuardError> {
        let canonical = fs::canonicalize(root).map_err(|e| PathGuardError::Io {
            code: ErrorCode::AsE040,
            path: root.display().to_string(),
            source: e,
        })?;
        Ok(Self {
            root: canonical,
            max_file_bytes,
        })
    }

    /// Returns the canonical repository root path.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Returns the configured file size cap in bytes.
    pub const fn max_file_bytes(&self) -> u64 {
        self.max_file_bytes
    }

    /// Returns `true` if `path` refers to a `.env`, `.env.*`, or `.envrc` file (case-insensitive, never read).
    pub fn is_env_file(path: &Path) -> bool {
        let Some(raw_name) = path.file_name() else {
            return false;
        };
        let lower = raw_name.to_string_lossy().to_ascii_lowercase();
        lower == ".env" || lower.starts_with(".env.") || lower == ".envrc"
    }

    /// Validates that `candidate` is free of null bytes, `..` traversal, `.env`, and escapes outside `root`.
    pub fn resolve(&self, candidate: &Path) -> Result<PathBuf, PathGuardError> {
        let raw = candidate.to_string_lossy();
        if raw.contains('\0') {
            return Err(PathGuardError::Forbidden {
                code: ErrorCode::AsE040,
                path: raw.into_owned(),
                reason: "null byte in path",
            });
        }
        if candidate
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        {
            return Err(PathGuardError::Forbidden {
                code: ErrorCode::AsE040,
                path: raw.into_owned(),
                reason: "parent traversal (`..`) rejected",
            });
        }
        if Self::is_env_file(candidate) {
            return Err(PathGuardError::Forbidden {
                code: ErrorCode::AsE040,
                path: raw.into_owned(),
                reason: ".env files are never read",
            });
        }
        let joined = if candidate.is_absolute() {
            candidate.to_path_buf()
        } else {
            self.root.join(candidate)
        };
        let canonical = fs::canonicalize(&joined).map_err(|e| PathGuardError::Io {
            code: ErrorCode::AsE040,
            path: raw.as_ref().to_owned(),
            source: e,
        })?;
        if !canonical.starts_with(&self.root) {
            return Err(PathGuardError::Forbidden {
                code: ErrorCode::AsE040,
                path: raw.into_owned(),
                reason: "resolved path escapes repository root",
            });
        }
        if Self::is_env_file(&canonical) {
            return Err(PathGuardError::Forbidden {
                code: ErrorCode::AsE040,
                path: raw.into_owned(),
                reason: "symlink target is a .env file",
            });
        }
        Ok(canonical)
    }

    /// Safely reads a regular UTF-8 file inside the repository root up to `max_file_bytes`.
    pub fn read_utf8(&self, candidate: &Path) -> Result<String, PathGuardError> {
        let resolved = self.resolve(candidate)?;
        let file = fs::File::open(&resolved).map_err(|e| PathGuardError::Io {
            code: ErrorCode::AsE040,
            path: candidate.display().to_string(),
            source: e,
        })?;
        let meta = file.metadata().map_err(|e| PathGuardError::Io {
            code: ErrorCode::AsE040,
            path: candidate.display().to_string(),
            source: e,
        })?;
        if !meta.file_type().is_file() {
            return Err(PathGuardError::Forbidden {
                code: ErrorCode::AsE040,
                path: candidate.display().to_string(),
                reason: "not a regular file",
            });
        }
        if meta.len() > self.max_file_bytes {
            return Err(PathGuardError::ContentRejected {
                code: ErrorCode::AsE001,
                path: candidate.display().to_string(),
                reason: format!(
                    "file size {} exceeds max_file_bytes {}",
                    meta.len(),
                    self.max_file_bytes
                ),
            });
        }
        let mut bytes = Vec::new();
        file.take(self.max_file_bytes.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|e| PathGuardError::Io {
                code: ErrorCode::AsE040,
                path: candidate.display().to_string(),
                source: e,
            })?;
        if bytes.len() as u64 > self.max_file_bytes {
            return Err(PathGuardError::ContentRejected {
                code: ErrorCode::AsE001,
                path: candidate.display().to_string(),
                reason: format!(
                    "file grew beyond max_file_bytes {} during read",
                    self.max_file_bytes
                ),
            });
        }
        let text = decode_utf8_strip_bom(&bytes).map_err(|e: NormalizeError| {
            PathGuardError::ContentRejected {
                code: ErrorCode::AsE001,
                path: candidate.display().to_string(),
                reason: e.to_string(),
            }
        })?;
        Ok(text.to_owned())
    }

    /// Returns a POSIX-slash repository-relative path string for deterministic reporting.
    pub fn relative_posix(&self, resolved: &Path) -> Result<String, PathGuardError> {
        let rel = resolved
            .strip_prefix(&self.root)
            .map_err(|_| PathGuardError::Forbidden {
                code: ErrorCode::AsE040,
                path: resolved.display().to_string(),
                reason: "path outside repository root",
            })?;
        let parts: Vec<String> = rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect();
        Ok(parts.join("/"))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("assay_core_guard_{name}_{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn rejects_traversal_env_and_null_bytes() {
        let root = temp_dir("basic");
        let guard = RepoPathGuard::new(&root, DEFAULT_MAX_FILE_BYTES).unwrap();
        assert!(guard.resolve(Path::new("../secret")).is_err());
        assert!(guard.resolve(Path::new("sub/../../etc/passwd")).is_err());
        assert!(guard.resolve(Path::new(".env")).is_err());
        assert!(guard.resolve(Path::new(".env.local")).is_err());
        assert!(guard.resolve(Path::new(".ENV")).is_err());
        assert!(guard.resolve(Path::new(".Env.production")).is_err());
        assert!(guard.resolve(Path::new(".envrc")).is_err());
        assert!(guard.resolve(Path::new(".ENVRC")).is_err());
        assert!(guard.resolve(Path::new("bad\0name.txt")).is_err());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn reads_valid_utf8_and_enforces_size_cap() {
        let root = temp_dir("read");
        let file = root.join("ok.md");
        fs::write(&file, b"\xEF\xBB\xBFhello assay").unwrap();
        let guard = RepoPathGuard::new(&root, 64).unwrap();
        assert_eq!(guard.read_utf8(Path::new("ok.md")).unwrap(), "hello assay");

        let big = root.join("big.md");
        fs::write(&big, vec![b'a'; 128]).unwrap();
        assert!(guard.read_utf8(Path::new("big.md")).is_err());
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_escape_outside_root() {
        let root = temp_dir("sym_root");
        let outside = temp_dir("sym_out");
        let secret = outside.join("secret.txt");
        fs::write(&secret, "nope").unwrap();
        let link = root.join("escape.txt");
        std::os::unix::fs::symlink(&secret, &link).unwrap();
        let guard = RepoPathGuard::new(&root, DEFAULT_MAX_FILE_BYTES).unwrap();
        assert!(guard.resolve(Path::new("escape.txt")).is_err());
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
    }
}
