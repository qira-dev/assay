//! Crash-safe atomic lock writes (`same_parent_dir`, `0600` on Unix, `sync_all`, rename, parent `fsync`)
//! and RAII advisory lockfile for concurrent `assay lock` runs.

use crate::lock::LockError;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// RAII advisory lockfile guard preventing concurrent `assay lock` writes.
#[derive(Debug)]
pub struct AdvisoryLockGuard {
    lock_path: PathBuf,
}

impl AdvisoryLockGuard {
    /// Acquires an exclusive advisory lockfile `<target>.lock` using atomic `create_new`.
    pub fn acquire(target: &Path) -> Result<Self, LockError> {
        let mut lock_os = target.as_os_str().to_os_string();
        lock_os.push(".lock");
        let lock_path = PathBuf::from(lock_os);

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        let mut f = opts.open(&lock_path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                LockError::LockContention {
                    path: lock_path.display().to_string(),
                }
            } else {
                LockError::Io {
                    path: lock_path.display().to_string(),
                    source: e,
                }
            }
        })?;
        let _ = writeln!(f, "pid={}", std::process::id());
        let _ = f.sync_all();

        Ok(Self { lock_path })
    }

    /// Returns the path of the held lockfile.
    pub fn path(&self) -> &Path {
        &self.lock_path
    }
}

impl Drop for AdvisoryLockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.lock_path);
    }
}

/// Atomically writes `bytes` to `target` using a temporary file in the **same parent directory**
/// (`B13_Q099`), `0600` mode on Unix, `sync_all()`, atomic `rename()`, and Unix parent dir `fsync()`.
pub fn write_atomic(target: &Path, bytes: &[u8]) -> Result<(), LockError> {
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "spec.lock.json".to_owned());

    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts.open(&tmp_path).map_err(|e| LockError::Io {
        path: tmp_path.display().to_string(),
        source: e,
    })?;

    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(LockError::Io {
            path: tmp_path.display().to_string(),
            source: e,
        });
    }
    drop(file);

    if let Err(e) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(LockError::Io {
            path: target.display().to_string(),
            source: e,
        });
    }

    #[cfg(unix)]
    {
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
    }

    Ok(())
}

/// Returns `true` if `path` looks like an orphan atomic-write temporary file (`.<name>.tmp.*`).
pub fn is_orphan_tmp(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    name.starts_with('.') && name.contains(".tmp.")
}
