//! Hardened read-only `git` diff helper (`in_gate_cli_wires`, `B16_Q097`).
//!
//! Enforces `harden_git` (`B09_Q097`), `nul_delimited_z` (`B12_Q097`), `allowlist_minimal`
//! (`B13_Q098`), option-injection rejection (`-` ref prefix), and shallow-clone missing
//! merge-base -> `INCONCLUSIVE` (`EXIT_INCONCLUSIVE = 2`, `B12_Q098`).

use crate::runner::apply_minimal_env;
use assay_core::{ErrorCode, ExitCode, PathGuardError, RepoPathGuard, DEFAULT_MAX_FILE_BYTES};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use thiserror::Error;

/// Typed request for changed files between git refs or staged index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitDiffRequest {
    /// Repository root directory (validated via `RepoPathGuard`).
    pub repo_root: PathBuf,
    /// Base git revision (ignored when `staged == true`).
    pub base: Option<String>,
    /// Optional head git revision (defaults to working tree when `None`).
    pub head: Option<String>,
    /// If `true`, inspect staged changes (`--cached`).
    pub staged: bool,
}

/// Outcome of a hardened `git diff --name-only -z` invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitDiffOutcome {
    /// Successfully resolved changed repository-relative paths.
    Files(Vec<PathBuf>),
    /// Shallow clone or missing merge-base/revision -> `INCONCLUSIVE` (`B12_Q098`).
    Inconclusive { reason: String, exit_code: ExitCode },
}

/// Errors returned by `assay-gate::git`.
#[derive(Debug, Error)]
pub enum GitError {
    #[error("{code}: invalid git reference '{reference}' ({reason})")]
    InvalidRef {
        code: ErrorCode,
        reference: String,
        reason: &'static str,
    },
    #[error("path guard error: {0}")]
    PathGuard(#[from] PathGuardError),
    #[error("failed to execute git: {0}")]
    Io(#[from] std::io::Error),
}

/// Validates a git ref against option injection (`-` prefix), null bytes, and whitespace.
pub fn validate_git_ref(reference: &str) -> Result<&str, GitError> {
    let trimmed = reference.trim();
    if trimmed.is_empty() {
        return Err(GitError::InvalidRef {
            code: ErrorCode::AsE040,
            reference: reference.to_owned(),
            reason: "empty reference",
        });
    }
    if trimmed.starts_with('-') {
        return Err(GitError::InvalidRef {
            code: ErrorCode::AsE040,
            reference: reference.to_owned(),
            reason: "git reference must not start with '-'",
        });
    }
    if trimmed.contains('\0') || trimmed.chars().any(char::is_whitespace) {
        return Err(GitError::InvalidRef {
            code: ErrorCode::AsE040,
            reference: reference.to_owned(),
            reason: "git reference contains NUL or whitespace",
        });
    }
    Ok(trimmed)
}

/// Runs hardened argv-only `git diff --name-only -z` and returns changed paths or `Inconclusive`.
pub fn changed_files(req: &GitDiffRequest) -> Result<GitDiffOutcome, GitError> {
    let guard = RepoPathGuard::new(&req.repo_root, DEFAULT_MAX_FILE_BYTES)?;
    let mut cmd = build_hardened_git(guard.root());

    cmd.args([
        "diff",
        "--name-only",
        "-z",
        "--no-ext-diff",
        "--no-textconv",
        "--no-color",
    ]);

    if req.staged {
        cmd.arg("--cached");
    } else if let Some(base) = &req.base {
        let base_ref = validate_git_ref(base)?;
        if let Some(head) = &req.head {
            let head_ref = validate_git_ref(head)?;
            cmd.arg(format!("{base_ref}...{head_ref}"));
        } else {
            cmd.arg(base_ref);
        }
    }

    // Explicit `--` separator before any pathspecs.
    cmd.arg("--");

    let output = cmd.output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        let lower = stderr.to_ascii_lowercase();
        if lower.contains("no merge base")
            || lower.contains("unknown revision")
            || lower.contains("bad revision")
            || lower.contains("ambiguous argument")
            || lower.contains("shallow")
            || lower.contains("not a git repository")
        {
            return Ok(GitDiffOutcome::Inconclusive {
                reason: if stderr.is_empty() {
                    "git diff could not resolve base/merge-base (shallow clone or missing ref)"
                        .to_owned()
                } else {
                    stderr
                },
                exit_code: ExitCode::Inconclusive,
            });
        }
        return Ok(GitDiffOutcome::Inconclusive {
            reason: format!("git diff exited with {}: {stderr}", output.status),
            exit_code: ExitCode::Inconclusive,
        });
    }

    let files = parse_nul_delimited_paths(&output.stdout);
    Ok(GitDiffOutcome::Files(files))
}

/// Resolves the current `HEAD` commit SHA using hardened argv-only `git rev-parse HEAD`.
pub fn head_sha(repo_root: &Path) -> Result<Option<String>, GitError> {
    let guard = RepoPathGuard::new(repo_root, DEFAULT_MAX_FILE_BYTES)?;
    let mut cmd = build_hardened_git(guard.root());
    cmd.args(["rev-parse", "HEAD"]);
    let output = cmd.output()?;
    if !output.status.success() {
        return Ok(None);
    }
    let sha = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if sha.is_empty() {
        Ok(None)
    } else {
        Ok(Some(sha))
    }
}

/// Parses `git -z` NUL-delimited byte output into `Vec<PathBuf>`.
pub fn parse_nul_delimited_paths(raw: &[u8]) -> Vec<PathBuf> {
    raw.split(|&b| b == 0)
        .filter(|slice| !slice.is_empty())
        .map(|slice| PathBuf::from(String::from_utf8_lossy(slice).into_owned()))
        .collect()
}

fn build_hardened_git(repo_root: &Path) -> Command {
    let mut cmd = Command::new("git");
    apply_minimal_env(&mut cmd);
    cmd.env("GIT_OPTIONAL_LOCKS", "0")
        .current_dir(repo_root)
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.quotepath=false",
            "-c",
            "diff.external=",
            "--no-pager",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}
