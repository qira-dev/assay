//! Argv-only subprocess runner (`FORBID-005`), `env_clear()` + `allowlist_minimal` (`B13_Q098`),
//! 2-thread concurrent stdout/stderr drain capped at `4 MiB` (`B07_Q098`), and timeout teardown.
//!
//! **Honest `network = false` note (`BLUEPRINT.md §5.6`, `DEF-014`):** On standard cross-OS
//! `std::process::Command`, `network_declared_disabled` is policy-declared / best-effort —
//! NOT kernel-enforced across Linux/macOS/Windows without OS-specific sandboxes.

use assay_core::{redact_secrets, ErrorCode};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};
use thiserror::Error;

/// Default maximum stdout/stderr capture size per stream (`4 MiB`, `B07_Q098`).
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 4 * 1024 * 1024;

/// Specification for executing an argv-only gate command.
#[derive(Debug, Clone)]
pub struct GateSpec {
    /// Executable name or path (never passed through a shell).
    pub exe: String,
    /// Explicit argument vector.
    pub args: Vec<String>,
    /// Optional working directory.
    pub cwd: Option<PathBuf>,
    /// Wall-clock timeout in milliseconds.
    pub timeout_ms: u64,
    /// Per-stream output cap in bytes (`4 MiB` default).
    pub max_output_bytes: usize,
    /// Optional bytes written to child `stdin` before immediately closing it.
    pub stdin_bytes: Option<Vec<u8>>,
    /// Policy-declared offline flag (best-effort on cross-OS `Command`; see module docs).
    pub network_declared_disabled: bool,
}

impl GateSpec {
    /// Creates a safe default `GateSpec` with `60s` timeout and `4 MiB` output cap.
    pub fn new(exe: impl Into<String>, args: Vec<String>) -> Self {
        Self {
            exe: exe.into(),
            args,
            cwd: None,
            timeout_ms: 60_000,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            stdin_bytes: None,
            network_declared_disabled: true,
        }
    }
}

/// Completed execution output from [`run_gate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateOutput {
    /// Exit code if the process exited normally.
    pub exit_code: Option<i32>,
    /// True if exit code was `0`.
    pub success: bool,
    /// Secret-redacted stdout (truncated if exceeding `max_output_bytes`).
    pub stdout: String,
    /// Secret-redacted stderr (truncated if exceeding `max_output_bytes`).
    pub stderr: String,
    /// True if stdout was truncated at `max_output_bytes`.
    pub stdout_truncated: bool,
    /// True if stderr was truncated at `max_output_bytes`.
    pub stderr_truncated: bool,
    /// Elapsed wall-clock duration in milliseconds.
    pub elapsed_ms: u64,
}

/// Errors emitted by [`run_gate`].
#[derive(Debug, Error)]
pub enum GateError {
    #[error("{code}: shell wrapper invocation rejected ('{exe}' {args:?})")]
    ShellWrapperRejected {
        code: ErrorCode,
        exe: String,
        args: Vec<String>,
    },
    #[error("{code}: gate timed out after {timeout_ms} ms")]
    Timeout { code: ErrorCode, timeout_ms: u64 },
    #[error("{code}: gate cancelled by signal")]
    Cancelled { code: ErrorCode },
    #[error("{code}: failed to spawn/run '{exe}': {source}")]
    Io {
        code: ErrorCode,
        exe: String,
        source: std::io::Error,
    },
}

/// Rejects shell-string wrappers (`sh -c`, `bash -ec`, `cmd /C`, `powershell -Command`),
/// wrapper trampolines (`env`, `busybox`, `wsl`, `nohup`, `sudo`, `doas`, `xargs`),
/// and inline code-eval interpreter invocations (`python -c`, `node -e`, `perl -e`, `ruby -e`,
/// `php -r`, `lua -e`, `osascript -e`, `awk`, `AS-E042`).
pub fn is_shell_wrapper(exe: &str, args: &[String]) -> bool {
    is_shell_wrapper_inner(exe, args, 0)
}

fn is_shell_wrapper_inner(exe: &str, args: &[String], depth: usize) -> bool {
    if depth > 4 {
        return true;
    }
    let base = std::path::Path::new(exe)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(exe)
        .to_ascii_lowercase();
    let base_no_exe = base.strip_suffix(".exe").unwrap_or(&base);

    let lower_args: Vec<String> = args.iter().map(|a| a.to_ascii_lowercase()).collect();

    // Unwrap trampoline binaries (e.g. `env sh -c ...`, `busybox sh -c ...`, `wsl bash -c ...`).
    if matches!(
        base_no_exe,
        "env" | "busybox" | "wsl" | "nohup" | "stdbuf" | "timeout" | "sudo" | "doas" | "xargs"
    ) {
        // Find first non-flag, non-VAR=VAL token and inspect it recursively; block bare trampolines
        // that invoke shells or inline evaluators.
        if matches!(base_no_exe, "sudo" | "doas" | "wsl") {
            return true;
        }
        if let Some((idx, next_exe)) = args
            .iter()
            .enumerate()
            .find(|(_, a)| !a.starts_with('-') && !a.contains('='))
        {
            return is_shell_wrapper_inner(next_exe, &args[idx + 1..], depth + 1);
        }
        return false;
    }

    match base_no_exe {
        "sh" | "bash" | "dash" | "zsh" | "ksh" | "ash" | "fish" | "csh" | "tcsh" => {
            lower_args.iter().any(|f| {
                f == "-c"
                    || f == "--command"
                    || (f.starts_with('-')
                        && !f.starts_with("--")
                        && f.len() > 1
                        && f[1..].bytes().all(|b| b.is_ascii_alphabetic())
                        && f.ends_with('c'))
            })
        }
        "cmd" => lower_args.iter().any(|f| f == "/c" || f == "/k"),
        "powershell" | "pwsh" => lower_args.iter().any(|f| {
            f == "-c"
                || f == "-command"
                || f == "-enc"
                || f == "-encodedcommand"
                || f == "-e"
                || f == "-ec"
        }),
        "python" | "python3" | "pypy" | "pypy3" => lower_args.iter().any(|f| f == "-c"),
        "node" | "nodejs" | "deno" | "bun" => lower_args
            .iter()
            .any(|f| f == "-e" || f == "--eval" || f == "-p" || f == "--print" || f == "eval"),
        "perl" | "ruby" | "lua" | "osascript" => {
            lower_args.iter().any(|f| f == "-e" || f == "--eval") || args.iter().any(|a| a == "-E")
        }
        "php" => lower_args.iter().any(|f| f == "-r"),
        "awk" | "gawk" | "mawk" | "nawk" => true,
        _ => false,
    }
}

/// Clears child environment and copies ONLY the minimal safe allowlist (`allowlist_minimal`, `B13_Q098`).
pub fn apply_minimal_env(cmd: &mut Command) {
    cmd.env_clear();
    #[cfg(unix)]
    const ALLOW: &[&str] = &["PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "TZ"];
    #[cfg(windows)]
    const ALLOW: &[&str] = &[
        "PATH",
        "Path",
        "SYSTEMROOT",
        "SystemRoot",
        "COMSPEC",
        "ComSpec",
        "TEMP",
        "TMP",
        "PATHEXT",
        "WINDIR",
        "USERPROFILE",
    ];
    for key in ALLOW {
        if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        }
    }
}

/// Executes an argv-only gate command with minimal env, concurrent 2-thread output draining, and timeout.
pub fn run_gate(spec: &GateSpec, cancel: Option<&AtomicBool>) -> Result<GateOutput, GateError> {
    if spec.exe.trim().is_empty() || is_shell_wrapper(&spec.exe, &spec.args) {
        return Err(GateError::ShellWrapperRejected {
            code: ErrorCode::AsE042,
            exe: spec.exe.clone(),
            args: spec.args.clone(),
        });
    }

    let mut cmd = Command::new(&spec.exe);
    apply_minimal_env(&mut cmd);
    cmd.args(&spec.args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if spec.stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    if let Some(cwd) = &spec.cwd {
        cmd.current_dir(cwd);
    }

    let started = Instant::now();
    let mut child = cmd.spawn().map_err(|e| GateError::Io {
        code: ErrorCode::AsE043,
        exe: spec.exe.clone(),
        source: e,
    })?;

    // Spawn stdout/stderr drain threads BEFORE writing stdin so a child that emits
    // > pipe-buffer output while consuming stdin can never deadlock.
    let cap = spec.max_output_bytes.max(1);
    let stdout_handle = child
        .stdout
        .take()
        .map(|out| thread::spawn(move || drain_capped(out, cap)));
    let stderr_handle = child
        .stderr
        .take()
        .map(|err| thread::spawn(move || drain_capped(err, cap)));

    // Write optional stdin payload on a helper thread and immediately drop handle for EOF.
    let stdin_handle = if let Some(bytes) = spec.stdin_bytes.clone() {
        child.stdin.take().map(|mut stdin| {
            thread::spawn(move || {
                let _ = stdin.write_all(&bytes);
                drop(stdin);
            })
        })
    } else {
        None
    };

    let deadline = Duration::from_millis(spec.timeout_ms.max(1));
    let status = loop {
        if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(GateError::Cancelled {
                code: ErrorCode::AsE043,
            });
        }
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if started.elapsed() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(GateError::Timeout {
                        code: ErrorCode::AsE043,
                        timeout_ms: spec.timeout_ms,
                    });
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(GateError::Io {
                    code: ErrorCode::AsE043,
                    exe: spec.exe.clone(),
                    source: e,
                });
            }
        }
    };

    if let Some(h) = stdin_handle {
        let _ = h.join();
    }
    let (raw_out, stdout_truncated) = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let (raw_err, stderr_truncated) = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();

    let stdout = redact_secrets(&String::from_utf8_lossy(&raw_out)).0;
    let stderr = redact_secrets(&String::from_utf8_lossy(&raw_err)).0;

    Ok(GateOutput {
        exit_code: status.code(),
        success: status.success(),
        stdout,
        stderr,
        stdout_truncated,
        stderr_truncated,
        elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    })
}

fn drain_capped<R: Read>(mut reader: R, cap: usize) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut truncated = false;
    let mut chunk = [0u8; 8192];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let remaining = cap.saturating_sub(out.len());
                if remaining > 0 {
                    let take = n.min(remaining);
                    out.extend_from_slice(&chunk[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
        }
    }
    (out, truncated)
}
