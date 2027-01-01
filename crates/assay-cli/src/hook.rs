//! Native pure-Rust Claude Code / agent hook handlers (`assay hook pretooluse`, `assay hook stop`).
//!
//! Replaces external Python hook scripts with zero-dependency, canonical-path-aware,
//! symlink-defeating anti-tamper guards and an in-process fail-closed Stop gate.

use crate::{load_config_for_root, run_check_once, OutputFormat};
use assay_core::ExitCode as AssayExitCode;
use serde_json::{json, Value};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

/// Maximum stdin payload accepted by hook handlers (4 MiB).
pub const MAX_HOOK_STDIN_BYTES: usize = 4 * 1024 * 1024;

/// Reads hook JSON from `reader` with a hard byte bound to prevent OOM.
pub fn read_stdin_bounded<R: Read>(reader: R, max_bytes: usize) -> Result<String, String> {
    let mut buf = Vec::new();
    let limit = (max_bytes as u64).saturating_add(1);
    reader
        .take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read hook stdin: {e}"))?;
    if buf.len() > max_bytes {
        return Err(format!(
            "hook stdin payload exceeds maximum of {max_bytes} bytes"
        ));
    }
    String::from_utf8(buf).map_err(|e| format!("hook stdin is not valid UTF-8: {e}"))
}

/// Walks ancestors of `start` to locate the nearest directory containing `assay.toml`.
pub fn find_assay_root(start: &Path) -> Option<PathBuf> {
    let base = fs::canonicalize(start).unwrap_or_else(|_| start.to_path_buf());
    for ancestor in base.ancestors() {
        if ancestor.join("assay.toml").is_file() {
            return Some(ancestor.to_path_buf());
        }
    }
    None
}

fn deny_pretooluse(reason: &str) -> String {
    json!({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    })
    .to_string()
}

fn block_stop(reason: &str) -> String {
    json!({
        "decision": "block",
        "reason": reason,
    })
    .to_string()
}

/// Lexically normalizes `.` and `..` without touching the filesystem.
fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Resolves `raw_path` relative to `cwd`, following symlinks even when the leaf does not yet exist.
fn resolve_canonical_target(cwd: &Path, raw_path: &str) -> PathBuf {
    let raw = Path::new(raw_path);
    let joined = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        cwd.join(raw)
    };

    if let Ok(canon) = fs::canonicalize(&joined) {
        return canon;
    }

    // Handle broken symlinks directly by inspecting read_link target.
    if let Ok(link_target) = fs::read_link(&joined) {
        let resolved_link = if link_target.is_absolute() {
            link_target
        } else {
            joined
                .parent()
                .map(|p| p.join(&link_target))
                .unwrap_or(link_target)
        };
        if let Ok(canon) = fs::canonicalize(&resolved_link) {
            return canon;
        }
        return normalize_lexical(&resolved_link);
    }

    // Canonicalize the deepest existing ancestor and re-attach remaining suffix components.
    let mut suffix = Vec::new();
    let mut cursor = joined.as_path();
    while !cursor.exists() {
        let Some(name) = cursor.file_name() else {
            break;
        };
        suffix.push(name.to_os_string());
        let Some(parent) = cursor.parent() else {
            break;
        };
        cursor = parent;
    }

    let mut base = fs::canonicalize(cursor).unwrap_or_else(|_| normalize_lexical(cursor));
    for part in suffix.into_iter().rev() {
        base.push(part);
    }
    normalize_lexical(&base)
}

/// Returns the protected target label if `raw_path` resolves to the lockfile or `.specignore`.
fn protected_target_label(
    assay_root: &Path,
    lock_file: &str,
    cwd: &Path,
    raw_path: &str,
) -> Option<&'static str> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return None;
    }

    let resolved = resolve_canonical_target(cwd, trimmed);
    let canonical_root = fs::canonicalize(assay_root).unwrap_or_else(|_| assay_root.to_path_buf());
    let lock_target = resolve_canonical_target(&canonical_root, lock_file);
    let specignore_target = resolve_canonical_target(&canonical_root, ".specignore");

    if resolved == lock_target {
        return Some("spec.lock.json");
    }
    if resolved == specignore_target {
        return Some(".specignore");
    }

    let lock_basename = Path::new(lock_file)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("spec.lock.json");

    for candidate in [resolved.as_path(), Path::new(trimmed)] {
        if let Some(name) = candidate.file_name().and_then(|n| n.to_str()) {
            if name == "spec.lock.json" || name == lock_basename {
                return Some("spec.lock.json");
            }
            if name == ".specignore" {
                return Some(".specignore");
            }
        }
    }

    None
}

/// Extracts all candidate file paths from `Edit`, `Write`, `MultiEdit`, and `NotebookEdit` inputs.
fn extract_tool_paths(tool_input: &Value) -> Vec<String> {
    let mut paths = Vec::new();
    for key in ["file_path", "path", "notebook_path"] {
        if let Some(s) = tool_input.get(key).and_then(Value::as_str) {
            if !s.trim().is_empty() {
                paths.push(s.to_owned());
            }
        }
    }
    if let Some(edits) = tool_input.get("edits").and_then(Value::as_array) {
        for item in edits {
            for key in ["file_path", "path"] {
                if let Some(s) = item.get(key).and_then(Value::as_str) {
                    if !s.trim().is_empty() {
                        paths.push(s.to_owned());
                    }
                }
            }
        }
    }
    paths
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ShellToken {
    text: String,
    quoted: bool,
}

/// Minimal quote-aware shell tokenizer splitting commands on unquoted operators/whitespace.
fn tokenize_shell(cmd: &str) -> Vec<ShellToken> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut cur_quoted = false;
    let mut in_single = false;
    let mut in_double = false;
    let mut escape = false;
    let chars: Vec<char> = cmd.chars().collect();
    let mut i = 0usize;

    let flush = |cur: &mut String, cur_quoted: &mut bool, tokens: &mut Vec<ShellToken>| {
        if !cur.is_empty() {
            tokens.push(ShellToken {
                text: std::mem::take(cur),
                quoted: *cur_quoted,
            });
            *cur_quoted = false;
        }
    };

    while i < chars.len() {
        let ch = chars[i];
        if escape {
            cur.push(ch);
            escape = false;
            i += 1;
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                cur.push(ch);
            }
            i += 1;
            continue;
        }
        if in_double {
            if ch == '\\' && i + 1 < chars.len() {
                escape = true;
            } else if ch == '"' {
                in_double = false;
            } else {
                cur.push(ch);
            }
            i += 1;
            continue;
        }

        match ch {
            '\\' => {
                escape = true;
                i += 1;
            }
            '\'' => {
                in_single = true;
                cur_quoted = true;
                i += 1;
            }
            '"' => {
                in_double = true;
                cur_quoted = true;
                i += 1;
            }
            c if c.is_whitespace() => {
                flush(&mut cur, &mut cur_quoted, &mut tokens);
                if c == '\n' {
                    tokens.push(ShellToken {
                        text: ";".to_owned(),
                        quoted: false,
                    });
                }
                i += 1;
            }
            ';' | '|' | '&' => {
                flush(&mut cur, &mut cur_quoted, &mut tokens);
                if (ch == '|' || ch == '&') && i + 1 < chars.len() && chars[i + 1] == ch {
                    let mut op = String::new();
                    op.push(ch);
                    op.push(ch);
                    tokens.push(ShellToken {
                        text: op,
                        quoted: false,
                    });
                    i += 2;
                } else {
                    tokens.push(ShellToken {
                        text: ch.to_string(),
                        quoted: false,
                    });
                    i += 1;
                }
            }
            '>' | '<' => {
                // Keep fd-prefixed redirections like `1>` or `2>>` visible as separate operator tokens.
                if cur.chars().all(|c| c.is_ascii_digit()) && !cur.is_empty() {
                    // Preserve prefix with redirection operator.
                    cur.push(ch);
                    if i + 1 < chars.len() && matches!(chars[i + 1], '>' | '|') {
                        cur.push(chars[i + 1]);
                        i += 2;
                    } else {
                        i += 1;
                    }
                    flush(&mut cur, &mut cur_quoted, &mut tokens);
                } else {
                    flush(&mut cur, &mut cur_quoted, &mut tokens);
                    let mut op = String::new();
                    op.push(ch);
                    if i + 1 < chars.len() && matches!(chars[i + 1], '>' | '|') {
                        op.push(chars[i + 1]);
                        i += 2;
                    } else {
                        i += 1;
                    }
                    tokens.push(ShellToken {
                        text: op,
                        quoted: false,
                    });
                }
            }
            _ => {
                cur.push(ch);
                i += 1;
            }
        }
    }
    flush(&mut cur, &mut cur_quoted, &mut tokens);
    tokens
}

fn is_cmd_separator(tok: &ShellToken) -> bool {
    !tok.quoted && matches!(tok.text.as_str(), ";" | "&&" | "||" | "|" | "&")
}

fn is_redirection_op(tok: &ShellToken) -> bool {
    if tok.quoted {
        return false;
    }
    let s = tok.text.as_str();
    let stripped = s.trim_start_matches(|c: char| c.is_ascii_digit());
    matches!(stripped, ">" | ">>" | ">|" | "<>")
}

fn command_name(tok: &str) -> &str {
    Path::new(tok)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(tok)
}

/// Checks whether a single shell pipeline segment runs `git commit` with `--no-verify` or `-n`.
fn segment_has_git_commit_no_verify(segment: &[ShellToken]) -> bool {
    let mut idx = 0usize;
    while idx < segment.len() {
        if command_name(&segment[idx].text) != "git" {
            idx += 1;
            continue;
        }
        // Scan past git global options until subcommand.
        let mut j = idx + 1;
        let mut found_commit = false;
        while j < segment.len() {
            let t = segment[j].text.as_str();
            if t == "commit" {
                found_commit = true;
                j += 1;
                break;
            }
            if matches!(
                t,
                "-C" | "-c" | "--git-dir" | "--work-tree" | "--namespace" | "--config-env"
            ) {
                j += 2;
                continue;
            }
            if t.starts_with('-') {
                j += 1;
                continue;
            }
            break;
        }
        if !found_commit {
            idx += 1;
            continue;
        }

        // Inspect flags after `git commit`, skipping argument values of message/file flags.
        let mut k = j;
        while k < segment.len() {
            let t = segment[k].text.as_str();
            if t == "--" {
                break;
            }
            if t == "--no-verify" {
                return true;
            }
            if matches!(t, "-m" | "-F" | "-C" | "-c" | "--message" | "--file") {
                k += 2;
                continue;
            }
            if t.starts_with('-') && !t.starts_with("--") && t.len() >= 2 {
                let flags = &t[1..];
                // Stop scanning short-flag bundle if `-m` consumes the rest of the token.
                for ch in flags.chars() {
                    if ch == 'n' {
                        return true;
                    }
                    if matches!(ch, 'm' | 'F' | 'C' | 'c') {
                        break;
                    }
                }
            }
            k += 1;
        }
        idx = j;
    }
    false
}

fn references_protected_file(token: &str, lock_basename: &str) -> bool {
    token.contains("spec.lock.json")
        || token.contains(".specignore")
        || (!lock_basename.is_empty() && token.contains(lock_basename))
}

/// Inspects a Bash command for `--allow-relax`, `git commit --no-verify/-n`,
/// or direct shell mutations of `spec.lock.json` / `.specignore`.
pub fn check_bash_command(cmd: &str, lock_basename: &str) -> Option<String> {
    let tokens = tokenize_shell(cmd);

    // 1. Block `--allow-relax` anywhere in tokens.
    for tok in &tokens {
        if tok.text == "--allow-relax" || tok.text.starts_with("--allow-relax=") {
            return Some(
                "Running `--allow-relax` weakens FORBID/WONT_HAVE constraints (AS-E013) and is blocked \
                 by assay PreToolUse guard. Ask the user for explicit approval before relaxing specifications."
                    .to_owned(),
            );
        }
    }

    // Split into command segments separated by `;`, `&&`, `||`, `|`, `&`.
    for segment in tokens.split(is_cmd_separator) {
        if segment.is_empty() {
            continue;
        }

        // 2. Block `git commit --no-verify` or `git commit -n` (including combined short flags like `-an`).
        if segment_has_git_commit_no_verify(segment) {
            return Some(
                "Bypassing pre-commit verification with `git commit --no-verify` or `-n` is blocked in an \
                 assay-governed repository. Fix the failing check instead."
                    .to_owned(),
            );
        }

        // 3. Block direct shell mutations targeting `spec.lock.json` or `.specignore`.
        let mentions_protected = segment
            .iter()
            .any(|t| references_protected_file(&t.text, lock_basename));
        if !mentions_protected {
            continue;
        }

        let has_redirection = segment.iter().any(is_redirection_op);
        let has_dd_of = segment.iter().any(|t| {
            t.text.starts_with("of=") && references_protected_file(&t.text[3..], lock_basename)
        });
        let has_mutator = segment.iter().any(|t| {
            if t.quoted {
                return false;
            }
            matches!(
                command_name(&t.text),
                "tee"
                    | "rm"
                    | "mv"
                    | "cp"
                    | "ln"
                    | "truncate"
                    | "install"
                    | "chmod"
                    | "unlink"
                    | "shred"
                    | "dd"
                    | "python"
                    | "python3"
                    | "node"
                    | "ruby"
            )
        });
        let has_inplace_editor = segment
            .iter()
            .any(|t| !t.quoted && matches!(command_name(&t.text), "sed" | "perl" | "awk"))
            && segment
                .iter()
                .any(|t| t.text == "-i" || t.text.starts_with("-i"));

        if has_redirection || has_dd_of || has_mutator || has_inplace_editor {
            return Some(
                "Direct shell mutation of `spec.lock.json` or `.specignore` is blocked by assay PreToolUse guard. \
                 Use `assay lock` for lockfile updates or ask the user for explicit approval."
                    .to_owned(),
            );
        }
    }

    None
}

/// Evaluates a Claude Code `PreToolUse` JSON payload and returns `(exit_code, stdout)`.
pub fn handle_pretooluse_input(raw_json: &str, fallback_cwd: &Path) -> (AssayExitCode, String) {
    let trimmed = raw_json.trim();
    if trimmed.is_empty() {
        return (AssayExitCode::Pass, String::new());
    }
    let Ok(event) = serde_json::from_str::<Value>(trimmed) else {
        return (AssayExitCode::Pass, String::new());
    };

    let cwd = event
        .get("cwd")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| fallback_cwd.to_path_buf());

    let Some(assay_root) = find_assay_root(&cwd) else {
        return (AssayExitCode::Pass, String::new());
    };

    let cfg = load_config_for_root(&assay_root);
    let lock_file = cfg.spec.lock_file.as_str();
    let lock_basename = Path::new(lock_file)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("spec.lock.json");

    let tool_name = event.get("tool_name").and_then(Value::as_str).unwrap_or("");
    let Some(tool_input) = event.get("tool_input").filter(|v| v.is_object()) else {
        return (AssayExitCode::Pass, String::new());
    };

    if matches!(tool_name, "Edit" | "Write" | "MultiEdit" | "NotebookEdit") {
        for raw_path in extract_tool_paths(tool_input) {
            if let Some(label) = protected_target_label(&assay_root, lock_file, &cwd, &raw_path) {
                let reason = if label == ".specignore" {
                    "Direct edits to `.specignore` are blocked by assay PreToolUse guard because \
                     ignoring paths can weaken verification coverage (AS-E014). Ask the user for explicit approval first."
                } else {
                    "Direct edits to `spec.lock.json` are blocked by assay PreToolUse guard. \
                     Update spec files instead and run `assay lock` to regenerate the RFC-8785 Merkle lockfile."
                };
                return (AssayExitCode::Pass, deny_pretooluse(reason));
            }
        }
    }

    if tool_name == "Bash" {
        let cmd = tool_input
            .get("command")
            .and_then(Value::as_str)
            .unwrap_or("");
        if let Some(reason) = check_bash_command(cmd, lock_basename) {
            return (AssayExitCode::Pass, deny_pretooluse(&reason));
        }
    }

    (AssayExitCode::Pass, String::new())
}

/// Evaluates a Claude Code `Stop` JSON payload in-process using `assay check --strict --format json`.
pub fn handle_stop_input(raw_json: &str, fallback_cwd: &Path) -> (AssayExitCode, String) {
    let trimmed = raw_json.trim();
    let event: Value = if trimmed.is_empty() {
        Value::Object(serde_json::Map::new())
    } else {
        serde_json::from_str(trimmed).unwrap_or_else(|_| Value::Object(serde_json::Map::new()))
    };

    // Loop guard: never trap an agent in an infinite Stop-hook cycle.
    if event.get("stop_hook_active").and_then(Value::as_bool) == Some(true) {
        return (AssayExitCode::Pass, String::new());
    }

    let cwd = event
        .get("cwd")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| fallback_cwd.to_path_buf());

    let Some(assay_root) = find_assay_root(&cwd) else {
        return (AssayExitCode::Pass, String::new());
    };

    let (exit_code, output, _) = run_check_once(
        &assay_root,
        true,
        false,
        None,
        OutputFormat::Json,
        None,
        false,
    );

    if exit_code == AssayExitCode::Pass {
        return (AssayExitCode::Pass, String::new());
    }

    let mut summary_lines = Vec::new();
    if let Ok(data) = serde_json::from_str::<Value>(&output) {
        if let Some(findings) = data.get("findings").and_then(Value::as_array) {
            for f in findings.iter().take(5) {
                let code = f.get("code").and_then(Value::as_str).unwrap_or("UNKNOWN");
                let msg = f.get("message").and_then(Value::as_str).unwrap_or("");
                let loc = f
                    .get("span")
                    .and_then(|s| s.get("file").and_then(Value::as_str))
                    .map(|file| {
                        let line = f
                            .get("span")
                            .and_then(|s| s.get("line"))
                            .and_then(Value::as_u64)
                            .unwrap_or(0);
                        format!(" ({file}:{line})")
                    })
                    .unwrap_or_default();
                summary_lines.push(format!("- [{code}]{loc} {msg}"));
            }
            if findings.len() > 5 {
                summary_lines.push(format!("- ... and {} more findings", findings.len() - 5));
            }
        }
    }
    if summary_lines.is_empty() && !output.trim().is_empty() {
        let preview: String = output.trim().chars().take(400).collect();
        summary_lines.push(preview);
    }

    let details = if summary_lines.is_empty() {
        "No diagnostic details returned.".to_owned()
    } else {
        summary_lines.join("\n")
    };

    let reason = format!(
        "`assay check --strict` failed (exit {}). Resolve the following blockers before finishing \
         (never weaken FORBID rules or hand-edit spec.lock.json):\n{details}",
        exit_code.code()
    );
    (AssayExitCode::Pass, block_stop(&reason))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn temp_assay_repo(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "assay_hook_test_{label}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(dir.join("specs")).unwrap();
        fs::write(
            dir.join("assay.toml"),
            "schema_version = 1\n[spec]\nsources = [\"specs/**/*.toml\"]\nlock_file = \"spec.lock.json\"\n",
        )
        .unwrap();
        fs::write(
            dir.join("specs/core.toml"),
            "[[requirements]]\nid = \"HOOK-001\"\ntitle = \"Hook test\"\nstatement = \"The system shall enforce hooks.\"\nkind = \"required\"\ncriticality = \"normal\"\n",
        )
        .unwrap();
        fs::write(dir.join("spec.lock.json"), "{}\n").unwrap();
        dir
    }

    #[test]
    fn pretooluse_blocks_notebook_edit_multiedit_and_bash_bypasses() {
        let dir = temp_assay_repo("pretool");

        // NotebookEdit targeting spec.lock.json
        let nb = json!({
            "cwd": dir.to_string_lossy(),
            "tool_name": "NotebookEdit",
            "tool_input": { "notebook_path": "spec.lock.json" }
        })
        .to_string();
        let (_, out_nb) = handle_pretooluse_input(&nb, &dir);
        assert!(out_nb.contains("\"permissionDecision\":\"deny\""));

        // MultiEdit targeting .specignore inside edits array
        let multi = json!({
            "cwd": dir.to_string_lossy(),
            "tool_name": "MultiEdit",
            "tool_input": { "edits": [{ "file_path": ".specignore" }] }
        })
        .to_string();
        let (_, out_multi) = handle_pretooluse_input(&multi, &dir);
        assert!(out_multi.contains("\"permissionDecision\":\"deny\""));

        // Bash: git commit -n and git commit -an
        for cmd in [
            "git commit -n -m \"bypass\"",
            "git commit -an -m \"bypass\"",
            "git -C . commit --no-verify -m \"bypass\"",
            "dd if=/dev/zero of=spec.lock.json bs=1 count=1",
            "> spec.lock.json echo tampered",
            "echo x >> .specignore",
            "assay lock --allow-relax --reason x",
        ] {
            let ev = json!({
                "cwd": dir.to_string_lossy(),
                "tool_name": "Bash",
                "tool_input": { "command": cmd }
            })
            .to_string();
            let (_, out) = handle_pretooluse_input(&ev, &dir);
            assert!(
                out.contains("\"permissionDecision\":\"deny\""),
                "expected deny for bash command: {cmd}"
            );
        }

        // Benign git commit with -n inside commit message must NOT be blocked
        let benign = json!({
            "cwd": dir.to_string_lossy(),
            "tool_name": "Bash",
            "tool_input": { "command": "git commit -m \"fix -n flag handling\"" }
        })
        .to_string();
        let (_, out_benign) = handle_pretooluse_input(&benign, &dir);
        assert!(out_benign.is_empty(), "benign commit should not be denied");

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn pretooluse_defeats_symlink_alias_to_spec_lock() {
        let dir = temp_assay_repo("symlink");
        let alias = dir.join("innocent.json");
        std::os::unix::fs::symlink(dir.join("spec.lock.json"), &alias).unwrap();

        let ev = json!({
            "cwd": dir.to_string_lossy(),
            "tool_name": "Write",
            "tool_input": { "file_path": alias.to_string_lossy() }
        })
        .to_string();
        let (_, out) = handle_pretooluse_input(&ev, &dir);
        assert!(
            out.contains("\"permissionDecision\":\"deny\""),
            "symlink to spec.lock.json must be denied: {out}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stop_hook_respects_loop_guard_and_blocks_on_failing_strict_check() {
        let dir = temp_assay_repo("stop");

        // stop_hook_active: true -> silent no-op
        let active = json!({
            "cwd": dir.to_string_lossy(),
            "stop_hook_active": true
        })
        .to_string();
        let (_, out_active) = handle_stop_input(&active, &dir);
        assert!(out_active.is_empty());

        // stop_hook_active: false -> fails closed because spec.lock.json is invalid & no trace markers
        let normal = json!({
            "cwd": dir.to_string_lossy(),
            "stop_hook_active": false
        })
        .to_string();
        let (_, out_block) = handle_stop_input(&normal, &dir);
        assert!(
            out_block.contains("\"decision\":\"block\""),
            "expected stop block: {out_block}"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
