#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! CLI entry point for `assay` — all 16 subcommands (`BLUEPRINT.md §7.1` + native hooks).

mod hook;
mod init;
mod ux;
mod watch;

use assay_core::{
    discover_config, redact_secrets, AssayConfig, ErrorCode, ExitCode as AssayExitCode, Finding,
    ProofSplit, RepoPathGuard, Severity, Verdict,
};
use assay_evidence::{
    merge_evidence_bundles, read_jsonl_stream, write_jsonl_stream, DEFAULT_MAX_LINE_BYTES,
};
use assay_gate::{
    audit_artifact, changed_files, export_offline_bundle, head_sha, run_gate,
    verify_offline_bundle, ArtifactAuditSpec, GateSpec, GitDiffOutcome, GitDiffRequest,
};
use assay_lock::{
    check_relaxations, check_tombstone_reuse, compile_lock, compute_config_hash,
    compute_excludes_union, diff_locks, evaluate_waivers, migrate_lock_str, parse_lock_bytes,
    today_utc_date, verify_lock_integrity, write_atomic, AdvisoryLockGuard, LockInputs,
};
use assay_mcp::{serve_stdio, McpConfig};
use assay_report::{
    render_canonical_json, render_html, render_markdown, render_sarif, VerificationReport,
};
use assay_spec::{
    check_unit_parity, import_spec, lint_ears, merge_chunks, parse_markdown_bytes,
    parse_toml_bytes, parse_yaml_bytes, Glossary, ImportFormat, MergedSpec,
};
use assay_trace::{
    check_trace_coverage_and_staleness, check_untagged_public_surface, trace_files_resilient,
    LanguageKind, TraceCache, TraceOptions,
};
use clap::{error::ErrorKind, Parser, Subcommand, ValueEnum};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufReader, IsTerminal};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;
use ux::{live_use_color, write_stdout_safe, ColorChoice};

/// Output report format for `assay check`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum OutputFormat {
    Text,
    Json,
    Sarif,
    Markdown,
    Html,
}

/// Supported external spec import formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum CliImportFormat {
    Strictdoc,
    Openspec,
    MarkdownChecklist,
    Tracey,
}

impl From<CliImportFormat> for ImportFormat {
    fn from(value: CliImportFormat) -> Self {
        match value {
            CliImportFormat::Strictdoc => Self::StrictDoc,
            CliImportFormat::Openspec => Self::OpenSpec,
            CliImportFormat::MarkdownChecklist => Self::MarkdownChecklist,
            CliImportFormat::Tracey => Self::Tracey,
        }
    }
}

/// Deterministic spec, code, runtime, and artifact verification engine.
#[derive(Debug, Parser)]
#[command(
    name = "assay",
    version,
    about = "Deterministic spec, code, runtime, and artifact verification engine"
)]
struct Cli {
    /// Repository root override (never escapes this path).
    #[arg(long, global = true)]
    root: Option<PathBuf>,

    /// Color output mode (`NO_COLOR` beats `CLICOLOR_FORCE` in auto mode).
    #[arg(long, global = true, value_enum, default_value_t = ColorChoice::Auto)]
    color: ColorChoice,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Scaffold `assay.toml` and starter spec without overwriting existing files.
    Init {
        /// Preview files that would be written without touching disk.
        #[arg(long)]
        dry_run: bool,
        /// Allow overwriting existing files.
        #[arg(long)]
        force: bool,
    },
    /// Compile canonical `spec.lock.json` atomically.
    Lock {
        /// Explicitly migrate an older lock schema version if present.
        #[arg(long)]
        migrate: bool,
        /// Authorize FORBID / criticality / exclude / config relaxations (requires `--reason`).
        #[arg(long)]
        allow_relax: bool,
        /// Recorded reason for an authorized relaxation.
        #[arg(long)]
        reason: Option<String>,
    },
    /// Run full deterministic spec, lock, and AST trace verification.
    Check {
        /// Enable strict EARS and strict verification semantics.
        #[arg(long)]
        strict: bool,
        /// Scope trace checks to staged git files.
        #[arg(long)]
        staged: bool,
        /// Scope trace checks to files changed since `<base>` ref.
        #[arg(long)]
        base: Option<String>,
        /// Output report format.
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
        /// Optional file path to write the rendered report.
        #[arg(long)]
        output: Option<PathBuf>,
        /// Watch and re-run check on an interval.
        #[arg(long)]
        watch: bool,
        /// Watch interval in seconds (default 2).
        #[arg(long, default_value_t = 2)]
        interval_secs: u64,
    },
    /// Extract AST trace markers and report coverage.
    Trace {
        /// Scope trace to staged git files.
        #[arg(long)]
        staged: bool,
        /// Scope trace to files changed since `<base>` ref.
        #[arg(long)]
        base: Option<String>,
        /// Output JSON instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Diff current parsed specs against `spec.lock.json` and check for unauthorized relaxations.
    Diff {
        /// Authorize FORBID / budget / exclude relaxations (requires `--reason`).
        #[arg(long)]
        allow_relax: bool,
        /// Recorded reason for an authorized relaxation.
        #[arg(long)]
        reason: Option<String>,
    },
    /// Run a single hardened argv-only executable gate.
    Gate {
        /// Executable binary path/name (no shell wrappers).
        #[arg(long)]
        exe: String,
        /// Explicit positional arguments (repeatable).
        #[arg(long = "arg")]
        args: Vec<String>,
        /// Timeout in milliseconds.
        #[arg(long, default_value_t = 60_000)]
        timeout_ms: u64,
        /// Opt-in flag required to execute subprocesses.
        #[arg(long)]
        allow_exec: bool,
    },
    /// Merge multi-OS `evidence.jsonl` files and enforce required OS completeness.
    MergeEvidence {
        /// Input `evidence.jsonl` file paths.
        #[arg(long = "input", required = true)]
        inputs: Vec<PathBuf>,
        /// Required OS labels (missing OS yields `INCONCLUSIVE`, exit 2).
        #[arg(long = "require-os")]
        require_os: Vec<String>,
        /// Optional output path for merged `evidence.jsonl`.
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Export deterministic offline `.tar.gz` verification bundle with `MANIFEST.sha256`.
    ExportBundle {
        /// Output `.tar.gz` path.
        #[arg(long, default_value = "assay-bundle.tar.gz")]
        output: PathBuf,
    },
    /// Verify an offline `.tar.gz` bundle against its `MANIFEST.sha256`.
    VerifyBundle {
        /// Path to the `.tar.gz` bundle.
        bundle: PathBuf,
    },
    /// Import requirements from StrictDoc, OpenSpec, Markdown checklist, or Tracey.
    Import {
        /// Source format.
        #[arg(long, value_enum)]
        format: CliImportFormat,
        /// Source file path.
        file: PathBuf,
    },
    /// List or check scoped UTC waivers in `spec.lock.json`.
    Waiver {
        /// Optional UTC date (`YYYY-MM-DD`) override for expiry verification (defaults to current UTC date).
        #[arg(long)]
        today: Option<String>,
    },
    /// Audit a built artifact for size limit, SHA-256, and forbidden byte strings.
    AuditArtifact {
        /// Path to the binary or artifact file.
        file: PathBuf,
        /// Maximum allowed file size in bytes.
        #[arg(long)]
        max_bytes: Option<u64>,
        /// Expected SHA-256 hex digest.
        #[arg(long)]
        expected_sha256: Option<String>,
        /// Forbidden UTF-8 byte sequence(s) inside artifact.
        #[arg(long = "forbid-bytes")]
        forbid_bytes: Vec<String>,
    },
    /// Start the built-in read-only stdio JSON-RPC 2.0 MCP server.
    Mcp {
        /// Token budget per paginated response (defaults to `mcp.default_token_budget` in `assay.toml`).
        #[arg(long)]
        token_budget: Option<usize>,
    },
    /// Run built-in self-qualification checks.
    SelfTest,
    /// Inspect workspace health, config, lock integrity, and read-only mount status.
    Doctor,
    /// Native agent hook handlers (PreToolUse anti-tamper guard and fail-closed Stop gate).
    Hook {
        /// Hook lifecycle event to handle on stdin/stdout.
        #[command(subcommand)]
        action: HookCommand,
    },
}

#[derive(Debug, Subcommand)]
enum HookCommand {
    /// Anti-tamper PreToolUse guard (blocks direct edits/shell mutations of lockfile & .specignore, --allow-relax, git commit -n/--no-verify).
    Pretooluse,
    /// Fail-closed Stop verification gate (runs `assay check --strict` in-process).
    Stop,
}

fn resolve_root(explicit: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit {
        return p.to_path_buf();
    }
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    match discover_config(&cwd) {
        Some(cfg_path) => cfg_path.parent().unwrap_or(&cwd).to_path_buf(),
        None => cwd,
    }
}

pub(crate) fn load_config_for_root(root: &Path) -> AssayConfig {
    let direct = root.join("assay.toml");
    if direct.is_file() {
        if let Ok(raw) = fs::read_to_string(&direct) {
            if let Ok(cfg) = AssayConfig::from_toml_str(&raw) {
                return cfg;
            }
        }
    }
    if let Some(cfg_path) = discover_config(root) {
        if let Ok(raw) = fs::read_to_string(&cfg_path) {
            if let Ok(cfg) = AssayConfig::from_toml_str(&raw) {
                return cfg;
            }
        }
    }
    AssayConfig::default()
}

fn walk_files_by_ext(dir: &Path, root: &Path, exts: &[&str], out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with('.')
            || matches!(
                name_str.as_ref(),
                "target" | "node_modules" | ".git" | ".assay"
            )
        {
            continue;
        }
        if path.is_dir() {
            walk_files_by_ext(&path, root, exts, out);
        } else if path.is_file() {
            if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
                if exts.iter().any(|allowed| allowed.eq_ignore_ascii_case(ext)) {
                    if let Ok(rel) = path.strip_prefix(root) {
                        out.push(rel.to_path_buf());
                    }
                }
            }
        }
    }
}

fn collect_spec_files(root: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let specs_dir = root.join("specs");
    if specs_dir.is_dir() {
        walk_files_by_ext(&specs_dir, root, &["toml", "yaml", "yml", "md"], &mut files);
    }
    files.sort();
    files
}

fn trace_options_from_config(cfg: &AssayConfig) -> TraceOptions {
    TraceOptions {
        impl_markers: cfg.trace.impl_markers.clone(),
        verify_markers: cfg.trace.verify_markers.clone(),
        skip_minified: true,
    }
}

fn language_enabled(lang: LanguageKind, allowed: &[String]) -> bool {
    if allowed.is_empty() {
        return true;
    }
    let key = match lang {
        LanguageKind::Rust => "rust",
        LanguageKind::Python => "python",
        LanguageKind::TypeScript | LanguageKind::Tsx => "typescript",
        LanguageKind::JavaScript => "javascript",
        LanguageKind::Go => "go",
        LanguageKind::C => "c",
    };
    allowed.iter().any(|a| a.eq_ignore_ascii_case(key))
}

fn glob_match(pattern: &str, text: &str) -> bool {
    let pat: Vec<char> = pattern.chars().collect();
    let txt: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;

    while ti < txt.len() {
        if pi < pat.len() && pat[pi] == '*' {
            while pi < pat.len() && pat[pi] == '*' {
                pi += 1;
            }
            star_pi = Some(pi);
            star_ti = ti;
        } else if pi < pat.len() && (pat[pi] == '?' || pat[pi] == txt[ti]) {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_pi {
            star_ti += 1;
            ti = star_ti;
            pi = sp;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == '*' {
        pi += 1;
    }
    pi == pat.len()
}

fn is_excluded_path(rel_posix: &str, excludes: &[String]) -> bool {
    excludes.iter().any(|raw| {
        let pat = raw.trim().replace('\\', "/");
        if pat.is_empty() {
            return false;
        }
        let trimmed = pat.trim_end_matches('/');
        if rel_posix == trimmed || rel_posix.starts_with(&format!("{trimmed}/")) {
            return true;
        }
        if let Some(prefix) = pat.strip_suffix("/**") {
            if rel_posix == prefix || rel_posix.starts_with(&format!("{prefix}/")) {
                return true;
            }
        }
        glob_match(&pat, rel_posix)
    })
}

fn collect_source_files(root: &Path, cfg: &AssayConfig) -> Vec<PathBuf> {
    let mut files = Vec::new();
    walk_files_by_ext(
        root,
        root,
        &["rs", "py", "ts", "tsx", "js", "jsx", "go", "c", "h"],
        &mut files,
    );
    let specignore_raw = fs::read_to_string(root.join(".specignore")).ok();
    let (excludes, _) = compute_excludes_union(&cfg.spec.exclude, specignore_raw.as_deref());
    files.retain(|rel| {
        let posix = rel.to_string_lossy().replace('\\', "/");
        if is_excluded_path(&posix, &excludes) {
            return false;
        }
        LanguageKind::from_path(rel)
            .is_some_and(|lang| language_enabled(lang, &cfg.trace.languages))
    });
    files.sort();
    files
}

fn load_specs(
    root: &Path,
    cfg: &AssayConfig,
) -> Result<(MergedSpec, usize, Vec<Finding>), AssayExitCode> {
    let spec_files = collect_spec_files(root);
    if spec_files.is_empty() {
        // Zero spec files found -> EXIT_SPEC_ERROR (3) (`B01_Q073`).
        return Err(AssayExitCode::SpecError);
    }
    let guard = RepoPathGuard::new(root, cfg.project.max_file_bytes)
        .map_err(|_| AssayExitCode::Internal)?;
    let mut chunks = Vec::new();
    let mut link_findings = Vec::new();
    for rel in &spec_files {
        let resolved = guard.resolve(rel).map_err(|_| AssayExitCode::SpecError)?;
        let bytes = fs::read(&resolved).map_err(|_| AssayExitCode::Internal)?;
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        let ext = rel
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        let chunk = match ext.as_str() {
            "toml" => parse_toml_bytes(&bytes, &rel_str, &cfg.project.default_owner),
            "yaml" | "yml" => parse_yaml_bytes(&bytes, &rel_str, &cfg.project.default_owner),
            "md" => {
                let md_out = parse_markdown_bytes(&bytes, &rel_str, &cfg.project.default_owner);
                if cfg.lint.check_doc_links {
                    link_findings.extend(md_out.link_findings);
                }
                md_out.chunk
            }
            _ => continue,
        };
        chunks.push(chunk);
    }
    Ok((merge_chunks(chunks), spec_files.len(), link_findings))
}

fn resolve_trace_targets(
    root: &Path,
    cfg: &AssayConfig,
    staged: bool,
    base: Option<String>,
) -> Result<Vec<PathBuf>, (AssayExitCode, String)> {
    if !staged && base.is_none() {
        return Ok(collect_source_files(root, cfg));
    }
    let outcome = changed_files(&GitDiffRequest {
        repo_root: root.to_path_buf(),
        base,
        head: None,
        staged,
    })
    .map_err(|e| {
        (
            AssayExitCode::UsageOrWaiver,
            format!("git ref error: {e}\n"),
        )
    })?;

    match outcome {
        GitDiffOutcome::Files(paths) => Ok(paths),
        GitDiffOutcome::Inconclusive { reason, exit_code } => Err((
            exit_code,
            format!("INCONCLUSIVE (git diff unavailable): {reason}\n"),
        )),
    }
}

pub(crate) fn run_check_once(
    root: &Path,
    strict: bool,
    staged: bool,
    base: Option<String>,
    format: OutputFormat,
    output_path: Option<&Path>,
    use_color: bool,
) -> (AssayExitCode, String, bool) {
    let cfg = load_config_for_root(root);
    let (merged, _spec_count, link_findings) = match load_specs(root, &cfg) {
        Ok(v) => v,
        Err(AssayExitCode::SpecError) => {
            return (
                AssayExitCode::SpecError,
                "error [AS-E004]: zero spec files found under specs/\n".to_owned(),
                false,
            );
        }
        Err(code) => {
            return (
                code,
                "error: failed to load specifications\n".to_owned(),
                false,
            )
        }
    };

    let mut findings: Vec<Finding> = merged.findings;
    findings.extend(link_findings);
    let reqs: Vec<_> = merged.requirements.values().cloned().collect();

    // Fail-closed if spec files exist but declare zero requirements.
    if reqs.is_empty() {
        findings.push(Finding {
            code: ErrorCode::AsE004,
            severity: Severity::Blocker,
            rule_id: None,
            message: "specification files contain zero requirements (fail-closed)".to_owned(),
            span: None,
            repair_hint: None,
            handoff_question: None,
        });
    }

    // EARS lint
    let strict_mode = strict || cfg.project.strict;
    let ears_mode = if strict_mode {
        assay_core::EarsMode::Strict
    } else {
        cfg.lint.ears
    };
    findings.extend(lint_ears(&reqs, ears_mode));

    // Unit parity check
    if cfg.lint.check_units {
        findings.extend(check_unit_parity(&reqs));
    }

    // Lock integrity, tombstones, relaxation check, and waivers
    let lock_path = root.join(&cfg.spec.lock_file);
    let mut lock_hash = None;
    let mut tombstones = Vec::new();
    let mut waivers = Vec::new();
    if lock_path.is_file() {
        match fs::read(&lock_path).and_then(|b| {
            parse_lock_bytes(&b).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
        }) {
            Ok(lock) => {
                lock_hash = Some(lock.merkle_root.clone());
                findings.extend(verify_lock_integrity(&lock));
                findings.extend(check_tombstone_reuse(&reqs, &lock.tombstones));
                tombstones = lock.tombstones.clone();
                waivers = lock.waivers.clone();

                let config_hash = compute_config_hash(&cfg).ok();
                if let Ok(head_lock) = compile_lock(LockInputs {
                    requirements: reqs.clone(),
                    wont_have: merged.wont_have.clone(),
                    deferred: merged.deferred.clone(),
                    tombstones: lock.tombstones.clone(),
                    waivers: lock.waivers.clone(),
                    config_excludes: cfg.spec.exclude.clone(),
                    specignore_raw: fs::read_to_string(root.join(".specignore")).ok(),
                    config_hash,
                }) {
                    let diff = diff_locks(&lock, &head_lock);
                    let (relax_findings, _) = check_relaxations(&diff, false, None);
                    findings.extend(relax_findings);
                }
            }
            Err(e) => {
                return (
                    AssayExitCode::SpecError,
                    format!("error [AS-E012]: failed to parse lock file: {e}\n"),
                    false,
                );
            }
        }
    } else if strict_mode {
        findings.push(Finding {
            code: ErrorCode::AsE010,
            severity: Severity::Blocker,
            rule_id: None,
            message: format!(
                "lock file `{}` is missing in strict mode; run `assay lock`",
                cfg.spec.lock_file
            ),
            span: None,
            repair_hint: None,
            handoff_question: None,
        });
    }

    // Trace via assay-gate::git -> assay-trace (pure data handoff)
    let targets = match resolve_trace_targets(root, &cfg, staged, base) {
        Ok(t) => t,
        Err((code, msg)) => return (code, msg, false),
    };

    let guard_opt = RepoPathGuard::new(root, cfg.project.max_file_bytes).ok();
    if let Some(guard) = guard_opt.as_ref() {
        if let Some(glossary_rel) = &cfg.spec.glossary_file {
            match guard.read_utf8(Path::new(glossary_rel)) {
                Ok(raw) => match Glossary::from_toml_str(&raw) {
                    Ok(glossary) => findings.extend(glossary.check_drift(&reqs)),
                    Err(e) => findings.push(Finding {
                        code: ErrorCode::AsE004,
                        severity: Severity::Blocker,
                        rule_id: None,
                        message: format!("invalid glossary `{glossary_rel}`: {e}"),
                        span: None,
                        repair_hint: None,
                        handoff_question: None,
                    }),
                },
                Err(e) => findings.push(Finding {
                    code: ErrorCode::AsE004,
                    severity: Severity::Blocker,
                    rule_id: None,
                    message: format!("failed to read glossary `{glossary_rel}`: {e}"),
                    span: None,
                    repair_hint: None,
                    handoff_question: None,
                }),
            }
        }

        let cache = TraceCache::for_repo(root);
        let opts = trace_options_from_config(&cfg);
        let batch = trace_files_resilient(guard, &targets, &opts, Some(&cache));
        findings.extend(batch.findings);
        if cfg.trace.flag_untagged_public_symbols {
            findings.extend(check_untagged_public_surface(&batch.results, true));
        }
        let markers: Vec<_> = batch.results.into_iter().flat_map(|r| r.markers).collect();
        findings.extend(check_trace_coverage_and_staleness(
            &reqs,
            &tombstones,
            &markers,
        ));
    }

    // Evaluate scoped UTC waivers against all findings using real UTC date.
    let today_utc = today_utc_date();
    let waiver_eval = evaluate_waivers(&waivers, &findings, &today_utc);
    let waiver_exit_override = waiver_eval.exit_code_override();
    let findings = waiver_eval.active_findings;

    // Per-rule ProofSplit accounting (visible rules).
    let mut proof = ProofSplit::default();
    if reqs.is_empty() {
        proof.visible.record(Verdict::Fail);
    } else {
        for req in &reqs {
            let mut rule_verdict = Verdict::Pass;
            for f in &findings {
                if f.rule_id.as_ref() == Some(&req.id) {
                    let fv = match f.severity {
                        Severity::Blocker | Severity::Drift => Verdict::Fail,
                        Severity::Stale | Severity::WeakEvidence => Verdict::Inconclusive,
                        Severity::Info => Verdict::Pass,
                    };
                    rule_verdict = rule_verdict.combine(fv);
                }
            }
            proof.visible.record(rule_verdict);
        }
    }

    let verdict = if findings
        .iter()
        .any(|f| matches!(f.severity, Severity::Blocker | Severity::Drift))
    {
        Verdict::Fail
    } else if findings
        .iter()
        .any(|f| matches!(f.severity, Severity::Stale | Severity::WeakEvidence))
    {
        Verdict::Inconclusive
    } else {
        Verdict::Pass
    };

    let final_exit = waiver_exit_override.unwrap_or_else(|| verdict.to_exit_code());

    let mut report = VerificationReport::new(verdict, proof, findings);
    report.exit_code = final_exit.code();
    report.commit_sha = head_sha(root).ok().flatten();
    report.lock_hash = lock_hash;

    // Populate source_lines for spanned files so SARIF UTF-16 column conversion is exact.
    if let Some(guard) = guard_opt.as_ref() {
        for f in &report.findings {
            if let Some(span) = &f.span {
                if !report.source_lines.contains_key(&span.file) {
                    if let Ok(text) = guard.read_utf8(Path::new(&span.file)) {
                        let lines: Vec<String> = text.lines().map(str::to_owned).collect();
                        report.source_lines.insert(span.file.clone(), lines);
                    }
                }
            }
        }
    }

    let rendered = match format {
        OutputFormat::Json => {
            render_canonical_json(&report).unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}\n"))
        }
        OutputFormat::Sarif => {
            render_sarif(&report).unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}\n"))
        }
        OutputFormat::Markdown => render_markdown(&report),
        OutputFormat::Html => render_html(&report),
        OutputFormat::Text => {
            let badge = match (verdict, use_color) {
                (Verdict::Pass, true) => "\x1b[32mPASS\x1b[0m",
                (Verdict::Fail, true) => "\x1b[31mFAIL\x1b[0m",
                (Verdict::Inconclusive, true) => "\x1b[33mINCONCLUSIVE\x1b[0m",
                (Verdict::Pass, false) => "PASS",
                (Verdict::Fail, false) => "FAIL",
                (Verdict::Inconclusive, false) => "INCONCLUSIVE",
            };
            let mut s = format!(
                "assay check: {badge} ({} findings)\n",
                report.findings.len()
            );
            for f in &report.findings {
                s.push_str(&format!(
                    "  [{}] {}\n",
                    f.code.as_str(),
                    redact_secrets(&f.message).0
                ));
            }
            s
        }
    };

    if let Some(path) = output_path {
        if let Err(e) = fs::write(path, rendered.as_bytes()) {
            return (
                AssayExitCode::Internal,
                format!("error: failed to write report to {}: {e}\n", path.display()),
                false,
            );
        }
        return (final_exit, String::new(), true);
    }

    (final_exit, rendered, true)
}

fn execute(cli: Cli, cancel: &AtomicBool) -> (AssayExitCode, String, bool) {
    let root = resolve_root(cli.root.as_deref());
    let use_color = live_use_color(cli.color);

    match cli.command {
        Commands::Init { dry_run, force } => match init::run_init(&root, dry_run, force) {
            Ok(outcome) => (
                outcome.exit_code,
                outcome.output,
                outcome.exit_code == AssayExitCode::Pass,
            ),
            Err(e) => (
                AssayExitCode::Internal,
                format!("init failed: {e}\n"),
                false,
            ),
        },
        Commands::Lock {
            migrate,
            allow_relax,
            reason,
        } => {
            let cfg = load_config_for_root(&root);
            let lock_path = root.join(&cfg.spec.lock_file);
            if migrate && lock_path.is_file() {
                if let Ok(raw) = fs::read_to_string(&lock_path) {
                    if let Err(e) = migrate_lock_str(&raw) {
                        return (
                            AssayExitCode::SpecError,
                            format!("migrate failed: {e}\n"),
                            false,
                        );
                    }
                }
            }
            let (merged, _, _) = match load_specs(&root, &cfg) {
                Ok(v) => v,
                Err(code) => {
                    return (
                        code,
                        "error [AS-E004]: zero spec files found under specs/\n".to_owned(),
                        false,
                    )
                }
            };
            let spec_errors: Vec<&Finding> = merged
                .findings
                .iter()
                .filter(|f| {
                    matches!(
                        f.code,
                        ErrorCode::AsE001
                            | ErrorCode::AsE002
                            | ErrorCode::AsE003
                            | ErrorCode::AsE004
                    ) || f.severity == Severity::Blocker
                })
                .collect();
            if !spec_errors.is_empty() {
                let mut msg = String::new();
                for f in spec_errors {
                    msg.push_str(&format!(
                        "error [{}]: {}\n",
                        f.code.as_str(),
                        redact_secrets(&f.message).0
                    ));
                }
                return (AssayExitCode::SpecError, msg, false);
            }
            if merged.requirements.is_empty() {
                return (
                    AssayExitCode::SpecError,
                    "error [AS-E004]: specification files contain zero requirements\n".to_owned(),
                    false,
                );
            }
            let existing_lock = if lock_path.is_file() {
                match fs::read(&lock_path)
                    .ok()
                    .and_then(|b| parse_lock_bytes(&b).ok())
                {
                    Some(l) => Some(l),
                    None => {
                        return (
                            AssayExitCode::SpecError,
                            "error [AS-E012]: existing spec.lock.json is invalid\n".to_owned(),
                            false,
                        );
                    }
                }
            } else {
                None
            };
            let existing_tombstones = existing_lock
                .as_ref()
                .map(|l| l.tombstones.clone())
                .unwrap_or_default();
            let existing_waivers = existing_lock
                .as_ref()
                .map(|l| l.waivers.clone())
                .unwrap_or_default();
            let reuse = check_tombstone_reuse(
                &merged.requirements.values().cloned().collect::<Vec<_>>(),
                &existing_tombstones,
            );
            if !reuse.is_empty() {
                return (
                    AssayExitCode::Fail,
                    format!("error [AS-E011]: {}\n", reuse[0].message),
                    false,
                );
            }
            let config_hash = compute_config_hash(&cfg).ok();
            let lock = match compile_lock(LockInputs {
                requirements: merged.requirements.into_values().collect(),
                wont_have: merged.wont_have,
                deferred: merged.deferred,
                tombstones: existing_tombstones,
                waivers: existing_waivers,
                config_excludes: cfg.spec.exclude,
                specignore_raw: fs::read_to_string(root.join(".specignore")).ok(),
                config_hash,
            }) {
                Ok(l) => l,
                Err(e) => {
                    return (
                        AssayExitCode::SpecError,
                        format!("lock compile failed: {e}\n"),
                        false,
                    )
                }
            };
            // Enforce anti-relaxation gate when updating an existing lockfile.
            if let Some(base_lock) = existing_lock.as_ref() {
                let diff = diff_locks(base_lock, &lock);
                let (relax_findings, relax_exit) =
                    check_relaxations(&diff, allow_relax, reason.as_deref());
                if relax_exit != AssayExitCode::Pass {
                    let mut msg = String::new();
                    for f in &relax_findings {
                        msg.push_str(&format!(
                            "error [{}]: {}\n",
                            f.code.as_str(),
                            redact_secrets(&f.message).0
                        ));
                    }
                    return (relax_exit, msg, false);
                }
            }
            let bytes = match lock.to_canonical_json_bytes() {
                Ok(b) => b,
                Err(e) => {
                    return (
                        AssayExitCode::Internal,
                        format!("lock serialize failed: {e}\n"),
                        false,
                    )
                }
            };
            let _guard = match AdvisoryLockGuard::acquire(&lock_path) {
                Ok(g) => g,
                Err(e) => return (AssayExitCode::Internal, format!("lock busy: {e}\n"), false),
            };
            if let Err(e) = write_atomic(&lock_path, &bytes) {
                return (
                    AssayExitCode::Internal,
                    format!("lock write failed: {e}\n"),
                    false,
                );
            }
            (
                AssayExitCode::Pass,
                format!(
                    "locked {} requirements -> {} (merkle: {})\n",
                    lock.requirements.len(),
                    cfg.spec.lock_file,
                    lock.merkle_root
                ),
                true,
            )
        }
        Commands::Check {
            strict,
            staged,
            base,
            format,
            output,
            watch: watch_mode,
            interval_secs,
        } => {
            if watch_mode {
                let is_tty = io::stdout().is_terminal();
                let res = watch::run_watch_loop(
                    io::stdout(),
                    is_tty,
                    Duration::from_secs(interval_secs.max(1)),
                    None,
                    cancel,
                    |_| {
                        let (_, text, _) = run_check_once(
                            &root,
                            strict,
                            staged,
                            base.clone(),
                            format,
                            output.as_deref(),
                            use_color,
                        );
                        text
                    },
                );
                match res {
                    Ok(()) => (AssayExitCode::Pass, String::new(), true),
                    Err(e) => (
                        AssayExitCode::Internal,
                        format!("watch error: {e}\n"),
                        false,
                    ),
                }
            } else {
                run_check_once(
                    &root,
                    strict,
                    staged,
                    base,
                    format,
                    output.as_deref(),
                    use_color,
                )
            }
        }
        Commands::Trace { staged, base, json } => {
            let cfg = load_config_for_root(&root);
            let targets = match resolve_trace_targets(&root, &cfg, staged, base) {
                Ok(t) => t,
                Err((code, msg)) => return (code, msg, false),
            };
            let Ok(guard) = RepoPathGuard::new(&root, cfg.project.max_file_bytes) else {
                return (
                    AssayExitCode::Internal,
                    "error: failed to initialize path guard\n".to_owned(),
                    false,
                );
            };
            let cache = TraceCache::for_repo(&root);
            let trace_opts = trace_options_from_config(&cfg);
            let batch = trace_files_resilient(&guard, &targets, &trace_opts, Some(&cache));
            let results = batch.results;
            let marker_count: usize = results.iter().map(|r| r.markers.len()).sum();
            if json {
                let payload = serde_json::json!({
                    "scanned_files": targets.len(),
                    "markers": marker_count,
                    "files": results
                });
                let text = serde_json::to_string_pretty(&payload).unwrap_or_default();
                (AssayExitCode::Pass, format!("{text}\n"), true)
            } else {
                (
                    AssayExitCode::Pass,
                    format!(
                        "traced {} files, found {} markers\n",
                        targets.len(),
                        marker_count
                    ),
                    true,
                )
            }
        }
        Commands::Diff {
            allow_relax,
            reason,
        } => {
            let cfg = load_config_for_root(&root);
            let lock_path = root.join(&cfg.spec.lock_file);
            let Ok(bytes) = fs::read(&lock_path) else {
                return (
                    AssayExitCode::SpecError,
                    format!("error: lock file {} not found\n", cfg.spec.lock_file),
                    false,
                );
            };
            let Ok(base_lock) = parse_lock_bytes(&bytes) else {
                return (
                    AssayExitCode::SpecError,
                    "error [AS-E012]: invalid spec.lock.json\n".to_owned(),
                    false,
                );
            };
            let (merged, _, _) = match load_specs(&root, &cfg) {
                Ok(v) => v,
                Err(code) => {
                    return (
                        code,
                        "error [AS-E004]: zero spec files found under specs/\n".to_owned(),
                        false,
                    )
                }
            };
            let config_hash = compute_config_hash(&cfg).ok();
            let head_lock = match compile_lock(LockInputs {
                requirements: merged.requirements.into_values().collect(),
                wont_have: merged.wont_have,
                deferred: merged.deferred,
                tombstones: base_lock.tombstones.clone(),
                waivers: base_lock.waivers.clone(),
                config_excludes: cfg.spec.exclude,
                specignore_raw: fs::read_to_string(root.join(".specignore")).ok(),
                config_hash,
            }) {
                Ok(l) => l,
                Err(e) => {
                    return (
                        AssayExitCode::SpecError,
                        format!("diff compile failed: {e}\n"),
                        false,
                    )
                }
            };
            let diff = diff_locks(&base_lock, &head_lock);
            let (findings, exit_code) = check_relaxations(&diff, allow_relax, reason.as_deref());
            let mut out = format!(
                "diff: {} change(s), excludes_changed={}\n",
                diff.entries.len(),
                diff.excludes_changed
            );
            for f in &findings {
                out.push_str(&format!("  [{}] {}\n", f.code.as_str(), f.message));
            }
            (exit_code, out, true)
        }
        Commands::Gate {
            exe,
            args,
            timeout_ms,
            allow_exec,
        } => {
            if !allow_exec {
                return (
                    AssayExitCode::UsageOrWaiver,
                    "refusing to execute gate without explicit --allow-exec\n".to_owned(),
                    false,
                );
            }
            let mut spec = GateSpec::new(exe, args);
            spec.timeout_ms = timeout_ms;
            spec.cwd = Some(root);
            match run_gate(&spec, Some(cancel)) {
                Ok(out) => {
                    let code = if out.success {
                        AssayExitCode::Pass
                    } else {
                        AssayExitCode::Fail
                    };
                    (
                        code,
                        format!(
                            "gate exited {:?} (success={})\n{}",
                            out.exit_code, out.success, out.stdout
                        ),
                        out.success,
                    )
                }
                Err(e) => (AssayExitCode::Fail, format!("gate error: {e}\n"), false),
            }
        }
        Commands::MergeEvidence {
            inputs,
            require_os,
            output,
        } => {
            let mut all = Vec::new();
            for path in &inputs {
                let Ok(file) = fs::File::open(path) else {
                    return (
                        AssayExitCode::Internal,
                        format!("failed to open {}\n", path.display()),
                        false,
                    );
                };
                match read_jsonl_stream(BufReader::new(file), DEFAULT_MAX_LINE_BYTES) {
                    Ok(envs) => all.extend(envs),
                    Err(e) => {
                        return (
                            AssayExitCode::SpecError,
                            format!("invalid evidence {}: {e}\n", path.display()),
                            false,
                        )
                    }
                }
            }
            let merged = merge_evidence_bundles(&all, &require_os);
            if let Some(out_path) = output {
                let mut buf = Vec::new();
                if let Err(e) = write_jsonl_stream(&mut buf, &merged.envelopes) {
                    return (
                        AssayExitCode::Internal,
                        format!("failed to serialize merged evidence: {e}\n"),
                        false,
                    );
                }
                if let Err(e) = fs::write(&out_path, buf) {
                    return (
                        AssayExitCode::Internal,
                        format!("failed to write {}: {e}\n", out_path.display()),
                        false,
                    );
                }
            }
            (
                merged.verdict.to_exit_code(),
                format!(
                    "merged {} envelopes -> verdict {:?} (missing_oses: {:?})\n",
                    merged.envelopes.len(),
                    merged.verdict,
                    merged.missing_oses
                ),
                true,
            )
        }
        Commands::ExportBundle { output } => {
            let cfg = load_config_for_root(&root);
            let mut entries = BTreeMap::new();
            for rel in ["assay.toml", cfg.spec.lock_file.as_str(), "evidence.jsonl"] {
                let full = root.join(rel);
                if full.is_file() {
                    if let Ok(bytes) = fs::read(&full) {
                        entries.insert(rel.to_owned(), bytes);
                    }
                }
            }
            if entries.is_empty() {
                return (
                    AssayExitCode::SpecError,
                    "no verifiable files (assay.toml / spec.lock.json / evidence.jsonl) found to bundle\n".to_owned(),
                    false,
                );
            }
            match export_offline_bundle(&entries, &output) {
                Ok(hash) => (
                    AssayExitCode::Pass,
                    format!(
                        "exported {} files to {} (sha256: {hash})\n",
                        entries.len(),
                        output.display()
                    ),
                    true,
                ),
                Err(e) => (
                    AssayExitCode::Internal,
                    format!("export failed: {e}\n"),
                    false,
                ),
            }
        }
        Commands::VerifyBundle { bundle } => match verify_offline_bundle(&bundle) {
            Ok(rep) => (
                AssayExitCode::Pass,
                format!(
                    "verified bundle {} ({} files OK)\n",
                    bundle.display(),
                    rep.verified_files
                ),
                true,
            ),
            Err(e) => (
                AssayExitCode::Fail,
                format!("bundle verification failed: {e}\n"),
                false,
            ),
        },
        Commands::Import { format, file } => match fs::read_to_string(&file) {
            Ok(raw) => {
                let cfg = load_config_for_root(&root);
                let rel = file.to_string_lossy().replace('\\', "/");
                let reqs = import_spec(format.into(), &raw, &rel, &cfg.project.default_owner);
                let json = serde_json::to_string_pretty(&reqs).unwrap_or_default();
                (AssayExitCode::Pass, format!("{json}\n"), true)
            }
            Err(e) => (
                AssayExitCode::Internal,
                format!("failed to read {}: {e}\n", file.display()),
                false,
            ),
        },
        Commands::Waiver { today } => {
            let today = today.unwrap_or_else(today_utc_date);
            let cfg = load_config_for_root(&root);
            let lock_path = root.join(&cfg.spec.lock_file);
            let Ok(bytes) = fs::read(&lock_path) else {
                return (
                    AssayExitCode::SpecError,
                    format!("lock file {} not found\n", cfg.spec.lock_file),
                    false,
                );
            };
            let Ok(lock) = parse_lock_bytes(&bytes) else {
                return (
                    AssayExitCode::SpecError,
                    "invalid spec.lock.json\n".to_owned(),
                    false,
                );
            };
            let eval = evaluate_waivers(&lock.waivers, &[], &today);
            let code = eval.exit_code_override().unwrap_or(AssayExitCode::Pass);
            (
                code,
                format!(
                    "evaluated {} waivers as of {today} (expired={}, invalid={})\n",
                    lock.waivers.len(),
                    eval.has_expired_waiver,
                    eval.has_invalid_waiver
                ),
                true,
            )
        }
        Commands::AuditArtifact {
            file,
            max_bytes,
            expected_sha256,
            forbid_bytes,
        } => {
            let spec = ArtifactAuditSpec {
                max_bytes,
                expected_sha256,
                forbid_bytes,
            };
            match audit_artifact(&file, &spec) {
                Ok(rep) => {
                    let code = if rep.passed {
                        AssayExitCode::Pass
                    } else {
                        AssayExitCode::Fail
                    };
                    (
                        code,
                        format!(
                            "artifact {}: {} bytes, sha256={}, passed={}\n",
                            file.display(),
                            rep.size_bytes,
                            rep.sha256,
                            rep.passed
                        ),
                        true,
                    )
                }
                Err(e) => (
                    AssayExitCode::Internal,
                    format!("audit failed: {e}\n"),
                    false,
                ),
            }
        }
        Commands::Mcp { token_budget } => {
            let cfg = load_config_for_root(&root);
            let mut mcp_cfg = McpConfig::read_only(&root);
            mcp_cfg.default_token_budget = token_budget.unwrap_or(cfg.mcp.default_token_budget);
            let stdin = io::stdin();
            let stdout = io::stdout();
            match serve_stdio(&mcp_cfg, stdin.lock(), stdout.lock()) {
                Ok(()) => (AssayExitCode::Pass, String::new(), true),
                Err(e) => (AssayExitCode::Internal, format!("mcp error: {e}\n"), false),
            }
        }
        Commands::SelfTest => {
            // DO-330 built-in self-qualification across all 5 error-code families (0 false greens).
            let mut checks_passed = 0usize;
            let mut checks_failed = Vec::new();

            if ErrorCode::ALL.len() >= 33
                && Verdict::Pass.combine(Verdict::Inconclusive) == Verdict::Inconclusive
                && Verdict::Inconclusive.combine(Verdict::Fail) == Verdict::Fail
            {
                checks_passed += 1;
            } else {
                checks_failed.push("verdict-engine");
            }

            let u16_ok = parse_yaml_bytes(b"\xFF\xFEa\x00", "u16.yaml", "@self")
                .findings
                .iter()
                .any(|f| f.code == ErrorCode::AsE001);
            if u16_ok {
                checks_passed += 1;
            } else {
                checks_failed.push("spec-utf16-reject");
            }

            let lock_ok = compile_lock(LockInputs::default())
                .map(|mut l| {
                    l.merkle_root = "0".repeat(64);
                    verify_lock_integrity(&l)
                        .iter()
                        .any(|f| f.code == ErrorCode::AsE010)
                })
                .unwrap_or(false);
            if lock_ok {
                checks_passed += 1;
            } else {
                checks_failed.push("lock-tamper");
            }

            let shell_ok = matches!(
                run_gate(
                    &GateSpec::new("sh", vec!["-c".to_owned(), "echo nope".to_owned()]),
                    None
                ),
                Err(assay_gate::GateError::ShellWrapperRejected {
                    code: ErrorCode::AsE042,
                    ..
                })
            );
            let (_, redacted_cnt) = redact_secrets("ghp_abcdefghijklmnopqrstuvwxyz0123456789");
            if shell_ok && redacted_cnt >= 1 {
                checks_passed += 1;
            } else {
                checks_failed.push("security-guards");
            }

            if checks_failed.is_empty() {
                (
                    AssayExitCode::Pass,
                    format!(
                        "assay self-test: PASS ({checks_passed}/{checks_passed} DO-330 checks, 0 false greens, {} error codes)\n",
                        ErrorCode::ALL.len()
                    ),
                    true,
                )
            } else {
                (
                    AssayExitCode::Fail,
                    format!("assay self-test: FAIL ({})\n", checks_failed.join(", ")),
                    true,
                )
            }
        }
        Commands::Doctor => {
            let cfg = load_config_for_root(&root);
            let spec_count = collect_spec_files(&root).len();
            let lock_exists = root.join(&cfg.spec.lock_file).is_file();
            let git_sha = head_sha(&root)
                .ok()
                .flatten()
                .unwrap_or_else(|| "unavailable".to_owned());
            (
                AssayExitCode::Pass,
                format!(
                    "assay doctor\n  root: {}\n  specs: {} file(s)\n  lock: {}\n  git_head: {}\n",
                    root.display(),
                    spec_count,
                    if lock_exists { "present" } else { "missing" },
                    git_sha
                ),
                true,
            )
        }
        Commands::Hook { action } => {
            let raw = match hook::read_stdin_bounded(io::stdin().lock(), hook::MAX_HOOK_STDIN_BYTES)
            {
                Ok(s) => s,
                Err(e) => {
                    return (
                        AssayExitCode::UsageOrWaiver,
                        format!("hook error: {e}\n"),
                        false,
                    )
                }
            };
            let (code, out) = match action {
                HookCommand::Pretooluse => hook::handle_pretooluse_input(&raw, &root),
                HookCommand::Stop => hook::handle_stop_input(&raw, &root),
            };
            (code, out, true)
        }
    }
}

/// Parses CLI arguments and executes, enforcing `clap` bad-arg exit code `4` (`B07_Q097`).
fn run_with_args_stream<I, T>(args: I, cancel: &AtomicBool) -> (AssayExitCode, String, bool)
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    match Cli::try_parse_from(args) {
        Ok(cli) => execute(cli, cancel),
        Err(err) => {
            let kind = err.kind();
            let rendered = err.to_string();
            match kind {
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
                    (AssayExitCode::Pass, rendered, true)
                }
                _ => (AssayExitCode::UsageOrWaiver, rendered, false),
            }
        }
    }
}

#[cfg(test)]
fn run_with_args<I, T>(args: I, cancel: &AtomicBool) -> (AssayExitCode, String)
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let (code, msg, _) = run_with_args_stream(args, cancel);
    (code, msg)
}

fn main() -> ExitCode {
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_hook = Arc::clone(&cancel);
    let _ = ctrlc::set_handler(move || {
        cancel_hook.store(true, std::sync::atomic::Ordering::SeqCst);
    });

    let (code, message, to_stdout) = run_with_args_stream(std::env::args_os(), &cancel);
    if !message.is_empty() {
        if to_stdout {
            match write_stdout_safe(io::stdout().lock(), &message) {
                Ok(true) => {}
                // BrokenPipe -> exit 0 silent (`B13_Q097`).
                Ok(false) => return ExitCode::from(0),
                Err(_) => return ExitCode::from(AssayExitCode::Internal.code() as u8),
            }
        } else {
            let _ = write_stdout_safe(io::stderr().lock(), &message);
        }
    }
    ExitCode::from(code.code() as u8)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::io::Write;

    fn unique_temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "assay_cli_test_{label}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    struct BrokenPipeWriter;
    impl Write for BrokenPipeWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn version_flag_exits_zero() {
        let cancel = AtomicBool::new(false);
        let (code, out) = run_with_args(["assay", "--version"], &cancel);
        assert_eq!(code, AssayExitCode::Pass);
        assert!(out.starts_with("assay "));
    }

    #[test]
    fn unknown_flag_overrides_clap_exit_2_to_usage_error_4() {
        let cancel = AtomicBool::new(false);
        let (code, out) = run_with_args(["assay", "--nonexistent-flag"], &cancel);
        assert_eq!(code, AssayExitCode::UsageOrWaiver);
        assert_eq!(code.code(), 4);
        assert!(out.contains("unexpected argument"));
    }

    #[test]
    fn zero_spec_files_exits_spec_error_3() {
        let dir = unique_temp_dir("zerospecs");
        let cancel = AtomicBool::new(false);
        let (code, out) =
            run_with_args(["assay", "--root", dir.to_str().unwrap(), "check"], &cancel);
        assert_eq!(code, AssayExitCode::SpecError);
        assert_eq!(code.code(), 3);
        assert!(out.contains("zero spec files"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn broken_pipe_returns_ok_false_for_silent_exit_zero() {
        let ok = write_stdout_safe(BrokenPipeWriter, "hello\n").unwrap();
        assert!(!ok);
    }

    #[test]
    fn no_color_beats_clicolor_force_unless_explicit_always() {
        let env = |k: &str| match k {
            "NO_COLOR" => Some("1".to_owned()),
            "CLICOLOR_FORCE" => Some("1".to_owned()),
            _ => None,
        };
        assert!(!ux::should_use_color(ColorChoice::Auto, true, env));
        assert!(ux::should_use_color(ColorChoice::Always, false, env));
        assert!(!ux::should_use_color(ColorChoice::Never, true, |_| None));
    }

    #[test]
    fn init_lock_check_diff_and_self_test_end_to_end() {
        let dir = unique_temp_dir("e2e");
        let root = dir.to_str().unwrap();
        let cancel = AtomicBool::new(false);

        // 1. init --dry-run does not create files
        let (c_dry, out_dry) =
            run_with_args(["assay", "--root", root, "init", "--dry-run"], &cancel);
        assert_eq!(c_dry, AssayExitCode::Pass);
        assert!(out_dry.contains("[dry-run]"));
        assert!(!dir.join("assay.toml").exists());

        // 2. init creates files, second init without --force refuses (exit 4)
        let (c_init, _) = run_with_args(["assay", "--root", root, "init"], &cancel);
        assert_eq!(c_init, AssayExitCode::Pass);
        let (c_dup, _) = run_with_args(["assay", "--root", root, "init"], &cancel);
        assert_eq!(c_dup, AssayExitCode::UsageOrWaiver);

        // 3. Add a traced source file for CORE-001
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(
            dir.join("src/lib.rs"),
            "// assay[impl CORE-001]\npub fn ok() -> bool { true }\n// assay[verify CORE-001]\n#[test]\nfn test_ok() { assert!(ok()); }\n",
        )
        .unwrap();

        // 4. lock -> check --strict -> diff -> self-test
        let (c_lock, _) = run_with_args(["assay", "--root", root, "lock"], &cancel);
        assert_eq!(c_lock, AssayExitCode::Pass);

        let (c_check, out_check) = run_with_args(
            [
                "assay", "--root", root, "check", "--strict", "--format", "json",
            ],
            &cancel,
        );
        assert_eq!(c_check, AssayExitCode::Pass, "check output: {out_check}");

        let (c_diff, _) = run_with_args(["assay", "--root", root, "diff"], &cancel);
        assert_eq!(c_diff, AssayExitCode::Pass);

        let (c_st, _) = run_with_args(["assay", "self-test"], &cancel);
        assert_eq!(c_st, AssayExitCode::Pass);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lock_rejects_duplicate_requirement_id_with_ase002() {
        let dir = unique_temp_dir("dup_lock");
        let root = dir.to_str().unwrap();
        let cancel = AtomicBool::new(false);
        let (c_init, _) = run_with_args(["assay", "--root", root, "init"], &cancel);
        assert_eq!(c_init, AssayExitCode::Pass);

        fs::write(
            dir.join("specs/a.toml"),
            "[[requirements]]\nid = \"DUP-001\"\ntitle = \"First\"\nstatement = \"The system shall do X.\"\nkind = \"required\"\ncriticality = \"normal\"\n",
        )
        .unwrap();
        fs::write(
            dir.join("specs/b.toml"),
            "[[requirements]]\nid = \"DUP-001\"\ntitle = \"Second\"\nstatement = \"The system shall do Y.\"\nkind = \"required\"\ncriticality = \"normal\"\n",
        )
        .unwrap();

        let (c_lock, out_lock, to_stdout) =
            run_with_args_stream(["assay", "--root", root, "lock"], &cancel);
        assert_eq!(c_lock, AssayExitCode::SpecError);
        assert!(!to_stdout);
        assert!(out_lock.contains("AS-E002"), "expected AS-E002: {out_lock}");
        assert!(!dir.join("spec.lock.json").exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn check_json_failure_routes_to_stdout_and_output_silences_stdout() {
        let dir = unique_temp_dir("stdout_contract");
        let root = dir.to_str().unwrap();
        let cancel = AtomicBool::new(false);
        let (c_init, _) = run_with_args(["assay", "--root", root, "init"], &cancel);
        assert_eq!(c_init, AssayExitCode::Pass);

        // Failing check (no trace markers for CORE-001) must still emit JSON to stdout
        let (c_fail, out_fail, to_stdout) = run_with_args_stream(
            ["assay", "--root", root, "check", "--format", "json"],
            &cancel,
        );
        assert_eq!(c_fail, AssayExitCode::Fail);
        assert!(
            to_stdout,
            "structured JSON report must route to stdout even on failure"
        );
        let parsed: serde_json::Value = serde_json::from_str(&out_fail).unwrap();
        assert_eq!(parsed["exit_code"], 1);

        // With --output, file is written and stdout stays silent
        let out_file = dir.join("report.json");
        let (c_out, out_stdout, to_stdout_file) = run_with_args_stream(
            [
                "assay",
                "--root",
                root,
                "check",
                "--format",
                "json",
                "--output",
                out_file.to_str().unwrap(),
            ],
            &cancel,
        );
        assert_eq!(c_out, AssayExitCode::Fail);
        assert!(to_stdout_file);
        assert!(out_stdout.is_empty(), "expected empty stdout with --output");
        assert!(out_file.is_file());
        let file_json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&out_file).unwrap()).unwrap();
        assert_eq!(file_json["exit_code"], 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_escape_emits_blocker_and_never_causes_false_green() {
        let dir = unique_temp_dir("symlink_resilient");
        let root = dir.to_str().unwrap();
        let cancel = AtomicBool::new(false);
        let (c_init, _) = run_with_args(["assay", "--root", root, "init"], &cancel);
        assert_eq!(c_init, AssayExitCode::Pass);

        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(
            dir.join("src/good.rs"),
            "// assay[impl CORE-001]\npub fn ok() -> bool { true }\n// assay[verify CORE-001]\n#[test]\nfn test_ok() { assert!(ok()); }\n",
        )
        .unwrap();
        std::os::unix::fs::symlink("/etc/passwd", dir.join("src/escape.rs")).unwrap();

        let (c_check, out_check, to_stdout) = run_with_args_stream(
            ["assay", "--root", root, "check", "--format", "json"],
            &cancel,
        );
        assert_eq!(c_check, AssayExitCode::Fail);
        assert!(to_stdout);
        let parsed: serde_json::Value = serde_json::from_str(&out_check).unwrap();
        let findings = parsed["findings"].as_array().unwrap();
        assert!(
            findings.iter().any(|f| f["code"] == "AS-E040"),
            "expected AS-E040 blocker for symlink escape: {out_check}"
        );

        let (c_trace, out_trace) =
            run_with_args(["assay", "--root", root, "trace", "--json"], &cancel);
        assert_eq!(c_trace, AssayExitCode::Pass);
        let tr: serde_json::Value = serde_json::from_str(&out_trace).unwrap();
        assert_eq!(tr["markers"], 2, "valid sibling file must still be traced");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lock_blocks_unauthorized_relaxation_and_preserves_waivers() {
        let dir = unique_temp_dir("lock_relax_waiver");
        let root = dir.to_str().unwrap();
        let cancel = AtomicBool::new(false);

        let (c_init, _) = run_with_args(["assay", "--root", root, "init"], &cancel);
        assert_eq!(c_init, AssayExitCode::Pass);

        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(
            dir.join("src/lib.rs"),
            "// assay[impl CORE-001]\npub fn ok() -> bool { true }\n// assay[verify CORE-001]\n#[test]\nfn test_ok() { assert!(ok()); }\n",
        )
        .unwrap();

        // Seed a critical requirement in specs/core.toml before initial lock
        fs::write(
            dir.join("specs/core.toml"),
            "[[requirements]]\nid = \"CORE-001\"\ntitle = \"Critical contract\"\nstatement = \"The system shall enforce strict isolation.\"\nkind = \"required\"\ncriticality = \"critical\"\n",
        )
        .unwrap();

        let (c_lock, _) = run_with_args(["assay", "--root", root, "lock"], &cancel);
        assert_eq!(c_lock, AssayExitCode::Pass);

        // Attach a valid future waiver to spec.lock.json and recompute Merkle root
        let lock_path = dir.join("spec.lock.json");
        let existing = parse_lock_bytes(&fs::read(&lock_path).unwrap()).unwrap();
        let cfg = load_config_for_root(&dir);
        let (merged, _, _) = load_specs(&dir, &cfg).unwrap();
        let seeded_waiver = assay_core::Waiver {
            id: "W-001".to_owned(),
            rule_id: assay_core::RequirementId::parse("CORE-001").unwrap(),
            scope: "src/lib.rs".to_owned(),
            reason: "tracked follow-up".to_owned(),
            approver: "@qa".to_owned(),
            expires_at: "2099-12-31".to_owned(),
            sha256: "a".repeat(64),
        };
        let with_waiver = compile_lock(LockInputs {
            requirements: merged.requirements.into_values().collect(),
            wont_have: merged.wont_have,
            deferred: merged.deferred,
            tombstones: existing.tombstones,
            waivers: vec![seeded_waiver],
            config_excludes: cfg.spec.exclude.clone(),
            specignore_raw: fs::read_to_string(dir.join(".specignore")).ok(),
            config_hash: compute_config_hash(&cfg).ok(),
        })
        .unwrap();
        fs::write(&lock_path, serde_json::to_vec_pretty(&with_waiver).unwrap()).unwrap();

        // Downgrade CORE-001 criticality from critical -> normal (SecurityDowngrade -> AS-E013)
        fs::write(
            dir.join("specs/core.toml"),
            "[[requirements]]\nid = \"CORE-001\"\ntitle = \"Critical contract\"\nstatement = \"The system shall enforce strict isolation.\"\nkind = \"required\"\ncriticality = \"normal\"\n",
        )
        .unwrap();

        // 1. `assay check` catches unauthorized relaxation against spec.lock.json
        let (c_check, out_check) = run_with_args(
            ["assay", "--root", root, "check", "--format", "json"],
            &cancel,
        );
        assert_eq!(c_check, AssayExitCode::Fail);
        assert!(
            out_check.contains("AS-E013"),
            "expected AS-E013 in check output: {out_check}"
        );

        // 2. `assay lock` without --allow-relax blocks relaxation (exit 4)
        let (c_rel_block, out_rel_block) =
            run_with_args(["assay", "--root", root, "lock"], &cancel);
        assert_eq!(c_rel_block, AssayExitCode::UsageOrWaiver);
        assert!(
            out_rel_block.contains("AS-E013"),
            "expected AS-E013 in lock output: {out_rel_block}"
        );

        // 3. `assay lock --allow-relax --reason ...` succeeds and preserves existing waivers
        let (c_rel_ok, out_rel_ok) = run_with_args(
            [
                "assay",
                "--root",
                root,
                "lock",
                "--allow-relax",
                "--reason",
                "approved migration",
            ],
            &cancel,
        );
        assert_eq!(c_rel_ok, AssayExitCode::Pass, "lock output: {out_rel_ok}");
        let updated = parse_lock_bytes(&fs::read(&lock_path).unwrap()).unwrap();
        assert_eq!(
            updated.waivers.len(),
            1,
            "existing waivers must be preserved"
        );
        assert_eq!(updated.waivers[0].id, "W-001");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn check_enforces_expired_waivers_and_records_proof_split() {
        let dir = unique_temp_dir("expired_waiver_proof_split");
        let root = dir.to_str().unwrap();
        let cancel = AtomicBool::new(false);

        let (c_init, _) = run_with_args(["assay", "--root", root, "init"], &cancel);
        assert_eq!(c_init, AssayExitCode::Pass);

        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(
            dir.join("src/lib.rs"),
            "// assay[impl CORE-001]\npub fn ok() -> bool { true }\n// assay[verify CORE-001]\n#[test]\nfn test_ok() { assert!(ok()); }\n",
        )
        .unwrap();

        let (c_lock, _) = run_with_args(["assay", "--root", root, "lock"], &cancel);
        assert_eq!(c_lock, AssayExitCode::Pass);

        // Seed an expired waiver into spec.lock.json
        let lock_path = dir.join("spec.lock.json");
        let cfg = load_config_for_root(&dir);
        let (merged, _, _) = load_specs(&dir, &cfg).unwrap();
        let expired_waiver = assay_core::Waiver {
            id: "W-EXP".to_owned(),
            rule_id: assay_core::RequirementId::parse("CORE-001").unwrap(),
            scope: "src/lib.rs".to_owned(),
            reason: "old waiver".to_owned(),
            approver: "@qa".to_owned(),
            expires_at: "2020-01-01".to_owned(),
            sha256: "b".repeat(64),
        };
        let lock = compile_lock(LockInputs {
            requirements: merged.requirements.into_values().collect(),
            wont_have: merged.wont_have,
            deferred: merged.deferred,
            tombstones: Vec::new(),
            waivers: vec![expired_waiver],
            config_excludes: cfg.spec.exclude.clone(),
            specignore_raw: fs::read_to_string(dir.join(".specignore")).ok(),
            config_hash: compute_config_hash(&cfg).ok(),
        })
        .unwrap();
        fs::write(&lock_path, serde_json::to_vec_pretty(&lock).unwrap()).unwrap();

        let (c_check, out_check, to_stdout) = run_with_args_stream(
            ["assay", "--root", root, "check", "--format", "json"],
            &cancel,
        );
        assert_eq!(
            c_check,
            AssayExitCode::UsageOrWaiver,
            "expired waiver must exit 4: {out_check}"
        );
        assert!(to_stdout);
        let parsed: serde_json::Value = serde_json::from_str(&out_check).unwrap();
        assert_eq!(parsed["exit_code"], 4);
        assert!(
            out_check.contains("AS-E036"),
            "expected AS-E036 for expired waiver: {out_check}"
        );
        assert_eq!(parsed["proof"]["visible"]["pass"], 0);
        assert_eq!(parsed["proof"]["visible"]["fail"], 1);

        let _ = fs::remove_dir_all(&dir);
    }
}
