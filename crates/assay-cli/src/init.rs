//! Brownfield-safe `assay init` scaffold generator (`--dry-run`, refuses overwrite without `--force`).

use assay_core::ExitCode;
use std::fs;
use std::path::Path;

const DEFAULT_ASSAY_TOML: &str = r#"schema_version = 1

[project]
name = "my-project"
root = "."
default_owner = "@maintainers"
strict = false
max_file_bytes = 10485760

[spec]
sources = ["specs/**/*.toml", "specs/**/*.md"]
lock_file = "spec.lock.json"
exclude = ["target/**", "node_modules/**", ".git/**"]

[trace]
impl_markers = ["assay[impl]", "spec[impl]", "r[impl]"]
verify_markers = ["assay[verify]", "spec[verify]", "r[verify]"]
languages = ["rust", "python", "typescript", "javascript", "go", "c"]
flag_untagged_public_symbols = false

[lint]
ears = "tiered"
check_units = true
check_doc_links = true

[gates]
allow_exec = false
timeout_ms = 60000
max_output_bytes = 4194304

[holdout]
enabled = false
bundle_sha256 = ""
max_attempts_per_task = 3
canary_case_insensitive = false

[independence]
require_separate_verifier = false
codeowners_file = ".github/CODEOWNERS"

[mcp]
allow_mutate = false
default_token_budget = 2000
"#;

const STARTER_SPEC_TOML: &str = r#"[[requirements]]
id = "CORE-001"
kind = "required"
criticality = "normal"
lifecycle = "active"
owner = "@maintainers"
title = "Starter contract"
statement = "The system shall maintain deterministic, traceable behavior."
"#;

/// Outcome of `assay init`.
#[derive(Debug, Clone)]
pub struct InitOutcome {
    /// Exit code (`Pass` on success, `UsageOrWaiver` when refusing overwrite).
    pub exit_code: ExitCode,
    /// Human-readable summary lines.
    pub output: String,
}

/// Scaffolds `assay.toml` and `specs/core.toml` safely without overwriting existing files unless `force == true`.
pub fn run_init(root: &Path, dry_run: bool, force: bool) -> Result<InitOutcome, std::io::Error> {
    let targets = [
        ("assay.toml", DEFAULT_ASSAY_TOML),
        ("specs/core.toml", STARTER_SPEC_TOML),
    ];

    let mut conflicts = Vec::new();
    for (rel, _) in &targets {
        let full = root.join(rel);
        if full.exists() && !force {
            conflicts.push((*rel).to_owned());
        }
    }

    if !conflicts.is_empty() {
        return Ok(InitOutcome {
            exit_code: ExitCode::UsageOrWaiver,
            output: format!(
                "refusing to overwrite existing file(s): {} (re-run with --force to overwrite)\n",
                conflicts.join(", ")
            ),
        });
    }

    let mut out = String::new();
    for (rel, content) in &targets {
        let full = root.join(rel);
        if dry_run {
            out.push_str(&format!("[dry-run] would write {rel}\n"));
            continue;
        }
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&full, content)?;
        out.push_str(&format!("wrote {rel}\n"));
    }

    Ok(InitOutcome {
        exit_code: ExitCode::Pass,
        output: out,
    })
}
