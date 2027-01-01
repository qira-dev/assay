#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Pure-Rust Reproducible Verification & Performance Benchmark Suite for `assay`.
//!
//! Zero Python, zero external dependencies beyond the workspace crates.
//! Generates deterministic synthetic workloads in a temporary directory, runs
//! the `assay` binary across 6 verification dimensions, verifies every hard
//! pass/fail assertion, and emits machine-readable JSON results.
//!
//! Usage:
//!   cargo run --release -p assay-cli --example run_benchmarks -- --assay ./target/release/assay
//!   cargo run --release -p assay-cli --example run_benchmarks -- --assay ~/.local/bin/assay --out benchmarks/results.json

use assay_core::sha256_hex;
use assay_lock::today_utc_date;
use serde_json::{json, Value};
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

struct CmdResult {
    code: i32,
    stdout: String,
    stderr: String,
    wall_sec: f64,
}

fn round4(v: f64) -> f64 {
    (v * 10_000.0).round() / 10_000.0
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn run_timed(exe: &Path, args: &[&str], cwd: Option<&Path>) -> Result<CmdResult, String> {
    let t0 = Instant::now();
    let mut cmd = Command::new(exe);
    cmd.args(args);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    let out = cmd
        .output()
        .map_err(|e| format!("failed to execute {}: {e}", exe.display()))?;
    let elapsed = t0.elapsed().as_secs_f64();
    Ok(CmdResult {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        wall_sec: round4(elapsed),
    })
}

fn write_assay_toml(repo: &Path, sources: &[&str]) -> Result<(), String> {
    let quoted: Vec<String> = sources.iter().map(|s| format!("\"{s}\"")).collect();
    let content = format!(
        "schema_version = 1\n\
         [spec]\n\
         sources = [{}]\n\
         lock_file = \"spec.lock.json\"\n\
         exclude = [\"target/**\", \"node_modules/**\", \".git/**\"]\n",
        quoted.join(", ")
    );
    fs::write(repo.join("assay.toml"), content)
        .map_err(|e| format!("failed to write assay.toml: {e}"))
}

fn system_info() -> Value {
    let cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);

    let mut cpu_model = String::from("unknown");
    let mut mem_gib: Option<f64> = None;

    if cfg!(target_os = "linux") {
        if let Ok(cpuinfo) = fs::read_to_string("/proc/cpuinfo") {
            for line in cpuinfo.lines() {
                if let Some(rest) = line.strip_prefix("model name") {
                    if let Some((_, val)) = rest.split_once(':') {
                        cpu_model = val.trim().to_owned();
                        break;
                    }
                }
            }
        }
        if let Ok(meminfo) = fs::read_to_string("/proc/meminfo") {
            for line in meminfo.lines() {
                if let Some(rest) = line.strip_prefix("MemTotal:") {
                    if let Some(kb_str) = rest.split_whitespace().next() {
                        if let Ok(kb) = kb_str.parse::<f64>() {
                            mem_gib = Some(round2(kb / (1024.0 * 1024.0)));
                            break;
                        }
                    }
                }
            }
        }
    }

    json!({
        "os": env::consts::OS,
        "arch": env::consts::ARCH,
        "cpu_model": cpu_model,
        "cpu_cores": cores,
        "memory_gib": mem_gib,
        "runner": "pure-rust (assay-bench)",
    })
}

fn suite_1_binary_and_selftest(assay_bin: &Path) -> Result<Value, String> {
    let meta = fs::metadata(assay_bin)
        .map_err(|e| format!("failed to stat {}: {e}", assay_bin.display()))?;
    let size_bytes = meta.len();
    let size_mib = round2(size_bytes as f64 / (1024.0 * 1024.0));
    let bytes =
        fs::read(assay_bin).map_err(|e| format!("failed to read {}: {e}", assay_bin.display()))?;
    let digest = sha256_hex(&bytes);

    let ver_res = run_timed(assay_bin, &["--version"], None)?;
    let version_str = ver_res.stdout.trim().to_owned();

    let bin_str = assay_bin.to_string_lossy().into_owned();
    let max_bytes_str = (15_u64 * 1024 * 1024).to_string();
    let audit_res = run_timed(
        assay_bin,
        &[
            "audit-artifact",
            &bin_str,
            "--max-bytes",
            &max_bytes_str,
            "--expected-sha256",
            &digest,
            "--forbid-bytes",
            "reqwest",
            "--forbid-bytes",
            "hyper",
            "--forbid-bytes",
            "rustls",
            "--forbid-bytes",
            "libcurl",
        ],
        None,
    )?;

    let mut ldd_libs = Vec::new();
    let mut network_libs_found = Vec::new();
    if cfg!(target_os = "linux") {
        if let Ok(out) = Command::new("ldd").arg(assay_bin).output() {
            let stdout = String::from_utf8_lossy(&out.stdout);
            for line in stdout.lines() {
                let s = line.trim();
                if s.is_empty() {
                    continue;
                }
                if let Some(lib_name) = s.split_whitespace().next() {
                    ldd_libs.push(lib_name.to_owned());
                    let lower = s.to_ascii_lowercase();
                    if lower.contains("ssl")
                        || lower.contains("crypto")
                        || lower.contains("curl")
                        || lower.contains("http")
                    {
                        network_libs_found.push(lib_name.to_owned());
                    }
                }
            }
        }
    }

    let selftest_res = run_timed(assay_bin, &["self-test"], None)?;
    let selftest_summary = selftest_res
        .stdout
        .trim()
        .lines()
        .last()
        .unwrap_or("")
        .to_owned();

    let passed = size_bytes <= 15 * 1024 * 1024
        && audit_res.code == 0
        && network_libs_found.is_empty()
        && selftest_res.code == 0;

    Ok(json!({
        "name": "Binary Hygiene, Zero-Network & DO-330 Self-Test",
        "passed": passed,
        "version": version_str,
        "binary_bytes": size_bytes,
        "binary_mib": size_mib,
        "sha256": digest,
        "audit_artifact_exit": audit_res.code,
        "ldd_libs": ldd_libs,
        "network_libs_found": network_libs_found,
        "self_test_exit": selftest_res.code,
        "self_test_wall_sec": selftest_res.wall_sec,
        "self_test_summary": selftest_summary,
    }))
}

struct MegaMeta {
    requirements: usize,
    source_files: usize,
    total_loc: usize,
    decoy_string_literals: usize,
    minified_js_bytes: u64,
}

fn build_mega_repo(root: &Path, num_files: usize) -> Result<MegaMeta, String> {
    let specs_dir = root.join("specs");
    let src_dir = root.join("src");
    fs::create_dir_all(&specs_dir).map_err(|e| format!("mkdir specs: {e}"))?;
    fs::create_dir_all(&src_dir).map_err(|e| format!("mkdir src: {e}"))?;
    write_assay_toml(
        root,
        &["specs/**/*.toml", "specs/**/*.md", "specs/**/*.yaml"],
    )?;

    let total_reqs = num_files * 2;
    let mut toml_buf = String::new();
    let mut md_buf = String::from("# বাংলা স্পেসিফিকেশন স্যুট\n\n");
    let mut yaml_buf = String::from("requirements:\n");

    for i in 1..=total_reqs {
        let req_id = format!("MEGA-{i:04}");
        if i <= 700 {
            toml_buf.push_str(&format!(
                "[[requirements]]\nid = \"{req_id}\"\ntitle = \"Deterministic invariant {i}\"\nkind = \"required\"\nstatement = \"When request {i} arrives, the engine shall verify payload deterministically.\"\n\n"
            ));
        } else if i <= 1350 {
            md_buf.push_str(&format!(
                "## {req_id}\n\n```assay\nid = \"{req_id}\"\ntitle = \"বাংলা যাচাইকরণ নিয়ম {i}\"\nkind = \"required\"\nstatement = \"যখন ডেটা {i} আসে, the system shall নির্ভুলভাবে যাচাই করবে।\"\n```\n\n"
            ));
        } else {
            yaml_buf.push_str(&format!(
                "  - id: \"{req_id}\"\n    title: \"YAML invariant {i}\"\n    kind: \"required\"\n    statement: \"When job {i} completes, output shall remain canonical.\"\n"
            ));
        }
    }

    fs::write(specs_dir.join("core.toml"), toml_buf).map_err(|e| format!("write toml: {e}"))?;
    fs::write(specs_dir.join("bengali.md"), md_buf).map_err(|e| format!("write md: {e}"))?;
    fs::write(specs_dir.join("extra.yaml"), yaml_buf).map_err(|e| format!("write yaml: {e}"))?;

    let mut total_loc = 0usize;
    let mut total_decoys = 0usize;

    for f_idx in 0..num_files {
        let r1 = f_idx * 2 + 1;
        let r2 = f_idx * 2 + 2;
        let ext = match f_idx % 6 {
            0 => "rs",
            1 => "py",
            2 => "ts",
            3 => "js",
            4 => "go",
            _ => "c",
        };
        let mut lines = Vec::with_capacity(210);

        match ext {
            "rs" => {
                lines.push(format!("// assay[impl MEGA-{r1:04}]"));
                lines.push(format!("pub fn impl_{r1}() -> bool {{ true }}"));
                lines.push(format!("// assay[verify MEGA-{r1:04}]"));
                lines.push(format!(
                    "#[test] fn verify_{r1}() {{ assert!(impl_{r1}()); }}"
                ));
                lines.push(format!("// assay[impl MEGA-{r2:04}]"));
                lines.push(format!("pub fn impl_{r2}() -> bool {{ true }}"));
                lines.push(format!("// assay[verify MEGA-{r2:04}]"));
                lines.push(format!(
                    "#[test] fn verify_{r2}() {{ assert!(impl_{r2}()); }}"
                ));
                for k in 0..40 {
                    lines.push(format!(
                        "const DECOY_{k}: &str = \"assay[impl FAKE-{f_idx:04}] assay[verify FAKE-{f_idx:04}]\";"
                    ));
                    total_decoys += 1;
                }
                for k in 0..150 {
                    lines.push(format!("const VAL_{k}: usize = {k} + {f_idx};"));
                }
            }
            "py" => {
                lines.push(format!("# assay[impl MEGA-{r1:04}]"));
                lines.push(format!("def impl_{r1}(): return True"));
                lines.push(format!("# assay[verify MEGA-{r1:04}]"));
                lines.push(format!("def test_verify_{r1}(): assert impl_{r1}()"));
                lines.push(format!("# assay[impl MEGA-{r2:04}]"));
                lines.push(format!("def impl_{r2}(): return True"));
                lines.push(format!("# assay[verify MEGA-{r2:04}]"));
                lines.push(format!("def test_verify_{r2}(): assert impl_{r2}()"));
                for k in 0..40 {
                    lines.push(format!(
                        "DECOY_{k} = \"assay[impl FAKE-{f_idx:04}] assay[verify FAKE-{f_idx:04}]\""
                    ));
                    total_decoys += 1;
                }
                for k in 0..150 {
                    lines.push(format!("val_{k} = {k} + {f_idx}"));
                }
            }
            "ts" => {
                lines.push(format!("// assay[impl MEGA-{r1:04}]"));
                lines.push(format!(
                    "export function impl_{r1}(): boolean {{ return true; }}"
                ));
                lines.push(format!("// assay[verify MEGA-{r1:04}]"));
                lines.push(format!(
                    "function verify_{r1}(): void {{ expect(impl_{r1}()).toBe(true); }}"
                ));
                lines.push(format!("// assay[impl MEGA-{r2:04}]"));
                lines.push(format!(
                    "export function impl_{r2}(): boolean {{ return true; }}"
                ));
                lines.push(format!("// assay[verify MEGA-{r2:04}]"));
                lines.push(format!(
                    "function verify_{r2}(): void {{ expect(impl_{r2}()).toBe(true); }}"
                ));
                for k in 0..40 {
                    lines.push(format!(
                        "const decoy_{k}: string = \"assay[impl FAKE-{f_idx:04}] assay[verify FAKE-{f_idx:04}]\";"
                    ));
                    total_decoys += 1;
                }
                for k in 0..150 {
                    lines.push(format!("const val_{k} = {k} + {f_idx};"));
                }
            }
            "js" => {
                lines.push(format!("// assay[impl MEGA-{r1:04}]"));
                lines.push(format!("function impl_{r1}() {{ return true; }}"));
                lines.push(format!("// assay[verify MEGA-{r1:04}]"));
                lines.push(format!(
                    "function verify_{r1}() {{ expect(impl_{r1}()).toBe(true); }}"
                ));
                lines.push(format!("// assay[impl MEGA-{r2:04}]"));
                lines.push(format!("function impl_{r2}() {{ return true; }}"));
                lines.push(format!("// assay[verify MEGA-{r2:04}]"));
                lines.push(format!(
                    "function verify_{r2}() {{ expect(impl_{r2}()).toBe(true); }}"
                ));
                for k in 0..40 {
                    lines.push(format!(
                        "const decoy_{k} = \"assay[impl FAKE-{f_idx:04}] assay[verify FAKE-{f_idx:04}]\";"
                    ));
                    total_decoys += 1;
                }
                for k in 0..150 {
                    lines.push(format!("const val_{k} = {k} + {f_idx};"));
                }
            }
            "go" => {
                lines.push("package mega".to_owned());
                lines.push(format!("// assay[impl MEGA-{r1:04}]"));
                lines.push(format!("func impl_{r1}() bool {{ return true }}"));
                lines.push(format!("// assay[verify MEGA-{r1:04}]"));
                lines.push(format!(
                    "func TestVerify_{r1}(t *testing.T) {{ if !impl_{r1}() {{ t.Fatal(\"fail\") }} }}"
                ));
                lines.push(format!("// assay[impl MEGA-{r2:04}]"));
                lines.push(format!("func impl_{r2}() bool {{ return true }}"));
                lines.push(format!("// assay[verify MEGA-{r2:04}]"));
                lines.push(format!(
                    "func TestVerify_{r2}(t *testing.T) {{ if !impl_{r2}() {{ t.Fatal(\"fail\") }} }}"
                ));
                for k in 0..40 {
                    lines.push(format!(
                        "var decoy_{k} = \"assay[impl FAKE-{f_idx:04}] assay[verify FAKE-{f_idx:04}]\""
                    ));
                    total_decoys += 1;
                }
                for k in 0..150 {
                    lines.push(format!("var val_{k} = {k} + {f_idx}"));
                }
            }
            _ => {
                lines.push(format!("// assay[impl MEGA-{r1:04}]"));
                lines.push(format!("int impl_{r1}(void) {{ return 1; }}"));
                lines.push(format!("// assay[verify MEGA-{r1:04}]"));
                lines.push(format!(
                    "void verify_{r1}(void) {{ assert(impl_{r1}() == 1); }}"
                ));
                lines.push(format!("// assay[impl MEGA-{r2:04}]"));
                lines.push(format!("int impl_{r2}(void) {{ return 1; }}"));
                lines.push(format!("// assay[verify MEGA-{r2:04}]"));
                lines.push(format!(
                    "void verify_{r2}(void) {{ assert(impl_{r2}() == 1); }}"
                ));
                for k in 0..40 {
                    lines.push(format!(
                        "static const char* decoy_{k} = \"assay[impl FAKE-{f_idx:04}] assay[verify FAKE-{f_idx:04}]\";"
                    ));
                    total_decoys += 1;
                }
                for k in 0..150 {
                    lines.push(format!("static const int val_{k} = {k} + {f_idx};"));
                }
            }
        }

        total_loc += lines.len();
        let body = format!("{}\n", lines.join("\n"));
        fs::write(src_dir.join(format!("mod_{f_idx:04}.{ext}")), body)
            .map_err(|e| format!("write src {f_idx}: {e}"))?;
    }

    let min_chunk = "var x=\"assay[impl FAKE-MIN] /* assay[verify FAKE-MIN] */\";";
    let reps = (524_288 / min_chunk.len()) + 1;
    let minified = min_chunk.repeat(reps);
    let min_path = src_dir.join("bundle.min.js");
    fs::write(&min_path, &minified).map_err(|e| format!("write minified: {e}"))?;
    total_loc += 1;
    let minified_js_bytes = fs::metadata(&min_path).map(|m| m.len()).unwrap_or(0);

    Ok(MegaMeta {
        requirements: total_reqs,
        source_files: num_files + 1,
        total_loc,
        decoy_string_literals: total_decoys,
        minified_js_bytes,
    })
}

fn suite_2_mega_scale(
    assay_bin: &Path,
    mega_repo: &Path,
    meta: &MegaMeta,
) -> Result<(Value, String), String> {
    let lock_res = run_timed(assay_bin, &["lock"], Some(mega_repo))?;
    let lock_raw = fs::read_to_string(mega_repo.join("spec.lock.json"))
        .map_err(|e| format!("read spec.lock.json: {e}"))?;
    let lock_json: Value =
        serde_json::from_str(&lock_raw).map_err(|e| format!("parse spec.lock.json: {e}"))?;
    let merkle_root = lock_json
        .get("merkle_root")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();

    let cold_res = run_timed(assay_bin, &["check", "--strict"], Some(mega_repo))?;

    let mut warm_secs = Vec::with_capacity(3);
    let mut warm_all_ok = true;
    for _ in 0..3 {
        let r = run_timed(assay_bin, &["check", "--strict"], Some(mega_repo))?;
        warm_all_ok = warm_all_ok && r.code == 0;
        warm_secs.push(r.wall_sec);
    }
    warm_secs.sort_by(|a, b| a.total_cmp(b));
    let warm_median = warm_secs.get(1).copied().unwrap_or(0.0);
    let speedup = if warm_median > 0.0 {
        round2(cold_res.wall_sec / warm_median)
    } else {
        0.0
    };

    let trace_res = run_timed(assay_bin, &["trace", "--json"], Some(mega_repo))?;
    let trace_data: Value = if trace_res.code == 0 {
        serde_json::from_str(&trace_res.stdout).unwrap_or(Value::Null)
    } else {
        Value::Null
    };
    let trace_files = trace_data
        .get("files")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut markers_extracted = 0usize;
    let mut fake_decoy_hits = 0usize;
    let mut minified_skipped = false;
    for f in &trace_files {
        if f.get("file")
            .and_then(Value::as_str)
            .map(|p| p.ends_with("bundle.min.js"))
            .unwrap_or(false)
            && f.get("skipped_minified").and_then(Value::as_bool) == Some(true)
        {
            minified_skipped = true;
        }
        if let Some(ms) = f.get("markers").and_then(Value::as_array) {
            markers_extracted += ms.len();
            for m in ms {
                if m.to_string().contains("FAKE-") {
                    fake_decoy_hits += 1;
                }
            }
        }
    }

    let ro_exit = run_readonly_cache_check(assay_bin, mega_repo)?;

    let passed = lock_res.code == 0
        && !merkle_root.is_empty()
        && cold_res.code == 0
        && warm_all_ok
        && trace_res.code == 0
        && markers_extracted == meta.requirements * 2
        && fake_decoy_hits == 0
        && minified_skipped
        && matches!(ro_exit, Some(0) | None);

    let suite = json!({
        "name": "Mega-Scale Polyglot Spec, Lock, Check & AST Trace",
        "passed": passed,
        "workload": {
            "requirements": meta.requirements,
            "source_files": meta.source_files,
            "total_loc": meta.total_loc,
            "decoy_string_literals": meta.decoy_string_literals,
            "minified_js_bytes": meta.minified_js_bytes,
            "languages": 6,
        },
        "merkle_root": merkle_root,
        "lock_wall_sec": lock_res.wall_sec,
        "cold_check_wall_sec": cold_res.wall_sec,
        "warm_check_median_sec": warm_median,
        "cache_speedup_x": speedup,
        "trace_wall_sec": trace_res.wall_sec,
        "markers_extracted": markers_extracted,
        "fake_decoy_hits": fake_decoy_hits,
        "minified_bundle_skipped": minified_skipped,
        "readonly_cache_exit": ro_exit,
    });
    Ok((suite, merkle_root))
}

#[cfg(unix)]
fn run_readonly_cache_check(assay_bin: &Path, mega_repo: &Path) -> Result<Option<i32>, String> {
    use std::os::unix::fs::PermissionsExt;
    let cache_dir = mega_repo.join(".assay").join("cache");
    if !cache_dir.exists() {
        return Ok(None);
    }
    let orig_mode = fs::metadata(&cache_dir)
        .map(|m| m.permissions().mode())
        .map_err(|e| format!("stat cache: {e}"))?;
    fs::set_permissions(&cache_dir, fs::Permissions::from_mode(orig_mode & !0o222))
        .map_err(|e| format!("chmod ro: {e}"))?;
    let res = run_timed(assay_bin, &["check", "--strict"], Some(mega_repo));
    let _ = fs::set_permissions(&cache_dir, fs::Permissions::from_mode(orig_mode));
    Ok(Some(res?.code))
}

#[cfg(not(unix))]
fn run_readonly_cache_check(_assay_bin: &Path, _mega_repo: &Path) -> Result<Option<i32>, String> {
    Ok(None)
}

fn suite_3_concurrency(
    assay_bin: &Path,
    mega_repo: &Path,
    expected_merkle: &str,
) -> Result<Value, String> {
    let mut children = Vec::with_capacity(8);
    for _ in 0..8 {
        let child = Command::new(assay_bin)
            .arg("lock")
            .current_dir(mega_repo)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("spawn concurrent lock: {e}"))?;
        children.push(child);
    }
    let mut exit_codes = Vec::with_capacity(8);
    for mut c in children {
        let status = c.wait().map_err(|e| format!("wait lock: {e}"))?;
        exit_codes.push(status.code().unwrap_or(-1));
    }

    let lock_raw = fs::read_to_string(mega_repo.join("spec.lock.json"))
        .map_err(|e| format!("read post-lock: {e}"))?;
    let lock_json: Value =
        serde_json::from_str(&lock_raw).map_err(|e| format!("parse post-lock: {e}"))?;
    let post_merkle = lock_json
        .get("merkle_root")
        .and_then(Value::as_str)
        .unwrap_or("");

    let valid_exits = exit_codes.iter().all(|&c| c == 0 || c == 5);
    let succeeded_count = exit_codes.iter().filter(|&&c| c == 0).count();
    let contention_count = exit_codes.iter().filter(|&&c| c == 5).count();
    let merkle_intact = post_merkle == expected_merkle;

    Ok(json!({
        "name": "8x Concurrent `assay lock` Crash-Safety",
        "passed": valid_exits && succeeded_count >= 1 && merkle_intact,
        "writers": 8,
        "exit_codes": exit_codes,
        "succeeded_count": succeeded_count,
        "contention_exit5_count": contention_count,
        "merkle_intact": merkle_intact,
    }))
}

fn suite_4_security_and_tamper(assay_bin: &Path, tmp_root: &Path) -> Result<Value, String> {
    // 4a. Symlink escape (AS-E040)
    let sym_repo = tmp_root.join("sym_repo");
    fs::create_dir_all(sym_repo.join("specs")).map_err(|e| format!("mkdir sym specs: {e}"))?;
    fs::create_dir_all(sym_repo.join("src")).map_err(|e| format!("mkdir sym src: {e}"))?;
    write_assay_toml(&sym_repo, &["specs/**/*.toml"])?;
    fs::write(
        sym_repo.join("specs/core.toml"),
        "[[requirements]]\nid = \"SEC-001\"\ntitle = \"Symlink test\"\nkind = \"required\"\nstatement = \"The engine shall reject escaping symlinks.\"\n",
    )
    .map_err(|e| format!("write sym spec: {e}"))?;
    fs::write(
        sym_repo.join("src/good.rs"),
        "// assay[impl SEC-001]\npub fn ok() -> bool { true }\n// assay[verify SEC-001]\n#[test] fn test_ok() { assert!(ok()); }\n",
    )
    .map_err(|e| format!("write sym src: {e}"))?;

    #[cfg(unix)]
    let symlink_tested = if Path::new("/etc/passwd").exists() {
        std::os::unix::fs::symlink("/etc/passwd", sym_repo.join("src/escape.rs"))
            .map_err(|e| format!("symlink: {e}"))?;
        true
    } else {
        false
    };
    #[cfg(not(unix))]
    let symlink_tested = false;

    let _ = run_timed(assay_bin, &["lock"], Some(&sym_repo))?;
    let sym_res = run_timed(
        assay_bin,
        &["check", "--strict", "--format", "json"],
        Some(&sym_repo),
    )?;
    let sym_json: Value = serde_json::from_str(&sym_res.stdout).unwrap_or(Value::Null);
    let sym_findings = sym_json
        .get("findings")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let has_as_e040 = sym_findings.iter().any(|f| {
        matches!(
            f.get("code").and_then(Value::as_str),
            Some("AS-E040" | "AsE040")
        )
    });
    let sibling_still_traced = !sym_findings.iter().any(|f| {
        f.get("rule_id").and_then(Value::as_str) == Some("SEC-001")
            && matches!(
                f.get("code").and_then(Value::as_str),
                Some("AS-E020" | "AS-E021" | "AsE020" | "AsE021")
            )
    });
    let symlink_blocked = if symlink_tested {
        sym_res.code == 1 && has_as_e040 && sibling_still_traced
    } else {
        sym_res.code == 0 && sibling_still_traced
    };

    // 4b. Duplicate ID (AS-E002) rejected by assay lock with exit 3
    let dup_repo = tmp_root.join("dup_repo");
    fs::create_dir_all(dup_repo.join("specs")).map_err(|e| format!("mkdir dup: {e}"))?;
    write_assay_toml(&dup_repo, &["specs/**/*.toml"])?;
    fs::write(
        dup_repo.join("specs/dup.toml"),
        "[[requirements]]\nid = \"DUP-001\"\ntitle = \"One\"\nkind = \"required\"\nstatement = \"First.\"\n\n\
         [[requirements]]\nid = \"DUP-001\"\ntitle = \"Two\"\nkind = \"required\"\nstatement = \"Second.\"\n",
    )
    .map_err(|e| format!("write dup: {e}"))?;
    let dup_res = run_timed(assay_bin, &["lock"], Some(&dup_repo))?;
    let dup_rejected = dup_res.code == 3;

    // 4c. Gate hardening: no --allow-exec -> exit 4; shell wrapper sh -> blocked
    let gate_no_exec = run_timed(assay_bin, &["gate", "--exe", "true"], Some(&sym_repo))?;
    let gate_shell = run_timed(
        assay_bin,
        &[
            "gate",
            "--allow-exec",
            "--exe",
            "sh",
            "--arg",
            "-c",
            "--arg",
            "echo pwn",
        ],
        Some(&sym_repo),
    )?;
    let gate_hardened = gate_no_exec.code == 4 && gate_shell.code != 0;

    // 4d. Offline bundle export + verify clean + 1-byte tamper detection
    let bundle_repo = tmp_root.join("bundle_repo");
    fs::create_dir_all(bundle_repo.join("specs")).map_err(|e| format!("mkdir bnd specs: {e}"))?;
    fs::create_dir_all(bundle_repo.join("src")).map_err(|e| format!("mkdir bnd src: {e}"))?;
    write_assay_toml(&bundle_repo, &["specs/**/*.toml"])?;
    fs::write(
        bundle_repo.join("specs/core.toml"),
        "[[requirements]]\nid = \"BND-001\"\ntitle = \"Bundle test\"\nkind = \"required\"\nstatement = \"Offline bundles shall detect 1-byte tamper.\"\n",
    )
    .map_err(|e| format!("write bnd spec: {e}"))?;
    fs::write(
        bundle_repo.join("src/lib.rs"),
        "// assay[impl BND-001]\npub fn ok() -> bool { true }\n// assay[verify BND-001]\n#[test] fn test_ok() { assert!(ok()); }\n",
    )
    .map_err(|e| format!("write bnd src: {e}"))?;
    let _ = run_timed(assay_bin, &["lock"], Some(&bundle_repo))?;
    let clean_bundle = tmp_root.join("clean.tar.gz");
    let clean_str = clean_bundle.to_string_lossy().into_owned();
    let exp_res = run_timed(
        assay_bin,
        &["export-bundle", "--output", &clean_str],
        Some(&bundle_repo),
    )?;
    let ver_clean = run_timed(
        assay_bin,
        &["verify-bundle", &clean_str],
        Some(&bundle_repo),
    )?;

    // Flip 1 byte in the archive payload to verify tamper detection
    let tampered_bundle = tmp_root.join("tampered.tar.gz");
    let mut raw_bundle = fs::read(&clean_bundle).map_err(|e| format!("read bundle: {e}"))?;
    if let Some(mid) = raw_bundle.len().checked_div(2) {
        if let Some(b) = raw_bundle.get_mut(mid) {
            *b ^= 0x01;
        }
    }
    fs::write(&tampered_bundle, &raw_bundle).map_err(|e| format!("write tampered: {e}"))?;
    let tampered_str = tampered_bundle.to_string_lossy().into_owned();
    let ver_tampered = run_timed(
        assay_bin,
        &["verify-bundle", &tampered_str],
        Some(&bundle_repo),
    )?;

    let bundle_ok = exp_res.code == 0 && ver_clean.code == 0 && ver_tampered.code == 1;
    let passed = symlink_blocked && dup_rejected && gate_hardened && bundle_ok;

    Ok(json!({
        "name": "Security Guards (AS-E040, AS-E002, AS-E042, Bundle Tamper)",
        "passed": passed,
        "symlink_escape_exit": sym_res.code,
        "symlink_escape_has_AS_E040": has_as_e040,
        "symlink_sibling_still_traced": sibling_still_traced,
        "duplicate_id_lock_exit": dup_res.code,
        "gate_no_allow_exec_exit": gate_no_exec.code,
        "gate_shell_wrapper_exit": gate_shell.code,
        "bundle_verify_clean_exit": ver_clean.code,
        "bundle_verify_tampered_exit": ver_tampered.code,
    }))
}

fn suite_5_hostile_renderers(assay_bin: &Path, tmp_root: &Path) -> Result<Value, String> {
    let hostile_repo = tmp_root.join("hostile_repo");
    fs::create_dir_all(hostile_repo.join("specs")).map_err(|e| format!("mkdir hostile: {e}"))?;
    fs::create_dir_all(hostile_repo.join("src")).map_err(|e| format!("mkdir hostile src: {e}"))?;
    write_assay_toml(&hostile_repo, &["specs/**/*.toml"])?;

    let fake_aws = ["AKIA", "IOSFODNN7EXAMPLE"].concat();
    let fake_gh = ["ghp_", "A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8"].concat();
    let fake_bearer = [
        "Bearer ",
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.sig1234567890",
    ]
    .concat();

    let mut toml_buf = String::new();
    for i in 1..=150 {
        toml_buf.push_str(&format!(
            "[[requirements]]\nid = \"XSS-{i:03}\"\ntitle = \"<script>alert({i})</script> | pipe | 🚀 {fake_aws} {fake_gh}\"\nkind = \"required\"\nstatement = \"Reject <img src=x onerror=alert(1)> and {fake_bearer} deterministically.\"\n\n"
        ));
    }
    fs::write(hostile_repo.join("specs/hostile.toml"), toml_buf)
        .map_err(|e| format!("write hostile spec: {e}"))?;
    let _ = run_timed(assay_bin, &["lock"], Some(&hostile_repo))?;

    let mut fmt_map = serde_json::Map::new();
    let mut all_ok = true;

    for fmt in ["json", "sarif", "html", "markdown"] {
        let res = run_timed(
            assay_bin,
            &["check", "--strict", "--format", fmt],
            Some(&hostile_repo),
        )?;
        let out_file = tmp_root.join(format!("hostile.{fmt}"));
        let out_file_str = out_file.to_string_lossy().into_owned();
        let res_file = run_timed(
            assay_bin,
            &[
                "check",
                "--strict",
                "--format",
                fmt,
                "--output",
                &out_file_str,
            ],
            Some(&hostile_repo),
        )?;

        let leaks = res.stdout.contains(&fake_aws)
            || res.stdout.contains(&fake_gh)
            || res.stdout.contains("sig1234567890");

        let extra_ok = match fmt {
            "json" => {
                serde_json::from_str::<Value>(&res.stdout)
                    .ok()
                    .and_then(|v| v.get("findings").and_then(Value::as_array).map(|a| a.len()))
                    .unwrap_or(0)
                    >= 150
            }
            "sarif" => {
                serde_json::from_str::<Value>(&res.stdout)
                    .ok()
                    .and_then(|v| v.get("version").and_then(Value::as_str).map(str::to_owned))
                    .as_deref()
                    == Some("2.1.0")
            }
            "html" => {
                !res.stdout.contains("<script>")
                    && !res.stdout.contains("onerror=alert")
                    && res.stdout.contains("Content-Security-Policy")
            }
            _ => true,
        };

        let ok = res.code == 1
            && res.stderr.is_empty()
            && res_file.code == 1
            && res_file.stdout.is_empty()
            && out_file.is_file()
            && !leaks
            && extra_ok;
        all_ok = all_ok && ok;

        fmt_map.insert(
            fmt.to_owned(),
            json!({
                "passed": ok,
                "exit": res.code,
                "bytes": res.stdout.len(),
                "stderr_bytes": res.stderr.len(),
                "output_flag_stdout_bytes": res_file.stdout.len(),
                "secret_leaks": leaks,
            }),
        );
    }

    Ok(json!({
        "name": "Hostile Renderer Stress (XSS, Pipes, Emojis & Secret Redaction)",
        "passed": all_ok,
        "formats": Value::Object(fmt_map),
    }))
}

fn suite_6_live_mcp(assay_bin: &Path, mega_repo: &Path) -> Result<Value, String> {
    let mut child = Command::new(assay_bin)
        .args([
            "mcp",
            "--root",
            &mega_repo.to_string_lossy(),
            "--token-budget",
            "500",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("spawn mcp: {e}"))?;

    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| "missing mcp stdin".to_owned())?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "missing mcp stdout".to_owned())?;
    let mut reader = BufReader::new(stdout);

    let mut rpc = |id: u64, method: &str, params: Value| -> Result<(Value, f64), String> {
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        })
        .to_string();
        let t0 = Instant::now();
        writeln!(stdin, "{req}").map_err(|e| format!("write mcp: {e}"))?;
        stdin.flush().map_err(|e| format!("flush mcp: {e}"))?;
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .map_err(|e| format!("read mcp: {e}"))?;
        let dt_ms = round2(t0.elapsed().as_secs_f64() * 1000.0);
        let val: Value =
            serde_json::from_str(line.trim()).map_err(|e| format!("parse mcp resp: {e}"))?;
        Ok((val, dt_ms))
    };

    let (init_resp, init_ms) = rpc(
        1,
        "initialize",
        json!({
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "assay-bench", "version": "1.0" },
        }),
    )?;
    let (status_resp, status_ms) = rpc(
        2,
        "tools/call",
        json!({ "name": "assay_status", "arguments": {} }),
    )?;
    let (contract_resp, contract_ms) = rpc(
        3,
        "tools/call",
        json!({ "name": "assay_get_contract", "arguments": { "cursor": 0, "token_budget": 500 } }),
    )?;
    let (trace_p0_resp, trace_p0_ms) = rpc(
        4,
        "tools/call",
        json!({ "name": "assay_trace", "arguments": { "cursor": 0, "token_budget": 500 } }),
    )?;

    let extract_text = |resp: &Value| -> String {
        resp.get("result")
            .and_then(|r| r.get("content"))
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(|c| c.get("text"))
            .and_then(Value::as_str)
            .unwrap_or("{}")
            .to_owned()
    };

    let p0_text = extract_text(&trace_p0_resp);
    let p0_data: Value = serde_json::from_str(&p0_text).unwrap_or(Value::Null);
    let next_cursor = p0_data.get("next_cursor").cloned().unwrap_or(Value::Null);

    let (trace_p1_resp, trace_p1_ms) = rpc(
        5,
        "tools/call",
        json!({ "name": "assay_trace", "arguments": { "cursor": next_cursor, "token_budget": 500 } }),
    )?;
    let p1_data: Value = serde_json::from_str(&extract_text(&trace_p1_resp)).unwrap_or(Value::Null);

    let (check_resp, check_ms) = rpc(
        6,
        "tools/call",
        json!({ "name": "assay_check", "arguments": {} }),
    )?;
    let check_data: Value = serde_json::from_str(&extract_text(&check_resp)).unwrap_or(Value::Null);

    drop(stdin);
    let _ = child.wait();

    let status_data: Value =
        serde_json::from_str(&extract_text(&status_resp)).unwrap_or(Value::Null);
    let contract_data: Value =
        serde_json::from_str(&extract_text(&contract_resp)).unwrap_or(Value::Null);

    let passed = init_resp.get("result").is_some()
        && status_data.get("allow_mutate").and_then(Value::as_bool) == Some(false)
        && contract_data
            .get("estimated_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(9999)
            <= 500
        && p0_data
            .get("estimated_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(9999)
            <= 500
        && p1_data
            .get("estimated_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(9999)
            <= 500
        && !next_cursor.is_null()
        && p1_data.get("next_cursor") != Some(&next_cursor)
        && check_data.get("verdict").and_then(Value::as_str) == Some("PASS");

    Ok(json!({
        "name": "Live Read-Only MCP Protocol (Token-Budgeted & Cached)",
        "passed": passed,
        "init_ms": init_ms,
        "status_ms": status_ms,
        "get_contract_ms": contract_ms,
        "get_contract_est_tokens": contract_data.get("estimated_tokens"),
        "trace_page0_ms": trace_p0_ms,
        "trace_page0_est_tokens": p0_data.get("estimated_tokens"),
        "trace_page0_bytes": p0_text.len(),
        "trace_page1_ms": trace_p1_ms,
        "trace_page1_est_tokens": p1_data.get("estimated_tokens"),
        "check_ms": check_ms,
        "check_verdict": check_data.get("verdict"),
        "allow_mutate": status_data.get("allow_mutate"),
    }))
}

fn run() -> Result<bool, String> {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut assay_arg: Option<PathBuf> = None;
    let mut out_arg: Option<PathBuf> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--assay" if i + 1 < args.len() => {
                assay_arg = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--out" if i + 1 < args.len() => {
                out_arg = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--help" | "-h" => {
                println!(
                    "Usage: cargo run --release -p assay-cli --example run_benchmarks -- [--assay <path>] [--out <path>]"
                );
                return Ok(true);
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    let assay_bin = match assay_arg {
        Some(p) => fs::canonicalize(&p).unwrap_or(p),
        None => {
            let release_candidate = PathBuf::from("target/release/assay");
            if release_candidate.is_file() {
                fs::canonicalize(&release_candidate).unwrap_or(release_candidate)
            } else {
                PathBuf::from("assay")
            }
        }
    };
    if !assay_bin.is_file() {
        return Err(format!(
            "assay binary not found at {}; pass --assay <path>",
            assay_bin.display()
        ));
    }

    let t_start = Instant::now();
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_root = env::temp_dir().join(format!("assay-bench-{}-{stamp}", std::process::id()));
    fs::create_dir_all(&tmp_root).map_err(|e| format!("mkdir tmp: {e}"))?;

    let result = (|| -> Result<Value, String> {
        let mega_repo = tmp_root.join("mega_repo");
        let mega_meta = build_mega_repo(&mega_repo, 1000)?;

        let s1 = suite_1_binary_and_selftest(&assay_bin)?;
        let (s2, expected_merkle) = suite_2_mega_scale(&assay_bin, &mega_repo, &mega_meta)?;
        let s3 = suite_3_concurrency(&assay_bin, &mega_repo, &expected_merkle)?;
        let s4 = suite_4_security_and_tamper(&assay_bin, &tmp_root)?;
        let s5 = suite_5_hostile_renderers(&assay_bin, &tmp_root)?;
        let s6 = suite_6_live_mcp(&assay_bin, &mega_repo)?;

        let suites = vec![s1, s2, s3, s4, s5, s6];
        let passed_count = suites
            .iter()
            .filter(|s| s.get("passed").and_then(Value::as_bool) == Some(true))
            .count();
        let all_passed = passed_count == suites.len();
        let total_wall_sec = round2(t_start.elapsed().as_secs_f64());

        Ok(json!({
            "schema_version": 1,
            "generated_at_utc": today_utc_date(),
            "system": system_info(),
            "total_wall_sec": total_wall_sec,
            "score": format!("{passed_count}/{}", suites.len()),
            "all_passed": all_passed,
            "suites": suites,
        }))
    })();

    let _ = fs::remove_dir_all(&tmp_root);
    let report = result?;
    let pretty =
        serde_json::to_string_pretty(&report).map_err(|e| format!("serialize report: {e}"))?;

    if let Some(out_path) = out_arg {
        if let Some(parent) = out_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| format!("mkdir out: {e}"))?;
            }
        }
        fs::write(&out_path, format!("{pretty}\n"))
            .map_err(|e| format!("write {}: {e}", out_path.display()))?;
    }

    println!("{pretty}");
    Ok(report.get("all_passed").and_then(Value::as_bool) == Some(true))
}

fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("ERROR: {e}");
            ExitCode::from(2)
        }
    }
}
