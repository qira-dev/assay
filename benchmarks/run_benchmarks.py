#!/usr/bin/env python3
"""
Reproducible Verification & Performance Benchmark Suite for `assay`.

Zero external dependencies (Python 3.9+ stdlib only).
Generates deterministic synthetic workloads in a temporary directory, runs
the installed `assay` binary across 6 verification dimensions, verifies every
hard pass/fail assertion, and writes machine-readable JSON results.

Usage:
    python3 benchmarks/run_benchmarks.py
    python3 benchmarks/run_benchmarks.py --assay ~/.local/bin/assay --out benchmarks/results.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def get_system_info() -> dict[str, Any]:
    cpu_model = platform.processor() or "unknown"
    cpu_cores = os.cpu_count() or 1
    mem_gib = None

    if sys.platform.startswith("linux"):
        try:
            with open("/proc/cpuinfo", "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    if line.startswith("model name"):
                        cpu_model = line.split(":", 1)[1].strip()
                        break
        except OSError:
            pass
        try:
            with open("/proc/meminfo", "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    if line.startswith("MemTotal:"):
                        kb = int(line.split()[1])
                        mem_gib = round(kb / (1024 * 1024), 2)
                        break
        except OSError:
            pass

    return {
        "os": platform.system(),
        "release": platform.release(),
        "arch": platform.machine(),
        "cpu_model": cpu_model,
        "cpu_cores": cpu_cores,
        "memory_gib": mem_gib,
        "python": platform.python_version(),
    }


def run_timed(cmd: list[str], cwd: Path | None = None) -> dict[str, Any]:
    """Run a command and measure wall time and Peak RSS (via /usr/bin/time -v on Linux)."""
    gnu_time = shutil.which("/usr/bin/time")
    use_gnu_time = gnu_time is not None and sys.platform.startswith("linux")

    t0 = time.perf_counter()
    if use_gnu_time:
        # Write GNU time stats to a temp file so stderr of assay stays clean.
        with tempfile.NamedTemporaryFile(prefix="assay-time-", delete=False) as tf:
            time_file = Path(tf.name)
        try:
            proc = subprocess.run(
                [gnu_time, "-v", "-o", str(time_file), *cmd],
                cwd=str(cwd) if cwd else None,
                capture_output=True,
                text=True,
                check=False,
            )
            elapsed = time.perf_counter() - t0
            rss_kb = None
            try:
                stats_text = time_file.read_text(encoding="utf-8", errors="ignore")
                m = re.search(r"Maximum resident set size \(kbytes\):\s*(\d+)", stats_text)
                if m:
                    rss_kb = int(m.group(1))
            except OSError:
                pass
        finally:
            try:
                time_file.unlink(missing_ok=True)
            except OSError:
                pass
    else:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            check=False,
        )
        elapsed = time.perf_counter() - t0
        rss_kb = None

    return {
        "returncode": proc.returncode,
        "stdout": proc.stdout,
        "stderr": proc.stderr,
        "wall_sec": round(elapsed, 4),
        "peak_rss_kb": rss_kb,
        "peak_rss_mib": round(rss_kb / 1024.0, 2) if rss_kb is not None else None,
    }


def write_assay_toml(repo: Path, extra_paths: list[str] | None = None) -> None:
    paths = extra_paths or ["specs/**/*.toml", "specs/**/*.md", "specs/**/*.yaml"]
    paths_toml = ", ".join(f'"{p}"' for p in paths)
    content = (
        'schema_version = 1\n'
        '[specs]\n'
        f'include = [{paths_toml}]\n'
        '[trace]\n'
        'include = ["src/**/*"]\n'
    )
    (repo / "assay.toml").write_text(content, encoding="utf-8")


def suite_1_binary_and_selftest(assay_bin: Path) -> dict[str, Any]:
    size_bytes = assay_bin.stat().st_size
    size_mib = round(size_bytes / (1024 * 1024), 2)
    digest = sha256_file(assay_bin)

    ver_res = run_timed([str(assay_bin), "--version"])
    version_str = ver_res["stdout"].strip()

    audit_res = run_timed([
        str(assay_bin),
        "audit-artifact",
        str(assay_bin),
        "--max-bytes",
        str(15 * 1024 * 1024),
        "--expected-sha256",
        digest,
        "--forbid-bytes",
        "reqwest",
        "--forbid-bytes",
        "hyper",
        "--forbid-bytes",
        "rustls",
        "--forbid-bytes",
        "libcurl",
    ])

    ldd_libs: list[str] = []
    network_libs_found: list[str] = []
    if shutil.which("ldd") and sys.platform.startswith("linux"):
        ldd_out = subprocess.run(
            ["ldd", str(assay_bin)], capture_output=True, text=True, check=False
        ).stdout
        for line in ldd_out.splitlines():
            line_s = line.strip()
            if not line_s:
                continue
            lib_name = line_s.split()[0]
            ldd_libs.append(lib_name)
            if any(k in line_s.lower() for k in ("ssl", "crypto", "curl", "http")):
                network_libs_found.append(lib_name)

    selftest_res = run_timed([str(assay_bin), "self-test"])
    selftest_ok = selftest_res["returncode"] == 0

    passed = (
        size_bytes <= 15 * 1024 * 1024
        and audit_res["returncode"] == 0
        and len(network_libs_found) == 0
        and selftest_ok
    )

    return {
        "name": "Binary Hygiene, Zero-Network & DO-330 Self-Test",
        "passed": passed,
        "version": version_str,
        "binary_bytes": size_bytes,
        "binary_mib": size_mib,
        "sha256": digest,
        "audit_artifact_exit": audit_res["returncode"],
        "ldd_libs": ldd_libs,
        "network_libs_found": network_libs_found,
        "self_test_exit": selftest_res["returncode"],
        "self_test_wall_sec": selftest_res["wall_sec"],
        "self_test_summary": selftest_res["stdout"].strip().splitlines()[-1]
        if selftest_res["stdout"].strip()
        else "",
    }


def build_mega_repo(root: Path, num_files: int = 1000) -> dict[str, Any]:
    """Generate 2,000 requirements across TOML + Bengali MD + YAML and 1,001 source files (~197k LOC)."""
    specs_dir = root / "specs"
    src_dir = root / "src"
    specs_dir.mkdir(parents=True, exist_ok=True)
    src_dir.mkdir(parents=True, exist_ok=True)
    write_assay_toml(root)

    total_reqs = num_files * 2  # 2,000 reqs
    toml_lines = []
    md_lines = ["# বাংলা স্পেসিফিকেশন স্যুট\n\n"]
    yaml_lines = ["requirements:\n"]

    for i in range(1, total_reqs + 1):
        req_id = f"MEGA-{i:04d}"
        if i <= 700:
            toml_lines.append(
                f'[[requirements]]\n'
                f'id = "{req_id}"\n'
                f'title = "Deterministic invariant {i}"\n'
                f'kind = "MUST"\n'
                f'statement = "When request {i} arrives, the engine shall verify payload deterministically."\n'
            )
        elif i <= 1350:
            md_lines.append(
                f"## {req_id}\n\n"
                f"```assay\n"
                f'id = "{req_id}"\n'
                f'title = "বাংলা যাচাইকরণ নিয়ম {i}"\n'
                f'kind = "MUST"\n'
                f'statement = "যখন ডেটা {i} আসে, the system shall নির্ভুলভাবে যাচাই করবে।"\n'
                f"```\n\n"
            )
        else:
            yaml_lines.append(
                f'  - id: "{req_id}"\n'
                f'    title: "YAML invariant {i}"\n'
                f'    kind: "MUST"\n'
                f'    statement: "When job {i} completes, output shall remain canonical."\n'
            )

    (specs_dir / "core.toml").write_text("\n".join(toml_lines), encoding="utf-8")
    (specs_dir / "bengali.md").write_text("".join(md_lines), encoding="utf-8")
    (specs_dir / "extra.yaml").write_text("".join(yaml_lines), encoding="utf-8")

    # 6 languages supported by tree-sitter in assay-trace
    langs = [
        ("rs", "//", 'const DECOY_{k}: &str = "assay[impl FAKE-{idx:04d}] assay[verify FAKE-{idx:04d}]";'),
        ("py", "#", 'DECOY_{k} = "assay[impl FAKE-{idx:04d}] assay[verify FAKE-{idx:04d}]"'),
        ("ts", "//", 'const decoy_{k}: string = "assay[impl FAKE-{idx:04d}] assay[verify FAKE-{idx:04d}]";'),
        ("js", "//", 'const decoy_{k} = "assay[impl FAKE-{idx:04d}] assay[verify FAKE-{idx:04d}]";'),
        ("go", "//", 'var decoy_{k} = "assay[impl FAKE-{idx:04d}] assay[verify FAKE-{idx:04d}]"'),
        ("c", "//", 'static const char* decoy_{k} = "assay[impl FAKE-{idx:04d}] assay[verify FAKE-{idx:04d}]";'),
    ]

    total_loc = 0
    total_decoys = 0
    for f_idx in range(num_files):
        ext, cmt, decoy_tpl = langs[f_idx % len(langs)]
        r1 = f_idx * 2 + 1
        r2 = f_idx * 2 + 2
        lines: list[str] = []
        if ext == "go":
            lines.append("package mega")
        lines.append(f"{cmt} assay[impl MEGA-{r1:04d}]")
        lines.append(f"{cmt} assay[verify MEGA-{r1:04d}]")
        lines.append(f"{cmt} assay[impl MEGA-{r2:04d}]")
        lines.append(f"{cmt} assay[verify MEGA-{r2:04d}]")

        # 40 decoy string literals + 150 filler code lines => ~196 lines/file (~196k LOC total)
        for k in range(40):
            lines.append(decoy_tpl.format(k=k, idx=f_idx))
            total_decoys += 1
        for k in range(150):
            if ext == "py":
                lines.append(f"val_{k} = {k} + {f_idx}")
            elif ext == "go":
                lines.append(f"var val_{k} = {k} + {f_idx}")
            elif ext == "rs":
                lines.append(f"const VAL_{k}: usize = {k} + {f_idx};")
            elif ext == "c":
                lines.append(f"static const int val_{k} = {k} + {f_idx};")
            else:
                lines.append(f"const val_{k} = {k} + {f_idx};")

        body = "\n".join(lines) + "\n"
        total_loc += len(lines)
        (src_dir / f"mod_{f_idx:04d}.{ext}").write_text(body, encoding="utf-8")

    # Add a 524 KB single-line minified JS bundle containing decoy markers
    min_chunk = 'var x="assay[impl FAKE-MIN] /* assay[verify FAKE-MIN] */";'
    minified = min_chunk * ((524288 // len(min_chunk)) + 1)
    min_path = src_dir / "bundle.min.js"
    min_path.write_text(minified, encoding="utf-8")
    total_loc += 1

    return {
        "requirements": total_reqs,
        "source_files": num_files + 1,
        "total_loc": total_loc,
        "decoy_string_literals": total_decoys,
        "minified_js_bytes": min_path.stat().st_size,
        "languages": 6,
    }


def suite_2_mega_scale(assay_bin: Path, mega_repo: Path, meta: dict[str, Any]) -> dict[str, Any]:
    lock_res = run_timed([str(assay_bin), "lock"], cwd=mega_repo)
    lock_json = json.loads((mega_repo / "spec.lock.json").read_text(encoding="utf-8"))
    merkle_root = lock_json.get("merkle_root", "")

    cold_res = run_timed([str(assay_bin), "check", "--strict"], cwd=mega_repo)

    warm_runs = [run_timed([str(assay_bin), "check", "--strict"], cwd=mega_repo) for _ in range(3)]
    warm_secs = sorted(r["wall_sec"] for r in warm_runs)
    warm_median = warm_secs[1]
    warm_rss = warm_runs[1]["peak_rss_mib"]
    speedup = round(cold_res["wall_sec"] / warm_median, 2) if warm_median > 0 else 0.0

    trace_res = run_timed([str(assay_bin), "trace", "--json"], cwd=mega_repo)
    trace_data = json.loads(trace_res["stdout"]) if trace_res["returncode"] == 0 else {}
    trace_files = trace_data.get("files", []) if isinstance(trace_data, dict) else []
    markers = [m for f in trace_files for m in f.get("markers", [])]
    fake_hits = [m for m in markers if "FAKE-" in json.dumps(m)]
    minified_skipped = any(
        f.get("file", "").endswith("bundle.min.js") and f.get("skipped_minified") is True
        for f in trace_files
    )

    # Read-only cache mount test
    cache_dir = mega_repo / ".assay" / "cache"
    ro_exit = None
    if cache_dir.exists():
        changed_paths: list[tuple[Path, int]] = []
        for p in [cache_dir, *cache_dir.rglob("*")]:
            st = p.stat().st_mode
            changed_paths.append((p, st))
            p.chmod(st & ~(stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))
        try:
            ro_res = run_timed([str(assay_bin), "check", "--strict"], cwd=mega_repo)
            ro_exit = ro_res["returncode"]
        finally:
            for p, st in reversed(changed_paths):
                p.chmod(st)

    passed = (
        lock_res["returncode"] == 0
        and bool(merkle_root)
        and cold_res["returncode"] == 0
        and all(r["returncode"] == 0 for r in warm_runs)
        and trace_res["returncode"] == 0
        and len(markers) == meta["requirements"] * 2
        and len(fake_hits) == 0
        and (ro_exit in (0, None))
    )

    return {
        "name": "Mega-Scale Polyglot Spec, Lock, Check & AST Trace",
        "passed": passed,
        "workload": meta,
        "merkle_root": merkle_root,
        "lock_wall_sec": lock_res["wall_sec"],
        "lock_peak_rss_mib": lock_res["peak_rss_mib"],
        "cold_check_wall_sec": cold_res["wall_sec"],
        "cold_check_peak_rss_mib": cold_res["peak_rss_mib"],
        "warm_check_median_sec": warm_median,
        "warm_check_peak_rss_mib": warm_rss,
        "cache_speedup_x": speedup,
        "trace_wall_sec": trace_res["wall_sec"],
        "trace_peak_rss_mib": trace_res["peak_rss_mib"],
        "markers_extracted": len(markers),
        "fake_decoy_hits": len(fake_hits),
        "minified_bundle_skipped": minified_skipped,
        "readonly_cache_exit": ro_exit,
    }


def suite_3_concurrency(assay_bin: Path, mega_repo: Path, expected_merkle: str) -> dict[str, Any]:
    procs = [
        subprocess.Popen(
            [str(assay_bin), "lock"],
            cwd=str(mega_repo),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        for _ in range(8)
    ]
    exit_codes = [p.wait() for p in procs]
    for p in procs:
        if p.stdout:
            p.stdout.close()
        if p.stderr:
            p.stderr.close()

    lock_json = json.loads((mega_repo / "spec.lock.json").read_text(encoding="utf-8"))
    post_merkle = lock_json.get("merkle_root", "")

    valid_exits = all(code in (0, 5) for code in exit_codes)
    at_least_one_ok = any(code == 0 for code in exit_codes)
    merkle_intact = post_merkle == expected_merkle

    return {
        "name": "8x Concurrent `assay lock` Crash-Safety",
        "passed": valid_exits and at_least_one_ok and merkle_intact,
        "writers": 8,
        "exit_codes": exit_codes,
        "succeeded_count": sum(1 for c in exit_codes if c == 0),
        "contention_exit5_count": sum(1 for c in exit_codes if c == 5),
        "merkle_intact": merkle_intact,
    }


def suite_4_security_and_tamper(assay_bin: Path, tmp_root: Path) -> dict[str, Any]:
    # 4a. Symlink escape (AS-E040) must block without aborting valid sibling files
    sym_repo = tmp_root / "sym_repo"
    (sym_repo / "specs").mkdir(parents=True)
    (sym_repo / "src").mkdir(parents=True)
    write_assay_toml(sym_repo, ["specs/**/*.toml"])
    (sym_repo / "specs" / "core.toml").write_text(
        '[[requirements]]\nid = "SEC-001"\ntitle = "Symlink test"\nkind = "MUST"\n'
        'statement = "The engine shall reject escaping symlinks."\n',
        encoding="utf-8",
    )
    (sym_repo / "src" / "good.rs").write_text(
        "// assay[impl SEC-001]\n// assay[verify SEC-001]\npub fn ok() {}\n",
        encoding="utf-8",
    )
    escape_link = sym_repo / "src" / "escape.rs"
    if os.name == "posix" and Path("/etc/passwd").exists():
        escape_link.symlink_to("/etc/passwd")

    run_timed([str(assay_bin), "lock"], cwd=sym_repo)
    sym_res = run_timed([str(assay_bin), "check", "--strict", "--format", "json"], cwd=sym_repo)
    sym_json = json.loads(sym_res["stdout"]) if sym_res["stdout"].strip() else {}
    sym_codes = [f.get("code") for f in sym_json.get("findings", [])]
    has_as_e040 = "AsE040" in sym_codes or "AS-E040" in sym_codes
    sibling_still_traced = not any(
        f.get("rule_id") == "SEC-001" and f.get("code") in ("AsE020", "AsE021", "AS-E020", "AS-E021")
        for f in sym_json.get("findings", [])
    )
    symlink_blocked = sym_res["returncode"] == 1 and has_as_e040 and sibling_still_traced

    # 4b. Duplicate ID (AS-E002) rejected by assay lock with exit 3
    dup_repo = tmp_root / "dup_repo"
    (dup_repo / "specs").mkdir(parents=True)
    write_assay_toml(dup_repo, ["specs/**/*.toml"])
    (dup_repo / "specs" / "dup.toml").write_text(
        '[[requirements]]\nid = "DUP-001"\ntitle = "One"\nkind = "MUST"\nstatement = "First."\n\n'
        '[[requirements]]\nid = "DUP-001"\ntitle = "Two"\nkind = "MUST"\nstatement = "Second."\n',
        encoding="utf-8",
    )
    dup_res = run_timed([str(assay_bin), "lock"], cwd=dup_repo)
    dup_rejected = dup_res["returncode"] == 3

    # 4c. Gate hardening: no --allow-exec -> exit 4; shell wrapper sh -> blocked (non-zero)
    gate_no_exec = run_timed([str(assay_bin), "gate", "--exe", "true"], cwd=sym_repo)
    gate_shell = run_timed(
        [str(assay_bin), "gate", "--allow-exec", "--exe", "sh", "--arg", "-c", "--arg", "echo pwn"],
        cwd=sym_repo,
    )
    gate_hardened = gate_no_exec["returncode"] == 4 and gate_shell["returncode"] != 0

    # 4d. Offline bundle export + 1-byte tamper detection
    bundle_repo = tmp_root / "bundle_repo"
    (bundle_repo / "specs").mkdir(parents=True)
    (bundle_repo / "src").mkdir(parents=True)
    write_assay_toml(bundle_repo, ["specs/**/*.toml"])
    (bundle_repo / "specs" / "core.toml").write_text(
        '[[requirements]]\nid = "BND-001"\ntitle = "Bundle test"\nkind = "MUST"\n'
        'statement = "Offline bundles shall detect 1-byte tamper."\n',
        encoding="utf-8",
    )
    (bundle_repo / "src" / "lib.rs").write_text(
        "// assay[impl BND-001]\n// assay[verify BND-001]\npub fn ok() {}\n",
        encoding="utf-8",
    )
    run_timed([str(assay_bin), "lock"], cwd=bundle_repo)
    bundle_path = tmp_root / "clean.tar.gz"
    exp_res = run_timed([str(assay_bin), "export-bundle", "--output", str(bundle_path)], cwd=bundle_repo)
    ver_clean = run_timed([str(assay_bin), "verify-bundle", str(bundle_path)], cwd=bundle_repo)

    # Tamper 1 byte in spec.lock.json inside a copied tar.gz
    tampered_path = tmp_root / "tampered.tar.gz"
    extract_dir = tmp_root / "bundle_extract"
    extract_dir.mkdir(parents=True)
    with tarfile.open(bundle_path, "r:gz") as tf:
        tf.extractall(extract_dir)
    lock_in_bundle = extract_dir / "spec.lock.json"
    if lock_in_bundle.exists():
        raw = bytearray(lock_in_bundle.read_bytes())
        raw[-2] = ord(" ") if raw[-2] != ord(" ") else ord("\n")
        lock_in_bundle.write_bytes(bytes(raw))
    with tarfile.open(tampered_path, "w:gz") as tf:
        for item in sorted(extract_dir.iterdir()):
            tf.add(item, arcname=item.name)

    ver_tampered = run_timed([str(assay_bin), "verify-bundle", str(tampered_path)], cwd=bundle_repo)
    bundle_ok = (
        exp_res["returncode"] == 0
        and ver_clean["returncode"] == 0
        and ver_tampered["returncode"] == 1
    )

    passed = symlink_blocked and dup_rejected and gate_hardened and bundle_ok
    return {
        "name": "Security Guards (AS-E040, AS-E002, AS-E042, Bundle Tamper)",
        "passed": passed,
        "symlink_escape_exit": sym_res["returncode"],
        "symlink_escape_has_AS_E040": has_as_e040,
        "symlink_sibling_still_traced": sibling_still_traced,
        "duplicate_id_lock_exit": dup_res["returncode"],
        "gate_no_allow_exec_exit": gate_no_exec["returncode"],
        "gate_shell_wrapper_exit": gate_shell["returncode"],
        "bundle_verify_clean_exit": ver_clean["returncode"],
        "bundle_verify_tampered_exit": ver_tampered["returncode"],
    }


def suite_5_hostile_renderers(assay_bin: Path, tmp_root: Path) -> dict[str, Any]:
    hostile_repo = tmp_root / "hostile_repo"
    (hostile_repo / "specs").mkdir(parents=True)
    (hostile_repo / "src").mkdir(parents=True)
    write_assay_toml(hostile_repo, ["specs/**/*.toml"])

    # Construct synthetic secret-like strings dynamically (never real credentials)
    fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
    fake_gh = "ghp_" + "A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8"
    fake_bearer = "Bearer " + "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.sig1234567890"

    toml_blocks = []
    for i in range(1, 151):
        toml_blocks.append(
            f'[[requirements]]\n'
            f'id = "XSS-{i:03d}"\n'
            f'title = "<script>alert({i})</script> | pipe | 🚀 {fake_aws} {fake_gh}"\n'
            f'kind = "MUST"\n'
            f'statement = "Reject <img src=x onerror=alert(1)> and {fake_bearer} deterministically."\n'
        )
    (hostile_repo / "specs" / "hostile.toml").write_text("\n".join(toml_blocks), encoding="utf-8")
    # Intentionally leave src/ empty so all 150 reqs fail with missing impl + verify (300 findings)
    run_timed([str(assay_bin), "lock"], cwd=hostile_repo)

    formats = ["json", "sarif", "html", "markdown"]
    fmt_results: dict[str, Any] = {}
    all_ok = True

    for fmt in formats:
        res = run_timed([str(assay_bin), "check", "--strict", "--format", fmt], cwd=hostile_repo)
        out_file = tmp_root / f"hostile.{fmt}"
        res_file = run_timed(
            [str(assay_bin), "check", "--strict", "--format", fmt, "--output", str(out_file)],
            cwd=hostile_repo,
        )
        out = res["stdout"]
        leaks = (
            (fake_aws in out)
            or (fake_gh in out)
            or ("sig1234567890" in out)
        )

        extra_ok = True
        if fmt == "json":
            parsed = json.loads(out)
            finding_count = len(parsed.get("findings", []))
            extra_ok = finding_count >= 150
        elif fmt == "sarif":
            parsed = json.loads(out)
            extra_ok = parsed.get("version") == "2.1.0"
        elif fmt == "html":
            extra_ok = (
                "<script>" not in out
                and "onerror=alert" not in out
                and "Content-Security-Policy" in out
            )

        ok = (
            res["returncode"] == 1
            and len(res["stderr"]) == 0
            and res_file["returncode"] == 1
            and len(res_file["stdout"]) == 0
            and out_file.exists()
            and not leaks
            and extra_ok
        )
        all_ok = all_ok and ok
        fmt_results[fmt] = {
            "passed": ok,
            "exit": res["returncode"],
            "bytes": len(out.encode("utf-8")),
            "stderr_bytes": len(res["stderr"].encode("utf-8")),
            "output_flag_stdout_bytes": len(res_file["stdout"].encode("utf-8")),
            "secret_leaks": leaks,
        }

    return {
        "name": "Hostile Renderer Stress (XSS, Pipes, Emojis & Secret Redaction)",
        "passed": all_ok,
        "formats": fmt_results,
    }


def suite_6_live_mcp(assay_bin: Path, mega_repo: Path) -> dict[str, Any]:
    proc = subprocess.Popen(
        [str(assay_bin), "mcp", "--root", str(mega_repo), "--token-budget", "500"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdin is not None and proc.stdout is not None

    def rpc(req_id: int, method: str, params: dict[str, Any]) -> tuple[dict[str, Any], float]:
        payload = json.dumps({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params})
        t0 = time.perf_counter()
        proc.stdin.write(payload + "\n")
        proc.stdin.flush()
        line = proc.stdout.readline()
        dt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return json.loads(line), dt_ms

    try:
        init_resp, init_ms = rpc(
            1,
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "assay-bench", "version": "1.0"},
            },
        )
        status_resp, status_ms = rpc(2, "tools/call", {"name": "assay_status", "arguments": {}})
        contract_resp, contract_ms = rpc(
            3, "tools/call", {"name": "assay_get_contract", "arguments": {"cursor": 0, "token_budget": 500}}
        )
        trace_p0_resp, trace_p0_ms = rpc(
            4, "tools/call", {"name": "assay_trace", "arguments": {"cursor": 0, "token_budget": 500}}
        )
        p0_text = trace_p0_resp["result"]["content"][0]["text"]
        p0_data = json.loads(p0_text)
        next_cursor = p0_data.get("next_cursor")

        trace_p1_resp, trace_p1_ms = rpc(
            5,
            "tools/call",
            {"name": "assay_trace", "arguments": {"cursor": next_cursor, "token_budget": 500}},
        )
        p1_data = json.loads(trace_p1_resp["result"]["content"][0]["text"])

        check_resp, check_ms = rpc(6, "tools/call", {"name": "assay_check", "arguments": {}})
        check_data = json.loads(check_resp["result"]["content"][0]["text"])
    finally:
        proc.stdin.close()
        proc.wait(timeout=10)

    status_data = json.loads(status_resp["result"]["content"][0]["text"])
    contract_data = json.loads(contract_resp["result"]["content"][0]["text"])

    passed = (
        "result" in init_resp
        and status_data.get("allow_mutate") is False
        and contract_data.get("estimated_tokens", 9999) <= 500
        and p0_data.get("estimated_tokens", 9999) <= 500
        and p1_data.get("estimated_tokens", 9999) <= 500
        and next_cursor is not None
        and p1_data.get("next_cursor") != next_cursor
        and check_data.get("verdict") == "PASS"
    )

    return {
        "name": "Live Read-Only MCP Protocol (Token-Budgeted & Cached)",
        "passed": passed,
        "init_ms": init_ms,
        "status_ms": status_ms,
        "get_contract_ms": contract_ms,
        "get_contract_est_tokens": contract_data.get("estimated_tokens"),
        "trace_page0_ms": trace_p0_ms,
        "trace_page0_est_tokens": p0_data.get("estimated_tokens"),
        "trace_page0_bytes": len(p0_text.encode("utf-8")),
        "trace_page1_ms": trace_p1_ms,
        "trace_page1_est_tokens": p1_data.get("estimated_tokens"),
        "check_ms": check_ms,
        "check_verdict": check_data.get("verdict"),
        "allow_mutate": status_data.get("allow_mutate"),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run reproducible assay verification & benchmark suite.")
    parser.add_argument("--assay", default=shutil.which("assay") or "assay", help="Path to assay binary")
    parser.add_argument("--out", default="", help="Optional path to write raw JSON results")
    args = parser.parse_args()

    assay_bin = Path(args.assay).resolve()
    if not assay_bin.exists():
        print(f"ERROR: assay binary not found at {assay_bin}", file=sys.stderr)
        return 2

    t_start = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="assay-bench-") as tmp:
        tmp_root = Path(tmp)
        mega_repo = tmp_root / "mega_repo"
        mega_meta = build_mega_repo(mega_repo, num_files=1000)

        suites = [
            suite_1_binary_and_selftest(assay_bin),
            suite_2_mega_scale(assay_bin, mega_repo, mega_meta),
        ]
        expected_merkle = suites[1]["merkle_root"]
        suites.extend([
            suite_3_concurrency(assay_bin, mega_repo, expected_merkle),
            suite_4_security_and_tamper(assay_bin, tmp_root),
            suite_5_hostile_renderers(assay_bin, tmp_root),
            suite_6_live_mcp(assay_bin, mega_repo),
        ])

    total_wall_sec = round(time.perf_counter() - t_start, 2)
    passed_count = sum(1 for s in suites if s["passed"])
    all_passed = passed_count == len(suites)

    report = {
        "schema_version": 1,
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "system": get_system_info(),
        "total_wall_sec": total_wall_sec,
        "score": f"{passed_count}/{len(suites)}",
        "all_passed": all_passed,
        "suites": suites,
    }

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(json.dumps(report, indent=2))
    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
