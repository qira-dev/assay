#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! `assay-trace` — `tree-sitter` AST tracer (Rust, Python, TypeScript/TSX, JavaScript, Go, C),
//! content-addressed cache with read-only fallback, `STALE` / `STALE_TOMBSTONE` detection,
//! architecture layer import rules, untagged public surface checks, and doc link verification.
//!
//! Pure data boundary (`B16_Q097`): this crate NEVER spawns external subprocesses.

pub mod arch;
pub mod cache;
pub mod doc_verify;
pub mod extract;
pub mod stale;
pub mod surface;

pub use arch::{check_arch_rules, ArchLayerRule};
pub use cache::{CacheWriteOutcome, TraceCache};
pub use doc_verify::check_doc_links_and_snippets;
pub use extract::{
    extract_from_source, is_likely_minified, safe_slice, trace_files, trace_files_resilient,
    ExtractedImport, FileTraceResult, LanguageKind, MarkerKind, PublicSymbol, TraceBatch,
    TraceError, TraceMarker, TraceOptions,
};
pub use stale::check_trace_coverage_and_staleness;
pub use surface::check_untagged_public_surface;

/// Returns the crate version string.
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use assay_core::{
        sha256_hex, Criticality, Disposition, ErrorCode, Lifecycle, Relations, RepoPathGuard,
        Requirement, RequirementId, Severity, Tombstone,
    };
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::PathBuf;

    fn unique_temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "assay_trace_test_{label}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sample_req(id: &str, statement: &str) -> Requirement {
        Requirement {
            id: RequirementId::parse(id).unwrap(),
            kind: Disposition::Required,
            criticality: Criticality::Critical,
            lifecycle: Lifecycle::Active,
            owner: "@sec".to_owned(),
            title: "Auth".to_owned(),
            statement: statement.to_owned(),
            statement_sha256: sha256_hex(statement.as_bytes()),
            source_file: "specs/auth.toml".to_owned(),
            source_anchor: None,
            values: BTreeMap::new(),
            relations: Relations::default(),
            gate_ids: vec![],
            superseded_by: vec![],
        }
    }

    #[test]
    fn version_is_non_empty() {
        assert!(!version().is_empty());
    }

    #[test]
    fn extracts_comment_markers_across_six_languages_and_ignores_string_literals() {
        let opts = TraceOptions::default();

        // Rust: real comment marker vs string literal marker (`B05_Q098`)
        let rs = r##"
// assay[impl AUTH-001]
pub fn login() {
    let fake = "assay[impl AUTH-999] spec[verify AUTH-888]";
    let raw = r#"assay[impl AUTH-777]"#;
    let _ = (fake, raw);
}
// assay[verify AUTH-001]
fn test_login() {}
"##;
        let r = extract_from_source("src/auth.rs", LanguageKind::Rust, rs, &opts).unwrap();
        assert_eq!(r.markers.len(), 2);
        assert_eq!(r.markers[0].id.as_str(), "AUTH-001");
        assert_eq!(r.markers[0].kind, MarkerKind::Impl);
        assert_eq!(r.markers[1].kind, MarkerKind::Verify);
        assert!(!r.markers.iter().any(|m| m.id.as_str() == "AUTH-999"));
        assert!(!r.markers.iter().any(|m| m.id.as_str() == "AUTH-777"));

        // Python
        let py = "# assay[impl PY-001]\ndef run():\n    s = 'assay[impl PY-999]'\n    return s\n";
        let p = extract_from_source("app.py", LanguageKind::Python, py, &opts).unwrap();
        assert_eq!(p.markers.len(), 1);
        assert_eq!(p.markers[0].id.as_str(), "PY-001");
        assert_eq!(p.public_symbols.len(), 1);
        assert!(p.public_symbols[0].has_trace_marker);

        // TypeScript
        let ts = "// spec[impl TS-001]\nexport function greet(name: string): string { return 'spec[impl TS-999]'; }\n";
        let t = extract_from_source("index.ts", LanguageKind::TypeScript, ts, &opts).unwrap();
        assert_eq!(t.markers.len(), 1);
        assert_eq!(t.markers[0].id.as_str(), "TS-001");

        // JavaScript
        let js = "/* r[verify JS-001] */\nexport function check() { return `r[impl JS-999]`; }\n";
        let j = extract_from_source("app.js", LanguageKind::JavaScript, js, &opts).unwrap();
        assert_eq!(j.markers.len(), 1);
        assert_eq!(j.markers[0].id.as_str(), "JS-001");

        // Go
        let go = "package main\nimport \"fmt\"\n// assay[impl GO-001]\nfunc Handle() { fmt.Println(\"assay[impl GO-999]\") }\n";
        let g = extract_from_source("main.go", LanguageKind::Go, go, &opts).unwrap();
        assert_eq!(g.markers.len(), 1);
        assert_eq!(g.markers[0].id.as_str(), "GO-001");
        assert_eq!(g.imports.len(), 1);
        assert_eq!(g.public_symbols.len(), 1);

        // C
        let c = "#include <stdio.h>\n/* assay[impl CC-001] */\nint compute(void) { const char *s = \"assay[impl CC-999]\"; return s[0]; }\n";
        let cc = extract_from_source("core.c", LanguageKind::C, c, &opts).unwrap();
        assert_eq!(cc.markers.len(), 1);
        assert_eq!(cc.markers[0].id.as_str(), "CC-001");
        assert_eq!(cc.imports.len(), 1);
    }

    #[test]
    fn handles_syntax_errors_multibyte_utf8_and_minified_bundles_safely() {
        let opts = TraceOptions::default();

        // Broken syntax with multibyte UTF-8 characters (Bengali + emoji) — must never panic.
        let broken = "// assay[impl UTF-001] বাংলা 🚀\npub fn broken( { let x = \"unterminated;\n";
        let res = extract_from_source("broken.rs", LanguageKind::Rust, broken, &opts).unwrap();
        assert!(res.has_syntax_errors);
        assert_eq!(res.markers.len(), 1);
        assert_eq!(res.markers[0].id.as_str(), "UTF-001");

        // Minified JS line > 4096 bytes skipped by default.
        let minified = format!("var a={};", "1+".repeat(2500));
        let min_res =
            extract_from_source("bundle.min.js", LanguageKind::JavaScript, &minified, &opts)
                .unwrap();
        assert!(min_res.skipped_minified);
        assert!(min_res.markers.is_empty());
    }

    #[test]
    fn content_addressed_cache_round_trips_and_skips_read_only_mounts() {
        let dir = unique_temp_dir("cache");
        let cache = TraceCache::for_repo(&dir);
        let opts = TraceOptions::default();
        let res = extract_from_source(
            "src/lib.rs",
            LanguageKind::Rust,
            "// assay[impl CACHE-001]\npub fn ok() {}\n",
            &opts,
        )
        .unwrap();

        let opts_hash = opts.options_hash();
        let outcome = cache
            .put(&res.file_sha256, &res.grammar_version, &opts_hash, &res)
            .unwrap();
        assert_eq!(outcome, CacheWriteOutcome::Written);

        let hit = cache
            .get(&res.file_sha256, &res.grammar_version, &opts_hash)
            .unwrap();
        assert_eq!(hit, res);

        // Changing TraceOptions must produce a cache miss (composite key).
        let mut alt_opts = opts.clone();
        alt_opts.impl_markers.push("custom[impl]".to_owned());
        assert!(cache
            .get(
                &res.file_sha256,
                &res.grammar_version,
                &alt_opts.options_hash()
            )
            .is_none());

        // Read-only cache dir on Unix gracefully returns SkippedReadOnly (`B12_Q099`).
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let ro_dir = dir.join("readonly_parent");
            fs::create_dir_all(&ro_dir).unwrap();
            fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o555)).unwrap();
            let ro_cache = TraceCache::new(ro_dir.join("cache"));
            let ro_outcome = ro_cache
                .put(&res.file_sha256, &res.grammar_version, &opts_hash, &res)
                .unwrap();
            assert_eq!(ro_outcome, CacheWriteOutcome::SkippedReadOnly);
            let _ = fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o755));
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn detects_stale_hash_stale_tombstone_and_missing_coverage() {
        let req = sample_req("AUTH-001", "The system shall hash passwords with Argon2id.");
        let tomb = Tombstone {
            id: RequirementId::parse("AUTH-000").unwrap(),
            retired_at: "2026-01-01".to_owned(),
            reason: "replaced".to_owned(),
            superseded_by: vec![RequirementId::parse("AUTH-001").unwrap()],
            last_hash: "deadbeef".to_owned(),
        };

        let src = r#"
// assay[impl AUTH-001@00000000]
// assay[impl AUTH-000]
pub fn old_auth() {}
"#;
        let trace = extract_from_source(
            "src/auth.rs",
            LanguageKind::Rust,
            src,
            &TraceOptions::default(),
        )
        .unwrap();

        let findings = check_trace_coverage_and_staleness(&[req], &[tomb], &trace.markers);
        assert!(findings
            .iter()
            .any(|f| f.code == ErrorCode::AsE022 && f.severity == Severity::Stale));
        assert!(findings
            .iter()
            .any(|f| f.code == ErrorCode::AsE023 && f.severity == Severity::Blocker));
        assert!(findings.iter().any(|f| f.code == ErrorCode::AsE021));
    }

    #[test]
    fn arch_surface_and_doc_verify_emit_expected_codes() {
        let dir = unique_temp_dir("arch_doc");
        fs::create_dir_all(dir.join("crates/assay-core/src")).unwrap();
        fs::create_dir_all(dir.join("docs")).unwrap();
        fs::write(
            dir.join("crates/assay-core/src/lib.rs"),
            "use assay_gate::runner;\npub fn leaked() {}\n",
        )
        .unwrap();
        fs::write(
            dir.join("docs/guide.md"),
            "# Guide\nSee [ok](../crates/assay-core/src/lib.rs) and [bad](./missing.md) and [bad-anchor](#nope).\n```rust path=crates/nonexistent.rs\n```\n",
        )
        .unwrap();

        let guard = RepoPathGuard::new(&dir, assay_core::DEFAULT_MAX_FILE_BYTES).unwrap();
        let results = trace_files(
            &guard,
            &[PathBuf::from("crates/assay-core/src/lib.rs")],
            &TraceOptions::default(),
            None,
        )
        .unwrap();

        let arch_findings = check_arch_rules(
            &results,
            &[ArchLayerRule {
                name: "core-no-gate".to_owned(),
                from_prefix: "crates/assay-core/".to_owned(),
                forbid_import_patterns: vec!["assay_gate".to_owned()],
            }],
        );
        assert_eq!(arch_findings.len(), 1);
        assert_eq!(arch_findings[0].code, ErrorCode::AsE027);

        let surface_findings = check_untagged_public_surface(&results, true);
        assert_eq!(surface_findings.len(), 1);
        assert_eq!(surface_findings[0].code, ErrorCode::AsE028);

        let doc_findings = check_doc_links_and_snippets(&guard, &[PathBuf::from("docs/guide.md")]);
        assert_eq!(doc_findings.len(), 3);
        assert!(doc_findings.iter().all(|f| f.code == ErrorCode::AsE026));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn doc_comment_not_double_counted_detached_and_empty_verify_rejected_rust_long_line_kept() {
        let opts = TraceOptions::default();

        // Rust `///` doc comment must be counted exactly once (not line_comment + doc_comment).
        let doc_rs = "/// assay[impl DOC-001]\npub fn documented() {}\n";
        let doc_res = extract_from_source("src/doc.rs", LanguageKind::Rust, doc_rs, &opts).unwrap();
        assert_eq!(doc_res.markers.len(), 1);
        assert!(doc_res.markers[0].attached);

        // Long-line Rust file must NOT be skipped as minified JS/TS.
        let long_rs = format!(
            "// assay[impl LONG-001]\npub const DATA: &str = \"{}\";\n",
            "a".repeat(5000)
        );
        let long_res =
            extract_from_source("src/long.rs", LanguageKind::Rust, &long_rs, &opts).unwrap();
        assert!(!long_res.skipped_minified);
        assert_eq!(long_res.markers.len(), 1);

        // Detached marker and empty verify function must not satisfy coverage.
        let req = sample_req("DET-001", "The system shall verify real assertions.");
        let gaming_rs =
            "// assay[impl DET-001]\n\n\n\n\n\n\n// assay[verify DET-001]\nfn empty_test() {}\n";
        let g_res =
            extract_from_source("src/game.rs", LanguageKind::Rust, gaming_rs, &opts).unwrap();
        assert_eq!(g_res.markers.len(), 2);
        assert!(!g_res.markers[0].attached);
        assert!(g_res.markers[1].attached);
        assert!(!g_res.markers[1].has_assertion);

        let findings = check_trace_coverage_and_staleness(&[req], &[], &g_res.markers);
        assert!(findings.iter().any(|f| f.code == ErrorCode::AsE020));
        assert!(findings.iter().any(|f| f.code == ErrorCode::AsE021));
        assert!(findings.iter().any(|f| f.code == ErrorCode::AsE031));
    }
}
