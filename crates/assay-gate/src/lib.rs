#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! `assay-gate` — SOLE crate in the workspace permitted to spawn subprocesses.
//!
//! Provides hardened read-only `git diff` (`assay_gate::git`), argv-only gate runner with
//! minimal env allowlist and 4 MiB concurrent drain, `JSON-over-stdio` plugin execution,
//! golden snapshot checks, artifact auditing, and reproducible `.tar.gz` offline bundles.

pub mod artifact;
pub mod bundle;
pub mod git;
pub mod golden;
pub mod plugin;
pub mod runner;

pub use artifact::{audit_artifact, ArtifactAuditReport, ArtifactAuditSpec};
pub use bundle::{
    export_offline_bundle, verify_offline_bundle, BundleError, BundleVerifyReport,
    MANIFEST_FILENAME, MAX_BUNDLE_DECOMPRESSED_BYTES,
};
pub use git::{
    changed_files, head_sha, parse_nul_delimited_paths, validate_git_ref, GitDiffOutcome,
    GitDiffRequest, GitError,
};
pub use golden::{verify_golden, GoldenCheckResult};
pub use plugin::{
    invoke_plugin, PluginError, PluginRequest, PluginResponse, PLUGIN_PROTOCOL_VERSION,
};
pub use runner::{
    apply_minimal_env, is_shell_wrapper, run_gate, GateError, GateOutput, GateSpec,
    DEFAULT_MAX_OUTPUT_BYTES,
};

/// Returns the crate version string.
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use assay_core::{sha256_hex, ErrorCode, ExitCode};
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::PathBuf;

    fn unique_temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "assay_gate_test_{label}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn version_is_non_empty() {
        assert!(!version().is_empty());
    }

    #[test]
    fn rejects_shell_wrappers_and_dash_git_refs() {
        assert!(is_shell_wrapper(
            "sh",
            &["-c".to_owned(), "echo hi".to_owned()]
        ));
        assert!(is_shell_wrapper(
            "cmd.exe",
            &["/C".to_owned(), "dir".to_owned()]
        ));
        assert!(is_shell_wrapper(
            "pwsh",
            &["-Command".to_owned(), "Get-Date".to_owned()]
        ));
        assert!(!is_shell_wrapper("git", &["status".to_owned()]));

        let spec = GateSpec::new("sh", vec!["-c".to_owned(), "echo nope".to_owned()]);
        assert!(matches!(
            run_gate(&spec, None),
            Err(GateError::ShellWrapperRejected {
                code: ErrorCode::AsE042,
                ..
            })
        ));

        assert!(matches!(
            validate_git_ref("--exec=evil"),
            Err(GitError::InvalidRef {
                code: ErrorCode::AsE040,
                ..
            })
        ));
        assert_eq!(validate_git_ref("HEAD~1").unwrap(), "HEAD~1");
    }

    #[test]
    fn parses_nul_delimited_git_paths_and_returns_inconclusive_on_missing_repo() {
        let parsed = parse_nul_delimited_paths(b"src/a b.rs\0docs/guide.md\0");
        assert_eq!(
            parsed,
            vec![PathBuf::from("src/a b.rs"), PathBuf::from("docs/guide.md")]
        );

        let dir = unique_temp_dir("nogit");
        let outcome = changed_files(&GitDiffRequest {
            repo_root: dir.clone(),
            base: Some("main".to_owned()),
            head: None,
            staged: false,
        })
        .unwrap();
        assert!(matches!(
            outcome,
            GitDiffOutcome::Inconclusive {
                exit_code: ExitCode::Inconclusive,
                ..
            }
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn golden_artifact_audit_and_offline_bundle_round_trip() {
        // Golden snapshot (CRLF vs LF normalized identically)
        let hash = sha256_hex(b"line1\nline2");
        assert!(verify_golden("snap", "line1\r\nline2", &hash).matched);
        assert!(!verify_golden("snap", "line1\nchanged", &hash).matched);

        // Artifact audit
        let dir = unique_temp_dir("bundle");
        let bin = dir.join("fake.bin");
        fs::write(&bin, b"hello clean binary").unwrap();
        let ok_audit = audit_artifact(
            &bin,
            &ArtifactAuditSpec {
                max_bytes: Some(1024),
                expected_sha256: None,
                forbid_bytes: vec!["reqwest".to_owned()],
            },
        )
        .unwrap();
        assert!(ok_audit.passed);

        let bad_audit = audit_artifact(
            &bin,
            &ArtifactAuditSpec {
                max_bytes: Some(4),
                expected_sha256: None,
                forbid_bytes: vec!["clean".to_owned()],
            },
        )
        .unwrap();
        assert!(!bad_audit.passed);
        assert_eq!(bad_audit.findings.len(), 2);

        // Offline bundle export & verify
        let mut entries = BTreeMap::new();
        entries.insert("spec.lock.json".to_owned(), b"{\"v\":1}\n".to_vec());
        entries.insert("evidence.jsonl".to_owned(), b"{}\n".to_vec());
        let bundle_path = dir.join("offline.tar.gz");
        let bundle_hash = export_offline_bundle(&entries, &bundle_path).unwrap();
        assert_eq!(bundle_hash.len(), 64);

        let verified = verify_offline_bundle(&bundle_path).unwrap();
        assert_eq!(verified.verified_files, 2);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bundle_rejects_unlisted_extra_files_and_runner_blocks_trampolines_and_inline_eval() {
        assert!(is_shell_wrapper(
            "bash",
            &["-ec".to_owned(), "echo pwn".to_owned()]
        ));
        assert!(is_shell_wrapper(
            "env",
            &["sh".to_owned(), "-c".to_owned(), "id".to_owned()]
        ));
        assert!(is_shell_wrapper(
            "python3",
            &["-c".to_owned(), "import os".to_owned()]
        ));
        assert!(is_shell_wrapper(
            "node",
            &["-e".to_owned(), "process.exit(0)".to_owned()]
        ));
        assert!(!is_shell_wrapper(
            "python3",
            &["-m".to_owned(), "pytest".to_owned()]
        ));

        // Craft a tar.gz containing an unlisted extra file not in MANIFEST.sha256.
        let dir = unique_temp_dir("unlisted");
        let tar_path = dir.join("extra.tar.gz");
        {
            let f = fs::File::create(&tar_path).unwrap();
            let enc = flate2::write::GzEncoder::new(f, flate2::Compression::default());
            let mut b = tar::Builder::new(enc);
            let good = b"ok\n";
            let manifest = format!("{}  good.txt\n", sha256_hex(good));
            for (name, data) in [
                ("good.txt", good.as_slice()),
                ("sneaky.txt", b"unlisted".as_slice()),
                (MANIFEST_FILENAME, manifest.as_bytes()),
            ] {
                let mut h = tar::Header::new_gnu();
                h.set_size(data.len() as u64);
                h.set_mode(0o644);
                h.set_cksum();
                b.append_data(&mut h, name, data).unwrap();
            }
            b.into_inner().unwrap().finish().unwrap();
        }
        assert!(matches!(
            verify_offline_bundle(&tar_path),
            Err(BundleError::UnlistedEntry {
                code: ErrorCode::AsE010,
                ..
            })
        ));
        let _ = fs::remove_dir_all(&dir);
    }
}
