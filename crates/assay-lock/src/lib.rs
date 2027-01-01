#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! `assay-lock` — canonical `spec.lock.json` compiler, domain-separated Merkle tree,
//! crash-safe atomic writes, schema migration, append-only tombstones, scoped UTC waivers,
//! semantic lock diff classification, and tamper/relaxation detection.

pub mod atomic;
pub mod diff;
pub mod lock;
pub mod migrate;
pub mod tamper;
pub mod tombstone;
pub mod waiver;

pub use atomic::{is_orphan_tmp, write_atomic, AdvisoryLockGuard};
pub use diff::{diff_locks, ChangeKind, LockDiff, LockDiffEntry};
pub use lock::{
    compile_lock, compute_config_hash, compute_excludes_union, compute_lock_merkle_root,
    compute_merkle_root, hash_excludes_list, LockError, LockInputs, SpecLock, EMPTY_MERKLE_DOMAIN,
    LOCK_SCHEMA_VERSION,
};
pub use migrate::{migrate_lock_str, parse_lock_bytes, parse_lock_str};
pub use tamper::{check_relaxations, verify_lock_integrity};
pub use tombstone::{check_tombstone_reuse, find_dropped_tombstones, merge_tombstones};
pub use waiver::{
    evaluate_waivers, is_valid_utc_date, is_waiver_expired, is_wildcard_scope, today_utc_date,
    WaiverEvaluation,
};

/// Returns the crate version string.
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use assay_core::{
        sha256_hex, Criticality, Disposition, ErrorCode, ExitCode, Finding, Lifecycle, Relations,
        Requirement, RequirementId, Severity, SourceSpan, Tombstone, Waiver,
    };
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn sample_req(id: &str, kind: Disposition, crit: Criticality, stmt: &str) -> Requirement {
        Requirement {
            id: RequirementId::parse(id).unwrap(),
            kind,
            criticality: crit,
            lifecycle: Lifecycle::Active,
            owner: "@maintainers".to_owned(),
            title: id.to_owned(),
            statement: stmt.to_owned(),
            statement_sha256: sha256_hex(stmt.as_bytes()),
            source_file: "specs/core.toml".to_owned(),
            source_anchor: None,
            values: BTreeMap::new(),
            relations: Relations::default(),
            gate_ids: Vec::new(),
            superseded_by: Vec::new(),
        }
    }

    fn temp_dir(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("assay_lock_{name}_{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn version_is_non_empty() {
        assert!(!version().is_empty());
    }

    #[test]
    fn merkle_root_empty_and_odd_leaf_promotion_never_duplicates() {
        assert_eq!(
            compute_merkle_root(&[]),
            sha256_hex(b"assay-empty-merkle-v1")
        );

        let a = b"leaf-a".to_vec();
        let b = b"leaf-b".to_vec();
        let c = b"leaf-c".to_vec();
        // With odd-leaf promotion, [a, b, c] != [a, b, c, c] (never duplicate last leaf).
        assert_ne!(
            compute_merkle_root(&[a.clone(), b.clone(), c.clone()]),
            compute_merkle_root(&[a, b, c.clone(), c])
        );
    }

    #[test]
    fn double_run_produces_byte_identical_lf_lock_and_unions_excludes() {
        let inputs1 = LockInputs {
            requirements: vec![
                sample_req("CORE-002", Disposition::Required, Criticality::Normal, "B"),
                sample_req(
                    "CORE-001",
                    Disposition::Required,
                    Criticality::Critical,
                    "A",
                ),
            ],
            config_excludes: vec!["target/**".to_owned(), "node_modules/**".to_owned()],
            specignore_raw: Some("# comment\r\nvendor/**\r\ntarget/**\r\n".to_owned()),
            ..Default::default()
        };
        let inputs2 = LockInputs {
            requirements: vec![
                sample_req(
                    "CORE-001",
                    Disposition::Required,
                    Criticality::Critical,
                    "A",
                ),
                sample_req("CORE-002", Disposition::Required, Criticality::Normal, "B"),
            ],
            config_excludes: vec!["node_modules/**".to_owned(), "target/**".to_owned()],
            specignore_raw: Some("vendor/**\n".to_owned()),
            ..Default::default()
        };

        let l1 = compile_lock(inputs1).unwrap();
        let l2 = compile_lock(inputs2).unwrap();
        assert_eq!(
            l1.excludes,
            vec!["node_modules/**", "target/**", "vendor/**"]
        );
        assert_eq!(l1.excludes_hash, l2.excludes_hash);
        assert_eq!(l1.merkle_root, l2.merkle_root);

        let b1 = l1.to_canonical_json_bytes().unwrap();
        let b2 = l2.to_canonical_json_bytes().unwrap();
        assert_eq!(b1, b2);
        assert!(!b1.contains(&b'\r'));
        assert!(b1.ends_with(b"\n"));
        assert!(verify_lock_integrity(&l1).is_empty());
    }

    #[test]
    fn detects_one_byte_tamper_and_unsupported_schema_version() {
        let lock = compile_lock(LockInputs {
            requirements: vec![sample_req(
                "SEC-001",
                Disposition::Forbid,
                Criticality::Critical,
                "No shell execution.",
            )],
            ..Default::default()
        })
        .unwrap();

        let mut tampered = lock.clone();
        tampered.requirements[0].statement = "No shell execution!".to_owned();
        let findings = verify_lock_integrity(&tampered);
        assert!(findings.iter().any(|f| f.code == ErrorCode::AsE010));

        let future_json =
            r#"{"lock_schema_version": 2, "merkle_root": "abc", "excludes_hash": "def"}"#;
        let err = parse_lock_str(future_json).unwrap_err();
        assert!(matches!(
            err,
            LockError::UnsupportedSchema {
                code: ErrorCode::AsE012,
                found: 2,
                ..
            }
        ));
    }

    #[test]
    fn detects_reused_tombstone_id_as_blocker() {
        let reqs = vec![sample_req(
            "OLD-001",
            Disposition::Required,
            Criticality::Normal,
            "Reused ID",
        )];
        let tombs = vec![Tombstone {
            id: RequirementId::parse("OLD-001").unwrap(),
            retired_at: "2026-12-01".to_owned(),
            reason: "replaced".to_owned(),
            superseded_by: Vec::new(),
            last_hash: "deadbeef".to_owned(),
        }];
        let findings = check_tombstone_reuse(&reqs, &tombs);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, ErrorCode::AsE011);
        assert_eq!(findings[0].severity, Severity::Blocker);
    }

    #[test]
    fn expired_waiver_exits_usage_4_and_keeps_underlying_rule_finding() {
        let id = RequirementId::parse("TR-001").unwrap();
        let finding = Finding {
            code: ErrorCode::AsE020,
            severity: Severity::Blocker,
            rule_id: Some(id.clone()),
            message: "missing impl trace".to_owned(),
            span: Some(SourceSpan {
                file: "crates/assay-core/src/lib.rs".to_owned(),
                byte_start: 0,
                byte_end: 1,
                line: 1,
                column: 1,
            }),
            repair_hint: None,
            handoff_question: None,
        };
        let expired = Waiver {
            id: "WV-001".to_owned(),
            rule_id: id.clone(),
            scope: "crates/assay-core/src/lib.rs".to_owned(),
            reason: "temp".to_owned(),
            approver: "@lead".to_owned(),
            expires_at: "2026-12-01".to_owned(),
            sha256: "abc".to_owned(),
        };

        let eval = evaluate_waivers(&[expired], std::slice::from_ref(&finding), "2026-12-31");
        assert!(eval.has_expired_waiver);
        assert_eq!(eval.exit_code_override(), Some(ExitCode::UsageOrWaiver));
        assert!(eval
            .active_findings
            .iter()
            .any(|f| f.code == ErrorCode::AsE036));
        assert!(eval
            .active_findings
            .iter()
            .any(|f| f.code == ErrorCode::AsE020));

        // Wildcard waiver is rejected
        let wildcard = Waiver {
            id: "WV-002".to_owned(),
            rule_id: id,
            scope: "*".to_owned(),
            reason: "ignore all".to_owned(),
            approver: "@lead".to_owned(),
            expires_at: "2027-12-01".to_owned(),
            sha256: "def".to_owned(),
        };
        let eval_wc = evaluate_waivers(&[wildcard], &[finding], "2026-12-31");
        assert!(eval_wc.has_invalid_waiver);
        assert_eq!(eval_wc.exit_code_override(), Some(ExitCode::UsageOrWaiver));
    }

    #[test]
    fn diff_and_tamper_block_unauthorized_forbid_and_specignore_relaxations() {
        let base = compile_lock(LockInputs {
            requirements: vec![sample_req(
                "SEC-001",
                Disposition::Forbid,
                Criticality::Critical,
                "No unsafe.",
            )],
            config_excludes: vec!["target/**".to_owned()],
            ..Default::default()
        })
        .unwrap();

        let head = compile_lock(LockInputs {
            requirements: Vec::new(),
            config_excludes: vec!["target/**".to_owned()],
            specignore_raw: Some("src/secret_bypass.rs\n".to_owned()),
            ..Default::default()
        })
        .unwrap();

        let diff = diff_locks(&base, &head);
        assert!(diff.excludes_changed);

        let (blocked_findings, exit_blocked) = check_relaxations(&diff, false, None);
        assert_eq!(exit_blocked, ExitCode::UsageOrWaiver);
        assert!(blocked_findings.iter().any(|f| f.code == ErrorCode::AsE013));
        assert!(blocked_findings.iter().any(|f| f.code == ErrorCode::AsE014));

        let (allowed_findings, exit_allowed) =
            check_relaxations(&diff, true, Some("approved migration #42"));
        assert_eq!(exit_allowed, ExitCode::Pass);
        assert!(allowed_findings
            .iter()
            .all(|f| f.severity == Severity::Info));
    }

    #[test]
    fn atomic_write_advisory_lock_and_orphan_tmp_recovery() {
        let dir = temp_dir("atomic");
        let target = dir.join("spec.lock.json");

        let lock = compile_lock(LockInputs {
            requirements: vec![sample_req(
                "LOCK-001",
                Disposition::Required,
                Criticality::Normal,
                "Atomic write works.",
            )],
            ..Default::default()
        })
        .unwrap();
        let bytes = lock.to_canonical_json_bytes().unwrap();

        {
            let guard = AdvisoryLockGuard::acquire(&target).unwrap();
            assert!(AdvisoryLockGuard::acquire(&target).is_err());
            write_atomic(&target, &bytes).unwrap();
            assert!(guard.path().exists());
        }
        // Advisory lock removed on drop.
        assert!(!dir.join("spec.lock.json.lock").exists());

        // Simulate crash leaving an orphan .tmp file alongside valid spec.lock.json.
        let orphan = dir.join(".spec.lock.json.tmp.99999.1");
        fs::write(&orphan, b"{corrupt partial write").unwrap();
        assert!(is_orphan_tmp(&orphan));

        // Reading spec.lock.json still succeeds cleanly.
        let loaded = parse_lock_bytes(&fs::read(&target).unwrap()).unwrap();
        assert_eq!(loaded.merkle_root, lock.merkle_root);
        assert!(verify_lock_integrity(&loaded).is_empty());

        // Stale lockfile left behind after a crash must NOT deadlock future acquisitions.
        let stale_lock = dir.join("spec.lock.json.lock");
        fs::write(&stale_lock, b"pid=999999\n").unwrap();
        {
            let recovered = AdvisoryLockGuard::acquire(&target).unwrap();
            assert!(AdvisoryLockGuard::acquire(&target).is_err());
            assert!(recovered.path().exists());
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn config_hash_lifecycle_gate_removal_and_waiver_scope_hardening() {
        use assay_core::AssayConfig;

        let mut cfg_strict = AssayConfig::default();
        cfg_strict.project.strict = true;
        let mut cfg_relaxed = cfg_strict.clone();
        cfg_relaxed.project.strict = false;

        let mut req_base = sample_req(
            "SEC-010",
            Disposition::Required,
            Criticality::Critical,
            "Must run unit gate.",
        );
        req_base.gate_ids = vec!["unit".to_owned()];

        let mut req_head = req_base.clone();
        req_head.lifecycle = Lifecycle::Draft;
        req_head.gate_ids.clear();

        let base = compile_lock(LockInputs {
            requirements: vec![req_base],
            config_hash: Some(compute_config_hash(&cfg_strict).unwrap()),
            ..Default::default()
        })
        .unwrap();
        let head = compile_lock(LockInputs {
            requirements: vec![req_head],
            config_hash: Some(compute_config_hash(&cfg_relaxed).unwrap()),
            ..Default::default()
        })
        .unwrap();

        let diff = diff_locks(&base, &head);
        assert!(diff.config_changed);
        assert!(diff
            .entries
            .iter()
            .any(|e| e.kind == ChangeKind::SecurityDowngrade && e.rule_id.is_none()));
        assert!(diff
            .entries
            .iter()
            .any(|e| e.kind == ChangeKind::SecurityDowngrade
                && e.rule_id.as_ref().map(RequirementId::as_str) == Some("SEC-010")));

        // Repo-root / traversal / glob scopes must be rejected.
        assert!(is_wildcard_scope("."));
        assert!(is_wildcard_scope("./"));
        assert!(is_wildcard_scope("/"));
        assert!(is_wildcard_scope("src/../secret.rs"));
        assert!(is_wildcard_scope("src/?.rs"));
        assert!(!is_wildcard_scope("crates/assay-core/src/lib.rs"));

        // Security findings like AS-E040 cannot be waived even with a valid scoped waiver.
        let id = RequirementId::parse("SEC-010").unwrap();
        let escape_finding = Finding {
            code: ErrorCode::AsE040,
            severity: Severity::Blocker,
            rule_id: Some(id.clone()),
            message: "symlink escape".to_owned(),
            span: Some(SourceSpan {
                file: "crates/assay-core/src/lib.rs".to_owned(),
                byte_start: 0,
                byte_end: 1,
                line: 1,
                column: 1,
            }),
            repair_hint: None,
            handoff_question: None,
        };
        let valid_waiver = Waiver {
            id: "WV-099".to_owned(),
            rule_id: id,
            scope: "crates/assay-core/src/lib.rs".to_owned(),
            reason: "approved exception".to_owned(),
            approver: "@lead".to_owned(),
            expires_at: "2027-12-31".to_owned(),
            sha256: "abc".to_owned(),
        };
        let eval = evaluate_waivers(&[valid_waiver], &[escape_finding], "2027-01-01");
        assert!(eval.waived_findings.is_empty());
        assert_eq!(eval.active_findings.len(), 1);
    }
}
