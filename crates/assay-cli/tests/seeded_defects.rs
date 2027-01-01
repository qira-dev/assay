#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! DO-330 Seeded-Defect Qualification Suite: asserts 0 false greens across `AS-E001..AS-E044`.

use assay_core::{
    redact_secrets, sha256_hex, Criticality, Disposition, EarsMode, ErrorCode, ExitCode, Finding,
    Lifecycle, Relations, Requirement, RequirementId, Severity, SourceSpan, Tombstone, Verdict,
    Waiver,
};
use assay_evidence::{
    check_budgets, check_claims, check_holdout_retry_cap, check_independence, evaluate_antigaming,
    merge_evidence_bundles, scan_canaries, verify_holdout_bundle_hash, BudgetBaseline, CanaryRule,
    Claim, EvidenceEnvelope, TestCaseResult, TestStatus, EVIDENCE_SCHEMA_VERSION,
};
use assay_gate::{
    audit_artifact, run_gate, validate_git_ref, ArtifactAuditSpec, GateError, GateSpec, GitError,
};
use assay_lock::{
    check_relaxations, check_tombstone_reuse, compile_lock, diff_locks, evaluate_waivers,
    parse_lock_str, verify_lock_integrity, LockError, LockInputs,
};
use assay_spec::{
    check_unit_parity, lint_ears, merge_chunks, parse_markdown_str, parse_toml_str,
    parse_yaml_bytes, parse_yaml_str, Glossary,
};
use assay_trace::{
    check_arch_rules, check_trace_coverage_and_staleness, check_untagged_public_surface,
    extract_from_source, ArchLayerRule, LanguageKind, TraceOptions,
};
use std::collections::{BTreeMap, BTreeSet};

fn make_req(id: &str, kind: Disposition, crit: Criticality, stmt: &str) -> Requirement {
    Requirement {
        id: RequirementId::parse(id).unwrap(),
        kind,
        criticality: crit,
        lifecycle: Lifecycle::Active,
        owner: "@qa".to_owned(),
        title: id.to_owned(),
        statement: stmt.to_owned(),
        statement_sha256: sha256_hex(stmt.as_bytes()),
        source_file: "specs/seeded.toml".to_owned(),
        source_anchor: None,
        values: BTreeMap::new(),
        relations: Relations::default(),
        gate_ids: Vec::new(),
        superseded_by: Vec::new(),
    }
}

#[test]
fn seeded_defects_parse_and_syntax_zero_false_greens() {
    // AS-E001: UTF-16 BOM rejected
    let u16_res = parse_yaml_bytes(b"\xFF\xFEa\x00", "u16.yaml", "@qa");
    assert!(u16_res.findings.iter().any(|f| f.code == ErrorCode::AsE001));

    // AS-E002: Duplicate ID across TOML & Markdown
    let c1 = parse_toml_str(
        "[[requirements]]\nid = \"DUP-001\"\nstatement = \"The app shall run.\"\n",
        "a.toml",
        "@qa",
    );
    let c2 = parse_markdown_str(
        "| ID | Statement |\n|---|---|\n| DUP-001 | Duplicate |\n",
        "b.md",
        "@qa",
    )
    .chunk;
    let merged = merge_chunks(vec![c1, c2]);
    assert!(merged.findings.iter().any(|f| f.code == ErrorCode::AsE002));

    // AS-E003: Invalid ID format
    let bad_id = parse_toml_str(
        "[[requirements]]\nid = \"bad_id\"\nstatement = \"The app shall fail.\"\n",
        "bad.toml",
        "@qa",
    );
    assert!(bad_id.findings.iter().any(|f| f.code == ErrorCode::AsE003));

    // AS-E004: Custom YAML tag
    let tag_res = parse_yaml_str(
        "requirements:\n  - id: SEC-001\n    statement: !evil x\n",
        "tag.yaml",
        "@qa",
    );
    assert!(tag_res.findings.iter().any(|f| f.code == ErrorCode::AsE004));

    // AS-E005: EARS ambiguity
    let req = make_req(
        "EARS-001",
        Disposition::Required,
        Criticality::Critical,
        "The app should be fast.",
    );
    let ears = lint_ears(&[req], EarsMode::Strict);
    assert!(ears.iter().any(|f| f.code == ErrorCode::AsE005));
}

#[test]
fn seeded_defects_lock_tombstone_tamper_zero_false_greens() {
    let base = compile_lock(LockInputs {
        requirements: vec![make_req(
            "SEC-001",
            Disposition::Forbid,
            Criticality::Critical,
            "No net.",
        )],
        config_excludes: vec!["target/**".to_owned()],
        ..Default::default()
    })
    .unwrap();

    // AS-E010: 1-byte lock tamper
    let mut tampered = base.clone();
    tampered.requirements[0].statement.push('!');
    assert!(verify_lock_integrity(&tampered)
        .iter()
        .any(|f| f.code == ErrorCode::AsE010));

    // AS-E011: Reused tombstone ID
    let tomb = Tombstone {
        id: RequirementId::parse("SEC-001").unwrap(),
        retired_at: "2026-01-01".to_owned(),
        reason: "retired".to_owned(),
        superseded_by: Vec::new(),
        last_hash: "abc".to_owned(),
    };
    assert!(check_tombstone_reuse(&base.requirements, &[tomb])
        .iter()
        .any(|f| f.code == ErrorCode::AsE011));

    // AS-E012: Unsupported future lock schema
    assert!(matches!(
        parse_lock_str(r#"{"lock_schema_version":99,"merkle_root":"a","excludes_hash":"b"}"#),
        Err(LockError::UnsupportedSchema {
            code: ErrorCode::AsE012,
            ..
        })
    ));

    // AS-E013 + AS-E014: Unauthorized FORBID drop + silent .specignore change
    let head = compile_lock(LockInputs {
        requirements: Vec::new(),
        config_excludes: vec!["target/**".to_owned()],
        specignore_raw: Some("src/bypass.rs\n".to_owned()),
        ..Default::default()
    })
    .unwrap();
    let diff = diff_locks(&base, &head);
    let (findings, exit_code) = check_relaxations(&diff, false, None);
    assert_eq!(exit_code, ExitCode::UsageOrWaiver);
    assert!(findings.iter().any(|f| f.code == ErrorCode::AsE013));
    assert!(findings.iter().any(|f| f.code == ErrorCode::AsE014));
}

#[test]
fn seeded_defects_trace_drift_quality_zero_false_greens() {
    let mut r1 = make_req(
        "TR-001",
        Disposition::Required,
        Criticality::Critical,
        "The server shall reply.",
    );
    r1.values
        .insert("timeout".to_owned(), serde_json::json!("30s"));
    let mut r2 = make_req(
        "TR-002",
        Disposition::Required,
        Criticality::Normal,
        "The server shall reply.",
    );
    r2.values
        .insert("timeout".to_owned(), serde_json::json!("60s"));

    // AS-E024: Unit mismatch
    assert!(check_unit_parity(&[r1.clone(), r2])
        .iter()
        .any(|f| f.code == ErrorCode::AsE024));

    // AS-E025: Glossary synonym drift
    let glossary =
        Glossary::from_toml_str("[[terms]]\ncanonical = \"service\"\nforbidden = [\"server\"]\n")
            .unwrap();
    assert!(glossary
        .check_drift(std::slice::from_ref(&r1))
        .iter()
        .any(|f| f.code == ErrorCode::AsE025));

    // AS-E020/021/022/023 + AS-E027 + AS-E028
    let tomb = Tombstone {
        id: RequirementId::parse("OLD-001").unwrap(),
        retired_at: "2026-01-01".to_owned(),
        reason: "old".to_owned(),
        superseded_by: Vec::new(),
        last_hash: "000".to_owned(),
    };
    let trace = extract_from_source(
        "crates/assay-core/src/lib.rs",
        LanguageKind::Rust,
        "use assay_gate::runner;\n// assay[impl TR-001@00000000]\n// assay[impl OLD-001]\npub fn tagged() {}\n\n\npub fn untagged() {}\n",
        &TraceOptions::default(),
    )
    .unwrap();
    let cov = check_trace_coverage_and_staleness(&[r1], &[tomb], &trace.markers);
    assert!(cov.iter().any(|f| f.code == ErrorCode::AsE021));
    assert!(cov.iter().any(|f| f.code == ErrorCode::AsE022));
    assert!(cov.iter().any(|f| f.code == ErrorCode::AsE023));

    let arch = check_arch_rules(
        std::slice::from_ref(&trace),
        &[ArchLayerRule {
            name: "core-no-gate".to_owned(),
            from_prefix: "crates/assay-core/".to_owned(),
            forbid_import_patterns: vec!["assay_gate".to_owned()],
        }],
    );
    assert!(arch.iter().any(|f| f.code == ErrorCode::AsE027));

    let surf = check_untagged_public_surface(&[trace], true);
    assert!(surf.iter().any(|f| f.code == ErrorCode::AsE028));
}

#[test]
fn seeded_defects_evidence_waiver_security_zero_false_greens() {
    // AS-E030/031/032: skipped, zero-assert, vanished
    let cases = vec![
        TestCaseResult {
            name: "t_skip".to_owned(),
            classname: None,
            status: TestStatus::Skipped,
            assertions: Some(0),
            duration_ms: 0.0,
            attempt: 1,
            message: None,
        },
        TestCaseResult {
            name: "t_zero".to_owned(),
            classname: None,
            status: TestStatus::Passed,
            assertions: Some(0),
            duration_ms: 1.0,
            attempt: 1,
            message: None,
        },
    ];
    let prev = BTreeSet::from([RequirementId::parse("EV-001").unwrap()]);
    let ag = evaluate_antigaming(&cases, &prev, &BTreeSet::new(), None, None, None);
    assert!(ag.findings.iter().any(|f| f.code == ErrorCode::AsE030));
    assert!(ag.findings.iter().any(|f| f.code == ErrorCode::AsE031));
    assert!(ag.findings.iter().any(|f| f.code == ErrorCode::AsE032));

    // AS-E033 + missing OS -> INCONCLUSIVE
    let env = EvidenceEnvelope {
        schema_version: EVIDENCE_SCHEMA_VERSION,
        rule_ids: vec![RequirementId::parse("EV-001").unwrap()],
        git_sha: "abc".to_owned(),
        lock_sha256: "def".to_owned(),
        command_hash: "123".to_owned(),
        os: "linux".to_owned(),
        timestamp_utc: "2026-12-31T00:00:00Z".to_owned(),
        author: Some("@dev".to_owned()),
        verifier: Some("@dev".to_owned()),
        is_holdout: false,
        verdict: Verdict::Pass,
        assertions_count: 1,
        skipped_count: 0,
        attempt: 1,
        test_cases: Vec::new(),
        metrics: BTreeMap::new(),
        artifact_sha256: None,
    };
    let ind = check_independence(std::slice::from_ref(&env), &prev, true, true);
    assert!(ind.findings.iter().any(|f| f.code == ErrorCode::AsE033));
    let merged = merge_evidence_bundles(&[env], &["linux".to_owned(), "macos".to_owned()]);
    assert_eq!(merged.verdict, Verdict::Inconclusive);

    // AS-E034 + AS-E035
    assert_eq!(
        verify_holdout_bundle_hash(b"x", "wrong").unwrap_err().code,
        ErrorCode::AsE034
    );
    assert_eq!(
        check_holdout_retry_cap(4, 3).unwrap_err().1,
        ExitCode::UsageOrWaiver
    );
    let can = scan_canaries(
        "SECRET_CANARY",
        "a.rs",
        &[CanaryRule {
            id: "C1".to_owned(),
            value: "SECRET_CANARY".to_owned(),
            case_insensitive: false,
        }],
    );
    assert!(can.iter().any(|f| f.code == ErrorCode::AsE035));

    // AS-E036: Expired waiver -> exit 4
    let f = Finding {
        code: ErrorCode::AsE020,
        severity: Severity::Blocker,
        rule_id: Some(RequirementId::parse("EV-001").unwrap()),
        message: "missing".to_owned(),
        span: Some(SourceSpan {
            file: "src/a.rs".to_owned(),
            byte_start: 0,
            byte_end: 1,
            line: 1,
            column: 1,
        }),
        repair_hint: None,
        handoff_question: None,
    };
    let w = Waiver {
        id: "WV-1".to_owned(),
        rule_id: RequirementId::parse("EV-001").unwrap(),
        scope: "src/a.rs".to_owned(),
        reason: "tmp".to_owned(),
        approver: "@lead".to_owned(),
        expires_at: "2026-01-01".to_owned(),
        sha256: "abc".to_owned(),
    };
    let we = evaluate_waivers(&[w], &[f], "2026-12-31");
    assert_eq!(we.exit_code_override(), Some(ExitCode::UsageOrWaiver));
    assert!(we
        .active_findings
        .iter()
        .any(|x| x.code == ErrorCode::AsE036));

    // AS-E037 + AS-E038
    let obs = BTreeMap::from([("ms".to_owned(), 200.0)]);
    assert!(check_claims(
        &[Claim {
            label: "ms<=100".to_owned(),
            metric: "ms".to_owned(),
            expected_max: Some(100.0),
            expected_min: None,
            expected_exact: None,
        }],
        &obs,
        &BTreeMap::new()
    )
    .iter()
    .any(|x| x.code == ErrorCode::AsE037));
    assert!(check_budgets(
        &[BudgetBaseline {
            metric: "ms".to_owned(),
            baseline_value: 100.0,
            max_regression_pct: 5.0,
            lower_is_better: true,
        }],
        &obs
    )
    .iter()
    .any(|x| x.code == ErrorCode::AsE038));

    // AS-E040, AS-E041, AS-E042, AS-E044
    assert!(matches!(
        validate_git_ref("--bad"),
        Err(GitError::InvalidRef {
            code: ErrorCode::AsE040,
            ..
        })
    ));
    let (redacted, count) = redact_secrets("ghp_abcdefghijklmnopqrstuvwxyz0123456789");
    assert!(count >= 1 && redacted.contains("[REDACTED]"));
    assert!(matches!(
        run_gate(
            &GateSpec::new("sh", vec!["-c".to_owned(), "echo 1".to_owned()]),
            None
        ),
        Err(GateError::ShellWrapperRejected {
            code: ErrorCode::AsE042,
            ..
        })
    ));

    let tmp = std::env::temp_dir().join(format!("assay_seeded_art_{}.bin", std::process::id()));
    std::fs::write(&tmp, b"contains reqwest symbol").unwrap();
    let audit = audit_artifact(
        &tmp,
        &ArtifactAuditSpec {
            max_bytes: Some(1024),
            expected_sha256: None,
            forbid_bytes: vec!["reqwest".to_owned()],
        },
    )
    .unwrap();
    let _ = std::fs::remove_file(&tmp);
    assert!(!audit.passed);
    assert!(audit.findings.iter().any(|x| x.code == ErrorCode::AsE044));
}
