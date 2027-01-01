#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! `assay-evidence` — streaming `evidence.jsonl` envelopes, stable-Rust test ingestion
//! (JUnit XML / `cargo nextest` JUnit with DTD/XXE disabled, pytest JSON, `go test -json`),
//! anti-gaming checks, holdout hash/retry/canary protection, verifier independence,
//! statistical budgets, multi-OS merge, and claim parity verification.

pub mod antigame;
pub mod budgets;
pub mod claim_check;
pub mod envelope;
pub mod holdout;
pub mod independence;
pub mod ingest;
pub mod merge;

pub use antigame::{evaluate_antigaming, AntiGamingReport};
pub use budgets::{check_budgets, BudgetBaseline};
pub use claim_check::{check_claims, Claim};
pub use envelope::{
    is_valid_utc_timestamp, read_jsonl_stream, write_jsonl_stream, EvidenceEnvelope, EvidenceError,
    DEFAULT_MAX_LINE_BYTES, EVIDENCE_SCHEMA_VERSION,
};
pub use holdout::{
    check_holdout_retry_cap, scan_canaries, verify_holdout_bundle_hash, CanaryRule,
    DEFAULT_MAX_HOLDOUT_ATTEMPTS,
};
pub use independence::{check_independence, IndependenceReport};
pub use ingest::{
    ingest_go_test_json, ingest_junit_xml, ingest_pytest_json, IngestFormat, IngestReport,
    TestCaseResult, TestStatus,
};
pub use merge::{merge_evidence_bundles, MergedEvidence};

/// Returns the crate version string.
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use assay_core::{sha256_hex, ErrorCode, ExitCode, RequirementId, Verdict};
    use std::collections::{BTreeMap, BTreeSet};
    use std::io::Cursor;

    fn sample_envelope(os: &str, verdict: Verdict) -> EvidenceEnvelope {
        EvidenceEnvelope {
            schema_version: EVIDENCE_SCHEMA_VERSION,
            rule_ids: vec![RequirementId::parse("AUTH-001").unwrap()],
            git_sha: "abc1234".to_owned(),
            lock_sha256: "deadbeef".to_owned(),
            command_hash: "cafebabe".to_owned(),
            os: os.to_owned(),
            timestamp_utc: "2026-12-31T19:00:00Z".to_owned(),
            author: Some("@dev".to_owned()),
            verifier: Some("@ci-bot".to_owned()),
            is_holdout: false,
            verdict,
            assertions_count: 3,
            skipped_count: 0,
            attempt: 1,
            test_cases: vec![],
            metrics: BTreeMap::new(),
            artifact_sha256: None,
        }
    }

    #[test]
    fn version_is_non_empty() {
        assert!(!version().is_empty());
    }

    #[test]
    fn jsonl_stream_round_trip_rejects_malformed_trailing_line_and_non_utc() {
        let env = sample_envelope("linux", Verdict::Pass);
        let mut buf = Vec::new();
        write_jsonl_stream(&mut buf, std::slice::from_ref(&env)).unwrap();
        assert!(!buf.contains(&b'\r'));

        let parsed = read_jsonl_stream(Cursor::new(&buf), DEFAULT_MAX_LINE_BYTES).unwrap();
        assert_eq!(parsed, vec![env]);

        // Malformed trailing line rejected
        let mut bad = buf.clone();
        bad.extend_from_slice(b"{\"broken\":");
        assert!(matches!(
            read_jsonl_stream(Cursor::new(&bad), DEFAULT_MAX_LINE_BYTES),
            Err(EvidenceError::MalformedLine { line: 2, .. })
        ));

        // Non-UTC timestamp rejected
        let mut non_utc = sample_envelope("linux", Verdict::Pass);
        non_utc.timestamp_utc = "2026-12-31T19:00:00+06:00".to_owned();
        assert!(matches!(
            write_jsonl_stream(Vec::new(), &[non_utc]),
            Err(EvidenceError::InvalidUtcTimestamp { .. })
        ));
    }

    #[test]
    fn ingests_junit_pytest_and_go_json_and_blocks_xml_dtd_xxe() {
        // JUnit XML (including nextest format)
        let junit = r#"
<testsuites>
  <testsuite name="assay">
    <testcase name="test_pass" classname="auth" time="0.012" assertions="2" />
    <testcase name="test_skip" classname="auth" time="0.000"><skipped message="ignored"/></testcase>
    <testcase name="test_fail" classname="auth" time="0.005"><failure message="boom"/></testcase>
  </testsuite>
</testsuites>
"#;
        let jr = ingest_junit_xml(junit).unwrap();
        assert_eq!(jr.total, 3);
        assert_eq!(jr.passed, 1);
        assert_eq!(jr.skipped, 1);
        assert_eq!(jr.failed, 1);

        // XXE / DOCTYPE strictly blocked
        let xxe = r#"<?xml version="1.0"?><!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]><testsuites/>"#;
        assert!(matches!(
            ingest_junit_xml(xxe),
            Err(EvidenceError::XmlDtdForbidden)
        ));

        // pytest JSON
        let pytest = r#"{"tests":[{"nodeid":"test_a.py::test_ok","outcome":"passed","duration":0.1},{"nodeid":"test_a.py::test_xf","outcome":"xfailed","duration":0.02}]}"#;
        let pr = ingest_pytest_json(pytest).unwrap();
        assert_eq!(pr.passed, 1);
        assert_eq!(pr.skipped, 1);

        // go test -json
        let go_json = r#"
{"Action":"run","Package":"example/auth","Test":"TestLogin"}
{"Action":"pass","Package":"example/auth","Test":"TestLogin","Elapsed":0.03}
{"Action":"run","Package":"example/auth","Test":"TestSkip"}
{"Action":"skip","Package":"example/auth","Test":"TestSkip","Elapsed":0.0}
"#;
        let gr = ingest_go_test_json(go_json).unwrap();
        assert_eq!(gr.total, 2);
        assert_eq!(gr.passed, 1);
        assert_eq!(gr.skipped, 1);
    }

    #[test]
    fn antigaming_flags_skipped_zero_assert_flaky_retry_and_vanished_evidence() {
        let cases = vec![
            TestCaseResult {
                name: "flaky_one".to_owned(),
                classname: Some("suite".to_owned()),
                status: TestStatus::Failed,
                assertions: Some(1),
                duration_ms: 5.0,
                attempt: 1,
                message: None,
            },
            TestCaseResult {
                name: "flaky_one".to_owned(),
                classname: Some("suite".to_owned()),
                status: TestStatus::Passed,
                assertions: Some(1),
                duration_ms: 4.0,
                attempt: 2,
                message: None,
            },
            TestCaseResult {
                name: "zero_assert".to_owned(),
                classname: Some("suite".to_owned()),
                status: TestStatus::Passed,
                assertions: Some(0),
                duration_ms: 1.0,
                attempt: 1,
                message: None,
            },
        ];

        let prev = BTreeSet::from([RequirementId::parse("AUTH-001").unwrap()]);
        let curr = BTreeSet::new();
        let report = evaluate_antigaming(&cases, &prev, &curr, None, None, None);
        assert!(report.flaky_detected);
        assert_eq!(report.verdict, Verdict::Fail); // Vanished evidence -> Fail beats Inconclusive
        assert!(report.findings.iter().any(|f| f.code == ErrorCode::AsE031));
        assert!(report.findings.iter().any(|f| f.code == ErrorCode::AsE032));

        // Flaky alone without vanished evidence -> INCONCLUSIVE (`B06_Q097`)
        let flaky_only = evaluate_antigaming(
            &cases[0..2],
            &BTreeSet::new(),
            &BTreeSet::new(),
            None,
            None,
            None,
        );
        assert!(flaky_only.flaky_detected);
        assert_eq!(flaky_only.verdict, Verdict::Inconclusive);
    }

    #[test]
    fn holdout_hash_retry_cap_and_canary_case_sensitivity_mask_secret() {
        let bundle = b"sealed-holdout-bytes";
        let good_hash = sha256_hex(bundle);
        assert!(verify_holdout_bundle_hash(bundle, &good_hash).is_ok());
        assert_eq!(
            verify_holdout_bundle_hash(b"tampered", &good_hash)
                .unwrap_err()
                .code,
            ErrorCode::AsE034
        );

        assert!(check_holdout_retry_cap(3, DEFAULT_MAX_HOLDOUT_ATTEMPTS).is_ok());
        let (finding, code) = check_holdout_retry_cap(4, DEFAULT_MAX_HOLDOUT_ATTEMPTS).unwrap_err();
        assert_eq!(finding.code, ErrorCode::AsE034);
        assert_eq!(code, ExitCode::UsageOrWaiver);

        // Canary: exact case-sensitive default vs opt-in case_insensitive (`B16_Q098`)
        let secret = "CANARY_SECRET_999";
        let exact_rule = CanaryRule {
            id: "CN-01".to_owned(),
            value: secret.to_owned(),
            case_insensitive: false,
        };
        assert!(scan_canaries(
            "canary_secret_999",
            "src/a.rs",
            std::slice::from_ref(&exact_rule)
        )
        .is_empty());

        let ci_rule = CanaryRule {
            id: "CN-02".to_owned(),
            value: secret.to_owned(),
            case_insensitive: true,
        };
        let leaked = scan_canaries("canary_secret_999", "src/a.rs", &[ci_rule]);
        assert_eq!(leaked.len(), 1);
        assert_eq!(leaked[0].code, ErrorCode::AsE035);
        // Raw canary MUST NEVER appear in diagnostics!
        assert!(!leaked[0].message.contains(secret));
        assert!(!leaked[0].message.contains("canary_secret_999"));
    }

    #[test]
    fn independence_budgets_merge_missing_os_and_claims_work() {
        let mut self_env = sample_envelope("linux", Verdict::Pass);
        self_env.verifier = Some("@dev".to_owned());
        let crit = BTreeSet::from([RequirementId::parse("AUTH-001").unwrap()]);
        let ind = check_independence(std::slice::from_ref(&self_env), &crit, true, true);
        assert_eq!(ind.verdict, Verdict::Inconclusive);
        assert_eq!(ind.findings[0].code, ErrorCode::AsE033);

        // Missing required macOS bundle -> INCONCLUSIVE (`B06_Q098`)
        let merged = merge_evidence_bundles(
            &[sample_envelope("linux", Verdict::Pass)],
            &["linux".to_owned(), "macos".to_owned()],
        );
        assert_eq!(merged.verdict, Verdict::Inconclusive);
        assert_eq!(merged.missing_oses, vec!["macos".to_owned()]);

        // Budget regression -> AS-E038
        let budgets = vec![BudgetBaseline {
            metric: "p95_ms".to_owned(),
            baseline_value: 100.0,
            max_regression_pct: 10.0,
            lower_is_better: true,
        }];
        let observed = BTreeMap::from([("p95_ms".to_owned(), 125.0)]);
        let bf = check_budgets(&budgets, &observed);
        assert_eq!(bf.len(), 1);
        assert_eq!(bf[0].code, ErrorCode::AsE038);

        // Claim mismatch -> AS-E037
        let claims = vec![Claim {
            label: "p95 <= 100ms".to_owned(),
            metric: "p95_ms".to_owned(),
            expected_max: Some(100.0),
            expected_min: None,
            expected_exact: None,
        }];
        let cf = check_claims(&claims, &observed, &BTreeMap::new());
        assert_eq!(cf.len(), 1);
        assert_eq!(cf[0].code, ErrorCode::AsE037);
    }

    #[test]
    fn junit_enforces_worst_status_precedence_and_distinguishes_none_vs_zero_assertions() {
        let junit = r#"
<testsuites>
  <testsuite name="precedence">
    <testcase name="err_then_skip" time="0.01">
      <error message="fatal crash"/>
      <skipped message="should not downgrade"/>
    </testcase>
    <testcase name="fail_then_skip" time="0.01">
      <failure message="assertion failed"/>
      <skipped message="should not downgrade"/>
    </testcase>
    <testcase name="omitted_assertions" time="0.01" />
    <testcase name="explicit_zero_assertions" time="0.01" assertions="0" />
  </testsuite>
</testsuites>
"#;
        let jr = ingest_junit_xml(junit).unwrap();
        assert_eq!(jr.cases[0].status, TestStatus::Error);
        assert_eq!(jr.cases[1].status, TestStatus::Failed);
        assert_eq!(jr.cases[2].assertions, None);
        assert_eq!(jr.cases[3].assertions, Some(0));

        // Omitted assertions (`None`) must NOT trigger AS-E031; explicit `Some(0)` MUST trigger AS-E031.
        let omitted_only = evaluate_antigaming(
            &jr.cases[2..3],
            &BTreeSet::new(),
            &BTreeSet::new(),
            None,
            None,
            None,
        );
        assert!(!omitted_only
            .findings
            .iter()
            .any(|f| f.code == ErrorCode::AsE031));

        let explicit_zero = evaluate_antigaming(
            &jr.cases[3..4],
            &BTreeSet::new(),
            &BTreeSet::new(),
            None,
            None,
            None,
        );
        assert!(explicit_zero
            .findings
            .iter()
            .any(|f| f.code == ErrorCode::AsE031));
    }
}
