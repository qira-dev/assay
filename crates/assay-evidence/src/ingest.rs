//! Stable-Rust test-report ingestion: JUnit XML (`quick-xml`, DTD/XXE disabled),
//! `cargo nextest` JUnit, pytest JSON, and `go test -json`.

use crate::envelope::EvidenceError;
use assay_core::redact_secrets;
use quick_xml::events::Event;
use quick_xml::Reader;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Supported stable test report formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IngestFormat {
    JunitXml,
    PytestJson,
    GoTestJson,
}

/// Normalized test execution status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TestStatus {
    Passed,
    Failed,
    Skipped,
    XFail,
    Error,
}

/// Normalized single test case result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TestCaseResult {
    /// Test case name.
    pub name: String,
    /// Optional suite / class / package name.
    #[serde(default)]
    pub classname: Option<String>,
    /// Execution status.
    pub status: TestStatus,
    /// Optional assertion count (`Some(0)` triggers anti-gaming `AS-E031` when marked passed;
    /// `None` means the test runner format does not report assertion counts).
    #[serde(default)]
    pub assertions: Option<u64>,
    /// Execution duration in milliseconds.
    pub duration_ms: f64,
    /// 1-based attempt number.
    #[serde(default = "default_one")]
    pub attempt: u32,
    /// Optional redacted failure/skip diagnostic message.
    #[serde(default)]
    pub message: Option<String>,
}

fn default_one() -> u32 {
    1
}

/// Parsed summary of an ingested test report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IngestReport {
    /// Source format.
    pub format: IngestFormat,
    /// Normalized test cases.
    pub cases: Vec<TestCaseResult>,
    /// Total cases parsed.
    pub total: usize,
    /// Count of `Passed` cases.
    pub passed: usize,
    /// Count of `Failed` + `Error` cases.
    pub failed: usize,
    /// Count of `Skipped` + `XFail` cases.
    pub skipped: usize,
}

impl IngestReport {
    fn from_cases(format: IngestFormat, cases: Vec<TestCaseResult>) -> Self {
        let total = cases.len();
        let passed = cases
            .iter()
            .filter(|c| c.status == TestStatus::Passed)
            .count();
        let failed = cases
            .iter()
            .filter(|c| matches!(c.status, TestStatus::Failed | TestStatus::Error))
            .count();
        let skipped = cases
            .iter()
            .filter(|c| matches!(c.status, TestStatus::Skipped | TestStatus::XFail))
            .count();
        Self {
            format,
            cases,
            total,
            passed,
            failed,
            skipped,
        }
    }
}

/// Parses JUnit XML (including `cargo nextest` JUnit output) with DTD/XXE strictly forbidden.
pub fn ingest_junit_xml(xml: &str) -> Result<IngestReport, EvidenceError> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);

    let mut cases = Vec::new();
    let mut current: Option<TestCaseResult> = None;

    loop {
        match reader.read_event() {
            Ok(Event::DocType(_)) => return Err(EvidenceError::XmlDtdForbidden),
            Ok(Event::Start(e)) => {
                let tag = e.name().as_ref().to_owned();
                if tag == "testcase" {
                    current = Some(parse_junit_testcase_attrs(&e)?);
                } else if let Some(tc) = current.as_mut() {
                    apply_junit_child_tag(&tag, &e, tc);
                }
            }
            Ok(Event::Empty(e)) => {
                let tag = e.name().as_ref().to_owned();
                if tag == "testcase" {
                    cases.push(parse_junit_testcase_attrs(&e)?);
                } else if let Some(tc) = current.as_mut() {
                    apply_junit_child_tag(&tag, &e, tc);
                }
            }
            Ok(Event::End(e)) => {
                if e.name().as_ref() == "testcase" {
                    if let Some(tc) = current.take() {
                        cases.push(tc);
                    }
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(EvidenceError::IngestParse {
                    format: "junit-xml",
                    message: e.to_string(),
                });
            }
            _ => {}
        }
    }

    Ok(IngestReport::from_cases(IngestFormat::JunitXml, cases))
}

fn parse_junit_testcase_attrs(
    e: &quick_xml::events::BytesStart<'_>,
) -> Result<TestCaseResult, EvidenceError> {
    let mut name = String::new();
    let mut classname = None;
    let mut duration_ms = 0.0f64;
    let mut assertions: Option<u64> = None;

    for attr in e.attributes() {
        let attr = attr.map_err(|err| EvidenceError::IngestParse {
            format: "junit-xml",
            message: err.to_string(),
        })?;
        let key = attr.key.as_ref();
        let val = attr
            .normalized_value(quick_xml::XmlVersion::default())
            .map_err(|err| EvidenceError::IngestParse {
                format: "junit-xml",
                message: err.to_string(),
            })?
            .into_owned();
        match key {
            "name" => name = val,
            "classname" => classname = Some(val),
            "time" => {
                if let Ok(sec) = val.parse::<f64>() {
                    if sec.is_finite() && sec >= 0.0 {
                        duration_ms = sec * 1000.0;
                    }
                }
            }
            "assertions" => {
                if let Ok(n) = val.parse::<u64>() {
                    assertions = Some(n);
                }
            }
            _ => {}
        }
    }

    Ok(TestCaseResult {
        name,
        classname,
        status: TestStatus::Passed,
        assertions,
        duration_ms,
        attempt: 1,
        message: None,
    })
}

fn junit_status_rank(status: TestStatus) -> u8 {
    match status {
        TestStatus::Passed => 0,
        TestStatus::Skipped | TestStatus::XFail => 1,
        TestStatus::Failed => 2,
        TestStatus::Error => 3,
    }
}

fn apply_junit_child_tag(
    tag: &str,
    e: &quick_xml::events::BytesStart<'_>,
    tc: &mut TestCaseResult,
) {
    let mut msg = None;
    for attr in e.attributes().flatten() {
        if attr.key.as_ref() == "message" {
            if let Ok(v) = attr.normalized_value(quick_xml::XmlVersion::default()) {
                msg = Some(redact_secrets(&v).0);
            }
        }
    }
    let candidate = match tag {
        "error" => Some(TestStatus::Error),
        "failure" => Some(TestStatus::Failed),
        "skipped" => Some(TestStatus::Skipped),
        _ => None,
    };
    if let Some(new_status) = candidate {
        // Worst-status precedence: Error > Failed > Skipped > Passed.
        if junit_status_rank(new_status) > junit_status_rank(tc.status) {
            tc.status = new_status;
            if msg.is_some() {
                tc.message = msg;
            }
        } else if junit_status_rank(new_status) == junit_status_rank(tc.status)
            && tc.message.is_none()
            && msg.is_some()
        {
            tc.message = msg;
        }
    }
}

#[derive(Debug, Deserialize)]
struct PytestJsonRoot {
    #[serde(default)]
    tests: Vec<PytestJsonCase>,
}

#[derive(Debug, Deserialize)]
struct PytestJsonCase {
    nodeid: String,
    outcome: String,
    #[serde(default)]
    duration: f64,
    #[serde(default)]
    assertions: Option<u64>,
    #[serde(default)]
    longrepr: Option<String>,
}

/// Parses `pytest-json-report` JSON output.
pub fn ingest_pytest_json(json_str: &str) -> Result<IngestReport, EvidenceError> {
    let root: PytestJsonRoot =
        serde_json::from_str(json_str).map_err(|e| EvidenceError::IngestParse {
            format: "pytest-json",
            message: e.to_string(),
        })?;

    let mut cases = Vec::with_capacity(root.tests.len());
    for t in root.tests {
        let status = match t.outcome.to_ascii_lowercase().as_str() {
            "passed" => TestStatus::Passed,
            "failed" => TestStatus::Failed,
            "skipped" => TestStatus::Skipped,
            "xfailed" | "xfail" => TestStatus::XFail,
            _ => TestStatus::Error,
        };
        let duration_ms = if t.duration.is_finite() && t.duration >= 0.0 {
            t.duration * 1000.0
        } else {
            0.0
        };
        cases.push(TestCaseResult {
            name: t.nodeid,
            classname: None,
            status,
            assertions: t.assertions,
            duration_ms,
            attempt: 1,
            message: t.longrepr.map(|m| redact_secrets(&m).0),
        });
    }

    Ok(IngestReport::from_cases(IngestFormat::PytestJson, cases))
}

#[derive(Debug, Deserialize)]
struct GoTestEvent {
    #[serde(rename = "Action")]
    action: String,
    #[serde(rename = "Package", default)]
    package: String,
    #[serde(rename = "Test", default)]
    test: Option<String>,
    #[serde(rename = "Elapsed", default)]
    elapsed: f64,
    #[serde(rename = "Output", default)]
    output: Option<String>,
}

/// Parses `go test -json` streaming NDJSON output.
pub fn ingest_go_test_json(ndjson: &str) -> Result<IngestReport, EvidenceError> {
    let mut outputs: BTreeMap<(String, String), String> = BTreeMap::new();
    let mut cases = Vec::new();
    let mut attempt_counts: BTreeMap<(String, String), u32> = BTreeMap::new();

    for (idx, raw_line) in ndjson.lines().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let ev: GoTestEvent =
            serde_json::from_str(trimmed).map_err(|e| EvidenceError::IngestParse {
                format: "go-test-json",
                message: format!("line {}: {e}", idx + 1),
            })?;

        let Some(test_name) = ev.test else {
            continue;
        };
        let key = (ev.package.clone(), test_name.clone());

        match ev.action.as_str() {
            "output" => {
                if let Some(out) = ev.output {
                    let entry = outputs.entry(key).or_default();
                    if entry.len() < 4096 {
                        entry.push_str(&out);
                    }
                }
            }
            "pass" | "fail" | "skip" => {
                let attempt = attempt_counts.entry(key.clone()).or_insert(0);
                *attempt += 1;
                let status = match ev.action.as_str() {
                    "pass" => TestStatus::Passed,
                    "fail" => TestStatus::Failed,
                    _ => TestStatus::Skipped,
                };
                let duration_ms = if ev.elapsed.is_finite() && ev.elapsed >= 0.0 {
                    ev.elapsed * 1000.0
                } else {
                    0.0
                };
                let message = if status == TestStatus::Failed {
                    outputs.remove(&key).map(|m| redact_secrets(m.trim()).0)
                } else {
                    outputs.remove(&key);
                    None
                };
                cases.push(TestCaseResult {
                    name: test_name,
                    classname: if ev.package.is_empty() {
                        None
                    } else {
                        Some(ev.package)
                    },
                    status,
                    assertions: None,
                    duration_ms,
                    attempt: *attempt,
                    message,
                });
            }
            _ => {}
        }
    }

    Ok(IngestReport::from_cases(IngestFormat::GoTestJson, cases))
}
