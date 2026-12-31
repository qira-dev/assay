#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Stable-Rust Adversarial Fixture Suite (`tests/fixtures/adversarial/*`) — zero panics, zero OOMs.

use assay_core::ErrorCode;
use assay_evidence::{ingest_junit_xml, EvidenceError};
use assay_spec::{parse_markdown_str, parse_toml_str, parse_yaml_str};
use std::fs;
use std::path::PathBuf;

fn fixture_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/adversarial")
        .join(name)
}

#[test]
fn adversarial_fixtures_never_panic_and_reject_safely() {
    let yaml_bomb = fs::read_to_string(fixture_path("yaml_bomb.yaml")).unwrap();
    let y = parse_yaml_str(&yaml_bomb, "yaml_bomb.yaml", "@sec");
    assert!(y.findings.iter().any(|f| f.code == ErrorCode::AsE004));

    let bidi = fs::read_to_string(fixture_path("bidi_spoof.toml")).unwrap();
    let b = parse_toml_str(&bidi, "bidi_spoof.toml", "@sec");
    assert!(b.findings.iter().any(|f| f.code == ErrorCode::AsE003));

    let unclosed = fs::read_to_string(fixture_path("unclosed_fence.md")).unwrap();
    let m = parse_markdown_str(&unclosed, "unclosed_fence.md", "@sec");
    assert!(m.chunk.findings.iter().any(|f| f.code == ErrorCode::AsE004));

    let xxe = fs::read_to_string(fixture_path("xxe_junit.xml")).unwrap();
    assert!(matches!(
        ingest_junit_xml(&xxe),
        Err(EvidenceError::XmlDtdForbidden)
    ));
}
