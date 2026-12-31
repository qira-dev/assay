#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Cross-OS double-run determinism test: asserts byte-identical canonical lock & report hashes.

use assay_core::{sha256_hex, ProofSplit, Verdict};
use assay_lock::{compile_lock, LockInputs};
use assay_report::{render_canonical_json, VerificationReport};
use assay_spec::{merge_chunks, parse_toml_str};

#[test]
fn double_run_produces_byte_identical_lock_and_canonical_report_hash() {
    let spec_lf = "[[requirements]]\nid = \"DET-001\"\ntitle = \"Determinism\"\nstatement = \"The engine shall emit identical hashes.\"\n";
    let spec_crlf = spec_lf.replace('\n', "\r\n");

    let run = |src: &str| {
        let merged = merge_chunks(vec![parse_toml_str(src, "specs/det.toml", "@det")]);
        let lock = compile_lock(LockInputs {
            requirements: merged.requirements.into_values().collect(),
            config_excludes: vec!["target/**".to_owned()],
            ..Default::default()
        })
        .unwrap();
        let lock_bytes = lock.to_canonical_json_bytes().unwrap();

        let mut proof = ProofSplit::default();
        proof.visible.record(Verdict::Pass);
        let mut rep = VerificationReport::new(Verdict::Pass, proof, merged.findings);
        rep.lock_hash = Some(lock.merkle_root);
        let rep_json = render_canonical_json(&rep).unwrap();
        (
            sha256_hex(&lock_bytes),
            sha256_hex(rep_json.as_bytes()),
            lock_bytes,
            rep_json,
        )
    };

    let (lh1, rh1, lb1, rj1) = run(spec_lf);
    let (lh2, rh2, lb2, rj2) = run(&spec_crlf);

    assert_eq!(lh1, lh2);
    assert_eq!(rh1, rh2);
    assert_eq!(lb1, lb2);
    assert_eq!(rj1, rj2);
    assert!(!lb1.contains(&b'\r'));
}
