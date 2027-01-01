#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! `assay-spec` — hybrid Markdown/TOML/YAML specification parser, tiered EARS/INCOSE linter,
//! unit parity checker, glossary drift detector, boundary-value audit helper, and external importers.

pub mod ears;
pub mod edges;
pub mod glossary;
pub mod import;
pub mod markdown;
pub mod structured;
pub mod units;

pub use ears::{classify_ears, lint_ears, EarsPattern};
pub use edges::{audit_boundary_conditions, EdgeChecklistHint};
pub use glossary::{Glossary, GlossaryTerm};
pub use import::{import_spec, ImportFormat};
pub use markdown::{
    parse_markdown_bytes, parse_markdown_str, slugify, MarkdownParseOutput, Scenario,
};
pub use structured::{
    parse_toml_bytes, parse_toml_str, parse_yaml_bytes, parse_yaml_str, ParsedSpecChunk,
    MAX_YAML_ALIASES, MAX_YAML_DEPTH, MAX_YAML_NODES,
};
pub use units::{check_unit_parity, extract_quantities, Dimension, Quantity};

use assay_core::{Deferred, ErrorCode, Finding, Requirement, RequirementId, Severity, WontHave};
use std::collections::BTreeMap;
use structured::make_finding;

/// Maximum number of findings retained before emitting a truncation notice.
pub const MAX_ERRORS: usize = 100;

/// Combined specification bundle merged across multiple TOML, YAML, and Markdown sources.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MergedSpec {
    /// Deduplicated requirements ordered by `RequirementId`.
    pub requirements: BTreeMap<RequirementId, Requirement>,
    /// Collected `WONT_HAVE` exclusions.
    pub wont_have: Vec<WontHave>,
    /// Collected `DEFERRED` items.
    pub deferred: Vec<Deferred>,
    /// Extracted Markdown `Given/When/Then` scenarios.
    pub scenarios: Vec<Scenario>,
    /// Collected findings (capped at `MAX_ERRORS` plus optional truncation notice).
    pub findings: Vec<Finding>,
    /// True when more than `MAX_ERRORS` findings occurred.
    pub truncated: bool,
}

/// Merges parsed spec chunks, flagging duplicate IDs across Markdown and TOML/YAML with `AS-E002`.
pub fn merge_chunks(chunks: Vec<ParsedSpecChunk>) -> MergedSpec {
    let mut merged = MergedSpec::default();

    for chunk in chunks {
        for req in chunk.requirements {
            if let Some(existing_file) = merged
                .requirements
                .get(&req.id)
                .map(|e| e.source_file.clone())
            {
                push_finding(
                    &mut merged,
                    make_finding(
                        ErrorCode::AsE002,
                        Severity::Blocker,
                        Some(req.id.clone()),
                        format!(
                            "duplicate requirement ID `{}` (already defined in `{existing_file}`)",
                            req.id
                        ),
                        Some(&req.source_file),
                        1,
                        1,
                    ),
                );
            } else {
                merged.requirements.insert(req.id.clone(), req);
            }
        }
        merged.wont_have.extend(chunk.wont_have);
        merged.deferred.extend(chunk.deferred);
        for f in chunk.findings {
            push_finding(&mut merged, f);
        }
    }

    if merged.truncated {
        merged.findings.push(make_finding(
            ErrorCode::AsE004,
            Severity::Info,
            None,
            format!("diagnostic output truncated at {MAX_ERRORS} findings"),
            None,
            1,
            1,
        ));
    }

    merged
}

fn push_finding(merged: &mut MergedSpec, finding: Finding) {
    if merged.findings.len() < MAX_ERRORS {
        merged.findings.push(finding);
    } else {
        merged.truncated = true;
        // Never allow non-blocker diagnostics to crowd out a Blocker finding.
        if finding.severity == Severity::Blocker {
            if let Some(evict_idx) = merged
                .findings
                .iter()
                .rposition(|f| f.severity != Severity::Blocker)
            {
                merged.findings.remove(evict_idx);
                merged.findings.push(finding);
            }
        }
    }
}

/// Returns the crate version string.
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use assay_core::EarsMode;

    #[test]
    fn version_is_non_empty() {
        assert!(!version().is_empty());
    }

    #[test]
    fn parses_toml_and_yaml_and_detects_cross_format_duplicates() {
        let toml_src = r#"
[[requirements]]
id = "CORE-001"
title = "Offline first"
statement = "The engine shall run offline without network access."
criticality = "critical"
"#;
        let md_src = r#"
# Spec
| ID | Title | Statement |
|---|---|---|
| CORE-001 | Duplicate | The engine shall reject network access. |
"#;
        let c1 = parse_toml_str(toml_src, "specs/core.toml", "@team");
        let c2 = parse_markdown_str(md_src, "specs/core.md", "@team").chunk;
        let merged = merge_chunks(vec![c1, c2]);
        assert_eq!(merged.requirements.len(), 1);
        assert!(merged.findings.iter().any(|f| f.code == ErrorCode::AsE002));
    }

    #[test]
    fn markdown_ignores_tables_inside_fenced_code_blocks_and_parses_assay_fence() {
        let md = r#"
# Overview
See [valid](#overview) and [broken](#missing-section).

```text
| ID | Statement |
| FAKE-001 | Must be ignored |
```

```assay yaml
requirements:
  - id: SPEC-001
    title: Valid YAML fence
    statement: When input arrives, the parser shall validate UTF-8.
```

### Scenario: Basic
- **Given:** valid UTF-8 input
- **When:** parsed
- **Then:** requirement is extracted
"#;
        let out = parse_markdown_str(md, "specs/doc.md", "@maintainers");
        assert_eq!(out.chunk.requirements.len(), 1);
        assert_eq!(out.chunk.requirements[0].id.as_str(), "SPEC-001");
        assert_eq!(out.scenarios.len(), 1);
        assert_eq!(out.scenarios[0].given, vec!["valid UTF-8 input"]);
        assert_eq!(out.link_findings.len(), 1);
        assert_eq!(out.link_findings[0].code, ErrorCode::AsE026);
    }

    #[test]
    fn yaml_rejects_bomb_depth_custom_tag_duplicate_key_and_nan() {
        // Billion laughs style alias chain
        let bomb = "a: &a [\"x\", \"x\", \"x\", \"x\"]\n\
                    b: &b [*a, *a, *a, *a]\n\
                    c: &c [*b, *b, *b, *b]\n\
                    d: &d [*c, *c, *c, *c]\n\
                    e: &e [*d, *d, *d, *d]\n\
                    f: &f [*e, *e, *e, *e]\n\
                    g: &g [*f, *f, *f, *f]\n\
                    h: &h [*g, *g, *g, *g]\n";
        let res = parse_yaml_str(bomb, "bomb.yaml", "@sec");
        assert!(res.findings.iter().any(|f| {
            f.code == ErrorCode::AsE004
                && (f.message.contains("node budget")
                    || f.message.contains("alias expansion limit"))
        }));

        // Valid small anchor/alias on sequence and mapping works cleanly
        let valid_anchor = r#"
defaults: &def
  timeout: "30s"
gates: &g ["unit"]
requirements:
  - id: SEC-001
    statement: The parser shall resolve bounded anchors.
    values: *def
    gate_ids: *g
"#;
        let res_ok = parse_yaml_str(valid_anchor, "ok_anchor.yaml", "@sec");
        assert!(res_ok.findings.is_empty(), "{:?}", res_ok.findings);
        assert_eq!(res_ok.requirements.len(), 1);
        assert_eq!(res_ok.requirements[0].gate_ids, vec!["unit"]);
        assert_eq!(
            res_ok.requirements[0]
                .values
                .get("timeout")
                .and_then(|v| v.as_str()),
            Some("30s")
        );

        // Excessive nesting depth (> 64)
        let deep = format!("{}leaf{}", "[".repeat(70), "]".repeat(70));
        let res_deep = parse_yaml_str(&deep, "deep.yaml", "@sec");
        assert!(res_deep
            .findings
            .iter()
            .any(|f| f.code == ErrorCode::AsE004));

        // Custom tag rejection
        let tagged = "requirements:\n  - id: SEC-001\n    statement: !python/object/apply:os.system ['ls']\n";
        let res_tag = parse_yaml_str(tagged, "tag.yaml", "@sec");
        assert!(res_tag.findings.iter().any(|f| f.code == ErrorCode::AsE004));

        // Duplicate mapping key
        let dup_key = "id: SEC-001\nid: SEC-002\nstatement: test\n";
        let res_dup = parse_yaml_str(dup_key, "dup.yaml", "@sec");
        assert!(res_dup.findings.iter().any(|f| f.code == ErrorCode::AsE004));

        // Non-finite float
        let nan_yaml = "requirements:\n  - id: SEC-001\n    values:\n      x: .nan\n";
        let res_nan = parse_yaml_str(nan_yaml, "nan.yaml", "@sec");
        assert!(res_nan.findings.iter().any(|f| f.code == ErrorCode::AsE004));
    }

    #[test]
    fn rejects_utf16_bom_invalid_utf8_and_unclosed_fence_without_panic() {
        let utf16 = parse_yaml_bytes(b"\xFF\xFEi\x00d\x00", "u16.yaml", "@t");
        assert!(utf16.findings.iter().any(|f| f.code == ErrorCode::AsE001));

        let bad_utf8 = parse_toml_bytes(b"\xFF\xFE\xFD", "bad.toml", "@t");
        assert!(bad_utf8
            .findings
            .iter()
            .any(|f| f.code == ErrorCode::AsE001));

        let unclosed = parse_markdown_str("```assay toml\n[[requirements]]\n", "open.md", "@t");
        assert!(unclosed
            .chunk
            .findings
            .iter()
            .any(|f| f.code == ErrorCode::AsE004));
    }

    #[test]
    fn ears_units_glossary_and_edges_work_end_to_end() {
        let toml_src = r#"
[[requirements]]
id = "PERF-001"
statement = "The server should respond fast within 500ms."
criticality = "critical"
[requirements.values]
timeout = "60s"

[[requirements]]
id = "PERF-002"
statement = "When a client list has max limit of 10, the server shall respond."
criticality = "normal"
[requirements.values]
timeout = "30s"
"#;
        let parsed = parse_toml_str(toml_src, "specs/perf.toml", "@perf");
        let ears = lint_ears(&parsed.requirements, EarsMode::Tiered);
        assert!(ears.iter().any(|f| f.code == ErrorCode::AsE005));
        assert!(ears.iter().any(|f| f.severity == Severity::Blocker));

        let unit_findings = check_unit_parity(&parsed.requirements);
        assert_eq!(unit_findings.len(), 1);
        assert_eq!(unit_findings[0].code, ErrorCode::AsE024);

        let glossary = Glossary::from_toml_str(
            "[[terms]]\ncanonical = \"service\"\nforbidden = [\"server\"]\n",
        )
        .unwrap();
        let drift = glossary.check_drift(&parsed.requirements);
        assert!(drift.iter().any(|f| f.code == ErrorCode::AsE025));

        let edges = audit_boundary_conditions(&parsed.requirements);
        assert!(edges.iter().any(|h| h.category == "empty_input"));
        assert!(edges.iter().any(|h| h.category == "limit_exceeded"));
    }

    #[test]
    fn importers_convert_all_four_formats() {
        let sdoc = "[REQUIREMENT]\nUID: SD-001\nTITLE: Safe I/O\nSTATEMENT: The tool shall validate paths.\n";
        assert_eq!(
            import_spec(ImportFormat::StrictDoc, sdoc, "a.sdoc", "@t")[0]
                .id
                .as_str(),
            "SD-001"
        );

        let openspec = "### Requirement: Auth check\nThe API SHALL reject expired tokens.\n";
        assert_eq!(
            import_spec(ImportFormat::OpenSpec, openspec, "a.md", "@t").len(),
            1
        );

        let checklist = "- [ ] [CHK-001] Validate UTF-8 input.\n";
        assert_eq!(
            import_spec(ImportFormat::MarkdownChecklist, checklist, "a.md", "@t")[0]
                .id
                .as_str(),
            "CHK-001"
        );

        let tracey = "// r[impl TRC-001]\n// r[verify TRC-001]\n";
        assert_eq!(
            import_spec(ImportFormat::Tracey, tracey, "a.rs", "@t").len(),
            1
        );
    }

    #[test]
    fn multi_error_recovery_caps_at_max_errors() {
        let mut chunks = Vec::new();
        for i in 0..120 {
            let mut c = ParsedSpecChunk::default();
            c.findings.push(make_finding(
                ErrorCode::AsE004,
                Severity::Blocker,
                None,
                format!("err {i}"),
                Some("x.toml"),
                i + 1,
                1,
            ));
            chunks.push(c);
        }
        let merged = merge_chunks(chunks);
        assert!(merged.truncated);
        assert_eq!(merged.findings.len(), MAX_ERRORS + 1);
    }

    #[test]
    fn handles_bidi_and_zero_width_chars_safely() {
        let evil = "requirements:\n  - id: SEC\u{200B}-001\n    statement: \"ok \u{202E}txt\"\n";
        let res = parse_yaml_str(evil, "bidi.yaml", "@sec");
        assert!(res.findings.iter().any(|f| f.code == ErrorCode::AsE003));
    }

    #[test]
    fn markdown_matches_commonmark_fence_lengths_blocks_unclosed_and_slugifies_bengali() {
        // Four-backtick outer fence containing a 3-backtick line must stay closed properly.
        let nested = "\
# নিরাপত্তা নীতি
See [policy](#নিরাপত্তা-নীতি).

````markdown
```text
| ID | Statement |
| FAKE-001 | Ignored inside 4-backtick fence |
```
````

```assay toml
[[requirements]]
id = \"UNI-001\"
statement = \"The engine shall preserve Unicode anchors.\"
```
";
        let out = parse_markdown_str(nested, "specs/uni.md", "@team");
        assert!(out.chunk.findings.is_empty(), "{:?}", out.chunk.findings);
        assert!(out.link_findings.is_empty(), "{:?}", out.link_findings);
        assert!(out.anchors.contains("নিরাপত্তা-নীতি"));
        assert_eq!(out.chunk.requirements.len(), 1);
        assert_eq!(out.chunk.requirements[0].id.as_str(), "UNI-001");

        // Unclosed non-assay fence must emit a hard AS-E004 Blocker.
        let unclosed_non_assay = "# Title\n```rust\nfn oops() {}\n";
        let out_unclosed = parse_markdown_str(unclosed_non_assay, "specs/bad.md", "@team");
        assert!(out_unclosed
            .chunk
            .findings
            .iter()
            .any(|f| f.code == ErrorCode::AsE004 && f.severity == Severity::Blocker));
    }

    #[test]
    fn structured_rejects_unknown_enums_and_merge_preserves_blockers_behind_max_errors() {
        let bad_enum = r#"
[[requirements]]
id = "SEC-009"
kind = "forbidd"
statement = "Typo in kind must fail closed."
"#;
        let parsed = parse_toml_str(bad_enum, "specs/bad.toml", "@sec");
        assert!(parsed.requirements.is_empty());
        assert!(parsed
            .findings
            .iter()
            .any(|f| f.code == ErrorCode::AsE004 && f.severity == Severity::Blocker));

        // 105 Info findings followed by 1 Blocker must preserve the Blocker.
        let mut chunks = Vec::new();
        for i in 0..105 {
            let mut c = ParsedSpecChunk::default();
            c.findings.push(make_finding(
                ErrorCode::AsE025,
                Severity::Info,
                None,
                format!("info {i}"),
                Some("x.toml"),
                i + 1,
                1,
            ));
            chunks.push(c);
        }
        let mut blocker_chunk = ParsedSpecChunk::default();
        blocker_chunk.findings.push(make_finding(
            ErrorCode::AsE004,
            Severity::Blocker,
            None,
            "critical parse error".to_owned(),
            Some("x.toml"),
            200,
            1,
        ));
        chunks.push(blocker_chunk);

        let merged = merge_chunks(chunks);
        assert!(merged.truncated);
        assert!(merged
            .findings
            .iter()
            .any(|f| f.severity == Severity::Blocker && f.message == "critical parse error"));
    }
}
