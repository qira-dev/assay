//! Importers converting external specification formats (`strictdoc`, `openspec`,
//! `markdown-checklist`, `tracey`) into normalized `assay_core::Requirement` records.

use assay_core::{
    normalize_text, sha256_hex, Criticality, Disposition, Lifecycle, Relations, Requirement,
    RequirementId,
};
use regex::Regex;
use std::collections::BTreeMap;
use std::sync::OnceLock;

/// Supported external import formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportFormat {
    /// StrictDoc `.sdoc` `[REQUIREMENT]` blocks.
    StrictDoc,
    /// OpenSpec Markdown (`### Requirement: ...`).
    OpenSpec,
    /// Markdown checklist items (`- [ ] [ID-001] ...`).
    MarkdownChecklist,
    /// Tracey annotation references (`r[impl ID-001]`, `r[verify ID-001]`).
    Tracey,
}

/// Imports requirements from the requested external format.
pub fn import_spec(
    format: ImportFormat,
    input: &str,
    file: &str,
    default_owner: &str,
) -> Vec<Requirement> {
    let norm = normalize_text(input);
    match format {
        ImportFormat::StrictDoc => import_strictdoc(&norm, file, default_owner),
        ImportFormat::OpenSpec => import_openspec(&norm, file, default_owner),
        ImportFormat::MarkdownChecklist => import_checklist(&norm, file, default_owner),
        ImportFormat::Tracey => import_tracey(&norm, file, default_owner),
    }
}

fn import_strictdoc(input: &str, file: &str, default_owner: &str) -> Vec<Requirement> {
    let mut out = Vec::new();
    let mut cur_uid: Option<String> = None;
    let mut cur_title: Option<String> = None;
    let mut cur_stmt: Vec<String> = Vec::new();
    let mut in_req = false;
    let mut in_stmt = false;

    let flush = |out: &mut Vec<Requirement>,
                 uid: &mut Option<String>,
                 title: &mut Option<String>,
                 stmt: &mut Vec<String>| {
        if let Some(raw_id) = uid.take() {
            if let Ok(id) = RequirementId::parse(&raw_id) {
                let statement = stmt.join(" ").trim().to_owned();
                out.push(make_req(
                    id,
                    title.take().unwrap_or_else(|| raw_id.clone()),
                    statement,
                    file,
                    default_owner,
                ));
            }
        }
        stmt.clear();
        *title = None;
    };

    for line in input.lines() {
        let trimmed = line.trim();
        if trimmed == "[REQUIREMENT]" {
            flush(&mut out, &mut cur_uid, &mut cur_title, &mut cur_stmt);
            in_req = true;
            in_stmt = false;
            continue;
        }
        if !in_req {
            continue;
        }
        if let Some(val) = trimmed.strip_prefix("UID:") {
            in_stmt = false;
            cur_uid = Some(val.trim().to_owned());
        } else if let Some(val) = trimmed.strip_prefix("TITLE:") {
            in_stmt = false;
            cur_title = Some(val.trim().to_owned());
        } else if let Some(val) = trimmed.strip_prefix("STATEMENT:") {
            in_stmt = true;
            let rest = val.trim();
            if !rest.is_empty() && rest != ">>>" {
                cur_stmt.push(rest.to_owned());
            }
        } else if trimmed == "<<<" {
            in_stmt = false;
        } else if in_stmt && !trimmed.is_empty() {
            cur_stmt.push(trimmed.to_owned());
        }
    }
    flush(&mut out, &mut cur_uid, &mut cur_title, &mut cur_stmt);
    out
}

fn import_openspec(input: &str, file: &str, default_owner: &str) -> Vec<Requirement> {
    let mut out = Vec::new();
    let mut counter = 1u32;
    let mut cur_title: Option<String> = None;
    let mut cur_stmt = String::new();

    let flush = |out: &mut Vec<Requirement>,
                 title: &mut Option<String>,
                 stmt: &mut String,
                 counter: &mut u32| {
        if let Some(t) = title.take() {
            let raw_id = format!("OS-{counter:03}");
            if let Ok(id) = RequirementId::parse(&raw_id) {
                *counter += 1;
                out.push(make_req(id, t, stmt.trim().to_owned(), file, default_owner));
            }
        }
        stmt.clear();
    };

    for line in input.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("### Requirement:") {
            flush(&mut out, &mut cur_title, &mut cur_stmt, &mut counter);
            cur_title = Some(rest.trim().to_owned());
        } else if trimmed.starts_with("#### ") || trimmed.starts_with("### ") {
            flush(&mut out, &mut cur_title, &mut cur_stmt, &mut counter);
        } else if cur_title.is_some() && !trimmed.is_empty() {
            if !cur_stmt.is_empty() {
                cur_stmt.push(' ');
            }
            cur_stmt.push_str(trimmed);
        }
    }
    flush(&mut out, &mut cur_title, &mut cur_stmt, &mut counter);
    out
}

fn import_checklist(input: &str, file: &str, default_owner: &str) -> Vec<Requirement> {
    let Some(re) = checklist_regex() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in input.lines() {
        if let Some(cap) = re.captures(line) {
            if let (Some(id_m), Some(stmt_m)) = (cap.get(1), cap.get(2)) {
                if let Ok(id) = RequirementId::parse(id_m.as_str()) {
                    let stmt = stmt_m.as_str().trim().to_owned();
                    let title = id.as_str().to_owned();
                    out.push(make_req(id, title, stmt, file, default_owner));
                }
            }
        }
    }
    out
}

fn import_tracey(input: &str, file: &str, default_owner: &str) -> Vec<Requirement> {
    let Some(re) = tracey_regex() else {
        return Vec::new();
    };
    let mut seen = BTreeMap::new();
    for cap in re.captures_iter(input) {
        if let Some(id_m) = cap.get(1) {
            if let Ok(id) = RequirementId::parse(id_m.as_str()) {
                seen.entry(id.clone()).or_insert_with(|| {
                    make_req(
                        id.clone(),
                        id.as_str().to_owned(),
                        format!("Imported tracey reference `{id}`."),
                        file,
                        default_owner,
                    )
                });
            }
        }
    }
    seen.into_values().collect()
}

fn make_req(
    id: RequirementId,
    title: String,
    statement: String,
    file: &str,
    default_owner: &str,
) -> Requirement {
    Requirement {
        id,
        kind: Disposition::Required,
        criticality: Criticality::Normal,
        lifecycle: Lifecycle::Active,
        owner: default_owner.to_owned(),
        title,
        statement_sha256: sha256_hex(statement.as_bytes()),
        statement,
        source_file: file.to_owned(),
        source_anchor: None,
        values: BTreeMap::new(),
        relations: Relations::default(),
        gate_ids: Vec::new(),
        superseded_by: Vec::new(),
    }
}

fn checklist_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^\s*[-*]\s*\[[ xX]\]\s*\[([A-Z][A-Z0-9]{1,11}-[0-9]{3,6})\]\s*(.+)$").ok()
    })
    .as_ref()
}

fn tracey_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?:r|spec|assay)\[(?:impl|verify)\s+([A-Z][A-Z0-9]{1,11}-[0-9]{3,6})\]").ok()
    })
    .as_ref()
}
