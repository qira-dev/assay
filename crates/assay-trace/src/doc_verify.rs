//! Documentation link, heading anchor, and fenced snippet path verification (`AS-E026`).

use assay_core::{ErrorCode, Finding, RepairHint, RepoPathGuard, Severity, SourceSpan};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Verifies local Markdown links, `#anchor` fragments, and fenced `path=...` snippet references (`AS-E026`).
pub fn check_doc_links_and_snippets(guard: &RepoPathGuard, doc_paths: &[PathBuf]) -> Vec<Finding> {
    let mut findings = Vec::new();

    for rel_doc in doc_paths {
        let posix_doc = rel_doc.to_string_lossy().replace('\\', "/");
        let Ok(content) = guard.read_utf8(rel_doc) else {
            continue;
        };
        let local_anchors = collect_heading_anchors(&content);
        let parent_dir = rel_doc.parent().unwrap_or_else(|| Path::new(""));

        let mut in_fence = false;
        let mut byte_offset = 0usize;

        for (line_idx, raw_line) in content.split_inclusive('\n').enumerate() {
            let line_no = line_idx + 1;
            let trimmed = raw_line.trim();

            if trimmed.starts_with("```") {
                if !in_fence {
                    in_fence = true;
                    // Optional fenced snippet path check: e.g. ```rust path=crates/assay-core/src/lib.rs
                    if let Some(path_val) = extract_fence_path_attr(trimmed) {
                        let candidate = PathBuf::from(&path_val);
                        if guard.resolve(&candidate).is_err() {
                            findings.push(broken_doc_finding(
                                &posix_doc,
                                line_no,
                                byte_offset,
                                byte_offset + raw_line.len(),
                                format!(
                                    "Broken doc snippet reference '{path_val}' in '{posix_doc}'"
                                ),
                                "update or remove missing snippet file path",
                                &path_val,
                            ));
                        }
                    }
                } else {
                    in_fence = false;
                }
                byte_offset += raw_line.len();
                continue;
            }

            if !in_fence {
                for target in extract_markdown_links(raw_line) {
                    if is_external_or_scheme(&target) {
                        continue;
                    }
                    if let Some(anchor) = target.strip_prefix('#') {
                        if !anchor.is_empty() && !local_anchors.contains(&slugify_heading(anchor)) {
                            findings.push(broken_doc_finding(
                                &posix_doc,
                                line_no,
                                byte_offset,
                                byte_offset + raw_line.len(),
                                format!("Broken local heading anchor '#{anchor}' in '{posix_doc}'"),
                                "fix Markdown heading anchor to match an existing heading",
                                &target,
                            ));
                        }
                        continue;
                    }

                    let (file_part, anchor_part) = match target.split_once('#') {
                        Some((f, a)) => (f, Some(a)),
                        None => (target.as_str(), None),
                    };
                    if file_part.is_empty() {
                        continue;
                    }

                    let Some(joined) = normalize_rel_join(parent_dir, file_part) else {
                        findings.push(broken_doc_finding(
                            &posix_doc,
                            line_no,
                            byte_offset,
                            byte_offset + raw_line.len(),
                            format!("Relative doc link '{target}' escapes repository root"),
                            "keep documentation links inside repository root",
                            &target,
                        ));
                        continue;
                    };
                    match guard.resolve(&joined) {
                        Err(_) => {
                            findings.push(broken_doc_finding(
                                &posix_doc,
                                line_no,
                                byte_offset,
                                byte_offset + raw_line.len(),
                                format!("Broken relative doc link '{target}' in '{posix_doc}'"),
                                "update link target to an existing repository file",
                                &target,
                            ));
                        }
                        Ok(_) => {
                            if let Some(anchor) = anchor_part {
                                if !anchor.is_empty()
                                    && file_part.to_ascii_lowercase().ends_with(".md")
                                {
                                    if let Ok(target_text) = guard.read_utf8(&joined) {
                                        let target_anchors = collect_heading_anchors(&target_text);
                                        if !target_anchors.contains(&slugify_heading(anchor)) {
                                            findings.push(broken_doc_finding(
                                                &posix_doc,
                                                line_no,
                                                byte_offset,
                                                byte_offset + raw_line.len(),
                                                format!(
                                                    "Broken cross-file anchor '{target}' in '{posix_doc}'"
                                                ),
                                                "update anchor to match a heading in the target file",
                                                &target,
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            byte_offset += raw_line.len();
        }
    }

    findings
}

fn broken_doc_finding(
    file: &str,
    line: usize,
    byte_start: usize,
    byte_end: usize,
    message: String,
    action: &str,
    actual: &str,
) -> Finding {
    Finding {
        code: ErrorCode::AsE026,
        severity: Severity::Drift,
        rule_id: None,
        message,
        span: Some(SourceSpan {
            file: file.to_owned(),
            byte_start,
            byte_end,
            line,
            column: 1,
        }),
        repair_hint: Some(RepairHint {
            action: action.to_owned(),
            file: Some(file.to_owned()),
            symbol: None,
            expected: Some("valid repository path/anchor".to_owned()),
            actual: Some(actual.to_owned()),
        }),
        handoff_question: None,
    }
}

fn normalize_rel_join(parent_dir: &Path, target: &str) -> Option<PathBuf> {
    let mut parts: Vec<std::ffi::OsString> = Vec::new();
    for comp in parent_dir.join(target).components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::Normal(seg) => parts.push(seg.to_os_string()),
            std::path::Component::ParentDir => {
                parts.pop()?;
            }
            std::path::Component::RootDir | std::path::Component::Prefix(_) => return None,
        }
    }
    let mut out = PathBuf::new();
    for p in parts {
        out.push(p);
    }
    Some(out)
}

fn is_external_or_scheme(target: &str) -> bool {
    let lower = target.to_ascii_lowercase();
    lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("mailto:")
        || lower.starts_with("tel:")
}

fn extract_fence_path_attr(fence_line: &str) -> Option<String> {
    for tok in fence_line.split_whitespace().skip(1) {
        if let Some(val) = tok.strip_prefix("path=") {
            let clean = val.trim_matches(['"', '\'']);
            if !clean.is_empty() {
                return Some(clean.to_owned());
            }
        }
    }
    None
}

fn extract_markdown_links(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b']' && i + 1 < bytes.len() && bytes[i + 1] == b'(' {
            let start = i + 2;
            let mut j = start;
            while j < bytes.len() && bytes[j] != b')' {
                j += 1;
            }
            if j < bytes.len() {
                if let Some(raw) = line.get(start..j) {
                    let target = raw
                        .split_whitespace()
                        .next()
                        .unwrap_or("")
                        .trim_matches(['<', '>']);
                    if !target.is_empty() {
                        out.push(target.to_owned());
                    }
                }
                i = j + 1;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn collect_heading_anchors(md: &str) -> BTreeSet<String> {
    let mut anchors = BTreeSet::new();
    let mut in_fence = false;
    for line in md.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if !in_fence && trimmed.starts_with('#') {
            let heading = trimmed.trim_start_matches('#').trim();
            if !heading.is_empty() {
                anchors.insert(slugify_heading(heading));
            }
        }
    }
    anchors
}

fn slugify_heading(s: &str) -> String {
    let mut out = String::new();
    let mut last_dash = false;
    for ch in s.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if (ch == ' ' || ch == '-' || ch == '_') && !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
    }
    out.trim_end_matches('-').to_owned()
}
