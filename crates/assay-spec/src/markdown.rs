//! Markdown specification parser supporting fenced ```` ```assay ```` blocks,
//! requirement tables (ignoring fenced code blocks), internal link checks, and `Given/When/Then` extraction.

use crate::structured::{make_finding, parse_toml_str, parse_yaml_str, ParsedSpecChunk};
use assay_core::{
    decode_utf8_strip_bom, normalize_text, sha256_hex, Criticality, Disposition, ErrorCode,
    Finding, Lifecycle, Relations, Requirement, RequirementId, Severity,
};
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

/// Extracted `Given` / `When` / `Then` behavioral scenario from Markdown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scenario {
    /// Scenario title (if present).
    pub title: String,
    /// Precondition lines.
    pub given: Vec<String>,
    /// Trigger lines.
    pub when: Vec<String>,
    /// Expected outcome lines.
    pub then: Vec<String>,
}

/// Output from parsing a Markdown specification document.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MarkdownParseOutput {
    /// Parsed requirements, exclusions, deferred items, and findings.
    pub chunk: ParsedSpecChunk,
    /// Extracted heading anchors (GitHub-style slugs).
    pub anchors: BTreeSet<String>,
    /// Extracted `Given/When/Then` scenarios.
    pub scenarios: Vec<Scenario>,
    /// Broken internal link findings (`AS-E026`).
    pub link_findings: Vec<Finding>,
}

/// Parses raw Markdown bytes into structured requirements, scenarios, and link checks.
pub fn parse_markdown_bytes(bytes: &[u8], file: &str, default_owner: &str) -> MarkdownParseOutput {
    let mut out = MarkdownParseOutput::default();
    let text = match decode_utf8_strip_bom(bytes) {
        Ok(s) => normalize_text(s),
        Err(err) => {
            out.chunk.findings.push(make_finding(
                ErrorCode::AsE001,
                Severity::Blocker,
                None,
                err.to_string(),
                Some(file),
                1,
                1,
            ));
            return out;
        }
    };
    parse_markdown_str(&text, file, default_owner)
}

/// Parses normalized Markdown text.
pub fn parse_markdown_str(input: &str, file: &str, default_owner: &str) -> MarkdownParseOutput {
    let mut out = MarkdownParseOutput::default();
    let lines: Vec<&str> = input.lines().collect();

    // First pass: collect heading anchors outside fenced blocks (CommonMark fence-length matching).
    let mut open_fence: Option<FenceMarker> = None;
    for line in &lines {
        let trimmed = line.trim_start();
        if let Some(fence) = open_fence {
            if is_closing_fence(trimmed, fence) {
                open_fence = None;
            }
            continue;
        }
        if let Some((fence, _)) = parse_opening_fence(trimmed) {
            open_fence = Some(fence);
            continue;
        }
        if trimmed.starts_with('#') {
            let title = trimmed.trim_start_matches('#').trim();
            if !title.is_empty() {
                out.anchors.insert(slugify(title));
            }
        }
    }

    // Second pass: parse fenced assay blocks, tables, and Given/When/Then scenarios.
    let mut idx = 0usize;
    let mut table_header: Option<Vec<String>> = None;
    let mut current_scenario: Option<Scenario> = None;

    while idx < lines.len() {
        let line = lines[idx];
        let trimmed = line.trim_start();

        // Fenced code block handling (CommonMark fence char + length matching).
        if let Some((fence, info)) = parse_opening_fence(trimmed) {
            table_header = None;
            let is_assay = info.starts_with("assay");
            let is_yaml = info.contains("yaml") || info.contains("yml");
            let start_line = idx + 1;
            idx += 1;
            let mut body = String::new();
            let mut closed = false;
            while idx < lines.len() {
                let fl = lines[idx];
                if is_closing_fence(fl.trim_start(), fence) {
                    closed = true;
                    idx += 1;
                    break;
                }
                body.push_str(fl);
                body.push('\n');
                idx += 1;
            }
            if !closed {
                let msg = if is_assay {
                    "unclosed fenced ```assay block".to_owned()
                } else {
                    format!(
                        "unclosed fenced code block (`{}` opened at line {start_line}); downstream specs could be hidden",
                        std::iter::repeat_n(fence.ch, fence.len).collect::<String>()
                    )
                };
                out.chunk.findings.push(make_finding(
                    ErrorCode::AsE004,
                    Severity::Blocker,
                    None,
                    msg,
                    Some(file),
                    start_line,
                    1,
                ));
            } else if is_assay {
                let parsed = if is_yaml {
                    parse_yaml_str(&body, file, default_owner)
                } else {
                    parse_toml_str(&body, file, default_owner)
                };
                out.chunk.requirements.extend(parsed.requirements);
                out.chunk.wont_have.extend(parsed.wont_have);
                out.chunk.deferred.extend(parsed.deferred);
                out.chunk.findings.extend(parsed.findings);
            }
            continue;
        }

        // Heading can start a Scenario block.
        if trimmed.starts_with('#') {
            table_header = None;
            if let Some(s) = current_scenario.take() {
                if !s.given.is_empty() || !s.when.is_empty() || !s.then.is_empty() {
                    out.scenarios.push(s);
                }
            }
            let title = trimmed.trim_start_matches('#').trim();
            if title.to_ascii_lowercase().starts_with("scenario:") {
                current_scenario = Some(Scenario {
                    title: title
                        .split_once(':')
                        .map(|(_, rest)| rest.trim().to_owned())
                        .unwrap_or_default(),
                    given: Vec::new(),
                    when: Vec::new(),
                    then: Vec::new(),
                });
            }
            idx += 1;
            continue;
        }

        // Given/When/Then extraction.
        let clean = trimmed
            .trim_start_matches(['-', '*', '+'])
            .trim_start()
            .trim_start_matches("**");
        if let Some(rest) = strip_gwt_prefix(clean, "given") {
            let s = current_scenario.get_or_insert_with(|| Scenario {
                title: String::new(),
                given: Vec::new(),
                when: Vec::new(),
                then: Vec::new(),
            });
            s.given.push(rest.to_owned());
        } else if let Some(rest) = strip_gwt_prefix(clean, "when") {
            let s = current_scenario.get_or_insert_with(|| Scenario {
                title: String::new(),
                given: Vec::new(),
                when: Vec::new(),
                then: Vec::new(),
            });
            s.when.push(rest.to_owned());
        } else if let Some(rest) = strip_gwt_prefix(clean, "then") {
            let s = current_scenario.get_or_insert_with(|| Scenario {
                title: String::new(),
                given: Vec::new(),
                when: Vec::new(),
                then: Vec::new(),
            });
            s.then.push(rest.to_owned());
        }

        // Markdown table parsing (strictly outside fenced blocks).
        if trimmed.starts_with('|') && trimmed.ends_with('|') {
            let cells = split_table_row(trimmed);
            if table_header.is_none() {
                if idx + 1 < lines.len() && is_separator_row(lines[idx + 1].trim()) {
                    table_header =
                        Some(cells.into_iter().map(|c| c.to_ascii_lowercase()).collect());
                    idx += 2;
                    continue;
                }
            } else if let Some(headers) = table_header.as_ref() {
                extract_table_requirement(headers, &cells, file, default_owner, &mut out.chunk);
            }
        } else {
            table_header = None;
        }

        // Internal `#anchor` link check.
        if let Some(re) = link_regex() {
            for cap in re.captures_iter(line) {
                if let Some(target) = cap.get(1).map(|m| m.as_str()) {
                    if let Some(anchor) = target.strip_prefix('#') {
                        if !anchor.is_empty() && !out.anchors.contains(anchor) {
                            out.link_findings.push(make_finding(
                                ErrorCode::AsE026,
                                Severity::Drift,
                                None,
                                format!("broken internal anchor link `#{anchor}`"),
                                Some(file),
                                idx + 1,
                                1,
                            ));
                        }
                    }
                }
            }
        }

        idx += 1;
    }

    if let Some(s) = current_scenario {
        if !s.given.is_empty() || !s.when.is_empty() || !s.then.is_empty() {
            out.scenarios.push(s);
        }
    }

    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FenceMarker {
    ch: char,
    len: usize,
}

fn parse_opening_fence(trimmed: &str) -> Option<(FenceMarker, &str)> {
    let first = trimmed.chars().next()?;
    if first != '`' && first != '~' {
        return None;
    }
    let len = trimmed.bytes().take_while(|&b| b == first as u8).count();
    if len < 3 {
        return None;
    }
    let rest = &trimmed[len..];
    // Per CommonMark, backtick fence info strings may not contain backticks.
    if first == '`' && rest.contains('`') {
        return None;
    }
    Some((FenceMarker { ch: first, len }, rest.trim()))
}

fn is_closing_fence(trimmed: &str, open: FenceMarker) -> bool {
    let count = trimmed.bytes().take_while(|&b| b == open.ch as u8).count();
    count >= open.len && trimmed[count..].trim().is_empty()
}

fn split_table_row(row: &str) -> Vec<String> {
    let inner = row.trim_start_matches('|').trim_end_matches('|');
    inner
        .split('|')
        .map(|cell| cell.trim().trim_matches('`').to_owned())
        .collect()
}

fn is_separator_row(row: &str) -> bool {
    if !row.starts_with('|') {
        return false;
    }
    split_table_row(row)
        .iter()
        .all(|c| !c.is_empty() && c.chars().all(|ch| ch == '-' || ch == ':' || ch == ' '))
}

fn extract_table_requirement(
    headers: &[String],
    cells: &[String],
    file: &str,
    default_owner: &str,
    chunk: &mut ParsedSpecChunk,
) {
    let id_col = headers.iter().position(|h| h == "id");
    let stmt_col = headers
        .iter()
        .position(|h| h == "statement" || h == "requirement" || h == "rule" || h == "description");
    let Some(id_idx) = id_col else {
        return;
    };
    let Some(stmt_idx) = stmt_col else {
        return;
    };
    let raw_id = cells.get(id_idx).map(String::as_str).unwrap_or("");
    if raw_id.is_empty() {
        return;
    }
    let id = match RequirementId::parse(raw_id) {
        Ok(id) => id,
        Err(_) => return, // Skip non-requirement tables that happen to have an "ID" column (e.g. WH-001).
    };

    let statement = cells
        .get(stmt_idx)
        .map(|s| normalize_text(s).trim().to_owned())
        .unwrap_or_default();
    let title = headers
        .iter()
        .position(|h| h == "title" || h == "name")
        .and_then(|i| cells.get(i))
        .filter(|s| !s.is_empty())
        .cloned()
        .unwrap_or_else(|| id.as_str().to_owned());
    let owner = headers
        .iter()
        .position(|h| h == "owner")
        .and_then(|i| cells.get(i))
        .filter(|s| !s.is_empty())
        .cloned()
        .unwrap_or_else(|| default_owner.to_owned());
    let criticality = match headers
        .iter()
        .position(|h| h == "criticality")
        .and_then(|i| cells.get(i))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        None => Criticality::Normal,
        Some(raw) => match raw.to_ascii_lowercase().as_str() {
            "critical" => Criticality::Critical,
            "normal" => Criticality::Normal,
            "low" => Criticality::Low,
            _ => {
                chunk.findings.push(make_finding(
                    ErrorCode::AsE004,
                    Severity::Blocker,
                    Some(id),
                    format!(
                        "unknown requirement criticality `{raw}` in Markdown table (expected: critical, normal, low)"
                    ),
                    Some(file),
                    1,
                    1,
                ));
                return;
            }
        },
    };
    let kind = match headers
        .iter()
        .position(|h| h == "kind" || h == "disposition")
        .and_then(|i| cells.get(i))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        None => Disposition::Required,
        Some(raw) => match raw.to_ascii_lowercase().as_str() {
            "required" => Disposition::Required,
            "forbid" => Disposition::Forbid,
            "wont_have" => Disposition::WontHave,
            "deferred" => Disposition::Deferred,
            _ => {
                chunk.findings.push(make_finding(
                    ErrorCode::AsE004,
                    Severity::Blocker,
                    Some(id),
                    format!(
                        "unknown requirement kind `{raw}` in Markdown table (expected: required, forbid, wont_have, deferred)"
                    ),
                    Some(file),
                    1,
                    1,
                ));
                return;
            }
        },
    };

    chunk.requirements.push(Requirement {
        id,
        kind,
        criticality,
        lifecycle: Lifecycle::Active,
        owner,
        title,
        statement_sha256: sha256_hex(statement.as_bytes()),
        statement,
        source_file: file.to_owned(),
        source_anchor: None,
        values: BTreeMap::new(),
        relations: Relations::default(),
        gate_ids: Vec::new(),
        superseded_by: Vec::new(),
    });
}

fn strip_gwt_prefix<'a>(s: &'a str, keyword: &str) -> Option<&'a str> {
    let lower = s.to_ascii_lowercase();
    if lower.starts_with(keyword) {
        let rest = &s[keyword.len()..];
        let trimmed = rest.trim_start_matches("**").trim_start();
        if let Some(after_colon) = trimmed.strip_prefix(':') {
            return Some(after_colon.trim_start_matches("**").trim());
        }
        if rest.starts_with(' ') || rest.starts_with("**") {
            return Some(trimmed);
        }
    }
    None
}

/// Converts a Markdown heading into a lowercase hyphenated slug matching GitHub-style Unicode anchors.
///
/// Preserves Unicode letters, digits, and combining marks (including Bengali/Indic vowel signs)
/// while collapsing whitespace and separators into single hyphens.
pub fn slugify(heading: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in heading.trim().to_lowercase().chars() {
        if ch.is_alphanumeric()
            || (!ch.is_ascii()
                && !ch.is_whitespace()
                && !ch.is_control()
                && !matches!(ch, '—' | '–' | '“' | '”' | '‘' | '’' | '…' | '।'))
        {
            out.push(ch);
            prev_dash = false;
        } else if (ch.is_whitespace() || ch == '-' || ch == '_') && !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    out.trim_end_matches('-').to_owned()
}

fn link_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\[[^\]]+\]\(([^)]+)\)").ok())
        .as_ref()
}
