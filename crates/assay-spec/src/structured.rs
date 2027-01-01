//! Hardened TOML and pure-Rust YAML (`yaml-rust2`) specification parser.
//!
//! Enforces nesting depth cap (`64`), alias expansion cap, node budget cap,
//! custom-tag rejection, duplicate mapping-key rejection, and non-finite float rejection.

use assay_core::{
    decode_utf8_strip_bom, normalize_text, sha256_hex, Criticality, Deferred, Disposition,
    ErrorCode, Finding, Lifecycle, Relations, Requirement, RequirementId, Severity, SourceSpan,
    WontHave,
};
use serde_json::{Map, Number, Value};
use std::collections::{BTreeMap, BTreeSet};
use yaml_rust2::parser::{Event, MarkedEventReceiver, Parser, Tag};
use yaml_rust2::scanner::{Marker, TScalarStyle};

/// Maximum permitted YAML nesting depth (arrays + mappings).
pub const MAX_YAML_DEPTH: usize = 64;
/// Maximum permitted YAML alias references per document.
pub const MAX_YAML_ALIASES: usize = 32;
/// Maximum permitted materialized YAML nodes per document.
pub const MAX_YAML_NODES: usize = 10_000;

/// Parsed structured items extracted from a single TOML or YAML document.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ParsedSpecChunk {
    /// Extracted requirements.
    pub requirements: Vec<Requirement>,
    /// Extracted `WONT_HAVE` exclusions.
    pub wont_have: Vec<WontHave>,
    /// Extracted `DEFERRED` items.
    pub deferred: Vec<Deferred>,
    /// Structured findings emitted during parsing.
    pub findings: Vec<Finding>,
}

/// Parses raw UTF-8 bytes of a TOML spec file into normalized records.
pub fn parse_toml_bytes(bytes: &[u8], file: &str, default_owner: &str) -> ParsedSpecChunk {
    let mut chunk = ParsedSpecChunk::default();
    let text = match decode_utf8_strip_bom(bytes) {
        Ok(s) => normalize_text(s),
        Err(err) => {
            chunk.findings.push(make_finding(
                ErrorCode::AsE001,
                Severity::Blocker,
                None,
                err.to_string(),
                Some(file),
                1,
                1,
            ));
            return chunk;
        }
    };
    parse_toml_str(&text, file, default_owner)
}

/// Parses normalized TOML specification text.
pub fn parse_toml_str(input: &str, file: &str, default_owner: &str) -> ParsedSpecChunk {
    let mut chunk = ParsedSpecChunk::default();
    let value: toml::Value = match toml::from_str(input) {
        Ok(v) => v,
        Err(err) => {
            chunk.findings.push(make_finding(
                ErrorCode::AsE004,
                Severity::Blocker,
                None,
                format!("malformed TOML: {err}"),
                Some(file),
                1,
                1,
            ));
            return chunk;
        }
    };
    match toml_to_json(&value) {
        Ok(json) => extract_from_json(&json, file, default_owner, &mut chunk),
        Err(msg) => chunk.findings.push(make_finding(
            ErrorCode::AsE004,
            Severity::Blocker,
            None,
            msg,
            Some(file),
            1,
            1,
        )),
    }
    chunk
}

/// Parses raw UTF-8 bytes of a YAML spec file with strict DoS and security limits.
pub fn parse_yaml_bytes(bytes: &[u8], file: &str, default_owner: &str) -> ParsedSpecChunk {
    let mut chunk = ParsedSpecChunk::default();
    let text = match decode_utf8_strip_bom(bytes) {
        Ok(s) => normalize_text(s),
        Err(err) => {
            chunk.findings.push(make_finding(
                ErrorCode::AsE001,
                Severity::Blocker,
                None,
                err.to_string(),
                Some(file),
                1,
                1,
            ));
            return chunk;
        }
    };
    parse_yaml_str(&text, file, default_owner)
}

/// Parses normalized YAML specification text with strict depth/alias/node/tag/dup-key guards.
pub fn parse_yaml_str(input: &str, file: &str, default_owner: &str) -> ParsedSpecChunk {
    let mut chunk = ParsedSpecChunk::default();
    let mut loader = SafeYamlLoader::new();
    let mut parser = Parser::new_from_str(input);
    if let Err(err) = parser.load(&mut loader, true) {
        let marker = err.marker();
        chunk.findings.push(make_finding(
            ErrorCode::AsE004,
            Severity::Blocker,
            None,
            format!("malformed YAML: {err}"),
            Some(file),
            marker.line(),
            marker.col() + 1,
        ));
        return chunk;
    }
    if let Some((msg, line, col)) = loader.error {
        chunk.findings.push(make_finding(
            ErrorCode::AsE004,
            Severity::Blocker,
            None,
            msg,
            Some(file),
            line,
            col,
        ));
        return chunk;
    }
    for doc in loader.docs {
        extract_from_json(&doc, file, default_owner, &mut chunk);
    }
    chunk
}

fn toml_to_json(v: &toml::Value) -> Result<Value, String> {
    match v {
        toml::Value::String(s) => Ok(Value::String(s.clone())),
        toml::Value::Integer(i) => Ok(Value::Number((*i).into())),
        toml::Value::Float(f) => {
            if !f.is_finite() {
                return Err("non-finite float is forbidden in TOML spec".to_owned());
            }
            Number::from_f64(*f)
                .map(Value::Number)
                .ok_or_else(|| "non-finite float is forbidden in TOML spec".to_owned())
        }
        toml::Value::Boolean(b) => Ok(Value::Bool(*b)),
        toml::Value::Datetime(dt) => Ok(Value::String(dt.to_string())),
        toml::Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(toml_to_json(item)?);
            }
            Ok(Value::Array(out))
        }
        toml::Value::Table(tbl) => {
            let mut map = Map::new();
            for (k, val) in tbl {
                map.insert(k.clone(), toml_to_json(val)?);
            }
            Ok(Value::Object(map))
        }
    }
}

enum YamlFrame {
    Seq {
        items: Vec<Value>,
        anchor_id: usize,
    },
    Map {
        map: Map<String, Value>,
        pending_key: Option<String>,
        seen_keys: BTreeSet<String>,
        anchor_id: usize,
    },
}

struct SafeYamlLoader {
    docs: Vec<Value>,
    stack: Vec<YamlFrame>,
    anchors: BTreeMap<usize, Value>,
    alias_count: usize,
    node_count: usize,
    error: Option<(String, usize, usize)>,
}

impl SafeYamlLoader {
    fn new() -> Self {
        Self {
            docs: Vec::new(),
            stack: Vec::new(),
            anchors: BTreeMap::new(),
            alias_count: 0,
            node_count: 0,
            error: None,
        }
    }

    fn fail(&mut self, msg: impl Into<String>, marker: Marker) {
        if self.error.is_none() {
            self.error = Some((msg.into(), marker.line(), marker.col() + 1));
        }
    }

    fn bump_node(&mut self, marker: Marker) -> bool {
        self.node_count = self.node_count.saturating_add(1);
        if self.node_count > MAX_YAML_NODES {
            self.fail(
                format!("YAML node budget exceeded ({MAX_YAML_NODES})"),
                marker,
            );
            return false;
        }
        true
    }

    fn push_value(&mut self, val: Value, aid: usize, marker: Marker) {
        if aid > 0 {
            self.anchors.insert(aid, val.clone());
        }
        if let Some(top) = self.stack.last_mut() {
            match top {
                YamlFrame::Seq { items, .. } => items.push(val),
                YamlFrame::Map {
                    map,
                    pending_key,
                    seen_keys,
                    ..
                } => {
                    if let Some(key) = pending_key.take() {
                        map.insert(key, val);
                    } else {
                        let key = match val {
                            Value::String(s) => s,
                            Value::Number(n) => n.to_string(),
                            Value::Bool(b) => b.to_string(),
                            Value::Null => "null".to_owned(),
                            _ => {
                                self.fail("non-scalar YAML mapping key is forbidden", marker);
                                return;
                            }
                        };
                        if !seen_keys.insert(key.clone()) {
                            self.fail(format!("duplicate YAML mapping key `{key}`"), marker);
                            return;
                        }
                        *pending_key = Some(key);
                    }
                }
            }
        } else {
            self.docs.push(val);
        }
    }

    fn parse_scalar(
        &mut self,
        raw: &str,
        style: TScalarStyle,
        tag: Option<&Tag>,
        marker: Marker,
    ) -> Option<Value> {
        if let Some(t) = tag {
            let handle = t.handle.as_str();
            let suffix = t.suffix.as_str();
            let is_core = (handle == "!!"
                && matches!(
                    suffix,
                    "str" | "int" | "float" | "bool" | "null" | "seq" | "map"
                ))
                || (handle == "tag:yaml.org,2002:"
                    && matches!(
                        suffix,
                        "str" | "int" | "float" | "bool" | "null" | "seq" | "map"
                    ));
            if !is_core {
                self.fail(
                    format!("custom YAML tag `{handle}{suffix}` is forbidden"),
                    marker,
                );
                return None;
            }
        }

        if style != TScalarStyle::Plain {
            return Some(Value::String(raw.to_owned()));
        }

        if let Some(t) = tag {
            if t.suffix == "str" {
                return Some(Value::String(raw.to_owned()));
            }
        }

        match raw {
            "" | "~" | "null" | "Null" | "NULL" => Some(Value::Null),
            "true" | "True" | "TRUE" => Some(Value::Bool(true)),
            "false" | "False" | "FALSE" => Some(Value::Bool(false)),
            ".nan" | ".NaN" | ".NAN" | ".inf" | ".Inf" | ".INF" | "+.inf" | "+.Inf" | "+.INF"
            | "-.inf" | "-.Inf" | "-.INF" => {
                self.fail(
                    format!("non-finite float `{raw}` is forbidden in YAML spec"),
                    marker,
                );
                None
            }
            _ => {
                if let Ok(i) = raw.parse::<i64>() {
                    return Some(Value::Number(i.into()));
                }
                if let Ok(f) = raw.parse::<f64>() {
                    if !f.is_finite() {
                        self.fail(
                            format!("non-finite float `{raw}` is forbidden in YAML spec"),
                            marker,
                        );
                        return None;
                    }
                    if let Some(n) = Number::from_f64(f) {
                        return Some(Value::Number(n));
                    }
                }
                Some(Value::String(raw.to_owned()))
            }
        }
    }

    fn count_nodes(v: &Value) -> usize {
        match v {
            Value::Array(items) => 1 + items.iter().map(Self::count_nodes).sum::<usize>(),
            Value::Object(map) => 1 + map.values().map(Self::count_nodes).sum::<usize>(),
            _ => 1,
        }
    }
}

impl MarkedEventReceiver for SafeYamlLoader {
    fn on_event(&mut self, ev: Event, marker: Marker) {
        if self.error.is_some() {
            return;
        }
        match ev {
            Event::DocumentStart => {
                self.anchors.clear();
            }
            Event::Alias(aid) => {
                self.alias_count = self.alias_count.saturating_add(1);
                if self.alias_count > MAX_YAML_ALIASES {
                    self.fail(
                        format!("YAML alias expansion limit exceeded ({MAX_YAML_ALIASES})"),
                        marker,
                    );
                    return;
                }
                let Some(cloned) = self.anchors.get(&aid).cloned() else {
                    self.fail("unresolved YAML alias reference", marker);
                    return;
                };
                let added = Self::count_nodes(&cloned);
                if self.node_count.saturating_add(added) > MAX_YAML_NODES {
                    self.fail(
                        format!("YAML alias expansion exceeded node budget ({MAX_YAML_NODES})"),
                        marker,
                    );
                    return;
                }
                self.node_count = self.node_count.saturating_add(added);
                self.push_value(cloned, 0, marker);
            }
            Event::Scalar(raw, style, aid, tag) => {
                if !self.bump_node(marker) {
                    return;
                }
                if let Some(val) = self.parse_scalar(&raw, style, tag.as_ref(), marker) {
                    self.push_value(val, aid, marker);
                }
            }
            Event::SequenceStart(aid, tag) => {
                if let Some(t) = tag.as_ref() {
                    if !(t.handle == "!!" && t.suffix == "seq") {
                        self.fail(
                            format!("custom YAML tag `{}{}` is forbidden", t.handle, t.suffix),
                            marker,
                        );
                        return;
                    }
                }
                if !self.bump_node(marker) {
                    return;
                }
                if self.stack.len() + 1 > MAX_YAML_DEPTH {
                    self.fail(
                        format!("YAML nesting depth exceeded ({MAX_YAML_DEPTH})"),
                        marker,
                    );
                    return;
                }
                self.stack.push(YamlFrame::Seq {
                    items: Vec::new(),
                    anchor_id: aid,
                });
            }
            Event::SequenceEnd => {
                if let Some(YamlFrame::Seq { items, anchor_id }) = self.stack.pop() {
                    self.push_value(Value::Array(items), anchor_id, marker);
                }
            }
            Event::MappingStart(aid, tag) => {
                if let Some(t) = tag.as_ref() {
                    if !(t.handle == "!!" && t.suffix == "map") {
                        self.fail(
                            format!("custom YAML tag `{}{}` is forbidden", t.handle, t.suffix),
                            marker,
                        );
                        return;
                    }
                }
                if !self.bump_node(marker) {
                    return;
                }
                if self.stack.len() + 1 > MAX_YAML_DEPTH {
                    self.fail(
                        format!("YAML nesting depth exceeded ({MAX_YAML_DEPTH})"),
                        marker,
                    );
                    return;
                }
                self.stack.push(YamlFrame::Map {
                    map: Map::new(),
                    pending_key: None,
                    seen_keys: BTreeSet::new(),
                    anchor_id: aid,
                });
            }
            Event::MappingEnd => {
                if let Some(YamlFrame::Map {
                    map,
                    pending_key,
                    anchor_id,
                    ..
                }) = self.stack.pop()
                {
                    if pending_key.is_some() {
                        self.fail("incomplete YAML mapping entry", marker);
                        return;
                    }
                    self.push_value(Value::Object(map), anchor_id, marker);
                }
            }
            Event::Nothing | Event::StreamStart | Event::StreamEnd | Event::DocumentEnd => {}
        }
    }
}

fn extract_from_json(doc: &Value, file: &str, default_owner: &str, chunk: &mut ParsedSpecChunk) {
    let Some(root) = doc.as_object() else {
        if let Some(arr) = doc.as_array() {
            for item in arr {
                extract_requirement(item, file, default_owner, chunk);
            }
        }
        return;
    };

    if let Some(reqs) = root.get("requirements").and_then(Value::as_array) {
        for item in reqs {
            extract_requirement(item, file, default_owner, chunk);
        }
    }
    if let Some(reqs) = root.get("requirement").and_then(Value::as_array) {
        for item in reqs {
            extract_requirement(item, file, default_owner, chunk);
        }
    }
    if root.contains_key("id") && (root.contains_key("statement") || root.contains_key("title")) {
        extract_requirement(doc, file, default_owner, chunk);
    }

    if let Some(whs) = root.get("wont_have").and_then(Value::as_array) {
        for item in whs {
            if let Some(wh) = parse_wont_have(item) {
                chunk.wont_have.push(wh);
            }
        }
    }
    if let Some(defs) = root.get("deferred").and_then(Value::as_array) {
        for item in defs {
            if let Some(d) = parse_deferred(item) {
                chunk.deferred.push(d);
            }
        }
    }
}

fn extract_requirement(item: &Value, file: &str, default_owner: &str, chunk: &mut ParsedSpecChunk) {
    let Some(obj) = item.as_object() else {
        chunk.findings.push(make_finding(
            ErrorCode::AsE004,
            Severity::Blocker,
            None,
            "requirement entry must be a table/object".to_owned(),
            Some(file),
            1,
            1,
        ));
        return;
    };

    let Some(raw_id) = obj.get("id").and_then(Value::as_str) else {
        chunk.findings.push(make_finding(
            ErrorCode::AsE003,
            Severity::Blocker,
            None,
            "requirement entry is missing string field `id`".to_owned(),
            Some(file),
            1,
            1,
        ));
        return;
    };

    let id = match RequirementId::parse(raw_id) {
        Ok(id) => id,
        Err(err) => {
            chunk.findings.push(make_finding(
                ErrorCode::AsE003,
                Severity::Blocker,
                None,
                err.to_string(),
                Some(file),
                1,
                1,
            ));
            return;
        }
    };

    let statement = obj
        .get("statement")
        .and_then(Value::as_str)
        .map(normalize_text)
        .unwrap_or_default()
        .trim()
        .to_owned();
    let title = obj
        .get("title")
        .and_then(Value::as_str)
        .map(normalize_text)
        .unwrap_or_else(|| id.as_str().to_owned());
    let owner = obj
        .get("owner")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| default_owner.to_owned());

    let kind = match obj.get("kind") {
        None => Disposition::Required,
        Some(v) => match v.as_str() {
            Some("required") => Disposition::Required,
            Some("forbid") => Disposition::Forbid,
            Some("wont_have") => Disposition::WontHave,
            Some("deferred") => Disposition::Deferred,
            _ => {
                chunk.findings.push(make_finding(
                    ErrorCode::AsE004,
                    Severity::Blocker,
                    Some(id),
                    format!(
                        "unknown requirement kind `{v}` (expected: required, forbid, wont_have, deferred)"
                    ),
                    Some(file),
                    1,
                    1,
                ));
                return;
            }
        },
    };

    let criticality = match obj.get("criticality") {
        None => Criticality::Normal,
        Some(v) => match v.as_str() {
            Some("low") => Criticality::Low,
            Some("normal") => Criticality::Normal,
            Some("critical") => Criticality::Critical,
            _ => {
                chunk.findings.push(make_finding(
                    ErrorCode::AsE004,
                    Severity::Blocker,
                    Some(id),
                    format!(
                        "unknown requirement criticality `{v}` (expected: low, normal, critical)"
                    ),
                    Some(file),
                    1,
                    1,
                ));
                return;
            }
        },
    };

    let lifecycle = match obj.get("lifecycle") {
        None => Lifecycle::Active,
        Some(v) => match v.as_str() {
            Some("active") => Lifecycle::Active,
            Some("draft") => Lifecycle::Draft,
            Some("deprecated") => Lifecycle::Deprecated,
            Some("superseded") => Lifecycle::Superseded,
            Some("removed") => Lifecycle::Removed,
            _ => {
                chunk.findings.push(make_finding(
                    ErrorCode::AsE004,
                    Severity::Blocker,
                    Some(id),
                    format!(
                        "unknown requirement lifecycle `{v}` (expected: active, draft, deprecated, superseded, removed)"
                    ),
                    Some(file),
                    1,
                    1,
                ));
                return;
            }
        },
    };

    let values: BTreeMap<String, Value> = obj
        .get("values")
        .and_then(Value::as_object)
        .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
        .unwrap_or_default();

    let gate_ids = obj
        .get("gate_ids")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();

    let superseded_by = parse_id_list(obj.get("superseded_by"));
    let mut relations = Relations::default();
    if let Some(rel) = obj.get("relations").and_then(Value::as_object) {
        if let Some(p) = rel.get("parent").and_then(Value::as_str) {
            if let Ok(pid) = RequirementId::parse(p) {
                relations.parent = Some(pid);
            }
        }
        relations.depends_on = parse_id_list(rel.get("depends_on"));
        relations.conflicts_with = parse_id_list(rel.get("conflicts_with"));
    }

    let source_anchor = obj
        .get("source_anchor")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let statement_sha256 = sha256_hex(statement.as_bytes());

    chunk.requirements.push(Requirement {
        id,
        kind,
        criticality,
        lifecycle,
        owner,
        title,
        statement,
        statement_sha256,
        source_file: file.to_owned(),
        source_anchor,
        values,
        relations,
        gate_ids,
        superseded_by,
    });
}

fn parse_id_list(v: Option<&Value>) -> Vec<RequirementId> {
    v.and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .filter_map(|s| RequirementId::parse(s).ok())
                .collect()
        })
        .unwrap_or_default()
}

fn parse_wont_have(item: &Value) -> Option<WontHave> {
    let obj = item.as_object()?;
    let id = obj.get("id")?.as_str()?.to_owned();
    let title = obj
        .get("title")
        .and_then(Value::as_str)
        .map(normalize_text)
        .unwrap_or_default();
    let rationale = obj
        .get("rationale")
        .and_then(Value::as_str)
        .map(normalize_text)
        .unwrap_or_default();
    let sha256 = sha256_hex(format!("{id}\n{title}\n{rationale}").as_bytes());
    Some(WontHave {
        id,
        title,
        rationale,
        sha256,
    })
}

fn parse_deferred(item: &Value) -> Option<Deferred> {
    let obj = item.as_object()?;
    let id = obj.get("id")?.as_str()?.to_owned();
    let target_version = obj
        .get("target_version")
        .and_then(Value::as_str)
        .unwrap_or("v1.1")
        .to_owned();
    let title = obj
        .get("title")
        .and_then(Value::as_str)
        .map(normalize_text)
        .unwrap_or_default();
    let sha256 = sha256_hex(format!("{id}\n{target_version}\n{title}").as_bytes());
    Some(Deferred {
        id,
        target_version,
        title,
        sha256,
    })
}

pub(crate) fn make_finding(
    code: ErrorCode,
    severity: Severity,
    rule_id: Option<RequirementId>,
    message: String,
    file: Option<&str>,
    line: usize,
    column: usize,
) -> Finding {
    Finding {
        code,
        severity,
        rule_id,
        message,
        span: file.map(|f| SourceSpan {
            file: f.to_owned(),
            byte_start: 0,
            byte_end: 0,
            line,
            column,
        }),
        repair_hint: None,
        handoff_question: None,
    }
}
