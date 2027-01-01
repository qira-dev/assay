//! Stdio JSON-RPC 2.0 MCP server (`assay mcp`).
//!
//! Security & privacy invariants:
//! - Default `allow_mutate = false` (read-and-verify-only).
//! - Zero holdout visibility (`FORBID-010`): never returns holdout paths, hashes, or canaries.
//! - Byte/char token-budget heuristic (`B08_Q098`, default `2000`) with cursor pagination.
//! - `assay_get_contract` returns `FORBID` and `WONT_HAVE` rules FIRST.
//! - Secret redaction applied before emitting any response.
//! - Flushes stdout after every frame and exits cleanly on EOF.

use assay_core::{
    discover_config, redact_secrets, AssayConfig, Disposition, ErrorCode, RepoPathGuard, Verdict,
};
use assay_lock::{
    compile_lock, compute_config_hash, diff_locks, parse_lock_bytes, verify_lock_integrity,
    LockInputs,
};
use assay_spec::{
    merge_chunks, parse_markdown_bytes, parse_toml_bytes, parse_yaml_bytes, MergedSpec,
};
use assay_trace::{
    check_trace_coverage_and_staleness, trace_files_resilient, TraceCache, TraceOptions,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Default token budget for MCP responses (`B08_Q098`).
pub const DEFAULT_TOKEN_BUDGET: usize = 2000;

/// MCP protocol version advertised during `initialize`.
pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

/// Errors produced by the MCP server I/O loop.
#[derive(Debug, Error)]
pub enum McpError {
    /// Underlying reader/writer I/O error.
    #[error("mcp stdio I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// JSON serialization error.
    #[error("mcp json serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Configuration for the stdio MCP server.
#[derive(Debug, Clone)]
pub struct McpConfig {
    /// Repository root directory.
    pub root: PathBuf,
    /// Must remain `false` by default (read-and-verify-only).
    pub allow_mutate: bool,
    /// Token budget per paginated response (`B08_Q098`).
    pub default_token_budget: usize,
}

impl McpConfig {
    /// Creates a safe read-only MCP configuration for `root`.
    pub fn read_only(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            allow_mutate: false,
            default_token_budget: DEFAULT_TOKEN_BUDGET,
        }
    }
}

/// Fast deterministic byte/char token-budget heuristic (`B08_Q098`, ~4 chars/token).
pub fn estimate_tokens(text: &str) -> usize {
    let chars = text.chars().count();
    chars.div_ceil(4).max(usize::from(!text.is_empty()))
}

/// Paginates JSON items using a token budget and 0-based `cursor`.
pub fn paginate_by_token_budget(
    items: &[Value],
    budget_tokens: usize,
    cursor: usize,
) -> (Vec<Value>, Option<usize>, usize) {
    let budget = budget_tokens.max(64);
    let mut page = Vec::new();
    let mut used = 0usize;
    let mut idx = cursor.min(items.len());

    while idx < items.len() {
        let serialized = serde_json::to_string(&items[idx]).unwrap_or_default();
        let cost = estimate_tokens(&serialized);
        if !page.is_empty() && used.saturating_add(cost) > budget {
            break;
        }
        used = used.saturating_add(cost);
        page.push(items[idx].clone());
        idx += 1;
    }

    let next_cursor = if idx < items.len() { Some(idx) } else { None };
    (page, next_cursor, used)
}

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    #[allow(dead_code)]
    jsonrpc: Option<String>,
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<JsonRpcError>,
}

#[derive(Debug, Serialize)]
struct JsonRpcError {
    code: i32,
    message: String,
}

/// Runs the line-delimited stdio JSON-RPC 2.0 loop until clean EOF.
pub fn serve_stdio<R: BufRead, W: Write>(
    config: &McpConfig,
    mut reader: R,
    mut writer: W,
) -> Result<(), McpError> {
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            // Clean EOF exit.
            return Ok(());
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let response = match serde_json::from_str::<JsonRpcRequest>(trimmed) {
            Ok(req) => handle_request(config, req),
            Err(err) => Some(JsonRpcResponse {
                jsonrpc: "2.0",
                id: Value::Null,
                result: None,
                error: Some(JsonRpcError {
                    code: -32700,
                    message: format!("parse error: {}", redact_secrets(&err.to_string()).0),
                }),
            }),
        };

        if let Some(resp) = response {
            let encoded = serde_json::to_string(&resp)?;
            let redacted = redact_secrets(&encoded).0;
            writeln!(writer, "{redacted}")?;
            writer.flush()?;
        }
    }
}

fn handle_request(config: &McpConfig, req: JsonRpcRequest) -> Option<JsonRpcResponse> {
    // JSON-RPC notifications have no `id` and expect no reply.
    let id = req.id?;

    match req.method.as_str() {
        "initialize" => Some(JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {
                    "tools": {}
                },
                "serverInfo": {
                    "name": "assay",
                    "version": env!("CARGO_PKG_VERSION")
                }
            })),
            error: None,
        }),
        "ping" => Some(JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(json!({})),
            error: None,
        }),
        "tools/list" => Some(JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(json!({ "tools": tool_definitions() })),
            error: None,
        }),
        "tools/call" => {
            let name = req
                .params
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let args = req
                .params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let payload = dispatch_tool(config, name, &args);
            let text = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_owned());
            let clean_text = redact_secrets(&text).0;
            Some(JsonRpcResponse {
                jsonrpc: "2.0",
                id,
                result: Some(json!({
                    "content": [{
                        "type": "text",
                        "text": clean_text
                    }],
                    "isError": payload.get("error").is_some()
                })),
                error: None,
            })
        }
        other => Some(JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code: -32601,
                message: format!("method not found: {other}"),
            }),
        }),
    }
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "assay_get_contract",
            "description": "Return active specification contract with FORBID and WONT_HAVE rules FIRST, paginated by token budget. Zero holdout visibility.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cursor": { "type": "integer", "minimum": 0 },
                    "token_budget": { "type": "integer", "minimum": 64 }
                }
            }
        },
        {
            "name": "assay_check",
            "description": "Run read-only spec, lock integrity, and AST trace verification and return structured verdict and findings.",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        },
        {
            "name": "assay_trace",
            "description": "Return AST trace markers and coverage status across tracked source files, paginated by token budget.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "rule_id": { "type": "string" },
                    "cursor": { "type": "integer", "minimum": 0 },
                    "token_budget": { "type": "integer", "minimum": 64 }
                }
            }
        },
        {
            "name": "assay_diff",
            "description": "Compare current parsed specifications against spec.lock.json and classify semantic changes.",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        },
        {
            "name": "assay_explain_code",
            "description": "Explain a stable assay error code (AS-E001..AS-E044) and return its documentation anchor.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "code": { "type": "string" }
                },
                "required": ["code"]
            }
        },
        {
            "name": "assay_status",
            "description": "Return workspace configuration summary, lock status, requirement counts, and read-only policy state.",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        }
    ])
}

fn dispatch_tool(config: &McpConfig, name: &str, args: &Value) -> Value {
    match name {
        "assay_get_contract" => tool_get_contract(config, args),
        "assay_check" => tool_check(config),
        "assay_trace" => tool_trace(config, args),
        "assay_diff" => tool_diff(config),
        "assay_explain_code" => tool_explain_code(args),
        "assay_status" => tool_status(config),
        other => json!({ "error": format!("unknown tool: {other}") }),
    }
}

fn load_config(root: &Path) -> AssayConfig {
    if let Some(cfg_path) = discover_config(root) {
        if let Ok(raw) = fs::read_to_string(&cfg_path) {
            if let Ok(cfg) = AssayConfig::from_toml_str(&raw) {
                return cfg;
            }
        }
    }
    AssayConfig::default()
}

fn collect_spec_files(root: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let specs_dir = root.join("specs");
    if specs_dir.is_dir() {
        walk_files_by_ext(&specs_dir, root, &["toml", "yaml", "yml", "md"], &mut files);
    }
    files.sort();
    files
}

fn collect_source_files(root: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    walk_files_by_ext(
        root,
        root,
        &["rs", "py", "ts", "tsx", "js", "jsx", "go", "c", "h"],
        &mut files,
    );
    files.sort();
    files
}

fn walk_files_by_ext(dir: &Path, root: &Path, exts: &[&str], out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with('.')
            || matches!(
                name_str.as_ref(),
                "target" | "node_modules" | ".git" | ".assay"
            )
        {
            continue;
        }
        if path.is_dir() {
            walk_files_by_ext(&path, root, exts, out);
        } else if path.is_file() {
            if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
                if exts.iter().any(|allowed| allowed.eq_ignore_ascii_case(ext)) {
                    if let Ok(rel) = path.strip_prefix(root) {
                        out.push(rel.to_path_buf());
                    }
                }
            }
        }
    }
}

fn load_merged_specs(root: &Path, cfg: &AssayConfig) -> (MergedSpec, usize) {
    let spec_files = collect_spec_files(root);
    let Ok(guard) = RepoPathGuard::new(root, cfg.project.max_file_bytes) else {
        return (MergedSpec::default(), 0);
    };
    let mut chunks = Vec::new();
    for rel in &spec_files {
        let Ok(resolved) = guard.resolve(rel) else {
            continue;
        };
        let Ok(bytes) = fs::read(&resolved) else {
            continue;
        };
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        let ext = rel
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        let chunk = match ext.as_str() {
            "toml" => parse_toml_bytes(&bytes, &rel_str, &cfg.project.default_owner),
            "yaml" | "yml" => parse_yaml_bytes(&bytes, &rel_str, &cfg.project.default_owner),
            "md" => parse_markdown_bytes(&bytes, &rel_str, &cfg.project.default_owner).chunk,
            _ => continue,
        };
        chunks.push(chunk);
    }
    (merge_chunks(chunks), spec_files.len())
}

fn tool_get_contract(config: &McpConfig, args: &Value) -> Value {
    let cfg = load_config(&config.root);
    let (merged, _) = load_merged_specs(&config.root, &cfg);
    let cursor = args
        .get("cursor")
        .and_then(Value::as_u64)
        .map(|v| v as usize)
        .unwrap_or(0);
    let budget = args
        .get("token_budget")
        .and_then(Value::as_u64)
        .map(|v| v as usize)
        .unwrap_or(config.default_token_budget);

    // Priority order: FORBID first, then WONT_HAVE, then required/other requirements, then deferred.
    let mut ordered = Vec::new();
    for req in merged
        .requirements
        .values()
        .filter(|r| r.kind == Disposition::Forbid)
    {
        ordered.push(json!({
            "priority": "forbid",
            "id": req.id.as_str(),
            "title": req.title,
            "statement": req.statement,
            "criticality": req.criticality
        }));
    }
    for wh in &merged.wont_have {
        ordered.push(json!({
            "priority": "wont_have",
            "id": wh.id,
            "title": wh.title,
            "rationale": wh.rationale
        }));
    }
    for req in merged
        .requirements
        .values()
        .filter(|r| r.kind != Disposition::Forbid)
    {
        ordered.push(json!({
            "priority": "requirement",
            "id": req.id.as_str(),
            "kind": req.kind,
            "title": req.title,
            "statement": req.statement,
            "criticality": req.criticality
        }));
    }
    for def in &merged.deferred {
        ordered.push(json!({
            "priority": "deferred",
            "id": def.id,
            "target_version": def.target_version,
            "title": def.title
        }));
    }

    let (items, next_cursor, estimated_tokens) = paginate_by_token_budget(&ordered, budget, cursor);
    json!({
        "allow_mutate": config.allow_mutate,
        "total_items": ordered.len(),
        "cursor": cursor,
        "next_cursor": next_cursor,
        "estimated_tokens": estimated_tokens,
        "token_budget": budget,
        "items": items
    })
}

fn tool_check(config: &McpConfig) -> Value {
    let cfg = load_config(&config.root);
    let (merged, spec_count) = load_merged_specs(&config.root, &cfg);
    let mut findings = merged.findings;

    let lock_path = config.root.join(&cfg.spec.lock_file);
    let mut tombstones = Vec::new();
    if lock_path.is_file() {
        if let Ok(bytes) = fs::read(&lock_path) {
            if let Ok(lock) = parse_lock_bytes(&bytes) {
                findings.extend(verify_lock_integrity(&lock));
                tombstones = lock.tombstones;
            }
        }
    }

    if let Ok(guard) = RepoPathGuard::new(&config.root, cfg.project.max_file_bytes) {
        let src_files = collect_source_files(&config.root);
        let cache = TraceCache::for_repo(&config.root);
        let batch =
            trace_files_resilient(&guard, &src_files, &TraceOptions::default(), Some(&cache));
        findings.extend(batch.findings);
        let markers: Vec<_> = batch.results.into_iter().flat_map(|r| r.markers).collect();
        let reqs: Vec<_> = merged.requirements.values().cloned().collect();
        findings.extend(check_trace_coverage_and_staleness(
            &reqs,
            &tombstones,
            &markers,
        ));
    }

    let verdict = if findings.iter().any(|f| {
        matches!(
            f.severity,
            assay_core::Severity::Blocker | assay_core::Severity::Drift
        )
    }) {
        Verdict::Fail
    } else if findings.iter().any(|f| {
        matches!(
            f.severity,
            assay_core::Severity::Stale | assay_core::Severity::WeakEvidence
        )
    }) {
        Verdict::Inconclusive
    } else {
        Verdict::Pass
    };

    json!({
        "verdict": verdict,
        "exit_code": verdict.to_exit_code().code(),
        "spec_files": spec_count,
        "requirements": merged.requirements.len(),
        "findings": findings
    })
}

fn tool_trace(config: &McpConfig, args: &Value) -> Value {
    let cfg = load_config(&config.root);
    let filter_id = args.get("rule_id").and_then(Value::as_str);
    let cursor = args
        .get("cursor")
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(0);
    let budget = args
        .get("token_budget")
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(config.default_token_budget);
    let Ok(guard) = RepoPathGuard::new(&config.root, cfg.project.max_file_bytes) else {
        return json!({ "error": "failed to initialize repository path guard" });
    };
    let src_files = collect_source_files(&config.root);
    let cache = TraceCache::for_repo(&config.root);
    let batch = trace_files_resilient(&guard, &src_files, &TraceOptions::default(), Some(&cache));
    let results = batch.results;

    let mut markers = Vec::new();
    for file_res in results {
        for m in file_res.markers {
            if filter_id.is_none_or(|id| id == m.id.as_str()) {
                markers.push(json!({
                    "id": m.id.as_str(),
                    "kind": m.kind,
                    "file": m.span.file,
                    "line": m.span.line,
                    "column": m.span.column,
                    "pinned_hash": m.pinned_hash
                }));
            }
        }
    }

    let total_markers = markers.len();
    let (page, next_cursor, estimated_tokens) = paginate_by_token_budget(&markers, budget, cursor);

    json!({
        "scanned_files": src_files.len(),
        "total_markers": total_markers,
        "cursor": cursor,
        "next_cursor": next_cursor,
        "estimated_tokens": estimated_tokens,
        "markers": page
    })
}

fn tool_diff(config: &McpConfig) -> Value {
    let cfg = load_config(&config.root);
    let lock_path = config.root.join(&cfg.spec.lock_file);
    let Ok(bytes) = fs::read(&lock_path) else {
        return json!({ "error": "spec.lock.json not found" });
    };
    let Ok(base_lock) = parse_lock_bytes(&bytes) else {
        return json!({ "error": "failed to parse spec.lock.json" });
    };
    let (merged, _) = load_merged_specs(&config.root, &cfg);
    let config_hash = compute_config_hash(&cfg).ok();
    let head_lock = match compile_lock(LockInputs {
        requirements: merged.requirements.into_values().collect(),
        wont_have: merged.wont_have,
        deferred: merged.deferred,
        tombstones: base_lock.tombstones.clone(),
        waivers: base_lock.waivers.clone(),
        config_excludes: cfg.spec.exclude,
        specignore_raw: fs::read_to_string(config.root.join(".specignore")).ok(),
        config_hash,
    }) {
        Ok(l) => l,
        Err(e) => return json!({ "error": format!("failed to compile head lock: {e}") }),
    };

    let diff = diff_locks(&base_lock, &head_lock);
    json!({
        "base_merkle_root": base_lock.merkle_root,
        "head_merkle_root": head_lock.merkle_root,
        "excludes_changed": diff.excludes_changed,
        "entries": diff.entries
    })
}

fn tool_explain_code(args: &Value) -> Value {
    let code_str = args
        .get("code")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim()
        .to_ascii_uppercase();
    for code in ErrorCode::ALL {
        if code.as_str() == code_str {
            return json!({
                "code": code.as_str(),
                "docs_anchor": code.docs_anchor()
            });
        }
    }
    json!({ "error": format!("unknown error code: {code_str}") })
}

fn tool_status(config: &McpConfig) -> Value {
    let cfg = load_config(&config.root);
    let (merged, spec_count) = load_merged_specs(&config.root, &cfg);
    let lock_exists = config.root.join(&cfg.spec.lock_file).is_file();
    // Explicitly omit holdout paths, hashes, and canaries (`FORBID-010`).
    json!({
        "project_name": cfg.project.name,
        "allow_mutate": config.allow_mutate,
        "default_token_budget": config.default_token_budget,
        "spec_files": spec_count,
        "requirements": merged.requirements.len(),
        "wont_have": merged.wont_have.len(),
        "deferred": merged.deferred.len(),
        "lock_present": lock_exists
    })
}
