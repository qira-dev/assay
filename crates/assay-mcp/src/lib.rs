#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! `assay-mcp` — built-in read-only stdio JSON-RPC 2.0 MCP server (`assay mcp`).

pub mod server;

pub use server::{
    estimate_tokens, paginate_by_token_budget, serve_stdio, McpConfig, McpError,
    DEFAULT_TOKEN_BUDGET, MAX_MCP_LINE_BYTES, MCP_PROTOCOL_VERSION,
};

/// Returns the crate version string.
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Cursor;
    use std::path::PathBuf;

    fn unique_temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "assay_mcp_test_{label}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn version_is_non_empty() {
        assert!(!version().is_empty());
    }

    #[test]
    fn mcp_stdio_serves_initialize_tools_list_and_forbid_first_contract() {
        let dir = unique_temp_dir("stdio");
        fs::create_dir_all(dir.join("specs")).unwrap();
        fs::write(
            dir.join("specs/core.toml"),
            r#"
[[requirements]]
id = "REQ-001"
title = "Normal rule"
statement = "The system shall log startup."

[[requirements]]
id = "FORBID-001"
kind = "forbid"
criticality = "critical"
title = "No network"
statement = "The binary shall never open outbound sockets."

[[wont_have]]
id = "WH-001"
title = "No cloud sync"
rationale = "Local-first tool."
"#,
        )
        .unwrap();

        let input = concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"assay_get_contract","arguments":{"token_budget":2000}}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"assay_explain_code","arguments":{"code":"AS-E042"}}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"assay_status","arguments":{}}}"#,
            "\n"
        );

        let cfg = McpConfig::read_only(&dir);
        let mut out_buf = Vec::new();
        serve_stdio(&cfg, Cursor::new(input.as_bytes()), &mut out_buf).unwrap();

        let out_str = String::from_utf8(out_buf).unwrap();
        let lines: Vec<&str> = out_str.lines().collect();
        // 5 requests with id -> 5 responses (notification produces 0 responses)
        assert_eq!(lines.len(), 5);

        let init: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(init["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);

        let list: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 6);

        let contract_resp: serde_json::Value = serde_json::from_str(lines[2]).unwrap();
        let contract_text = contract_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        let contract: serde_json::Value = serde_json::from_str(contract_text).unwrap();
        let items = contract["items"].as_array().unwrap();
        assert_eq!(items[0]["priority"], "forbid");
        assert_eq!(items[1]["priority"], "wont_have");
        assert_eq!(items[2]["priority"], "requirement");
        assert_eq!(contract["allow_mutate"], false);

        let explain_resp: serde_json::Value = serde_json::from_str(lines[3]).unwrap();
        assert!(explain_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("AS-E042"));

        let status_resp: serde_json::Value = serde_json::from_str(lines[4]).unwrap();
        let status_text = status_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        assert!(!status_text.contains("holdout"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn token_budget_pagination_splits_items_deterministically() {
        let items: Vec<serde_json::Value> = (0..10)
            .map(|i| serde_json::json!({ "id": format!("REQ-{i:03}"), "statement": "A".repeat(200) }))
            .collect();
        let (page1, next1, used1) = paginate_by_token_budget(&items, 120, 0);
        assert!(!page1.is_empty());
        assert!(page1.len() < items.len());
        assert!(used1 > 0);
        assert_eq!(next1, Some(page1.len()));
    }

    #[test]
    fn mcp_trace_paginates_markers_by_token_budget() {
        let dir = std::env::temp_dir().join(format!("assay_mcp_trace_pag_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("src")).unwrap();
        let mut src = String::new();
        for i in 0..40 {
            src.push_str(&format!(
                "// assay[impl REQ-{i:04}]\n// assay[verify REQ-{i:04}]\npub fn f_{i}() {{}}\n"
            ));
        }
        std::fs::write(dir.join("src/lib.rs"), src).unwrap();

        let mut cfg = McpConfig::read_only(&dir);
        cfg.default_token_budget = 200;
        let input = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"assay_trace","arguments":{"cursor":0,"token_budget":200}}}"#;
        let mut out = Vec::new();
        serve_stdio(&cfg, input.as_bytes(), &mut out).unwrap();
        let resp: serde_json::Value =
            serde_json::from_str(std::str::from_utf8(&out).unwrap().trim()).unwrap();
        let payload: serde_json::Value =
            serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(payload["total_markers"], 80);
        assert!(payload["markers"].as_array().unwrap().len() < 80);
        assert!(payload["next_cursor"].as_u64().is_some());
        assert!(payload["estimated_tokens"].as_u64().unwrap() <= 200);
        // Read-only MCP must never create `.assay/cache/` on disk.
        assert!(!dir.join(".assay").exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mcp_rejects_oversized_line_without_oom() {
        let dir = unique_temp_dir("oversized");
        let cfg = McpConfig::read_only(&dir);
        let huge = format!("{}\n", "a".repeat(MAX_MCP_LINE_BYTES + 128));
        let mut out = Vec::new();
        serve_stdio(&cfg, Cursor::new(huge.as_bytes()), &mut out).unwrap();
        let resp: serde_json::Value =
            serde_json::from_str(std::str::from_utf8(&out).unwrap().trim()).unwrap();
        assert_eq!(resp["error"]["code"], -32600);
        let _ = fs::remove_dir_all(&dir);
    }
}
