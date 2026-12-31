//! Versioned `JSON-over-stdio` plugin protocol (`assay-plugin/v1`, `Q103`).

use crate::runner::{run_gate, GateError, GateSpec, DEFAULT_MAX_OUTPUT_BYTES};
use assay_core::{ErrorCode, Finding, Verdict};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use thiserror::Error;

/// Stable plugin wire protocol identifier.
pub const PLUGIN_PROTOCOL_VERSION: &str = "assay-plugin/v1";

/// Request serialized as one JSON line onto plugin `stdin`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PluginRequest {
    /// Must equal `assay-plugin/v1`.
    pub protocol: String,
    /// Action requested from the plugin.
    pub action: String,
    /// Arbitrary JSON payload.
    pub payload: serde_json::Value,
}

impl PluginRequest {
    /// Constructs a new `assay-plugin/v1` request.
    pub fn new(action: impl Into<String>, payload: serde_json::Value) -> Self {
        Self {
            protocol: PLUGIN_PROTOCOL_VERSION.to_owned(),
            action: action.into(),
            payload,
        }
    }
}

/// Response parsed from a single JSON line on plugin `stdout`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PluginResponse {
    /// Must equal `assay-plugin/v1`.
    pub protocol: String,
    /// True if plugin succeeded.
    pub ok: bool,
    /// Optional three-valued verdict.
    #[serde(default)]
    pub verdict: Option<Verdict>,
    /// Findings emitted by the plugin.
    #[serde(default)]
    pub findings: Vec<Finding>,
    /// Optional structured data.
    #[serde(default)]
    pub data: serde_json::Value,
}

/// Errors returned when invoking a plugin subprocess.
#[derive(Debug, Error)]
pub enum PluginError {
    #[error("gate execution failed: {0}")]
    Gate(#[from] GateError),
    #[error("{code}: plugin returned non-zero status ({status:?}): {stderr}")]
    NonZeroExit {
        code: ErrorCode,
        status: Option<i32>,
        stderr: String,
    },
    #[error("{code}: invalid plugin JSON response: {message}")]
    ProtocolError { code: ErrorCode, message: String },
}

/// Invokes a plugin executable using `JSON-over-stdio` under all `runner` guardrails.
pub fn invoke_plugin(
    exe: &str,
    args: Vec<String>,
    cwd: Option<PathBuf>,
    timeout_ms: u64,
    request: &PluginRequest,
    cancel: Option<&AtomicBool>,
) -> Result<PluginResponse, PluginError> {
    let mut stdin_json = serde_json::to_vec(request).map_err(|e| PluginError::ProtocolError {
        code: ErrorCode::AsE043,
        message: format!("failed to serialize request: {e}"),
    })?;
    stdin_json.push(b'\n');

    let spec = GateSpec {
        exe: exe.to_owned(),
        args,
        cwd,
        timeout_ms,
        max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
        stdin_bytes: Some(stdin_json),
        network_declared_disabled: true,
    };

    let output = run_gate(&spec, cancel)?;
    if !output.success {
        return Err(PluginError::NonZeroExit {
            code: ErrorCode::AsE043,
            status: output.exit_code,
            stderr: output.stderr,
        });
    }

    let first_line = output
        .stdout
        .lines()
        .find(|l| !l.trim().is_empty())
        .ok_or_else(|| PluginError::ProtocolError {
            code: ErrorCode::AsE043,
            message: "plugin emitted empty stdout".to_owned(),
        })?;

    let resp: PluginResponse =
        serde_json::from_str(first_line).map_err(|e| PluginError::ProtocolError {
            code: ErrorCode::AsE043,
            message: e.to_string(),
        })?;

    if resp.protocol != PLUGIN_PROTOCOL_VERSION {
        return Err(PluginError::ProtocolError {
            code: ErrorCode::AsE043,
            message: format!(
                "unsupported plugin protocol '{}' (expected '{PLUGIN_PROTOCOL_VERSION}')",
                resp.protocol
            ),
        });
    }

    Ok(resp)
}
