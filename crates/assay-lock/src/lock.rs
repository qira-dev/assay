//! Canonical `spec.lock.json` compiler and domain-separated Merkle tree (`lock_schema_version = 1`).
//!
//! Merkle tree specification (`B04_Q097`):
//! - Leaf hash: `SHA256(0x00 || canonical_json_bytes(entry))`
//! - Internal node hash: `SHA256(0x01 || left_raw_32 || right_raw_32)`
//! - Odd-leaf handling: promote unchanged (never duplicate last hash)
//! - Empty tree root: `SHA256("assay-empty-merkle-v1")`

use assay_core::{
    canonical_json, normalize_text, sha256_hex, AssayConfig, Deferred, ErrorCode, NormalizeError,
    Requirement, Tombstone, Waiver, WontHave,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use thiserror::Error;

/// Current canonical `spec.lock.json` schema version.
pub const LOCK_SCHEMA_VERSION: u32 = 1;

/// Domain tag hashed for an empty Merkle tree.
pub const EMPTY_MERKLE_DOMAIN: &[u8] = b"assay-empty-merkle-v1";

/// Errors emitted while compiling, parsing, or migrating `spec.lock.json`.
#[derive(Debug, Error)]
pub enum LockError {
    /// Text decoding or canonical JSON serialization error.
    #[error(transparent)]
    Normalize(#[from] NormalizeError),
    /// Malformed lock JSON.
    #[error("{code}: malformed spec.lock.json: {message}")]
    Parse {
        /// Stable error code (`AS-E010` or `AS-E012`).
        code: ErrorCode,
        /// Error detail.
        message: String,
    },
    /// Unsupported `lock_schema_version`.
    #[error("{code}: unsupported lock_schema_version {found} (supported: {supported})")]
    UnsupportedSchema {
        /// Stable error code (`AS-E012`).
        code: ErrorCode,
        /// Schema version found in input.
        found: u32,
        /// Supported schema version.
        supported: u32,
    },
    /// Filesystem I/O error.
    #[error("I/O error on `{path}`: {source}")]
    Io {
        /// Target path.
        path: String,
        /// Underlying I/O error.
        source: std::io::Error,
    },
    /// Concurrent lockfile contention.
    #[error("lockfile `{path}` is already held by another process")]
    LockContention {
        /// Path of the advisory lockfile.
        path: String,
    },
}

/// Canonical, tamper-evident `spec.lock.json` structure.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpecLock {
    /// Schema version (`1`).
    pub lock_schema_version: u32,
    /// Domain-separated SHA-256 Merkle root over all locked records.
    pub merkle_root: String,
    /// SHA-256 of the sorted union of `assay.toml exclude` and `.specignore` patterns (`B01_Q050`).
    pub excludes_hash: String,
    /// Optional SHA-256 of security-relevant `assay.toml` settings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_hash: Option<String>,
    /// Sorted deduplicated union of `assay.toml exclude` and `.specignore` patterns.
    #[serde(default)]
    pub excludes: Vec<String>,
    /// Locked requirements sorted by `RequirementId`.
    #[serde(default)]
    pub requirements: Vec<Requirement>,
    /// Locked `WONT_HAVE` exclusions sorted by `id`.
    #[serde(default)]
    pub wont_have: Vec<WontHave>,
    /// Locked `DEFERRED` items sorted by `id`.
    #[serde(default)]
    pub deferred: Vec<Deferred>,
    /// Append-only tombstones sorted by `id`.
    #[serde(default)]
    pub tombstones: Vec<Tombstone>,
    /// Scoped waivers sorted by `id`.
    #[serde(default)]
    pub waivers: Vec<Waiver>,
}

/// Inputs used to compile a canonical [`SpecLock`].
#[derive(Debug, Clone, Default)]
pub struct LockInputs {
    /// Parsed requirements.
    pub requirements: Vec<Requirement>,
    /// `WONT_HAVE` exclusions.
    pub wont_have: Vec<WontHave>,
    /// `DEFERRED` items.
    pub deferred: Vec<Deferred>,
    /// Append-only tombstones.
    pub tombstones: Vec<Tombstone>,
    /// Scoped waivers.
    pub waivers: Vec<Waiver>,
    /// Exclude globs from `assay.toml`.
    pub config_excludes: Vec<String>,
    /// Optional raw contents of `.specignore`.
    pub specignore_raw: Option<String>,
    /// Optional SHA-256 of security-relevant `assay.toml` settings.
    pub config_hash: Option<String>,
}

/// Computes a deterministic SHA-256 hash over security-relevant `assay.toml` fields.
///
/// Any silent weakening of `project.strict`, `lint.ears`, `trace` markers/languages,
/// `spec.sources`, `gates`, `holdout`, or `independence` changes this hash.
pub fn compute_config_hash(cfg: &AssayConfig) -> Result<String, LockError> {
    let mut sources = cfg.spec.sources.clone();
    sources.sort();
    sources.dedup();

    let mut impl_markers = cfg.trace.impl_markers.clone();
    impl_markers.sort();
    impl_markers.dedup();

    let mut verify_markers = cfg.trace.verify_markers.clone();
    verify_markers.sort();
    verify_markers.dedup();

    let mut languages = cfg.trace.languages.clone();
    languages.sort();
    languages.dedup();

    let security_view = serde_json::json!({
        "project": {
            "strict": cfg.project.strict,
            "max_file_bytes": cfg.project.max_file_bytes,
        },
        "spec": {
            "sources": sources,
            "glossary_file": cfg.spec.glossary_file,
        },
        "trace": {
            "impl_markers": impl_markers,
            "verify_markers": verify_markers,
            "languages": languages,
            "flag_untagged_public_symbols": cfg.trace.flag_untagged_public_symbols,
        },
        "lint": {
            "ears": cfg.lint.ears,
            "check_units": cfg.lint.check_units,
            "check_doc_links": cfg.lint.check_doc_links,
        },
        "gates": {
            "allow_exec": cfg.gates.allow_exec,
            "timeout_ms": cfg.gates.timeout_ms,
            "max_output_bytes": cfg.gates.max_output_bytes,
        },
        "holdout": {
            "max_attempts_per_task": cfg.holdout.max_attempts_per_task,
        },
        "independence": cfg.independence,
    });
    let canon = canonical_json(&security_view)?;
    Ok(sha256_hex(canon.as_bytes()))
}

/// Computes the deterministic sorted union of `assay.toml exclude` and `.specignore` lines,
/// plus its canonical SHA-256 hash (`union_both_hashed`, `B01_Q050`).
pub fn compute_excludes_union(
    config_excludes: &[String],
    specignore_raw: Option<&str>,
) -> (Vec<String>, String) {
    let mut set = BTreeSet::new();
    for pat in config_excludes {
        let cleaned = normalize_text(pat).trim().to_owned();
        if !cleaned.is_empty() && !cleaned.starts_with('#') {
            set.insert(cleaned);
        }
    }
    if let Some(raw) = specignore_raw {
        let norm = normalize_text(raw);
        for line in norm.lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty() && !trimmed.starts_with('#') {
                set.insert(trimmed.to_owned());
            }
        }
    }
    let union: Vec<String> = set.into_iter().collect();
    let hash = hash_excludes_list(&union);
    (union, hash)
}

/// Hashes an already-normalized exclude list deterministically.
pub fn hash_excludes_list(excludes: &[String]) -> String {
    let mut sorted: Vec<&str> = excludes.iter().map(String::as_str).collect();
    sorted.sort_unstable();
    sorted.dedup();
    let joined = sorted.join("\n");
    sha256_hex(joined.as_bytes())
}

/// Computes the domain-separated Merkle root over raw canonical JSON leaf byte slices.
///
/// - Empty input -> `SHA256("assay-empty-merkle-v1")`
/// - Leaf -> `SHA256(0x00 || leaf_bytes)`
/// - Internal -> `SHA256(0x01 || left_32 || right_32)`
/// - Odd node -> promoted unchanged to the next level
pub fn compute_merkle_root(leaves: &[Vec<u8>]) -> String {
    if leaves.is_empty() {
        return sha256_hex(EMPTY_MERKLE_DOMAIN);
    }

    let mut level: Vec<[u8; 32]> = leaves
        .iter()
        .map(|leaf| {
            let mut hasher = Sha256::new();
            hasher.update([0x00u8]);
            hasher.update(leaf);
            let digest = hasher.finalize();
            let mut out = [0u8; 32];
            out.copy_from_slice(&digest);
            out
        })
        .collect();

    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0usize;
        while i < level.len() {
            if i + 1 < level.len() {
                let mut hasher = Sha256::new();
                hasher.update([0x01u8]);
                hasher.update(level[i]);
                hasher.update(level[i + 1]);
                let digest = hasher.finalize();
                let mut out = [0u8; 32];
                out.copy_from_slice(&digest);
                next.push(out);
            } else {
                // Odd-leaf promotion: promote unchanged, never duplicate last hash.
                next.push(level[i]);
            }
            i += 2;
        }
        level = next;
    }

    hex::encode(level[0])
}

/// Computes the deterministic Merkle root for a [`SpecLock`] from its locked records.
pub fn compute_lock_merkle_root(lock: &SpecLock) -> Result<String, LockError> {
    let mut leaves: Vec<Vec<u8>> = Vec::new();

    for req in &lock.requirements {
        leaves.push(tagged_leaf("requirement", req)?);
    }
    for wh in &lock.wont_have {
        leaves.push(tagged_leaf("wont_have", wh)?);
    }
    for def in &lock.deferred {
        leaves.push(tagged_leaf("deferred", def)?);
    }
    for tomb in &lock.tombstones {
        leaves.push(tagged_leaf("tombstone", tomb)?);
    }
    for waiver in &lock.waivers {
        leaves.push(tagged_leaf("waiver", waiver)?);
    }
    if !lock.excludes.is_empty() {
        leaves.push(tagged_leaf("excludes", &lock.excludes)?);
    }
    if let Some(cfg_hash) = &lock.config_hash {
        leaves.push(tagged_leaf("config_hash", cfg_hash)?);
    }

    Ok(compute_merkle_root(&leaves))
}

fn tagged_leaf<T: Serialize>(kind: &str, item: &T) -> Result<Vec<u8>, LockError> {
    let val = serde_json::to_value(item).map_err(|e| LockError::Parse {
        code: ErrorCode::AsE010,
        message: e.to_string(),
    })?;
    let wrapped = serde_json::json!({
        "kind": kind,
        "entry": val,
    });
    let canon = canonical_json(&wrapped)?;
    Ok(canon.into_bytes())
}

/// Compiles [`LockInputs`] into a canonical, deterministically sorted [`SpecLock`].
pub fn compile_lock(inputs: LockInputs) -> Result<SpecLock, LockError> {
    let mut requirements = inputs.requirements;
    requirements.sort_by(|a, b| a.id.cmp(&b.id));

    let mut wont_have = inputs.wont_have;
    wont_have.sort_by(|a, b| a.id.cmp(&b.id));

    let mut deferred = inputs.deferred;
    deferred.sort_by(|a, b| a.id.cmp(&b.id));

    let mut tombstones = inputs.tombstones;
    tombstones.sort_by(|a, b| a.id.cmp(&b.id));

    let mut waivers = inputs.waivers;
    waivers.sort_by(|a, b| a.id.cmp(&b.id));

    let (excludes, excludes_hash) =
        compute_excludes_union(&inputs.config_excludes, inputs.specignore_raw.as_deref());

    let mut lock = SpecLock {
        lock_schema_version: LOCK_SCHEMA_VERSION,
        merkle_root: String::new(),
        excludes_hash,
        config_hash: inputs.config_hash,
        excludes,
        requirements,
        wont_have,
        deferred,
        tombstones,
        waivers,
    };
    lock.merkle_root = compute_lock_merkle_root(&lock)?;
    Ok(lock)
}

impl SpecLock {
    /// Serializes the lock deterministically with LF (`\n`) line endings on all OSes.
    pub fn to_canonical_json_bytes(&self) -> Result<Vec<u8>, LockError> {
        let val = serde_json::to_value(self).map_err(|e| LockError::Parse {
            code: ErrorCode::AsE010,
            message: e.to_string(),
        })?;
        let mut s = canonical_json(&val)?;
        s.push('\n');
        Ok(s.into_bytes())
    }

    /// Computes SHA-256 of the canonical serialized `spec.lock.json` bytes.
    pub fn lock_sha256(&self) -> Result<String, LockError> {
        let bytes = self.to_canonical_json_bytes()?;
        Ok(sha256_hex(&bytes))
    }
}
