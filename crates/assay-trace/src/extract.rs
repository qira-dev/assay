//! `tree-sitter` AST tracer for Rust, Python, TypeScript/TSX, JavaScript, Go, and C.
//!
//! Enforces `ignore_in_strings` (`B05_Q098`) by scanning ONLY AST comment nodes, handles
//! `ERROR`/`MISSING` nodes gracefully, validates UTF-8 char boundaries before slicing,
//! skips minified bundles by default, and accepts file paths strictly as pure data (`B16_Q097`).

use assay_core::{
    normalize_text, sha256_hex, Finding, PathGuardError, RepoPathGuard, RequirementId, Severity,
    SourceSpan,
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use thiserror::Error;
use tree_sitter::{Language, Node, Parser};

/// Supported source languages for AST tracing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LanguageKind {
    Rust,
    Python,
    TypeScript,
    Tsx,
    JavaScript,
    Go,
    C,
}

impl LanguageKind {
    /// Detects language from a file extension.
    pub fn from_path(path: &Path) -> Option<Self> {
        let ext = path.extension()?.to_str()?.to_ascii_lowercase();
        match ext.as_str() {
            "rs" => Some(Self::Rust),
            "py" => Some(Self::Python),
            "ts" | "mts" | "cts" => Some(Self::TypeScript),
            "tsx" => Some(Self::Tsx),
            "js" | "jsx" | "mjs" | "cjs" => Some(Self::JavaScript),
            "go" => Some(Self::Go),
            "c" | "h" => Some(Self::C),
            _ => None,
        }
    }

    /// Returns a deterministic grammar version tag included in cache keys.
    pub fn grammar_version(self) -> &'static str {
        match self {
            Self::Rust => "rust-ts-0.24",
            Self::Python => "python-ts-0.25",
            Self::TypeScript => "ts-ts-0.23",
            Self::Tsx => "tsx-ts-0.23",
            Self::JavaScript => "js-ts-0.25",
            Self::Go => "go-ts-0.25",
            Self::C => "c-ts-0.24",
        }
    }

    fn ts_language(self) -> Language {
        match self {
            Self::Rust => tree_sitter_rust::LANGUAGE.into(),
            Self::Python => tree_sitter_python::LANGUAGE.into(),
            Self::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
            Self::Tsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
            Self::JavaScript => tree_sitter_javascript::LANGUAGE.into(),
            Self::Go => tree_sitter_go::LANGUAGE.into(),
            Self::C => tree_sitter_c::LANGUAGE.into(),
        }
    }
}

/// Kind of trace annotation discovered in source comments.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MarkerKind {
    /// Implementation marker (e.g. `assay[impl AUTH-001]`).
    Impl,
    /// Verification/test marker (e.g. `assay[verify AUTH-001]`).
    Verify,
}

/// Single requirement trace marker extracted from an AST comment node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceMarker {
    /// Referenced requirement ID.
    pub id: RequirementId,
    /// Implementation or verification marker.
    pub kind: MarkerKind,
    /// Optional pinned requirement statement hash (`@<hex>`).
    pub pinned_hash: Option<String>,
    /// Optional associated symbol name if attached to a declaration.
    pub symbol: Option<String>,
    /// Exact source span of the comment.
    pub span: SourceSpan,
    /// True when the marker is bound to a non-detached code or test declaration.
    #[serde(default = "default_true")]
    pub attached: bool,
    /// For `Verify` markers, true when the bound declaration contains at least one AST assertion/check.
    #[serde(default = "default_true")]
    pub has_assertion: bool,
}

fn default_true() -> bool {
    true
}

/// Import statement extracted from AST for architecture layer validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedImport {
    /// Raw normalized import specification text.
    pub spec: String,
    /// Exact source span of the import node.
    pub span: SourceSpan,
}

/// Publicly exported symbol extracted from AST for untagged-surface checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicSymbol {
    /// Symbol name.
    pub name: String,
    /// Language-specific declaration kind (e.g. `fn`, `struct`, `class`, `func`).
    pub kind: String,
    /// True if a trace marker comment immediately precedes or sits on the declaration.
    pub has_trace_marker: bool,
    /// Exact source span of the declaration.
    pub span: SourceSpan,
}

/// Configurable extraction options.
#[derive(Debug, Clone)]
pub struct TraceOptions {
    /// Prefixes recognized as implementation markers.
    pub impl_markers: Vec<String>,
    /// Prefixes recognized as verification markers.
    pub verify_markers: Vec<String>,
    /// Skip likely minified bundles by default.
    pub skip_minified: bool,
}

impl TraceOptions {
    /// Computes a deterministic SHA-256 fingerprint of these extraction options for cache keying.
    pub fn options_hash(&self) -> String {
        let mut impl_m = self.impl_markers.clone();
        impl_m.sort();
        impl_m.dedup();
        let mut verify_m = self.verify_markers.clone();
        verify_m.sort();
        verify_m.dedup();
        let payload = format!(
            "impl={}\0verify={}\0skip_minified={}",
            impl_m.join(","),
            verify_m.join(","),
            self.skip_minified
        );
        sha256_hex(payload.as_bytes())
    }
}

impl Default for TraceOptions {
    fn default() -> Self {
        Self {
            impl_markers: vec![
                "assay[impl]".to_owned(),
                "spec[impl]".to_owned(),
                "r[impl]".to_owned(),
            ],
            verify_markers: vec![
                "assay[verify]".to_owned(),
                "spec[verify]".to_owned(),
                "r[verify]".to_owned(),
            ],
            skip_minified: true,
        }
    }
}

/// Complete AST trace result for a single source file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileTraceResult {
    /// Repository-relative POSIX path.
    pub file: String,
    /// Detected language.
    pub language: LanguageKind,
    /// SHA-256 of normalized file contents.
    pub file_sha256: String,
    /// Grammar version string used to parse this file.
    pub grammar_version: String,
    /// True when skipped because the file appears minified.
    pub skipped_minified: bool,
    /// True when tree-sitter encountered `ERROR` or `MISSING` nodes.
    pub has_syntax_errors: bool,
    /// Extracted trace markers (from comments ONLY; never string literals).
    pub markers: Vec<TraceMarker>,
    /// Extracted import specifications.
    pub imports: Vec<ExtractedImport>,
    /// Extracted public symbols.
    pub public_symbols: Vec<PublicSymbol>,
}

/// Errors returned by AST tracing.
#[derive(Debug, Error)]
pub enum TraceError {
    #[error("failed to configure tree-sitter language for {language:?}: {message}")]
    LanguageSetup {
        language: LanguageKind,
        message: String,
    },
    #[error("tree-sitter returned no syntax tree for {file}")]
    ParseFailed { file: String },
    #[error("path guard error: {0}")]
    PathGuard(#[from] assay_core::PathGuardError),
}

/// Heuristic detector for minified JS/CSS/source bundles (long single lines).
pub fn is_likely_minified(source: &str) -> bool {
    let mut line_count: usize = 0;
    let mut total_non_empty_bytes: usize = 0;
    for line in source.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.len() > 4096 {
            return true;
        }
        line_count += 1;
        total_non_empty_bytes += trimmed.len();
    }
    line_count > 0 && (total_non_empty_bytes / line_count) > 500
}

/// Safely slices `src[start..end]` only when indices are in bounds and valid UTF-8 char boundaries.
pub fn safe_slice(src: &str, start: usize, end: usize) -> Option<&str> {
    if start <= end && end <= src.len() && src.is_char_boundary(start) && src.is_char_boundary(end)
    {
        src.get(start..end)
    } else {
        None
    }
}

/// Extracts trace markers, imports, and public symbols from in-memory source text.
pub fn extract_from_source(
    file: &str,
    language: LanguageKind,
    raw_source: &str,
    options: &TraceOptions,
) -> Result<FileTraceResult, TraceError> {
    let source = normalize_text(raw_source);
    let file_sha256 = sha256_hex(source.as_bytes());
    let grammar_version = language.grammar_version().to_owned();

    let is_js_ts = matches!(
        language,
        LanguageKind::JavaScript | LanguageKind::TypeScript | LanguageKind::Tsx
    );
    if options.skip_minified && is_js_ts && is_likely_minified(&source) {
        return Ok(FileTraceResult {
            file: file.to_owned(),
            language,
            file_sha256,
            grammar_version,
            skipped_minified: true,
            has_syntax_errors: false,
            markers: Vec::new(),
            imports: Vec::new(),
            public_symbols: Vec::new(),
        });
    }

    let mut parser = Parser::new();
    parser
        .set_language(&language.ts_language())
        .map_err(|e| TraceError::LanguageSetup {
            language,
            message: e.to_string(),
        })?;

    let tree = parser
        .parse(&source, None)
        .ok_or_else(|| TraceError::ParseFailed {
            file: file.to_owned(),
        })?;

    let root = tree.root_node();
    let has_syntax_errors = root.has_error();
    let mut markers = Vec::new();
    let mut imports = Vec::new();
    let mut public_symbols = Vec::new();
    let mut declarations: Vec<DeclarationInfo> = Vec::new();

    // Iterative explicit stack walk to avoid deep-recursion stack overflow on adversarial ASTs.
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        let kind = node.kind();

        // 1. Comments ONLY (never string literals — `B05_Q098`).
        // Skip nested comment nodes (e.g. tree-sitter-rust `doc_comment` inside `line_comment`)
        // to avoid double-counting `///` doc comments.
        if kind.contains("comment") && !node.parent().is_some_and(|p| p.kind().contains("comment"))
        {
            if let Some(text) = safe_slice(&source, node.start_byte(), node.end_byte()) {
                let span = node_to_span(file, node);
                parse_markers_in_comment(text, &span, options, &mut markers);
            }
        }

        // 2. Imports for architecture rules.
        if let Some(import) = extract_import(file, language, node, &source) {
            imports.push(import);
        }

        // 3. Public symbols for untagged-surface checks.
        if let Some(sym) = extract_public_symbol(file, language, node, &source) {
            public_symbols.push(sym);
        }

        // 4. All code/test declarations for non-detached binding and AST assertion checks.
        if let Some(decl) = extract_declaration_info(language, node, &source) {
            declarations.push(decl);
        }

        // Push children in reverse order so traversal is pre-order left-to-right.
        let mut cursor = node.walk();
        let children: Vec<Node<'_>> = node.children(&mut cursor).collect();
        for child in children.into_iter().rev() {
            stack.push(child);
        }
    }

    // Bind markers to declarations (attached within 5 lines above or inside declaration span).
    for marker in &mut markers {
        let bound = declarations.iter().find(|d| {
            let inside = marker.span.line >= d.start_line && marker.span.line <= d.end_line;
            let above = marker.span.line <= d.start_line
                && d.start_line.saturating_sub(marker.span.line) <= 5;
            inside || above
        });
        if let Some(decl) = bound {
            marker.attached = true;
            if marker.symbol.is_none() {
                marker.symbol = decl.name.clone();
            }
            if marker.kind == MarkerKind::Verify {
                marker.has_assertion = decl.has_assertion;
            }
        } else {
            marker.attached = false;
            if marker.kind == MarkerKind::Verify {
                marker.has_assertion = false;
            }
        }
    }

    // Link markers to nearby public symbols (comment on same line or within 3 lines above).
    for sym in &mut public_symbols {
        for marker in &mut markers {
            let line_diff = sym.span.line.saturating_sub(marker.span.line);
            if marker.span.line <= sym.span.line && line_diff <= 3 {
                sym.has_trace_marker = true;
                if marker.symbol.is_none() {
                    marker.symbol = Some(sym.name.clone());
                }
            }
        }
    }

    Ok(FileTraceResult {
        file: file.to_owned(),
        language,
        file_sha256,
        grammar_version,
        skipped_minified: false,
        has_syntax_errors,
        markers,
        imports,
        public_symbols,
    })
}

/// Resilient batch trace output: valid files are always traced even when
/// individual files fail path-guard checks (symlink escape, oversized, or non-UTF-8),
/// preventing silent false-green bypasses.
#[derive(Debug, Clone, Default)]
pub struct TraceBatch {
    /// Successfully traced files.
    pub results: Vec<FileTraceResult>,
    /// Blocking path-guard findings (e.g. `AS-E040` symlink escape or traversal).
    pub findings: Vec<Finding>,
}

/// Resiliently traces a list of repository-relative file paths without aborting
/// the entire batch on a single escaping symlink, binary file, or oversized file.
pub fn trace_files_resilient(
    guard: &RepoPathGuard,
    rel_paths: &[PathBuf],
    options: &TraceOptions,
    cache: Option<&crate::cache::TraceCache>,
) -> TraceBatch {
    let mut batch = TraceBatch::default();
    for rel in rel_paths {
        let Some(language) = LanguageKind::from_path(rel) else {
            continue;
        };
        let posix_path = rel.to_string_lossy().replace('\\', "/");
        let raw = match guard.read_utf8(rel) {
            Ok(text) => text,
            Err(PathGuardError::Forbidden { code, path, reason }) => {
                batch.findings.push(Finding {
                    code,
                    severity: Severity::Blocker,
                    rule_id: None,
                    message: format!("rejected unsafe source path `{path}` ({reason})"),
                    span: None,
                    repair_hint: None,
                    handoff_question: None,
                });
                continue;
            }
            Err(PathGuardError::ContentRejected { .. } | PathGuardError::Io { .. }) => {
                continue;
            }
        };
        let normalized = normalize_text(&raw);
        let file_sha256 = sha256_hex(normalized.as_bytes());
        let grammar_ver = language.grammar_version();
        let opts_hash = options.options_hash();

        if let Some(c) = cache {
            if let Some(cached) = c.get(&file_sha256, grammar_ver, &opts_hash) {
                if cached.file == posix_path {
                    batch.results.push(cached);
                    continue;
                }
            }
        }

        if let Ok(res) = extract_from_source(&posix_path, language, &raw, options) {
            if let Some(c) = cache {
                let _ = c.put(&file_sha256, grammar_ver, &opts_hash, &res);
            }
            batch.results.push(res);
        }
    }
    batch
}

/// Traces a pure list of repository-relative file paths (`B16_Q097` — no subprocesses).
pub fn trace_files(
    guard: &RepoPathGuard,
    rel_paths: &[PathBuf],
    options: &TraceOptions,
    cache: Option<&crate::cache::TraceCache>,
) -> Result<Vec<FileTraceResult>, TraceError> {
    let mut results = Vec::new();
    for rel in rel_paths {
        let Some(language) = LanguageKind::from_path(rel) else {
            continue;
        };
        let raw = guard.read_utf8(rel)?;
        let posix_path = rel.to_string_lossy().replace('\\', "/");
        let normalized = normalize_text(&raw);
        let file_sha256 = sha256_hex(normalized.as_bytes());
        let grammar_ver = language.grammar_version();
        let opts_hash = options.options_hash();

        if let Some(c) = cache {
            if let Some(cached) = c.get(&file_sha256, grammar_ver, &opts_hash) {
                if cached.file == posix_path {
                    results.push(cached);
                    continue;
                }
            }
        }

        let res = extract_from_source(&posix_path, language, &raw, options)?;
        if let Some(c) = cache {
            let _ = c.put(&file_sha256, grammar_ver, &opts_hash, &res);
        }
        results.push(res);
    }
    Ok(results)
}

fn node_to_span(file: &str, node: Node<'_>) -> SourceSpan {
    let start = node.start_position();
    SourceSpan {
        file: file.to_owned(),
        byte_start: node.start_byte(),
        byte_end: node.end_byte(),
        line: start.row + 1,
        column: start.column + 1,
    }
}

/// Parses markers of the form `<prefix> <ID>[@<hash>]` or `<prefix_base>[<tag> <ID>[@<hash>]]`.
fn parse_markers_in_comment(
    comment: &str,
    span: &SourceSpan,
    options: &TraceOptions,
    out: &mut Vec<TraceMarker>,
) {
    let mut specs: Vec<(&str, MarkerKind)> = Vec::new();
    for p in &options.impl_markers {
        specs.push((p.as_str(), MarkerKind::Impl));
    }
    for p in &options.verify_markers {
        specs.push((p.as_str(), MarkerKind::Verify));
    }

    for (prefix, kind) in specs {
        // Support both `assay[impl] AUTH-001` and `assay[impl AUTH-001]` forms.
        let open_prefix = prefix.strip_suffix(']').unwrap_or(prefix);
        let mut search_from = 0usize;
        while let Some(rel_idx) = comment.get(search_from..).and_then(|s| s.find(open_prefix)) {
            let start = search_from + rel_idx + open_prefix.len();
            search_from = start;
            let Some(rest) = comment.get(start..) else {
                break;
            };
            let rest = rest.trim_start_matches([']', ':', ' ', '\t']);
            // Extract token up to whitespace, `]`, `,`, `;`, `)`, or comment closer.
            let token: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '@' || *c == '_')
                .collect();
            if token.is_empty() {
                continue;
            }
            let (id_part, hash_part) = match token.split_once('@') {
                Some((id, h)) if !h.is_empty() => (id, Some(h.to_ascii_lowercase())),
                _ => (token.as_str(), None),
            };
            if let Ok(req_id) = RequirementId::parse(id_part) {
                out.push(TraceMarker {
                    id: req_id,
                    kind,
                    pinned_hash: hash_part,
                    symbol: None,
                    span: span.clone(),
                    attached: false,
                    has_assertion: true,
                });
            }
        }
    }
}

fn extract_import(
    file: &str,
    language: LanguageKind,
    node: Node<'_>,
    source: &str,
) -> Option<ExtractedImport> {
    let is_import = match language {
        LanguageKind::Rust => node.kind() == "use_declaration",
        LanguageKind::Python => {
            matches!(node.kind(), "import_statement" | "import_from_statement")
        }
        LanguageKind::TypeScript | LanguageKind::Tsx | LanguageKind::JavaScript => {
            node.kind() == "import_statement"
        }
        LanguageKind::Go => node.kind() == "import_spec",
        LanguageKind::C => node.kind() == "preproc_include",
    };
    if !is_import {
        return None;
    }
    let text = safe_slice(source, node.start_byte(), node.end_byte())?;
    Some(ExtractedImport {
        spec: text.trim().to_owned(),
        span: node_to_span(file, node),
    })
}

fn extract_public_symbol(
    file: &str,
    language: LanguageKind,
    node: Node<'_>,
    source: &str,
) -> Option<PublicSymbol> {
    match language {
        LanguageKind::Rust => {
            let decl_kind = match node.kind() {
                "function_item" => "fn",
                "struct_item" => "struct",
                "enum_item" => "enum",
                "trait_item" => "trait",
                _ => return None,
            };
            let mut is_pub = false;
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                if child.kind() == "visibility_modifier" {
                    if let Some(vis) = safe_slice(source, child.start_byte(), child.end_byte()) {
                        if vis.trim() == "pub" {
                            is_pub = true;
                        }
                    }
                }
            }
            if !is_pub {
                return None;
            }
            let name_node = node.child_by_field_name("name")?;
            let name = safe_slice(source, name_node.start_byte(), name_node.end_byte())?;
            Some(PublicSymbol {
                name: name.to_owned(),
                kind: decl_kind.to_owned(),
                has_trace_marker: false,
                span: node_to_span(file, node),
            })
        }
        LanguageKind::Python => {
            let parent_is_module = node.parent().is_some_and(|p| p.kind() == "module");
            if !parent_is_module {
                return None;
            }
            let decl_kind = match node.kind() {
                "function_definition" => "def",
                "class_definition" => "class",
                _ => return None,
            };
            let name_node = node.child_by_field_name("name")?;
            let name = safe_slice(source, name_node.start_byte(), name_node.end_byte())?;
            if name.starts_with('_') {
                return None;
            }
            Some(PublicSymbol {
                name: name.to_owned(),
                kind: decl_kind.to_owned(),
                has_trace_marker: false,
                span: node_to_span(file, node),
            })
        }
        LanguageKind::TypeScript | LanguageKind::Tsx | LanguageKind::JavaScript => {
            if node.kind() != "export_statement" {
                return None;
            }
            let decl = node.child_by_field_name("declaration")?;
            let name_node = decl.child_by_field_name("name").or_else(|| {
                // `export const foo = ...` -> lexical_declaration -> variable_declarator -> name
                let mut c = decl.walk();
                let found = decl
                    .children(&mut c)
                    .find(|ch| ch.kind() == "variable_declarator")
                    .and_then(|vd| vd.child_by_field_name("name"));
                found
            })?;
            let name = safe_slice(source, name_node.start_byte(), name_node.end_byte())?;
            Some(PublicSymbol {
                name: name.to_owned(),
                kind: decl.kind().to_owned(),
                has_trace_marker: false,
                span: node_to_span(file, node),
            })
        }
        LanguageKind::Go => {
            if node.kind() != "function_declaration" {
                return None;
            }
            let name_node = node.child_by_field_name("name")?;
            let name = safe_slice(source, name_node.start_byte(), name_node.end_byte())?;
            if !name.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
                return None;
            }
            Some(PublicSymbol {
                name: name.to_owned(),
                kind: "func".to_owned(),
                has_trace_marker: false,
                span: node_to_span(file, node),
            })
        }
        LanguageKind::C => {
            if node.kind() != "function_definition" {
                return None;
            }
            let full = safe_slice(source, node.start_byte(), node.end_byte())?;
            if full.trim_start().starts_with("static ") {
                return None;
            }
            let declarator = node.child_by_field_name("declarator")?;
            let name_node = declarator.child_by_field_name("declarator")?;
            let name = safe_slice(source, name_node.start_byte(), name_node.end_byte())?;
            Some(PublicSymbol {
                name: name.to_owned(),
                kind: "fn".to_owned(),
                has_trace_marker: false,
                span: node_to_span(file, node),
            })
        }
    }
}

struct DeclarationInfo {
    name: Option<String>,
    start_line: usize,
    end_line: usize,
    has_assertion: bool,
}

fn extract_declaration_info(
    language: LanguageKind,
    node: Node<'_>,
    source: &str,
) -> Option<DeclarationInfo> {
    let kind = node.kind();
    let is_decl = match language {
        LanguageKind::Rust => matches!(
            kind,
            "function_item"
                | "struct_item"
                | "enum_item"
                | "trait_item"
                | "impl_item"
                | "const_item"
                | "static_item"
                | "type_item"
                | "mod_item"
                | "macro_definition"
        ),
        LanguageKind::Python => matches!(kind, "function_definition" | "class_definition"),
        LanguageKind::TypeScript | LanguageKind::Tsx | LanguageKind::JavaScript => {
            if matches!(
                kind,
                "function_declaration"
                    | "class_declaration"
                    | "method_definition"
                    | "interface_declaration"
                    | "type_alias_declaration"
                    | "lexical_declaration"
                    | "variable_declaration"
            ) {
                true
            } else if kind == "call_expression" {
                // Recognize Jest/Vitest/Mocha `test(...)`, `it(...)`, `describe(...)` blocks.
                node.child_by_field_name("function")
                    .and_then(|f| safe_slice(source, f.start_byte(), f.end_byte()))
                    .is_some_and(|callee| {
                        matches!(
                            callee.trim(),
                            "test" | "it" | "describe" | "test.only" | "it.only"
                        )
                    })
            } else {
                false
            }
        }
        LanguageKind::Go => matches!(
            kind,
            "function_declaration"
                | "method_declaration"
                | "type_declaration"
                | "const_declaration"
        ),
        LanguageKind::C => matches!(
            kind,
            "function_definition" | "declaration" | "struct_specifier" | "type_definition"
        ),
    };
    if !is_decl {
        return None;
    }

    let name = node
        .child_by_field_name("name")
        .and_then(|n| safe_slice(source, n.start_byte(), n.end_byte()))
        .map(str::to_owned);

    let has_assertion = node_contains_assertion(language, node, source);

    Some(DeclarationInfo {
        name,
        start_line: node.start_position().row + 1,
        end_line: node.end_position().row + 1,
        has_assertion,
    })
}

fn node_contains_assertion(language: LanguageKind, root: Node<'_>, source: &str) -> bool {
    // Check preceding sibling `#[should_panic]` attribute in Rust.
    if language == LanguageKind::Rust {
        let mut prev = root.prev_sibling();
        while let Some(sib) = prev {
            if sib.kind() == "attribute_item" {
                if let Some(txt) = safe_slice(source, sib.start_byte(), sib.end_byte()) {
                    if txt.contains("should_panic") {
                        return true;
                    }
                }
                prev = sib.prev_sibling();
            } else if sib.kind().contains("comment") {
                prev = sib.prev_sibling();
            } else {
                break;
            }
        }
    }

    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        let k = node.kind();
        match language {
            LanguageKind::Rust => {
                if k == "macro_invocation" {
                    if let Some(mac) = node.child_by_field_name("macro") {
                        if let Some(txt) = safe_slice(source, mac.start_byte(), mac.end_byte()) {
                            let lower = txt.trim().to_ascii_lowercase();
                            if lower.contains("assert")
                                || lower == "panic"
                                || lower == "unreachable"
                                || lower == "matches"
                            {
                                return true;
                            }
                        }
                    }
                } else if k == "call_expression" {
                    if let Some(func) = node.child_by_field_name("function") {
                        if let Some(txt) = safe_slice(source, func.start_byte(), func.end_byte()) {
                            let lower = txt.trim().to_ascii_lowercase();
                            if lower.contains("assert")
                                || lower.ends_with(".expect")
                                || lower.ends_with(".unwrap")
                                || lower.contains("check_")
                                || lower.contains("verify_")
                            {
                                return true;
                            }
                        }
                    }
                }
            }
            LanguageKind::Python => {
                if k == "assert_statement" || k == "raise_statement" {
                    return true;
                }
                if k == "call" {
                    if let Some(func) = node.child_by_field_name("function") {
                        if let Some(txt) = safe_slice(source, func.start_byte(), func.end_byte()) {
                            let lower = txt.trim().to_ascii_lowercase();
                            if lower.contains("assert")
                                || lower.contains("raises")
                                || lower.contains("fail")
                            {
                                return true;
                            }
                        }
                    }
                }
            }
            LanguageKind::TypeScript | LanguageKind::Tsx | LanguageKind::JavaScript => {
                if k == "throw_statement" {
                    return true;
                }
                if k == "call_expression" {
                    if let Some(func) = node.child_by_field_name("function") {
                        if let Some(txt) = safe_slice(source, func.start_byte(), func.end_byte()) {
                            let lower = txt.trim().to_ascii_lowercase();
                            if lower.contains("expect")
                                || lower.contains("assert")
                                || lower.contains("should")
                                || lower == "fail"
                            {
                                return true;
                            }
                        }
                    }
                }
            }
            LanguageKind::Go => {
                if k == "call_expression" {
                    if let Some(func) = node.child_by_field_name("function") {
                        if let Some(txt) = safe_slice(source, func.start_byte(), func.end_byte()) {
                            let lower = txt.trim().to_ascii_lowercase();
                            if lower == "panic"
                                || lower.contains("error")
                                || lower.contains("fatal")
                                || lower.contains("fail")
                                || lower.contains("assert")
                                || lower.contains("require")
                                || lower.contains("equal")
                            {
                                return true;
                            }
                        }
                    }
                }
            }
            LanguageKind::C => {
                if k == "call_expression" {
                    if let Some(func) = node.child_by_field_name("function") {
                        if let Some(txt) = safe_slice(source, func.start_byte(), func.end_byte()) {
                            let lower = txt.trim().to_ascii_lowercase();
                            if lower.contains("assert")
                                || lower.contains("expect")
                                || lower.contains("check")
                                || lower == "abort"
                                || lower == "exit"
                            {
                                return true;
                            }
                        }
                    }
                }
            }
        }

        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            stack.push(child);
        }
    }
    false
}
