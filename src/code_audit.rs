//! Bounded source-code crypto inventory.
//!
//! Source files are read as text and scanned with fixed, declarative pattern
//! packs. No target code is compiled, interpreted, or executed.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::risk::Severity;

/// Maximum source tree nesting followed.
pub const MAX_CODE_DEPTH: usize = 48;
/// Maximum directory entries visited.
pub const MAX_CODE_ENTRIES: usize = 400_000;
/// Maximum source files examined.
pub const MAX_CODE_FILES: usize = 100_000;
/// Maximum bytes read from one source file.
pub const MAX_CODE_FILE_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum bytes read across one audit.
pub const MAX_CODE_TOTAL_BYTES: u64 = 512 * 1024 * 1024;
/// Maximum lines examined per file.
pub const MAX_CODE_LINES: usize = 20_000;
/// Maximum matches retained per file.
pub const MAX_CODE_MATCHES: usize = 512;
/// Maximum findings retained per file.
pub const MAX_CODE_FINDINGS: usize = 64;
/// Maximum tracked constant-binding variables per file.
pub const MAX_SEMANTIC_VARIABLES: usize = 4_096;
/// Maximum resolved values retained for one variable.
pub const MAX_SEMANTIC_VALUES: usize = 4;
/// Maximum expanded line length for semantic matching.
pub const MAX_SEMANTIC_LINE_BYTES: usize = 8_192;

/// Source language pack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Language {
    /// C.
    C,
    /// C++.
    Cpp,
    /// Rust.
    Rust,
    /// Go.
    Go,
    /// Java.
    Java,
    /// Kotlin.
    Kotlin,
    /// C#.
    CSharp,
    /// Python.
    Python,
    /// JavaScript.
    JavaScript,
    /// TypeScript.
    TypeScript,
    /// Ruby.
    Ruby,
    /// PHP.
    Php,
    /// Swift.
    Swift,
    /// Scala.
    Scala,
    /// Shell.
    Shell,
    /// PowerShell.
    PowerShell,
    /// SQL.
    Sql,
    /// `HashiCorp` HCL/Terraform.
    Hcl,
    /// YAML.
    Yaml,
    /// XML.
    Xml,
    /// TOML.
    Toml,
    /// JSON.
    Json,
    /// Zig.
    Zig,
    /// Perl.
    Perl,
    /// Lua.
    Lua,
    /// Haskell.
    Haskell,
    /// OCaml.
    OCaml,
    /// Elixir.
    Elixir,
    /// Erlang.
    Erlang,
    /// Dart.
    Dart,
    /// Objective-C.
    ObjectiveC,
    /// Ada.
    Ada,
    /// Fortran.
    Fortran,
    /// COBOL.
    Cobol,
    /// Scheme.
    Scheme,
    /// An unrecognized source extension.
    Unknown,
}

impl Language {
    /// Returns the stable name.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::C => "c",
            Self::Cpp => "cpp",
            Self::Rust => "rust",
            Self::Go => "go",
            Self::Java => "java",
            Self::Kotlin => "kotlin",
            Self::CSharp => "csharp",
            Self::Python => "python",
            Self::JavaScript => "javascript",
            Self::TypeScript => "typescript",
            Self::Ruby => "ruby",
            Self::Php => "php",
            Self::Swift => "swift",
            Self::Scala => "scala",
            Self::Shell => "shell",
            Self::PowerShell => "powershell",
            Self::Sql => "sql",
            Self::Hcl => "hcl",
            Self::Yaml => "yaml",
            Self::Xml => "xml",
            Self::Toml => "toml",
            Self::Json => "json",
            Self::Zig => "zig",
            Self::Perl => "perl",
            Self::Lua => "lua",
            Self::Haskell => "haskell",
            Self::OCaml => "ocaml",
            Self::Elixir => "elixir",
            Self::Erlang => "erlang",
            Self::Dart => "dart",
            Self::ObjectiveC => "objective-c",
            Self::Ada => "ada",
            Self::Fortran => "fortran",
            Self::Cobol => "cobol",
            Self::Scheme => "scheme",
            Self::Unknown => "unknown",
        }
    }

    /// Detects a language from a path extension.
    #[inline]
    #[must_use]
    pub fn from_path(path: &Path) -> Self {
        let extension = path
            .extension()
            .and_then(|extension| extension.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        match extension.as_str() {
            "c" | "h" => Self::C,
            "cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx" => Self::Cpp,
            "rs" => Self::Rust,
            "go" => Self::Go,
            "java" => Self::Java,
            "kt" | "kts" => Self::Kotlin,
            "cs" => Self::CSharp,
            "py" | "pyw" => Self::Python,
            "js" | "mjs" | "cjs" | "jsx" => Self::JavaScript,
            "ts" | "tsx" => Self::TypeScript,
            "rb" => Self::Ruby,
            "php" => Self::Php,
            "swift" => Self::Swift,
            "scala" | "sc" => Self::Scala,
            "sh" | "bash" | "zsh" => Self::Shell,
            "ps1" | "psm1" | "psd1" => Self::PowerShell,
            "sql" => Self::Sql,
            "hcl" | "tf" | "tfvars" => Self::Hcl,
            "yaml" | "yml" => Self::Yaml,
            "xml" | "pom" => Self::Xml,
            "toml" => Self::Toml,
            "json" => Self::Json,
            "zig" => Self::Zig,
            "pl" | "pm" | "t" => Self::Perl,
            "lua" => Self::Lua,
            "hs" | "lhs" => Self::Haskell,
            "ml" | "mli" => Self::OCaml,
            "ex" | "exs" => Self::Elixir,
            "erl" | "hrl" => Self::Erlang,
            "dart" => Self::Dart,
            "m" | "mm" => Self::ObjectiveC,
            "adb" | "ads" => Self::Ada,
            "f" | "f90" | "f95" | "f03" | "f08" => Self::Fortran,
            "cob" | "cbl" | "cpy" => Self::Cobol,
            "scm" | "ss" | "sld" => Self::Scheme,
            _ => Self::Unknown,
        }
    }
}

/// Heuristic confidence for a pattern match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Confidence {
    /// Specific API or long identifier.
    High,
    /// Moderately specific token.
    Medium,
    /// Short or ambiguous token.
    Low,
}

impl Confidence {
    /// Returns the stable name.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }
}

/// One code match.
#[derive(Debug)]
#[non_exhaustive]
pub struct CodeMatch {
    algorithm: &'static str,
    pattern: &'static str,
    line: usize,
    weak: bool,
    pqc: bool,
    confidence: Confidence,
    semantic: bool,
    resolved_variable: Option<String>,
}

impl CodeMatch {
    /// Returns the canonical algorithm/family name.
    #[inline]
    #[must_use]
    pub const fn algorithm(&self) -> &'static str {
        self.algorithm
    }

    /// Returns the matched source pattern.
    #[inline]
    #[must_use]
    pub const fn pattern(&self) -> &'static str {
        self.pattern
    }

    /// Returns the one-based source line.
    #[inline]
    #[must_use]
    pub const fn line(&self) -> usize {
        self.line
    }

    /// Returns `true` for a weak/legacy algorithm.
    #[inline]
    #[must_use]
    pub const fn weak(&self) -> bool {
        self.weak
    }

    /// Returns `true` for a PQC algorithm.
    #[inline]
    #[must_use]
    pub const fn pqc(&self) -> bool {
        self.pqc
    }

    /// Returns the heuristic confidence.
    #[inline]
    #[must_use]
    pub const fn confidence(&self) -> Confidence {
        self.confidence
    }

    /// Returns `true` when the match required constant/dataflow resolution.
    #[inline]
    #[must_use]
    pub const fn semantic(&self) -> bool {
        self.semantic
    }

    /// Returns the variable that resolved the match, when semantic.
    #[inline]
    #[must_use]
    pub fn resolved_variable(&self) -> Option<&str> {
        self.resolved_variable.as_deref()
    }
}

/// One source-code finding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CodeFinding {
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
}

impl CodeFinding {
    /// Returns the stable finding code.
    #[inline]
    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.code
    }

    /// Returns the short title.
    #[inline]
    #[must_use]
    pub const fn title(&self) -> &'static str {
        self.title
    }

    /// Returns the severity.
    #[inline]
    #[must_use]
    pub const fn severity(&self) -> Severity {
        self.severity
    }

    /// Returns the finding detail.
    #[inline]
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

/// One audited source file.
#[derive(Debug)]
#[non_exhaustive]
pub struct CodeFileAudit {
    path: PathBuf,
    language: Language,
    bytes: u64,
    matches: Vec<CodeMatch>,
    findings: Vec<CodeFinding>,
}

impl CodeFileAudit {
    /// Returns the source path.
    #[inline]
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the detected language.
    #[inline]
    #[must_use]
    pub const fn language(&self) -> Language {
        self.language
    }

    /// Returns the bytes read.
    #[inline]
    #[must_use]
    pub const fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Returns algorithm matches.
    #[inline]
    #[must_use]
    pub fn matches(&self) -> &[CodeMatch] {
        &self.matches
    }

    /// Returns weak-crypto findings.
    #[inline]
    #[must_use]
    pub fn findings(&self) -> &[CodeFinding] {
        &self.findings
    }
}

/// Complete source audit.
#[derive(Debug)]
#[non_exhaustive]
pub struct CodeAudit {
    files: usize,
    bytes: u64,
    directories: usize,
    skipped_symlinks: usize,
    skipped_large: usize,
    unreadable: usize,
    limit_reached: bool,
    file_results: Vec<CodeFileAudit>,
}

impl CodeAudit {
    /// Returns the number of source files examined.
    #[inline]
    #[must_use]
    pub const fn files(&self) -> usize {
        self.files
    }

    /// Returns the bytes read.
    #[inline]
    #[must_use]
    pub const fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Returns directories visited.
    #[inline]
    #[must_use]
    pub const fn directories(&self) -> usize {
        self.directories
    }

    /// Returns symlinks skipped.
    #[inline]
    #[must_use]
    pub const fn skipped_symlinks(&self) -> usize {
        self.skipped_symlinks
    }

    /// Returns oversized files skipped.
    #[inline]
    #[must_use]
    pub const fn skipped_large(&self) -> usize {
        self.skipped_large
    }

    /// Returns unreadable paths.
    #[inline]
    #[must_use]
    pub const fn unreadable(&self) -> usize {
        self.unreadable
    }

    /// Returns `true` when a cap stopped the scan.
    #[inline]
    #[must_use]
    pub const fn limit_reached(&self) -> bool {
        self.limit_reached
    }

    /// Returns per-file results.
    #[inline]
    #[must_use]
    pub fn file_results(&self) -> &[CodeFileAudit] {
        &self.file_results
    }
}

/// Source-audit failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum CodeAuditError {
    /// A root path could not be inspected.
    Io(io::Error),
}

impl std::fmt::Display for CodeAuditError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "source audit I/O error: {error}"),
        }
    }
}

impl std::error::Error for CodeAuditError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
        }
    }
}

impl From<io::Error> for CodeAuditError {
    #[inline]
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Audits source files under the supplied roots.
///
/// # Errors
///
/// Returns [`CodeAuditError::Io`] when a root cannot be inspected. Errors under
/// a root are counted and skipped.
#[inline]
#[must_use = "the result must be handled"]
pub fn audit_source_paths(roots: &[PathBuf]) -> Result<CodeAudit, CodeAuditError> {
    let mut walker = Walker {
        audit: CodeAudit {
            files: 0,
            bytes: 0,
            directories: 0,
            skipped_symlinks: 0,
            skipped_large: 0,
            unreadable: 0,
            limit_reached: false,
            file_results: Vec::new(),
        },
        total_bytes: 0,
    };
    for root in roots {
        let metadata = fs::symlink_metadata(root)?;
        if metadata.file_type().is_symlink() {
            walker.audit.skipped_symlinks = walker.audit.skipped_symlinks.saturating_add(1);
            continue;
        }
        walker.walk(root, 0);
    }
    Ok(walker.audit)
}

struct Walker {
    audit: CodeAudit,
    total_bytes: u64,
}

impl Walker {
    fn walk(&mut self, path: &Path, depth: usize) {
        if self.audit.limit_reached {
            return;
        }
        if depth > MAX_CODE_DEPTH {
            self.audit.limit_reached = true;
            return;
        }
        let Ok(metadata) = fs::symlink_metadata(path) else {
            self.audit.unreadable = self.audit.unreadable.saturating_add(1);
            return;
        };
        if metadata.file_type().is_symlink() {
            self.audit.skipped_symlinks = self.audit.skipped_symlinks.saturating_add(1);
            return;
        }
        if metadata.is_dir() {
            self.audit.directories = self.audit.directories.saturating_add(1);
            let Ok(entries) = fs::read_dir(path) else {
                self.audit.unreadable = self.audit.unreadable.saturating_add(1);
                return;
            };
            let mut paths = Vec::new();
            for entry in entries {
                if self.audit.limit_reached {
                    return;
                }
                match entry {
                    Ok(entry) => {
                        if paths.len() >= MAX_CODE_ENTRIES {
                            self.audit.limit_reached = true;
                            return;
                        }
                        paths.push(entry.path());
                    }
                    Err(_error) => {
                        self.audit.unreadable = self.audit.unreadable.saturating_add(1);
                    }
                }
            }
            paths.sort();
            for child in paths {
                // Build and VCS trees are not target source evidence.
                if child.file_name().is_some_and(|name| {
                    matches!(
                        name.to_str(),
                        Some(".git" | "target" | "node_modules" | ".venv" | "venv")
                    )
                }) {
                    continue;
                }
                self.walk(&child, depth.saturating_add(1));
            }
        } else if metadata.is_file() {
            self.visit_file(path, &metadata);
        }
    }

    fn visit_file(&mut self, path: &Path, metadata: &fs::Metadata) {
        let language = Language::from_path(path);
        if language == Language::Unknown {
            return;
        }
        if self.audit.files >= MAX_CODE_FILES {
            self.audit.limit_reached = true;
            return;
        }
        let length = metadata.len();
        if length > MAX_CODE_FILE_BYTES {
            self.audit.skipped_large = self.audit.skipped_large.saturating_add(1);
            return;
        }
        let Some(total) = self.total_bytes.checked_add(length) else {
            self.audit.limit_reached = true;
            return;
        };
        if total > MAX_CODE_TOTAL_BYTES {
            self.audit.limit_reached = true;
            self.audit.skipped_large = self.audit.skipped_large.saturating_add(1);
            return;
        }
        let Ok(data) = fs::read(path) else {
            self.audit.unreadable = self.audit.unreadable.saturating_add(1);
            return;
        };
        let Ok(text) = std::str::from_utf8(&data) else {
            self.audit.skipped_large = self.audit.skipped_large.saturating_add(1);
            return;
        };
        if text.contains('\0') {
            return;
        }
        self.total_bytes = total;
        self.audit.files = self.audit.files.saturating_add(1);
        self.audit.bytes = self
            .audit
            .bytes
            .saturating_add(u64::try_from(data.len()).unwrap_or(u64::MAX));
        let mut audit = CodeFileAudit {
            path: path.to_path_buf(),
            language,
            bytes: u64::try_from(data.len()).unwrap_or(u64::MAX),
            matches: Vec::new(),
            findings: Vec::new(),
        };
        let mut environment = BTreeMap::new();
        for (index, raw_line) in text.lines().take(MAX_CODE_LINES).enumerate() {
            if raw_line.len() > 4_096 {
                update_environment(raw_line, &mut environment);
                continue;
            }
            scan_line(
                &mut audit,
                language,
                raw_line,
                index.saturating_add(1),
                &environment,
            );
            update_environment(raw_line, &mut environment);
        }
        self.audit.file_results.push(audit);
    }
}

fn scan_line(
    audit: &mut CodeFileAudit,
    language: Language,
    raw_line: &str,
    line_number: usize,
    environment: &BTreeMap<String, SemanticValue>,
) {
    let line = raw_line.to_ascii_lowercase();
    let expanded = expand_line(&line, environment);
    let semantic_context = line_has_semantic_anchor(&line);
    for pattern in PATTERNS {
        if !pattern.languages.contains(&language) {
            continue;
        }
        let direct = line.contains(pattern.needle);
        let resolved = !direct && semantic_context && expanded.contains(pattern.needle);
        if !direct && !resolved {
            continue;
        }
        if audit.matches.len() >= MAX_CODE_MATCHES {
            break;
        }
        let resolved_variable = if resolved {
            source_variable(&line, environment, pattern.needle)
        } else {
            None
        };
        let semantic = resolved && resolved_variable.is_some();
        audit.matches.push(CodeMatch {
            algorithm: pattern.algorithm,
            pattern: pattern.needle,
            line: line_number,
            weak: pattern.weak,
            pqc: pattern.pqc,
            confidence: if semantic {
                Confidence::High
            } else {
                confidence_for(pattern.needle)
            },
            semantic,
            resolved_variable: resolved_variable.map(str::to_owned),
        });
        if pattern.weak {
            let detail = resolved_variable.map_or_else(
                || {
                    format!(
                        "{} pattern '{}' at line {}",
                        pattern.algorithm, pattern.needle, line_number
                    )
                },
                |variable| {
                    format!(
                        "{} pattern '{}' at line {} resolved from variable '{}'",
                        pattern.algorithm, pattern.needle, line_number, variable
                    )
                },
            );
            add_finding(
                &mut audit.findings,
                pattern.finding,
                pattern.title,
                pattern.severity,
                detail,
            );
        }
    }
}

#[derive(Debug, Clone)]
struct SemanticValue {
    values: Vec<String>,
}

fn update_environment(line: &str, environment: &mut BTreeMap<String, SemanticValue>) {
    let Some((name, rhs)) = assignment(line) else {
        return;
    };
    if environment.len() >= MAX_SEMANTIC_VARIABLES && !environment.contains_key(name) {
        return;
    }
    let values = resolve_values(rhs, environment);
    if values.is_empty() {
        environment.remove(name);
    } else {
        environment.insert(name.to_owned(), SemanticValue { values });
    }
}

fn assignment(line: &str) -> Option<(&str, &str)> {
    let trimmed = line.trim_start();
    if let Some(rest) = trimmed.strip_prefix("#define ") {
        let mut parts = rest.splitn(2, char::is_whitespace);
        let name = parts.next()?;
        let rhs = parts.next().unwrap_or_default();
        if is_identifier(name) {
            return Some((name, rhs));
        }
        return None;
    }
    if trimmed.starts_with("//")
        || trimmed.starts_with('#')
        || trimmed.starts_with("/*")
        || trimmed.starts_with('*')
        || trimmed.starts_with("--")
    {
        return None;
    }
    let bytes = line.as_bytes();
    let mut index = 0_usize;
    while index < bytes.len() {
        if bytes.get(index).copied() == Some(b'=') {
            let previous = index
                .checked_sub(1)
                .and_then(|value| bytes.get(value))
                .copied();
            let next = bytes.get(index.saturating_add(1)).copied();
            if next != Some(b'=')
                && !matches!(next, Some(b'>'))
                && !matches!(
                    previous,
                    Some(
                        b'=' | b'!'
                            | b'<'
                            | b'>'
                            | b'+'
                            | b'-'
                            | b'*'
                            | b'/'
                            | b'%'
                            | b'&'
                            | b'|'
                            | b'^'
                    )
                )
            {
                let lhs = line.get(..index)?.trim_end();
                let rhs = line.get(index.saturating_add(1)..)?;
                let name = lhs
                    .split(|character: char| {
                        !(character.is_ascii_alphanumeric() || character == '_' || character == '$')
                    })
                    .rfind(|part| !part.is_empty())?;
                if is_identifier(name) {
                    return Some((name, rhs));
                }
                return None;
            }
        }
        index = index.saturating_add(1);
    }
    None
}

fn resolve_values(rhs: &str, environment: &BTreeMap<String, SemanticValue>) -> Vec<String> {
    let mut values = Vec::new();
    let mut quote = None;
    let mut current = String::new();
    for character in rhs.chars() {
        if let Some(delimiter) = quote {
            if character == delimiter {
                push_semantic_value(&mut values, &current);
                current.clear();
                quote = None;
            } else {
                current.push(character.to_ascii_lowercase());
            }
        } else if matches!(character, '"' | '\'' | '`') {
            quote = Some(character);
        }
    }
    for token in rhs.split(|character: char| {
        !(character.is_ascii_alphanumeric() || matches!(character, '_' | '-' | '$'))
    }) {
        if token.is_empty() {
            continue;
        }
        let lowered = token.to_ascii_lowercase();
        if let Some(value) = environment.get(&lowered) {
            for item in &value.values {
                push_semantic_value(&mut values, item);
            }
        } else if (token.bytes().all(|byte| byte.is_ascii_digit()) && token.len() <= 16)
            || is_crypto_token(&lowered)
        {
            push_semantic_value(&mut values, &lowered);
        }
    }
    values
}

fn push_semantic_value(values: &mut Vec<String>, value: &str) {
    let value = value.trim();
    if value.is_empty() || value.len() > 64 || values.len() >= MAX_SEMANTIC_VALUES {
        return;
    }
    if !values.iter().any(|existing| existing == value) {
        values.push(value.to_owned());
    }
}

fn is_crypto_token(token: &str) -> bool {
    matches!(
        token,
        "md5"
            | "sha1"
            | "sha-1"
            | "sha256"
            | "sha384"
            | "sha512"
            | "rc4"
            | "3des"
            | "des"
            | "aes"
            | "ecb"
            | "sslv2"
            | "sslv3"
            | "tlsv1.0"
            | "tlsv1.1"
            | "tlsv1.2"
            | "tlsv1.3"
            | "ed25519"
            | "x25519"
            | "mlkem"
            | "ml-kem"
            | "ml_kem"
            | "mldsa"
            | "ml-dsa"
            | "ml_dsa"
            | "slhdsa"
            | "slh-dsa"
            | "slh_dsa"
            | "chacha20"
            | "poly1305"
            | "hmac"
            | "pbkdf2"
            | "argon2"
            | "bcrypt"
            | "scrypt"
            | "hkdf"
    )
}

fn expand_line(line: &str, environment: &BTreeMap<String, SemanticValue>) -> String {
    let mut expanded = line.to_owned();
    for (name, value) in environment {
        if expanded.len() >= MAX_SEMANTIC_LINE_BYTES {
            break;
        }
        if !contains_identifier(&expanded, name) {
            continue;
        }
        let replacement = value.values.join(" ");
        expanded = replace_identifier(&expanded, name, &replacement);
    }
    expanded
}

fn source_variable<'a>(
    line: &str,
    environment: &'a BTreeMap<String, SemanticValue>,
    needle: &str,
) -> Option<&'a str> {
    environment.iter().find_map(|(name, value)| {
        if contains_identifier(line, name) && value.values.iter().any(|item| item.contains(needle))
        {
            Some(name.as_str())
        } else {
            None
        }
    })
}

fn line_has_semantic_anchor(line: &str) -> bool {
    SEMANTIC_ANCHORS.iter().any(|anchor| line.contains(anchor))
}

const SEMANTIC_ANCHORS: &[&str] = &[
    "hashlib",
    "messagedigest",
    "cipher",
    "createhash",
    "createcipher",
    "createhmac",
    "cryptography",
    "evp_",
    "openssl",
    "crypto.",
    "crypto:",
    "subtle.",
    "webcrypto",
    "keypairgenerator",
    "securerandom",
    "hmac",
    "sign(",
    "verify(",
    "encrypt(",
    "decrypt(",
    "digest(",
    "aead",
    "rsa.",
    "ecdsa",
    "ed25519",
    "x25519",
    "mlkem",
    "ml_kem",
    "mldsa",
    "ml_dsa",
    "slhdsa",
    "slh_dsa",
    "cc_crypt",
    "commoncrypto",
    "gnutls",
    "ssleay",
    "pointycastle",
    "cryptokit",
    "cryptonite",
    "mirage_crypto",
    "bcrypt",
    "scrypt",
    "argon2",
    "pbkdf2",
    "hkdf",
];

fn is_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$'))
        && !value.as_bytes().first().is_some_and(u8::is_ascii_digit)
}

fn contains_identifier(line: &str, name: &str) -> bool {
    line.match_indices(name).any(|(index, _matched)| {
        let before = index
            .checked_sub(1)
            .and_then(|value| line.as_bytes().get(value))
            .copied();
        let after = line
            .as_bytes()
            .get(index.saturating_add(name.len()))
            .copied();
        !before.is_some_and(is_identifier_byte) && !after.is_some_and(is_identifier_byte)
    })
}

fn replace_identifier(line: &str, name: &str, replacement: &str) -> String {
    let mut output = String::with_capacity(
        line.len()
            .saturating_add(replacement.len().saturating_mul(2)),
    );
    let mut position = 0_usize;
    for (index, matched) in line.match_indices(name) {
        let before = index
            .checked_sub(1)
            .and_then(|value| line.as_bytes().get(value))
            .copied();
        let after = line
            .as_bytes()
            .get(index.saturating_add(matched.len()))
            .copied();
        if before.is_some_and(is_identifier_byte) || after.is_some_and(is_identifier_byte) {
            continue;
        }
        if let Some(prefix) = line.get(position..index) {
            output.push_str(prefix);
        }
        output.push_str(replacement);
        position = index.saturating_add(matched.len());
    }
    if let Some(suffix) = line.get(position..) {
        output.push_str(suffix);
    }
    output
}

const fn is_identifier_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$')
}

const fn confidence_for(needle: &str) -> Confidence {
    let length = needle.len();
    if length >= 10 {
        Confidence::High
    } else if length >= 5 {
        Confidence::Medium
    } else {
        Confidence::Low
    }
}

fn add_finding(
    findings: &mut Vec<CodeFinding>,
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
) {
    if findings.len() >= MAX_CODE_FINDINGS || findings.iter().any(|finding| finding.code == code) {
        return;
    }
    findings.push(CodeFinding {
        code,
        title,
        severity,
        detail,
    });
}

struct Pattern {
    languages: &'static [Language],
    needle: &'static str,
    algorithm: &'static str,
    weak: bool,
    pqc: bool,
    finding: &'static str,
    title: &'static str,
    severity: Severity,
}

const ALL: &[Language] = &[
    Language::C,
    Language::Cpp,
    Language::Rust,
    Language::Go,
    Language::Java,
    Language::Kotlin,
    Language::CSharp,
    Language::Python,
    Language::JavaScript,
    Language::TypeScript,
    Language::Ruby,
    Language::Php,
    Language::Swift,
    Language::Scala,
    Language::Shell,
    Language::Zig,
    Language::Perl,
    Language::Lua,
    Language::Haskell,
    Language::OCaml,
    Language::Elixir,
    Language::Erlang,
    Language::Dart,
    Language::ObjectiveC,
    Language::Ada,
    Language::Fortran,
    Language::Cobol,
    Language::Scheme,
    Language::PowerShell,
    Language::Sql,
    Language::Hcl,
    Language::Yaml,
    Language::Xml,
    Language::Toml,
    Language::Json,
];

const SYSTEMS: &[Language] = &[Language::C, Language::Cpp, Language::Rust, Language::Go];
const JVM: &[Language] = &[Language::Java, Language::Kotlin, Language::Scala];
const DYNAMIC: &[Language] = &[
    Language::Python,
    Language::JavaScript,
    Language::TypeScript,
    Language::Ruby,
    Language::Php,
];
const WEB: &[Language] = &[Language::JavaScript, Language::TypeScript];
const ZIG: &[Language] = &[Language::Zig];
const PERL: &[Language] = &[Language::Perl];
const LUA: &[Language] = &[Language::Lua];
const HASKELL: &[Language] = &[Language::Haskell];
const OCAML: &[Language] = &[Language::OCaml];
const ELIXIR: &[Language] = &[Language::Elixir];
const ERLANG: &[Language] = &[Language::Erlang];
const DART: &[Language] = &[Language::Dart];
const OBJECTIVE_C: &[Language] = &[Language::ObjectiveC];
const ADA: &[Language] = &[Language::Ada];
const FORTRAN: &[Language] = &[Language::Fortran];
const SCHEME: &[Language] = &[Language::Scheme];
const APPLE: &[Language] = &[Language::Swift, Language::ObjectiveC];
const CONFIG: &[Language] = &[
    Language::Shell,
    Language::PowerShell,
    Language::Sql,
    Language::Hcl,
    Language::Yaml,
    Language::Xml,
    Language::Toml,
    Language::Json,
];

const PATTERNS: &[Pattern] = &[
    Pattern {
        languages: CONFIG,
        needle: "insecureskipverify",
        algorithm: "TLS verification disabled",
        weak: true,
        pqc: false,
        finding: "source_insecure_verification",
        title: "TLS verification disabled in configuration",
        severity: Severity::High,
    },
    Pattern {
        languages: CONFIG,
        needle: "insecure-skip-verify",
        algorithm: "TLS verification disabled",
        weak: true,
        pqc: false,
        finding: "source_insecure_verification",
        title: "TLS verification disabled in configuration",
        severity: Severity::High,
    },
    Pattern {
        languages: CONFIG,
        needle: "verify=false",
        algorithm: "TLS verification disabled",
        weak: true,
        pqc: false,
        finding: "source_insecure_verification",
        title: "TLS verification disabled in configuration",
        severity: Severity::High,
    },
    Pattern {
        languages: CONFIG,
        needle: "verify = false",
        algorithm: "TLS verification disabled",
        weak: true,
        pqc: false,
        finding: "source_insecure_verification",
        title: "TLS verification disabled in configuration",
        severity: Severity::High,
    },
    Pattern {
        languages: CONFIG,
        needle: "-skipcertificatecheck",
        algorithm: "TLS verification disabled",
        weak: true,
        pqc: false,
        finding: "source_insecure_verification",
        title: "TLS verification disabled in PowerShell",
        severity: Severity::High,
    },
    Pattern {
        languages: CONFIG,
        needle: "servercertificatevalidationcallback",
        algorithm: "TLS verification override",
        weak: true,
        pqc: false,
        finding: "source_insecure_verification",
        title: "Certificate validation callback in PowerShell/.NET",
        severity: Severity::Medium,
    },
    Pattern {
        languages: CONFIG,
        needle: "tlsv1.0",
        algorithm: "TLS 1.0",
        weak: true,
        pqc: false,
        finding: "source_legacy_tls",
        title: "Legacy TLS 1.0 configured",
        severity: Severity::High,
    },
    Pattern {
        languages: CONFIG,
        needle: "tls 1.0",
        algorithm: "TLS 1.0",
        weak: true,
        pqc: false,
        finding: "source_legacy_tls",
        title: "Legacy TLS 1.0 configured",
        severity: Severity::High,
    },
    Pattern {
        languages: CONFIG,
        needle: "sslv2",
        algorithm: "SSLv2",
        weak: true,
        pqc: false,
        finding: "source_sslv2",
        title: "SSLv2 configured",
        severity: Severity::Critical,
    },
    Pattern {
        languages: CONFIG,
        needle: "curl -k",
        algorithm: "TLS verification disabled",
        weak: true,
        pqc: false,
        finding: "source_insecure_verification",
        title: "curl certificate verification disabled",
        severity: Severity::High,
    },
    Pattern {
        languages: CONFIG,
        needle: "aes_encrypt",
        algorithm: "AES (database)",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: CONFIG,
        needle: "dbms_crypto",
        algorithm: "Oracle DBMS_CRYPTO",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: CONFIG,
        needle: "pgcrypto",
        algorithm: "PostgreSQL pgcrypto",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: CONFIG,
        needle: "system.security.cryptography",
        algorithm: ".NET cryptography",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: CONFIG,
        needle: "convertto-securestring",
        algorithm: "PowerShell secure string",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: CONFIG,
        needle: "bouncycastle",
        algorithm: "Bouncy Castle",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: &[Language::Rust],
        needle: "ring::",
        algorithm: "ring",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: &[Language::Rust],
        needle: "rustls",
        algorithm: "rustls",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: &[Language::Rust],
        needle: "ed25519_dalek",
        algorithm: "ed25519-dalek",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: &[Language::Rust],
        needle: "rsa::",
        algorithm: "Rust RSA",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: &[Language::Go],
        needle: "crypto/tls",
        algorithm: "Go crypto/tls",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: &[Language::Go],
        needle: "crypto/x509",
        algorithm: "Go crypto/x509",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: &[Language::Go],
        needle: "golang.org/x/crypto",
        algorithm: "Go x/crypto",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: JVM,
        needle: "javax.crypto",
        algorithm: "Java Cryptography Extension",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: JVM,
        needle: "java.security",
        algorithm: "Java Security",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: JVM,
        needle: "keystore",
        algorithm: "Java KeyStore",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: JVM,
        needle: "securerandom",
        algorithm: "Java SecureRandom",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: &[Language::CSharp],
        needle: "aesgcm",
        algorithm: ".NET AES-GCM",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: &[Language::CSharp],
        needle: "rsa.create",
        algorithm: ".NET RSA",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: APPLE,
        needle: "cryptokit",
        algorithm: "Apple CryptoKit",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: APPLE,
        needle: "seckey",
        algorithm: "Apple SecKey",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: WEB,
        needle: "webcrypto",
        algorithm: "Web Crypto",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: WEB,
        needle: "subtle.digest",
        algorithm: "Web Crypto SubtleCrypto",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: WEB,
        needle: "node:crypto",
        algorithm: "Node crypto",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: &[Language::Shell],
        needle: "ssh-keygen",
        algorithm: "OpenSSH key tool",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: &[Language::Shell],
        needle: "gpg",
        algorithm: "GnuPG",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: ALL,
        needle: "md5",
        algorithm: "MD5",
        weak: true,
        pqc: false,
        finding: "source_md5",
        title: "MD5 usage in source",
        severity: Severity::High,
    },
    Pattern {
        languages: ALL,
        needle: "sha1",
        algorithm: "SHA-1",
        weak: true,
        pqc: false,
        finding: "source_sha1",
        title: "SHA-1 usage in source",
        severity: Severity::High,
    },
    Pattern {
        languages: ALL,
        needle: "sha-1",
        algorithm: "SHA-1",
        weak: true,
        pqc: false,
        finding: "source_sha1",
        title: "SHA-1 usage in source",
        severity: Severity::High,
    },
    Pattern {
        languages: ALL,
        needle: "rc4",
        algorithm: "RC4",
        weak: true,
        pqc: false,
        finding: "source_rc4",
        title: "RC4 usage in source",
        severity: Severity::Critical,
    },
    Pattern {
        languages: ALL,
        needle: "3des",
        algorithm: "3DES",
        weak: true,
        pqc: false,
        finding: "source_3des",
        title: "3DES usage in source",
        severity: Severity::High,
    },
    Pattern {
        languages: ALL,
        needle: "des_",
        algorithm: "DES",
        weak: true,
        pqc: false,
        finding: "source_des",
        title: "DES usage in source",
        severity: Severity::High,
    },
    Pattern {
        languages: ALL,
        needle: "ecb",
        algorithm: "AES-ECB",
        weak: true,
        pqc: false,
        finding: "source_ecb",
        title: "ECB mode usage in source",
        severity: Severity::High,
    },
    Pattern {
        languages: ALL,
        needle: "sslv3",
        algorithm: "SSLv3",
        weak: true,
        pqc: false,
        finding: "source_sslv3",
        title: "SSLv3 usage in source",
        severity: Severity::Critical,
    },
    Pattern {
        languages: ALL,
        needle: "tlsv1_method",
        algorithm: "TLS 1.0/1.1",
        weak: true,
        pqc: false,
        finding: "source_tlsv1",
        title: "Legacy TLS version in source",
        severity: Severity::High,
    },
    Pattern {
        languages: ALL,
        needle: "tlsv1_1",
        algorithm: "TLS 1.1",
        weak: true,
        pqc: false,
        finding: "source_tlsv1",
        title: "Legacy TLS version in source",
        severity: Severity::High,
    },
    Pattern {
        languages: ALL,
        needle: "tlsv1.1",
        algorithm: "TLS 1.1",
        weak: true,
        pqc: false,
        finding: "source_tlsv1",
        title: "Legacy TLS version in source",
        severity: Severity::High,
    },
    Pattern {
        languages: ALL,
        needle: "protocol_tlsv1",
        algorithm: "TLS 1.0",
        weak: true,
        pqc: false,
        finding: "source_tlsv1",
        title: "Legacy TLS version in source",
        severity: Severity::High,
    },
    Pattern {
        languages: ALL,
        needle: "versiontls10",
        algorithm: "TLS 1.0",
        weak: true,
        pqc: false,
        finding: "source_tlsv1",
        title: "Legacy TLS version in source",
        severity: Severity::High,
    },
    Pattern {
        languages: ALL,
        needle: "versiontls11",
        algorithm: "TLS 1.1",
        weak: true,
        pqc: false,
        finding: "source_tlsv1",
        title: "Legacy TLS version in source",
        severity: Severity::High,
    },
    Pattern {
        languages: ALL,
        needle: "aes",
        algorithm: "AES",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: ALL,
        needle: "sha256",
        algorithm: "SHA-256",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: ALL,
        needle: "sha384",
        algorithm: "SHA-384",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: ALL,
        needle: "sha512",
        algorithm: "SHA-512",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: ALL,
        needle: "chacha20",
        algorithm: "ChaCha20",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: ALL,
        needle: "poly1305",
        algorithm: "Poly1305",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: ALL,
        needle: "hmac",
        algorithm: "HMAC",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: ALL,
        needle: "pbkdf2",
        algorithm: "PBKDF2",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: ALL,
        needle: "argon2",
        algorithm: "Argon2",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: ALL,
        needle: "bcrypt",
        algorithm: "bcrypt",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: ALL,
        needle: "scrypt",
        algorithm: "scrypt",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: ALL,
        needle: "hkdf",
        algorithm: "HKDF",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: ALL,
        needle: "ed25519",
        algorithm: "Ed25519",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: ALL,
        needle: "x25519",
        algorithm: "X25519",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: ALL,
        needle: "mlkem",
        algorithm: "ML-KEM",
        weak: false,
        pqc: true,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: ALL,
        needle: "ml-kem",
        algorithm: "ML-KEM",
        weak: false,
        pqc: true,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: ALL,
        needle: "ml_kem",
        algorithm: "ML-KEM",
        weak: false,
        pqc: true,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: ALL,
        needle: "mldsa",
        algorithm: "ML-DSA",
        weak: false,
        pqc: true,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: ALL,
        needle: "ml-dsa",
        algorithm: "ML-DSA",
        weak: false,
        pqc: true,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: ALL,
        needle: "ml_dsa",
        algorithm: "ML-DSA",
        weak: false,
        pqc: true,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: ALL,
        needle: "slhdsa",
        algorithm: "SLH-DSA",
        weak: false,
        pqc: true,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: ALL,
        needle: "slh-dsa",
        algorithm: "SLH-DSA",
        weak: false,
        pqc: true,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: ALL,
        needle: "slh_dsa",
        algorithm: "SLH-DSA",
        weak: false,
        pqc: true,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: SYSTEMS,
        needle: "evp_pkey",
        algorithm: "OpenSSL EVP",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: SYSTEMS,
        needle: "ssl_ctx_set_cipher_list",
        algorithm: "OpenSSL cipher policy",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: JVM,
        needle: "messagedigest",
        algorithm: "Java MessageDigest",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: JVM,
        needle: "cipher.getinstance",
        algorithm: "Java Cipher",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: JVM,
        needle: "keypairgenerator",
        algorithm: "Java KeyPairGenerator",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: DYNAMIC,
        needle: "hashlib",
        algorithm: "Python hashlib",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: DYNAMIC,
        needle: "cryptography.hazmat",
        algorithm: "Python cryptography",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: WEB,
        needle: "createcipheriv",
        algorithm: "Node crypto Cipher",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: WEB,
        needle: "createhash",
        algorithm: "Node crypto Hash",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: ZIG,
        needle: "std.crypto",
        algorithm: "Zig std.crypto",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: ZIG,
        needle: "crypto.kem",
        algorithm: "Zig crypto.kem",
        weak: false,
        pqc: true,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: PERL,
        needle: "net::ssleay",
        algorithm: "Perl Net::SSLeay",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: PERL,
        needle: "io::socket::ssl",
        algorithm: "Perl IO::Socket::SSL",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: LUA,
        needle: "resty.openssl",
        algorithm: "Lua resty.openssl",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: LUA,
        needle: "luaossl",
        algorithm: "Lua luaossl",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: HASKELL,
        needle: "crypto.hash",
        algorithm: "Haskell Crypto.Hash",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: HASKELL,
        needle: "cryptonite",
        algorithm: "Haskell cryptonite",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: OCAML,
        needle: "mirage_crypto",
        algorithm: "OCaml mirage-crypto",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: OCAML,
        needle: "cryptokit",
        algorithm: "OCaml Cryptokit",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: ELIXIR,
        needle: ":crypto",
        algorithm: "Elixir :crypto",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: ELIXIR,
        needle: ":public_key",
        algorithm: "Elixir :public_key",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: ERLANG,
        needle: "crypto:",
        algorithm: "Erlang crypto",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: ERLANG,
        needle: "public_key:",
        algorithm: "Erlang public_key",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: DART,
        needle: "package:crypto",
        algorithm: "Dart package:crypto",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: DART,
        needle: "pointycastle",
        algorithm: "Dart PointyCastle",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: OBJECTIVE_C,
        needle: "commoncrypto",
        algorithm: "Objective-C CommonCrypto",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: OBJECTIVE_C,
        needle: "cc_crypt",
        algorithm: "Objective-C CCCrypt",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: ADA,
        needle: "gnatcrypto",
        algorithm: "Ada GNATcrypto",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: FORTRAN,
        needle: "openssl",
        algorithm: "Fortran OpenSSL",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: SCHEME,
        needle: "openssl",
        algorithm: "Scheme OpenSSL",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
    Pattern {
        languages: SCHEME,
        needle: "gnutls",
        algorithm: "Scheme GnuTLS",
        weak: false,
        pqc: false,
        finding: "",
        title: "",
        severity: Severity::Info,
    },
];

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )]

    use super::{Confidence, Language, audit_source_paths};
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir() -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("sk3w3r-code-{stamp}"));
        fs::create_dir(&path).unwrap();
        path
    }

    #[test]
    fn inventories_language_patterns_and_findings() {
        let root = temp_dir();
        fs::write(
            root.join("a.rs"),
            "use sha1::Sha1;\nlet c = Aes256Gcm::new();\nlet k = ml_kem::keygen();\n",
        )
        .unwrap();
        fs::write(
            root.join("b.py"),
            "import hashlib\nhashlib.md5(b'x')\nfrom cryptography.hazmat.primitives.asymmetric import ed25519\n",
        )
        .unwrap();
        fs::write(root.join("c.c"), "EVP_sha1();\nEVP_aes_256_gcm();\n").unwrap();
        fs::write(
            root.join("d.java"),
            "MessageDigest.getInstance(\"SHA-1\");\nCipher.getInstance(\"AES/ECB/PKCS5Padding\");\n",
        )
        .unwrap();
        let audit = audit_source_paths(std::slice::from_ref(&root)).unwrap();
        assert_eq!(audit.files(), 4);
        assert!(
            audit
                .file_results()
                .iter()
                .any(|file| file.language() == Language::Rust)
        );
        assert!(
            audit
                .file_results()
                .iter()
                .any(|file| file.language() == Language::Python)
        );
        assert!(audit.file_results().iter().any(|file| {
            file.findings()
                .iter()
                .any(|finding| finding.code() == "source_md5")
        }));
        assert!(audit.file_results().iter().any(|file| {
            file.findings()
                .iter()
                .any(|finding| finding.code() == "source_sha1")
        }));
        assert!(audit.file_results().iter().any(|file| {
            file.findings()
                .iter()
                .any(|finding| finding.code() == "source_ecb")
        }));
        assert!(
            audit
                .file_results()
                .iter()
                .any(|file| file.matches().iter().any(super::CodeMatch::pqc))
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn resolves_constant_dataflow_into_crypto_calls() {
        let root = temp_dir();
        fs::write(
            root.join("flow.py"),
            "algorithm = \"MD5\"\ndigest = hashlib.new(algorithm)\n",
        )
        .unwrap();
        fs::write(
            root.join("chain.js"),
            "const inner = 'md5';\nconst outer = inner;\ncrypto.createHash(outer);\n",
        )
        .unwrap();
        fs::write(
            root.join("good.py"),
            "algorithm = \"SHA-256\"\ndigest = hashlib.new(algorithm)\n",
        )
        .unwrap();
        fs::write(
            root.join("reassigned.py"),
            "algo = \"md5\"\nalgo = \"sha256\"\nhashlib.new(algo)\n",
        )
        .unwrap();
        let audit = audit_source_paths(std::slice::from_ref(&root)).unwrap();
        let file = |name: &str| {
            audit
                .file_results()
                .iter()
                .find(|file| file.path().file_name().is_some_and(|value| value == name))
                .unwrap()
        };
        let flow = file("flow.py");
        assert!(
            flow.findings()
                .iter()
                .any(|finding| finding.code() == "source_md5")
        );
        let resolved = flow
            .matches()
            .iter()
            .find(|entry| entry.semantic() && entry.pattern() == "md5")
            .unwrap();
        assert_eq!(resolved.line(), 2);
        assert_eq!(resolved.resolved_variable(), Some("algorithm"));
        assert_eq!(resolved.confidence(), Confidence::High);
        let chained = file("chain.js")
            .matches()
            .iter()
            .find(|entry| entry.semantic() && entry.pattern() == "md5")
            .unwrap();
        assert_eq!(chained.resolved_variable(), Some("outer"));
        assert!(
            !file("good.py")
                .findings()
                .iter()
                .any(|finding| finding.code() == "source_md5")
        );
        assert!(
            !file("reassigned.py")
                .matches()
                .iter()
                .any(|entry| entry.semantic() && entry.pattern() == "md5")
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn inventories_config_language_packs_and_negative_cases() {
        let root = temp_dir();
        fs::write(
            root.join("policy.yaml"),
            "tls:\n  minVersion: TLSv1.0\n  insecureSkipVerify: true\n",
        )
        .unwrap();
        fs::write(
            root.join("query.sql"),
            "SELECT pgcrypto, aes_encrypt(data);\n",
        )
        .unwrap();
        fs::write(
            root.join("deploy.ps1"),
            "$c = [System.Security.Cryptography.SHA1]::Create(); Invoke-WebRequest -SkipCertificateCheck\n",
        )
        .unwrap();
        fs::write(root.join("main.tf"), "min_version = \"TLSv1.0\"\n").unwrap();
        fs::write(
            root.join("pom.xml"),
            "<project><dependency><artifactId>bouncycastle</artifactId></dependency></project>\n",
        )
        .unwrap();
        fs::write(
            root.join("good.yaml"),
            "minVersion: TLSv1.3\nverify: true\n",
        )
        .unwrap();
        fs::write(root.join("good.sql"), "SELECT sha256(data);\n").unwrap();
        let audit = audit_source_paths(std::slice::from_ref(&root)).unwrap();
        assert_eq!(audit.files(), 7);
        for language in [
            Language::Yaml,
            Language::Sql,
            Language::PowerShell,
            Language::Hcl,
            Language::Xml,
        ] {
            assert!(
                audit
                    .file_results()
                    .iter()
                    .any(|file| file.language() == language),
                "missing {language:?}"
            );
        }
        assert!(audit.file_results().iter().any(|file| {
            file.findings()
                .iter()
                .any(|finding| finding.code() == "source_insecure_verification")
        }));
        assert!(audit.file_results().iter().any(|file| {
            file.findings()
                .iter()
                .any(|finding| finding.code() == "source_legacy_tls")
        }));
        assert!(audit.file_results().iter().any(|file| {
            file.findings()
                .iter()
                .any(|finding| finding.code() == "source_sha1")
        }));
        assert!(
            audit
                .file_results()
                .iter()
                .filter(
                    |file| file.path().ends_with("good.yaml") || file.path().ends_with("good.sql")
                )
                .all(|file| file.findings().is_empty())
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn inventories_extended_language_packs() {
        let root = temp_dir();
        let samples = [
            ("a.zig", "const c = std.crypto.hash;\n"),
            ("b.pl", "use IO::Socket::SSL;\n"),
            ("c.lua", "local openssl = require(\"resty.openssl\")\n"),
            ("d.hs", "import Crypto.Hash\n"),
            ("e.ml", "Mirage_crypto.random\n"),
            ("f.ex", ":crypto.hash(:sha256, data)\n"),
            ("g.erl", "crypto:hash(sha256, Data).\n"),
            ("h.dart", "import 'package:crypto/crypto.dart';\n"),
            (
                "i.m",
                "CCCrypt(kCCEncrypt, kCCAlgorithmAES, 0, key, 32, iv, data, len, out, &outLen);\n",
            ),
            ("j.adb", "GNATCrypto.Hash;\n"),
            ("k.f90", "use openssl\n"),
            ("l.cob", "CALL \"MD5\" USING DATA.\n"),
            ("m.scm", "(use-modules (gnutls))\n"),
        ];
        for (name, content) in samples {
            fs::write(root.join(name), content).unwrap();
        }
        let audit = audit_source_paths(std::slice::from_ref(&root)).unwrap();
        assert_eq!(audit.files(), 13);
        for language in [
            Language::Zig,
            Language::Perl,
            Language::Lua,
            Language::Haskell,
            Language::OCaml,
            Language::Elixir,
            Language::Erlang,
            Language::Dart,
            Language::ObjectiveC,
            Language::Ada,
            Language::Fortran,
            Language::Cobol,
            Language::Scheme,
        ] {
            assert!(
                audit
                    .file_results()
                    .iter()
                    .any(|file| file.language() == language),
                "missing {language:?}"
            );
        }
        assert!(audit.file_results().iter().any(|file| {
            file.findings()
                .iter()
                .any(|finding| finding.code() == "source_md5")
        }));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn tracks_positive_and_negative_crypto_api_coverage() {
        let root = temp_dir();
        let positives = [
            ("a.c", "EVP_PKEY_CTX_new(ctx, engine);\n"),
            ("b.rs", "use ring::aead;\n"),
            ("c.go", "import \"crypto/tls\"\n"),
            ("d.java", "Cipher.getInstance(\"AES/GCM/NoPadding\");\n"),
            (
                "e.py",
                "from cryptography.hazmat.primitives import hashes\n",
            ),
            ("f.js", "crypto.subtle.digest('SHA-256', data);\n"),
            ("g.yaml", "insecureSkipVerify: true\n"),
        ];
        for (name, content) in positives {
            fs::write(root.join(name), content).unwrap();
        }
        let negatives = [
            ("good.c", "int total = 1 + 2;\n"),
            ("good.py", "print(\"hello\")\n"),
            ("good.go", "fmt.Println(\"hi\")\n"),
            ("good.yaml", "minVersion: TLSv1.3\nverify: true\n"),
        ];
        for (name, content) in negatives {
            fs::write(root.join(name), content).unwrap();
        }
        let audit = audit_source_paths(std::slice::from_ref(&root)).unwrap();
        assert_eq!(audit.files(), 11);
        for language in [
            Language::C,
            Language::Rust,
            Language::Go,
            Language::Java,
            Language::Python,
            Language::JavaScript,
            Language::Yaml,
        ] {
            assert!(
                audit
                    .file_results()
                    .iter()
                    .any(|file| file.language() == language && !file.matches().is_empty()),
                "missing positive matches for {language:?}"
            );
        }
        assert!(audit.file_results().iter().any(|file| {
            file.findings()
                .iter()
                .any(|finding| finding.code() == "source_insecure_verification")
        }));
        assert!(
            audit
                .file_results()
                .iter()
                .filter(|file| file
                    .path()
                    .file_name()
                    .is_some_and(|name| { name.to_string_lossy().starts_with("good.") }))
                .all(|file| file.matches().is_empty() && file.findings().is_empty())
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn has_per_language_positive_and_negative_cases() {
        let root = temp_dir();
        let positives = [
            ("a.zig", "const c = std.crypto.hash;\n"),
            ("b.pl", "use IO::Socket::SSL;\n"),
            ("c.lua", "local ssl = require(\"resty.openssl\")\n"),
            ("d.hs", "import Crypto.Hash\n"),
            ("e.ml", "Mirage_crypto.random\n"),
            ("f.ex", ":crypto.hash(:sha256, data)\n"),
            ("g.erl", "crypto:hash(sha256, Data).\n"),
            ("h.dart", "import 'package:crypto/crypto.dart';\n"),
            (
                "i.m",
                "CCCrypt(kCCEncrypt, kCCAlgorithmAES, 0, key, 32, iv, data, len, out, &outLen);\n",
            ),
            ("j.adb", "GNATCrypto.Hash;\n"),
            ("k.f90", "use openssl\n"),
            ("l.cob", "CALL \"MD5\" USING DATA.\n"),
            ("m.scm", "(use-modules (gnutls))\n"),
        ];
        for (name, content) in positives {
            fs::write(root.join(name), content).unwrap();
        }
        let negatives = [
            ("good.zig", "const x = 1;\n"),
            ("good.pl", "use strict;\n"),
            ("good.lua", "local x = 1\n"),
            ("good.hs", "main = putStrLn \"hi\"\n"),
            ("good.ml", "let x = 1\n"),
            ("good.ex", "IO.puts(\"hi\")\n"),
            ("good.erl", "io:format(\"hi\").\n"),
            ("good.dart", "void main() { print(\"hi\"); }\n"),
            ("good.m", "int main(void) { return 0; }\n"),
            ("good.adb", "procedure Main is begin null; end Main;\n"),
            ("good.f90", "program main\nend program main\n"),
            ("good.cob", "DISPLAY \"HI\".\n"),
            ("good.scm", "(display \"hi\")\n"),
        ];
        for (name, content) in negatives {
            fs::write(root.join(name), content).unwrap();
        }
        let audit = audit_source_paths(std::slice::from_ref(&root)).unwrap();
        assert_eq!(audit.files(), 26);
        assert!(
            audit
                .file_results()
                .iter()
                .filter(|file| !file.path().to_string_lossy().contains("good."))
                .all(|file| !file.matches().is_empty())
        );
        assert!(
            audit
                .file_results()
                .iter()
                .filter(|file| file.path().to_string_lossy().contains("good."))
                .all(|file| file.matches().is_empty() && file.findings().is_empty())
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn skips_vendor_trees_and_unknown_extensions() {
        let root = temp_dir();
        fs::create_dir(root.join("node_modules")).unwrap();
        fs::write(
            root.join("node_modules").join("a.js"),
            "crypto.createHash('md5')",
        )
        .unwrap();
        fs::write(root.join("README.txt"), "md5").unwrap();
        let audit = audit_source_paths(std::slice::from_ref(&root)).unwrap();
        assert_eq!(audit.files(), 0);
        fs::remove_dir_all(root).unwrap();
    }
}
