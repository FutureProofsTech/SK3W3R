//! Bounded ELF/PE/Mach-O binary inventory.
//!
//! Headers, section/load-command tables, signing-directory presence, and
//! printable crypto markers are inventoried. No code is executed or loaded.

use crate::risk::Severity;

/// Maximum binary size.
pub const MAX_BINARY_FILE_BYTES: usize = 256 * 1024 * 1024;
/// Maximum sections retained.
pub const MAX_BINARY_SECTIONS: usize = 256;
/// Maximum crypto markers retained per class.
pub const MAX_BINARY_MARKERS: usize = 256;
/// Maximum load commands traversed.
pub const MAX_BINARY_LOAD_COMMANDS: usize = 4_096;

const CRYPTO_LIBRARIES: &[&str] = &[
    "libcrypto",
    "libssl",
    "libsodium",
    "libgcrypt",
    "libnss3",
    "libgnutls",
    "libmbedtls",
    "libmbedcrypto",
    "libwolfssl",
    "libboringssl",
    "bcrypt.dll",
    "ncrypt.dll",
    "crypt32.dll",
    "secur32.dll",
    "openssl",
];

const CRYPTO_SYMBOLS: &[&str] = &[
    "EVP_", "RSA_", "EC_KEY", "ECDSA_", "ED25519", "Ed25519", "AES_", "SHA256_", "SHA1_", "HMAC_",
    "SSL_CTX", "X509_", "BCrypt", "NCrypt", "CryptGen", "SecKey", "SecItem", "PKCS7_",
];

const LEGACY_MARKERS: &[&str] = &["MD5_", "RC4", "DES_", "SHA1_", "SSLv3", "TLSv1_0"];

/// Binary inventory failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum BinaryError {
    /// The binary framing is malformed.
    Invalid,
    /// The format is not ELF, PE, or Mach-O.
    Unsupported,
    /// A cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for BinaryError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid => formatter.write_str("invalid binary artifact"),
            Self::Unsupported => formatter.write_str("unsupported binary format"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for BinaryError {}

/// Detected binary format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BinaryKind {
    /// 32-bit ELF.
    Elf32,
    /// 64-bit ELF.
    Elf64,
    /// 32-bit PE.
    Pe32,
    /// 64-bit PE.
    Pe32Plus,
    /// 32-bit Mach-O.
    MachO32,
    /// 64-bit Mach-O.
    MachO64,
    /// Universal/fat Mach-O.
    MachOFat,
}

impl BinaryKind {
    /// Returns the stable name.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Elf32 | Self::Elf64 => "elf",
            Self::Pe32 | Self::Pe32Plus => "pe",
            Self::MachO32 | Self::MachO64 | Self::MachOFat => "mach-o",
        }
    }

    /// Returns the bit width when known.
    #[inline]
    #[must_use]
    pub const fn bits(self) -> Option<u8> {
        match self {
            Self::Elf32 | Self::Pe32 | Self::MachO32 => Some(32),
            Self::Elf64 | Self::Pe32Plus | Self::MachO64 => Some(64),
            Self::MachOFat => None,
        }
    }
}

/// One binary-specific finding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct BinaryFinding {
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
}

impl BinaryFinding {
    /// Returns the stable code.
    #[inline]
    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.code
    }

    /// Returns the title.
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

    /// Returns the detail.
    #[inline]
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

/// Parsed binary inventory.
#[derive(Debug)]
#[non_exhaustive]
pub struct BinaryAudit {
    kind: BinaryKind,
    arch: String,
    endian: &'static str,
    sections: Vec<String>,
    signed: Option<bool>,
    exec_stack: Option<bool>,
    crypto_libraries: Vec<String>,
    crypto_symbols: Vec<String>,
    legacy_markers: Vec<String>,
    findings: Vec<BinaryFinding>,
}

impl BinaryAudit {
    /// Returns the format kind.
    #[inline]
    #[must_use]
    pub const fn kind(&self) -> BinaryKind {
        self.kind
    }

    /// Returns the architecture name.
    #[inline]
    #[must_use]
    pub fn arch(&self) -> &str {
        &self.arch
    }

    /// Returns `little` or `big`.
    #[inline]
    #[must_use]
    pub const fn endian(&self) -> &'static str {
        self.endian
    }

    /// Returns section or load-command names.
    #[inline]
    #[must_use]
    pub fn sections(&self) -> &[String] {
        &self.sections
    }

    /// Returns signing-directory/code-signature presence when meaningful.
    #[inline]
    #[must_use]
    pub const fn signed(&self) -> Option<bool> {
        self.signed
    }

    /// Returns ELF `PT_GNU_STACK` executable status when present.
    #[inline]
    #[must_use]
    pub const fn exec_stack(&self) -> Option<bool> {
        self.exec_stack
    }

    /// Returns detected crypto library markers.
    #[inline]
    #[must_use]
    pub fn crypto_libraries(&self) -> &[String] {
        &self.crypto_libraries
    }

    /// Returns detected crypto API markers.
    #[inline]
    #[must_use]
    pub fn crypto_symbols(&self) -> &[String] {
        &self.crypto_symbols
    }

    /// Returns legacy crypto markers.
    #[inline]
    #[must_use]
    pub fn legacy_markers(&self) -> &[String] {
        &self.legacy_markers
    }

    /// Returns findings.
    #[inline]
    #[must_use]
    pub fn findings(&self) -> &[BinaryFinding] {
        &self.findings
    }
}

/// Inventories one ELF, PE, or Mach-O binary.
///
/// # Errors
///
/// Returns [`BinaryError`] for malformed headers, unsupported format, or a cap
/// violation.
#[inline]
#[allow(clippy::too_many_lines)] // Format dispatch and string inventory.
#[must_use = "the result must be handled"]
pub fn audit_binary(data: &[u8]) -> Result<BinaryAudit, BinaryError> {
    if data.len() > MAX_BINARY_FILE_BYTES {
        return Err(BinaryError::LimitExceeded("binary artifact"));
    }
    let (kind, arch, endian, sections, signed, exec_stack) = if data.starts_with(b"\x7fELF") {
        parse_elf(data)?
    } else if data.starts_with(b"MZ") {
        parse_pe(data)?
    } else if is_macho(data) {
        parse_macho(data)?
    } else {
        return Err(BinaryError::Unsupported);
    };
    let (crypto_libraries, crypto_symbols, legacy_markers) = scan_markers(data)?;
    let mut findings = Vec::new();
    if exec_stack == Some(true) {
        findings.push(finding(
            "elf_executable_stack",
            "ELF stack is executable",
            Severity::Medium,
            "PT_GNU_STACK requests executable stack mappings".to_owned(),
        ));
    }
    if signed == Some(false) && kind.as_str() == "pe" {
        findings.push(finding(
            "pe_unsigned",
            "PE image has no Authenticode security directory",
            Severity::Medium,
            "the certificate-table data directory is empty; signature presence is not verification"
                .to_owned(),
        ));
    }
    if signed == Some(false) && kind.as_str() == "mach-o" {
        findings.push(finding(
            "macho_unsigned",
            "Mach-O image has no code-signature load command",
            Severity::Medium,
            "LC_CODE_SIGNATURE is absent; signature presence is not verification".to_owned(),
        ));
    }
    if !legacy_markers.is_empty() {
        findings.push(finding(
            "binary_legacy_crypto_markers",
            "Binary references legacy crypto markers",
            Severity::Low,
            format!(
                "{} legacy marker(s) found: {}",
                legacy_markers.len(),
                legacy_markers.join(", ")
            ),
        ));
    }
    Ok(BinaryAudit {
        kind,
        arch,
        endian,
        sections,
        signed,
        exec_stack,
        crypto_libraries,
        crypto_symbols,
        legacy_markers,
        findings,
    })
}

type Parsed = (
    BinaryKind,
    String,
    &'static str,
    Vec<String>,
    Option<bool>,
    Option<bool>,
);

#[allow(clippy::too_many_lines)] // ELF header, sections, and stack parsing.
fn parse_elf(data: &[u8]) -> Result<Parsed, BinaryError> {
    let class = *data.get(4).ok_or(BinaryError::Invalid)?;
    let encoding = *data.get(5).ok_or(BinaryError::Invalid)?;
    let little = match encoding {
        1 => true,
        2 => false,
        _ => return Err(BinaryError::Invalid),
    };
    let (kind, bits) = match class {
        1 => (BinaryKind::Elf32, 32_u8),
        2 => (BinaryKind::Elf64, 64_u8),
        _ => return Err(BinaryError::Invalid),
    };
    let machine = read_u16(data, 18, little)?;
    let arch = format!("{}-{}", elf_machine(machine), bits);
    let endian = if little { "little" } else { "big" };
    let (shoff, shentsize, shnum, shstrndx, phoff, phentsize, phnum) = if bits == 64 {
        (
            read_u64(data, 40, little)?,
            read_u16(data, 58, little)?,
            read_u16(data, 60, little)?,
            read_u16(data, 62, little)?,
            read_u64(data, 32, little)?,
            read_u16(data, 54, little)?,
            read_u16(data, 56, little)?,
        )
    } else {
        (
            u64::from(read_u32(data, 32, little)?),
            read_u16(data, 46, little)?,
            read_u16(data, 48, little)?,
            read_u16(data, 50, little)?,
            u64::from(read_u32(data, 28, little)?),
            read_u16(data, 42, little)?,
            read_u16(data, 44, little)?,
        )
    };
    let exec_stack = parse_elf_stack(data, phoff, phentsize, phnum, bits, little)?;
    let mut sections = Vec::new();
    let section_count = usize::from(shnum);
    if section_count > MAX_BINARY_SECTIONS {
        return Err(BinaryError::LimitExceeded("binary section"));
    }
    let table = usize::try_from(shoff).map_err(|_error| BinaryError::Invalid)?;
    let entry_size = usize::from(shentsize);
    let minimum = if bits == 64 { 64 } else { 40 };
    if section_count > 0 && entry_size < minimum {
        return Err(BinaryError::Invalid);
    }
    let string_section = usize::from(shstrndx);
    let mut string_offset = 0_usize;
    let mut string_size = 0_usize;
    for index in 0..section_count {
        let base = table
            .checked_add(index.checked_mul(entry_size).ok_or(BinaryError::Invalid)?)
            .ok_or(BinaryError::Invalid)?;
        let (name_offset, offset, size) = if bits == 64 {
            (
                read_u32(data, base, little)?,
                read_u64(
                    data,
                    base.checked_add(24).ok_or(BinaryError::Invalid)?,
                    little,
                )?,
                read_u64(
                    data,
                    base.checked_add(32).ok_or(BinaryError::Invalid)?,
                    little,
                )?,
            )
        } else {
            (
                read_u32(data, base, little)?,
                u64::from(read_u32(
                    data,
                    base.checked_add(16).ok_or(BinaryError::Invalid)?,
                    little,
                )?),
                u64::from(read_u32(
                    data,
                    base.checked_add(20).ok_or(BinaryError::Invalid)?,
                    little,
                )?),
            )
        };
        if index == string_section {
            string_offset = usize::try_from(offset).map_err(|_error| BinaryError::Invalid)?;
            string_size = usize::try_from(size).map_err(|_error| BinaryError::Invalid)?;
        }
        if sections.len() < MAX_BINARY_SECTIONS {
            sections.push(format!("#{name_offset}"));
        }
    }
    if string_size > 0 {
        let strings = data
            .get(string_offset..string_offset.saturating_add(string_size))
            .ok_or(BinaryError::Invalid)?;
        for (index, section) in sections.iter_mut().enumerate() {
            let _ = index;
            if let Some(raw) = section.strip_prefix('#') {
                if let Ok(offset) = raw.parse::<usize>() {
                    if let Some(name) = c_string(strings, offset) {
                        *section = name;
                    }
                }
            }
        }
    }
    Ok((kind, arch, endian, sections, None, exec_stack))
}

fn parse_elf_stack(
    data: &[u8],
    phoff: u64,
    phentsize: u16,
    phnum: u16,
    bits: u8,
    little: bool,
) -> Result<Option<bool>, BinaryError> {
    let count = usize::from(phnum);
    if count == 0 {
        return Ok(None);
    }
    let table = usize::try_from(phoff).map_err(|_error| BinaryError::Invalid)?;
    let entry_size = usize::from(phentsize);
    let minimum = if bits == 64 { 56 } else { 32 };
    if entry_size < minimum {
        return Err(BinaryError::Invalid);
    }
    for index in 0..count {
        let base = table
            .checked_add(index.checked_mul(entry_size).ok_or(BinaryError::Invalid)?)
            .ok_or(BinaryError::Invalid)?;
        let kind = read_u32(data, base, little)?;
        if kind == 0x6474_e551 {
            let flags = if bits == 64 {
                read_u64(
                    data,
                    base.checked_add(4).ok_or(BinaryError::Invalid)?,
                    little,
                )?
            } else {
                u64::from(read_u32(
                    data,
                    base.checked_add(4).ok_or(BinaryError::Invalid)?,
                    little,
                )?)
            };
            return Ok(Some(flags & 0x1 != 0));
        }
    }
    Ok(None)
}

fn parse_pe(data: &[u8]) -> Result<Parsed, BinaryError> {
    let pe_offset =
        usize::try_from(read_u32(data, 0x3c, true)?).map_err(|_error| BinaryError::Invalid)?;
    if data.get(pe_offset..pe_offset.saturating_add(4)) != Some(b"PE\0\0") {
        return Err(BinaryError::Invalid);
    }
    let coff = pe_offset.checked_add(4).ok_or(BinaryError::Invalid)?;
    let machine = read_u16(data, coff, true)?;
    let section_count = usize::from(read_u16(
        data,
        coff.checked_add(2).ok_or(BinaryError::Invalid)?,
        true,
    )?);
    let optional_size = usize::from(read_u16(
        data,
        coff.checked_add(16).ok_or(BinaryError::Invalid)?,
        true,
    )?);
    let optional = coff.checked_add(20).ok_or(BinaryError::Invalid)?;
    let magic = read_u16(data, optional, true)?;
    let (kind, bits, directory_offset) = match magic {
        0x10b => (BinaryKind::Pe32, 32_u8, 96_usize),
        0x20b => (BinaryKind::Pe32Plus, 64_u8, 112_usize),
        _ => return Err(BinaryError::Invalid),
    };
    let arch = format!("{}-{}", pe_machine(machine), bits);
    let signed = if optional_size >= directory_offset.saturating_add(40) {
        let entry = optional
            .checked_add(directory_offset)
            .and_then(|value| value.checked_add(4_usize.checked_mul(8)?))
            .ok_or(BinaryError::Invalid)?;
        let size = read_u32(
            data,
            entry.checked_add(4).ok_or(BinaryError::Invalid)?,
            true,
        )?;
        Some(size != 0)
    } else {
        Some(false)
    };
    let section_table = optional
        .checked_add(optional_size)
        .ok_or(BinaryError::Invalid)?;
    if section_count > MAX_BINARY_SECTIONS {
        return Err(BinaryError::LimitExceeded("binary section"));
    }
    let mut sections = Vec::new();
    for index in 0..section_count {
        let base = section_table
            .checked_add(index.checked_mul(40).ok_or(BinaryError::Invalid)?)
            .ok_or(BinaryError::Invalid)?;
        let name = data
            .get(base..base.saturating_add(8))
            .ok_or(BinaryError::Invalid)?;
        let name = name.split(|byte| *byte == 0).next().unwrap_or(name);
        sections.push(String::from_utf8_lossy(name).into_owned());
    }
    Ok((kind, arch, "little", sections, signed, None))
}

fn parse_macho(data: &[u8]) -> Result<Parsed, BinaryError> {
    let magic = read_u32(data, 0, true)?;
    if magic == 0xcafe_babe || magic == 0xbeba_feca {
        return Ok((
            BinaryKind::MachOFat,
            "universal".to_owned(),
            if magic == 0xcafe_babe {
                "big"
            } else {
                "little"
            },
            Vec::new(),
            Some(false),
            None,
        ));
    }
    let (bits, little, kind) = match magic {
        0xfeed_face => (32_u8, true, BinaryKind::MachO32),
        0xfeed_facf => (64_u8, true, BinaryKind::MachO64),
        0xcefa_edfe => (32_u8, false, BinaryKind::MachO32),
        0xcffa_edfe => (64_u8, false, BinaryKind::MachO64),
        _ => return Err(BinaryError::Unsupported),
    };
    let cpu = read_u32(data, 4, little)?;
    let command_count =
        usize::try_from(read_u32(data, 16, little)?).map_err(|_error| BinaryError::Invalid)?;
    if command_count > MAX_BINARY_LOAD_COMMANDS {
        return Err(BinaryError::LimitExceeded("binary load command"));
    }
    let header = if bits == 64 { 32 } else { 28 };
    let mut position = header;
    let mut sections = Vec::new();
    let mut signed = Some(false);
    for _ in 0..command_count {
        let command = read_u32(data, position, little)?;
        let size = usize::try_from(read_u32(
            data,
            position.checked_add(4).ok_or(BinaryError::Invalid)?,
            little,
        )?)
        .map_err(|_error| BinaryError::Invalid)?;
        if size < 8 {
            return Err(BinaryError::Invalid);
        }
        let body = data
            .get(position..position.checked_add(size).ok_or(BinaryError::Invalid)?)
            .ok_or(BinaryError::Invalid)?;
        match command {
            0x1d => {
                let size = read_u32(body, 12, little)?;
                signed = Some(size != 0);
            }
            0xc | 0x8000_0018 | 0x8000_001f | 0x8000_0023 => {
                let offset = usize::try_from(read_u32(body, 8, little)?)
                    .map_err(|_error| BinaryError::Invalid)?;
                if let Some(name) = c_string(body, offset) {
                    if sections.len() < MAX_BINARY_SECTIONS {
                        sections.push(name);
                    }
                }
            }
            _ => {}
        }
        position = position.checked_add(size).ok_or(BinaryError::Invalid)?;
    }
    Ok((
        kind,
        format!("{}-{}", macho_cpu(cpu), bits),
        if little { "little" } else { "big" },
        sections,
        signed,
        None,
    ))
}

type Markers = (Vec<String>, Vec<String>, Vec<String>);

fn scan_markers(data: &[u8]) -> Result<Markers, BinaryError> {
    let mut libraries = Vec::new();
    let mut symbols = Vec::new();
    let mut legacy = Vec::new();
    let mut position = 0_usize;
    while let Some(start) = data
        .get(position..)
        .and_then(|tail| tail.iter().position(|byte| is_printable(*byte)))
        .map(|index| position.saturating_add(index))
    {
        let mut end = start;
        while end < data.len() && data.get(end).is_some_and(|byte| is_printable(*byte)) {
            end = end.saturating_add(1);
        }
        let run = data.get(start..end).ok_or(BinaryError::Invalid)?;
        if run.len() >= 4 && run.len() <= 512 {
            let text = String::from_utf8_lossy(run);
            for marker in CRYPTO_LIBRARIES {
                if text
                    .to_ascii_lowercase()
                    .contains(&marker.to_ascii_lowercase())
                    && !libraries.iter().any(|value| value == marker)
                    && libraries.len() < MAX_BINARY_MARKERS
                {
                    libraries.push((*marker).to_owned());
                }
            }
            for marker in CRYPTO_SYMBOLS {
                if text.contains(marker)
                    && !symbols.iter().any(|value| value == marker)
                    && symbols.len() < MAX_BINARY_MARKERS
                {
                    symbols.push((*marker).to_owned());
                }
            }
            for marker in LEGACY_MARKERS {
                if text.contains(marker)
                    && !legacy.iter().any(|value| value == marker)
                    && legacy.len() < MAX_BINARY_MARKERS
                {
                    legacy.push((*marker).to_owned());
                }
            }
        }
        position = end.saturating_add(1);
        if position >= data.len() {
            break;
        }
    }
    Ok((libraries, symbols, legacy))
}

const fn is_printable(byte: u8) -> bool {
    byte >= 0x20 && byte <= 0x7e
}

#[allow(clippy::unnested_or_patterns)] // Four-byte magic alternatives.
fn is_macho(data: &[u8]) -> bool {
    matches!(
        data.get(..4),
        Some([0xfe, 0xed, 0xfa, 0xce | 0xcf])
            | Some([0xce | 0xcf, 0xfa, 0xed, 0xfe])
            | Some([0xca, 0xfe, 0xba, 0xbe])
            | Some([0xbe, 0xba, 0xfe, 0xca])
    )
}

fn c_string(data: &[u8], offset: usize) -> Option<String> {
    let tail = data.get(offset..)?;
    let end = tail.iter().position(|byte| *byte == 0)?;
    Some(String::from_utf8_lossy(tail.get(..end)?).into_owned())
}

const fn elf_machine(machine: u16) -> &'static str {
    match machine {
        3 => "x86",
        8 => "mips",
        20 => "ppc",
        21 => "ppc64",
        40 => "arm",
        62 => "x86_64",
        183 => "aarch64",
        243 => "riscv",
        _ => "unknown",
    }
}

const fn pe_machine(machine: u16) -> &'static str {
    match machine {
        0x014c => "x86",
        0x8664 => "x86_64",
        0x01c0 | 0x01c4 => "arm",
        0xaa64 => "aarch64",
        0x5032 | 0x5064 => "riscv",
        _ => "unknown",
    }
}

const fn macho_cpu(cpu: u32) -> &'static str {
    match cpu {
        7 => "x86",
        0x0100_0007 => "x86_64",
        12 => "arm",
        0x0100_000c => "arm64",
        18 => "ppc",
        0x0100_0012 => "ppc64",
        _ => "unknown",
    }
}

fn read_u16(data: &[u8], offset: usize, little: bool) -> Result<u16, BinaryError> {
    let bytes = data
        .get(offset..offset.checked_add(2).ok_or(BinaryError::Invalid)?)
        .ok_or(BinaryError::Invalid)?;
    let bytes: [u8; 2] = bytes.try_into().map_err(|_error| BinaryError::Invalid)?;
    Ok(if little {
        u16::from_le_bytes(bytes)
    } else {
        u16::from_be_bytes(bytes)
    })
}

fn read_u32(data: &[u8], offset: usize, little: bool) -> Result<u32, BinaryError> {
    let bytes = data
        .get(offset..offset.checked_add(4).ok_or(BinaryError::Invalid)?)
        .ok_or(BinaryError::Invalid)?;
    let bytes: [u8; 4] = bytes.try_into().map_err(|_error| BinaryError::Invalid)?;
    Ok(if little {
        u32::from_le_bytes(bytes)
    } else {
        u32::from_be_bytes(bytes)
    })
}

fn read_u64(data: &[u8], offset: usize, little: bool) -> Result<u64, BinaryError> {
    let bytes = data
        .get(offset..offset.checked_add(8).ok_or(BinaryError::Invalid)?)
        .ok_or(BinaryError::Invalid)?;
    let bytes: [u8; 8] = bytes.try_into().map_err(|_error| BinaryError::Invalid)?;
    Ok(if little {
        u64::from_le_bytes(bytes)
    } else {
        u64::from_be_bytes(bytes)
    })
}

const fn finding(
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
) -> BinaryFinding {
    BinaryFinding {
        code,
        title,
        severity,
        detail,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

    use super::{BinaryError, BinaryKind, audit_binary};

    #[test]
    fn inventories_elf_crypto_markers_and_exec_stack() {
        let audit = audit_binary(include_bytes!("../tests/fixtures/binary_test.elf")).expect("elf");
        assert!(matches!(audit.kind(), BinaryKind::Elf64));
        assert_eq!(audit.arch(), "x86_64-64");
        assert!(
            audit
                .crypto_libraries()
                .iter()
                .any(|value| value == "libcrypto")
        );
        assert!(audit.crypto_symbols().iter().any(|value| value == "EVP_"));
        assert!(audit.sections().iter().any(|value| value == ".shstrtab"));
        assert_eq!(audit.exec_stack(), Some(true));
        assert!(
            audit
                .findings()
                .iter()
                .any(|finding| finding.code() == "elf_executable_stack")
        );
    }

    #[test]
    fn inventories_pe_and_macho_signing_presence() {
        let pe = audit_binary(include_bytes!("../tests/fixtures/binary_test.exe")).expect("pe");
        assert!(matches!(pe.kind(), BinaryKind::Pe32Plus));
        assert_eq!(pe.arch(), "x86_64-64");
        assert_eq!(pe.signed(), Some(false));
        assert!(
            pe.findings()
                .iter()
                .any(|finding| finding.code() == "pe_unsigned")
        );

        let macho =
            audit_binary(include_bytes!("../tests/fixtures/binary_test.macho")).expect("macho");
        assert!(matches!(macho.kind(), BinaryKind::MachO64));
        assert_eq!(macho.arch(), "arm64-64");
        assert_eq!(macho.signed(), Some(true));
        assert!(
            macho
                .sections()
                .iter()
                .any(|value| value.contains("libssl"))
        );
    }

    #[test]
    fn rejects_unknown_binaries() {
        assert!(matches!(
            audit_binary(b"not a binary"),
            Err(BinaryError::Unsupported)
        ));
    }
}
