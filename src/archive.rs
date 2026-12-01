//! Bounded tar archive evidence import.
//!
//! Archive entries are classified in memory and never extracted to disk.
//! Certificate bundles and crypto configuration files reuse the local-host
//! analyzers and report virtual `archive!path` entries.

use std::path::{Path, PathBuf};

use crate::gzip::{self, GzipError};
use crate::host_audit::{
    HostCertificateFile, HostConfigFile, analyze_certificate_bundle, parse_config_file,
};
use crate::pki::{TrustStore, parse_certificate_bundle};
use crate::revocation::RevocationStore;
use crate::risk::RiskPolicy;

/// Maximum archive file size accepted by the CLI.
pub const MAX_ARCHIVE_FILE_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum tar entries traversed.
pub const MAX_ARCHIVE_ENTRIES: usize = 100_000;
/// Maximum nested archive depth.
pub const MAX_ARCHIVE_DEPTH: usize = 8;
/// Maximum bytes retained from one archive entry.
pub const MAX_ARCHIVE_ENTRY_BYTES: u64 = 8 * 1024 * 1024;
/// Maximum bytes classified across one archive.
pub const MAX_ARCHIVE_TOTAL_BYTES: u64 = 512 * 1024 * 1024;
/// Maximum decompressed tar bytes accepted from a gzip member.
pub const MAX_ARCHIVE_DECOMPRESSED_BYTES: usize = 256 * 1024 * 1024;

const BLOCK: usize = 512;
const HEADER_NAME: usize = 100;
const HEADER_PREFIX: usize = 345;
const HEADER_PREFIX_LEN: usize = 155;

/// Archive audit failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum ArchiveError {
    /// The tar framing is malformed.
    Invalid,
    /// The archive format or compression is unsupported.
    Unsupported(&'static str),
    /// A gzip/DEFLATE stream failed.
    Gzip(GzipError),
    /// A retention cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for ArchiveError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid => formatter.write_str("invalid tar archive"),
            Self::Unsupported(what) => write!(formatter, "unsupported archive format: {what}"),
            Self::Gzip(error) => write!(formatter, "gzip error: {error}"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for ArchiveError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Gzip(error) => Some(error),
            _ => None,
        }
    }
}

impl From<GzipError> for ArchiveError {
    #[inline]
    fn from(error: GzipError) -> Self {
        Self::Gzip(error)
    }
}

/// Archive container format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ArchiveFormat {
    /// Plain tar.
    Tar,
    /// Gzip-compressed tar.
    TarGz,
    /// ZIP archive.
    Zip,
}

impl ArchiveFormat {
    /// Returns the stable name.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tar => "tar",
            Self::TarGz => "tar.gz",
            Self::Zip => "zip",
        }
    }
}

/// Complete archive scan result.
#[derive(Debug)]
#[non_exhaustive]
pub struct ArchiveAudit {
    entries: usize,
    format: ArchiveFormat,
    regular_files: usize,
    bytes: u64,
    skipped_symlinks: usize,
    skipped_large: usize,
    encrypted_entries: usize,
    limit_reached: bool,
    certificate_files: Vec<HostCertificateFile>,
    configs: Vec<HostConfigFile>,
    warnings: Vec<String>,
}

impl ArchiveAudit {
    /// Returns the number of tar entries traversed.
    #[inline]
    #[must_use]
    pub const fn entries(&self) -> usize {
        self.entries
    }

    /// Returns the archive format.
    #[inline]
    #[must_use]
    pub const fn format(&self) -> ArchiveFormat {
        self.format
    }

    /// Returns the number of regular files classified.
    #[inline]
    #[must_use]
    pub const fn regular_files(&self) -> usize {
        self.regular_files
    }

    /// Returns the number of entry bytes classified.
    #[inline]
    #[must_use]
    pub const fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Returns the number of symlinks skipped.
    #[inline]
    #[must_use]
    pub const fn skipped_symlinks(&self) -> usize {
        self.skipped_symlinks
    }

    /// Returns the number of oversized entries skipped.
    #[inline]
    #[must_use]
    pub const fn skipped_large(&self) -> usize {
        self.skipped_large
    }

    /// Returns the number of encrypted ZIP entries rejected.
    #[inline]
    #[must_use]
    pub const fn encrypted_entries(&self) -> usize {
        self.encrypted_entries
    }

    /// Returns `true` when a cap stopped the scan.
    #[inline]
    #[must_use]
    pub const fn limit_reached(&self) -> bool {
        self.limit_reached
    }

    /// Returns certificate files found in the archive.
    #[inline]
    #[must_use]
    pub fn certificate_files(&self) -> &[HostCertificateFile] {
        &self.certificate_files
    }

    /// Returns configuration files found in the archive.
    #[inline]
    #[must_use]
    pub fn configs(&self) -> &[HostConfigFile] {
        &self.configs
    }

    /// Returns non-fatal parsing warnings.
    #[inline]
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }
}

/// Audits one tar archive without extracting it.
///
/// # Errors
///
/// Returns [`ArchiveError`] for malformed tar framing, unsupported gzip
/// compression, or a cap violation.
#[inline]
#[must_use = "the result must be handled"]
#[allow(clippy::too_many_arguments)]
pub fn audit_tar_archive(
    data: &[u8],
    source: &Path,
    policy: RiskPolicy,
    year: u32,
    trust_store: Option<&TrustStore>,
    revocation_store: Option<&RevocationStore>,
    required_policies: &[Vec<u8>],
) -> Result<ArchiveAudit, ArchiveError> {
    audit_tar_archive_depth(
        data,
        source,
        policy,
        year,
        trust_store,
        revocation_store,
        required_policies,
        0,
    )
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)] // Explicit tar state machine.
fn audit_tar_archive_depth(
    data: &[u8],
    source: &Path,
    policy: RiskPolicy,
    year: u32,
    trust_store: Option<&TrustStore>,
    revocation_store: Option<&RevocationStore>,
    required_policies: &[Vec<u8>],
    depth: usize,
) -> Result<ArchiveAudit, ArchiveError> {
    if data.len() > usize::try_from(MAX_ARCHIVE_FILE_BYTES).unwrap_or(usize::MAX) {
        return Err(ArchiveError::LimitExceeded("archive file"));
    }
    let compressed = data.starts_with(&[0x1f, 0x8b]);
    let decompressed = if compressed {
        Some(gzip::gunzip(data, MAX_ARCHIVE_DECOMPRESSED_BYTES)?)
    } else {
        None
    };
    let tar_data = decompressed.as_deref().unwrap_or(data);
    let mut audit = ArchiveAudit {
        entries: 0,
        format: if compressed {
            ArchiveFormat::TarGz
        } else {
            ArchiveFormat::Tar
        },
        regular_files: 0,
        bytes: 0,
        skipped_symlinks: 0,
        skipped_large: 0,
        encrypted_entries: 0,
        limit_reached: false,
        certificate_files: Vec::new(),
        configs: Vec::new(),
        warnings: Vec::new(),
    };
    let mut offset = 0_usize;
    let mut pending_path: Option<String> = None;
    let mut pending_size: Option<u64> = None;
    while offset < tar_data.len() {
        if audit.entries >= MAX_ARCHIVE_ENTRIES {
            audit.limit_reached = true;
            break;
        }
        let header = tar_data
            .get(offset..offset.checked_add(BLOCK).ok_or(ArchiveError::Invalid)?)
            .ok_or(ArchiveError::Invalid)?;
        if header.iter().all(|byte| *byte == 0) {
            break;
        }
        verify_checksum(header)?;
        audit.entries = audit.entries.saturating_add(1);
        let typeflag = *header.get(156).ok_or(ArchiveError::Invalid)?;
        let header_size = parse_size(header, 124, 12)?;
        let regular = matches!(typeflag, b'0' | 0);
        let size = if regular {
            pending_size.take().unwrap_or(header_size)
        } else {
            header_size
        };
        let data_start = offset.checked_add(BLOCK).ok_or(ArchiveError::Invalid)?;
        let data_end = data_start
            .checked_add(usize::try_from(size).map_err(|_error| ArchiveError::Invalid)?)
            .ok_or(ArchiveError::Invalid)?;
        let body = tar_data
            .get(data_start..data_end)
            .ok_or(ArchiveError::Invalid)?;
        match typeflag {
            b'x' | b'g' => {
                if typeflag == b'x' {
                    parse_pax(body, &mut pending_path, &mut pending_size)?;
                }
            }
            b'L' => {
                let path = body
                    .split(|byte| *byte == 0)
                    .next()
                    .and_then(|bytes| std::str::from_utf8(bytes).ok())
                    .ok_or(ArchiveError::Invalid)?;
                pending_path = Some(path.to_owned());
            }
            b'K' | b'1' | b'2' => {
                audit.skipped_symlinks = audit.skipped_symlinks.saturating_add(1);
            }
            b'0' | 0 => {
                let path = pending_path.take().unwrap_or_else(|| header_path(header));
                let path = normalize_path(&path);
                audit.regular_files = audit.regular_files.saturating_add(1);
                if size > MAX_ARCHIVE_ENTRY_BYTES {
                    audit.skipped_large = audit.skipped_large.saturating_add(1);
                } else {
                    let size_usize =
                        usize::try_from(size).map_err(|_error| ArchiveError::Invalid)?;
                    let entry = body.get(..size_usize).ok_or(ArchiveError::Invalid)?;
                    audit.bytes = audit
                        .bytes
                        .saturating_add(u64::try_from(entry.len()).unwrap_or(u64::MAX));
                    if audit.bytes > MAX_ARCHIVE_TOTAL_BYTES {
                        audit.limit_reached = true;
                        break;
                    }
                    classify_entry(
                        &mut audit,
                        source,
                        &path,
                        entry,
                        policy,
                        year,
                        trust_store,
                        revocation_store,
                        required_policies,
                        depth,
                    );
                }
            }
            _ => {}
        }
        let padded = size
            .checked_add(511)
            .and_then(|value| value.checked_div(512))
            .and_then(|value| value.checked_mul(512))
            .ok_or(ArchiveError::Invalid)?;
        offset = data_start
            .checked_add(usize::try_from(padded).map_err(|_error| ArchiveError::Invalid)?)
            .ok_or(ArchiveError::Invalid)?;
    }
    Ok(audit)
}

/// Audits tar, tar.gz, or ZIP archives without extracting them.
///
/// # Errors
///
/// Returns [`ArchiveError`] for malformed framing, unsupported compression, or
/// a cap violation.
#[inline]
#[must_use = "the result must be handled"]
#[allow(clippy::too_many_arguments)] // Shared archive-scan context.
pub fn audit_archive(
    data: &[u8],
    source: &Path,
    policy: RiskPolicy,
    year: u32,
    trust_store: Option<&TrustStore>,
    revocation_store: Option<&RevocationStore>,
    required_policies: &[Vec<u8>],
) -> Result<ArchiveAudit, ArchiveError> {
    audit_archive_depth(
        data,
        source,
        policy,
        year,
        trust_store,
        revocation_store,
        required_policies,
        0,
    )
}

#[allow(clippy::too_many_arguments)]
fn audit_archive_depth(
    data: &[u8],
    source: &Path,
    policy: RiskPolicy,
    year: u32,
    trust_store: Option<&TrustStore>,
    revocation_store: Option<&RevocationStore>,
    required_policies: &[Vec<u8>],
    depth: usize,
) -> Result<ArchiveAudit, ArchiveError> {
    if data.starts_with(b"PK\x03\x04") || data.starts_with(b"PK\x05\x06") {
        audit_zip_archive(
            data,
            source,
            policy,
            year,
            trust_store,
            revocation_store,
            required_policies,
            depth,
        )
    } else {
        audit_tar_archive_depth(
            data,
            source,
            policy,
            year,
            trust_store,
            revocation_store,
            required_policies,
            depth,
        )
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)] // Explicit ZIP state machine.
fn audit_zip_archive(
    data: &[u8],
    source: &Path,
    policy: RiskPolicy,
    year: u32,
    trust_store: Option<&TrustStore>,
    revocation_store: Option<&RevocationStore>,
    required_policies: &[Vec<u8>],
    depth: usize,
) -> Result<ArchiveAudit, ArchiveError> {
    if data.len() > usize::try_from(MAX_ARCHIVE_FILE_BYTES).unwrap_or(usize::MAX) {
        return Err(ArchiveError::LimitExceeded("archive file"));
    }
    let eocd = find_zip_eocd(data)?;
    let directory = read_zip_directory(data, eocd)?;
    let entries = directory.entries;
    let central_start = directory.central_start;
    let central_end = directory.central_end;
    let mut audit = ArchiveAudit {
        entries,
        format: ArchiveFormat::Zip,
        regular_files: 0,
        bytes: 0,
        skipped_symlinks: 0,
        skipped_large: 0,
        encrypted_entries: 0,
        limit_reached: false,
        certificate_files: Vec::new(),
        configs: Vec::new(),
        warnings: Vec::new(),
    };
    let mut position = central_start;
    for _ in 0..entries {
        if position.checked_add(46).is_none_or(|end| end > central_end) {
            return Err(ArchiveError::Invalid);
        }
        if read_u32_le(data, position)? != 0x0201_4b50 {
            return Err(ArchiveError::Invalid);
        }
        let flags = read_u16_le(data, position.checked_add(8).ok_or(ArchiveError::Invalid)?)?;
        let method = read_u16_le(data, position.checked_add(10).ok_or(ArchiveError::Invalid)?)?;
        let crc = read_u32_le(data, position.checked_add(16).ok_or(ArchiveError::Invalid)?)?;
        let compressed_size =
            read_u32_le(data, position.checked_add(20).ok_or(ArchiveError::Invalid)?)?;
        let uncompressed_size =
            read_u32_le(data, position.checked_add(24).ok_or(ArchiveError::Invalid)?)?;
        let name_len = usize::from(read_u16_le(
            data,
            position.checked_add(28).ok_or(ArchiveError::Invalid)?,
        )?);
        let extra_len = usize::from(read_u16_le(
            data,
            position.checked_add(30).ok_or(ArchiveError::Invalid)?,
        )?);
        let comment_len = usize::from(read_u16_le(
            data,
            position.checked_add(32).ok_or(ArchiveError::Invalid)?,
        )?);
        let local_offset =
            read_u32_le(data, position.checked_add(42).ok_or(ArchiveError::Invalid)?)?;
        let name_start = position.checked_add(46).ok_or(ArchiveError::Invalid)?;
        let name_end = name_start
            .checked_add(name_len)
            .ok_or(ArchiveError::Invalid)?;
        let name = data
            .get(name_start..name_end)
            .ok_or(ArchiveError::Invalid)?;
        let name = String::from_utf8_lossy(name).replace('\\', "/");
        let next = name_end
            .checked_add(extra_len)
            .and_then(|value| value.checked_add(comment_len))
            .ok_or(ArchiveError::Invalid)?;
        if next > central_end {
            return Err(ArchiveError::Invalid);
        }
        position = next;
        if name.ends_with('/') {
            continue;
        }
        if flags & 0x0001 != 0 {
            audit.encrypted_entries = audit.encrypted_entries.saturating_add(1);
            push_warning(&mut audit, format!("encrypted entry rejected: {name}"));
            continue;
        }
        if method != 0 && method != 8 {
            push_warning(&mut audit, format!("unsupported compression for {name}"));
            continue;
        }
        let extra_start = name_end;
        let extra_end = extra_start
            .checked_add(extra_len)
            .ok_or(ArchiveError::Invalid)?;
        if extra_end > central_end {
            return Err(ArchiveError::Invalid);
        }
        let (compressed_size, uncompressed_size, local_offset) = resolve_zip64(
            data,
            extra_start,
            extra_end,
            compressed_size,
            uncompressed_size,
            local_offset,
        )?;
        let compressed_size =
            usize::try_from(compressed_size).map_err(|_error| ArchiveError::Invalid)?;
        let uncompressed_size =
            usize::try_from(uncompressed_size).map_err(|_error| ArchiveError::Invalid)?;
        if u64::try_from(uncompressed_size).unwrap_or(u64::MAX) > MAX_ARCHIVE_ENTRY_BYTES {
            audit.skipped_large = audit.skipped_large.saturating_add(1);
            continue;
        }
        let local = usize::try_from(local_offset).map_err(|_error| ArchiveError::Invalid)?;
        if read_u32_le(data, local)? != 0x0403_4b50 {
            return Err(ArchiveError::Invalid);
        }
        let local_name_len = usize::from(read_u16_le(
            data,
            local.checked_add(26).ok_or(ArchiveError::Invalid)?,
        )?);
        let local_extra_len = usize::from(read_u16_le(
            data,
            local.checked_add(28).ok_or(ArchiveError::Invalid)?,
        )?);
        let data_start = local
            .checked_add(30)
            .and_then(|value| value.checked_add(local_name_len))
            .and_then(|value| value.checked_add(local_extra_len))
            .ok_or(ArchiveError::Invalid)?;
        let data_end = data_start
            .checked_add(compressed_size)
            .ok_or(ArchiveError::Invalid)?;
        let compressed = data
            .get(data_start..data_end)
            .ok_or(ArchiveError::Invalid)?;
        let entry = if method == 0 {
            if compressed_size != uncompressed_size {
                return Err(ArchiveError::Invalid);
            }
            compressed.to_vec()
        } else {
            match gzip::inflate(
                compressed,
                usize::try_from(MAX_ARCHIVE_ENTRY_BYTES).unwrap_or(usize::MAX),
            ) {
                Ok((entry, consumed)) if consumed == compressed_size => entry,
                Err(GzipError::LimitExceeded) => {
                    audit.skipped_large = audit.skipped_large.saturating_add(1);
                    continue;
                }
                Ok(_) | Err(_) => return Err(ArchiveError::Invalid),
            }
        };
        if entry.len() != uncompressed_size || gzip::crc32(&entry) != crc {
            return Err(ArchiveError::Invalid);
        }
        audit.regular_files = audit.regular_files.saturating_add(1);
        audit.bytes = audit
            .bytes
            .saturating_add(u64::try_from(entry.len()).unwrap_or(u64::MAX));
        if audit.bytes > MAX_ARCHIVE_TOTAL_BYTES {
            audit.limit_reached = true;
            break;
        }
        classify_entry(
            &mut audit,
            source,
            &normalize_path(&name),
            &entry,
            policy,
            year,
            trust_store,
            revocation_store,
            required_policies,
            depth,
        );
    }
    Ok(audit)
}

fn push_warning(audit: &mut ArchiveAudit, warning: String) {
    if audit.warnings.len() < 64 {
        audit.warnings.push(warning);
    }
}

struct ZipDirectory {
    entries: usize,
    central_start: usize,
    central_end: usize,
}

fn read_zip_directory(data: &[u8], eocd: usize) -> Result<ZipDirectory, ArchiveError> {
    let disk = read_u16_le(data, eocd.checked_add(4).ok_or(ArchiveError::Invalid)?)?;
    let central_disk = read_u16_le(data, eocd.checked_add(6).ok_or(ArchiveError::Invalid)?)?;
    let entries_disk = read_u16_le(data, eocd.checked_add(8).ok_or(ArchiveError::Invalid)?)?;
    let entries_total = read_u16_le(data, eocd.checked_add(10).ok_or(ArchiveError::Invalid)?)?;
    let central_size = read_u32_le(data, eocd.checked_add(12).ok_or(ArchiveError::Invalid)?)?;
    let central_offset = read_u32_le(data, eocd.checked_add(16).ok_or(ArchiveError::Invalid)?)?;
    let locator = eocd.checked_sub(20);
    let mut zip64_offset = None;
    if let Some(locator) = locator {
        if read_u32_le(data, locator).ok() == Some(0x0706_4b50) {
            let zip64_disk =
                read_u32_le(data, locator.checked_add(4).ok_or(ArchiveError::Invalid)?)?;
            let offset = read_u64_le(data, locator.checked_add(8).ok_or(ArchiveError::Invalid)?)?;
            let total_disks =
                read_u32_le(data, locator.checked_add(16).ok_or(ArchiveError::Invalid)?)?;
            if zip64_disk != 0 || total_disks != 1 {
                return Err(ArchiveError::Unsupported("multi-disk ZIP64 archive"));
            }
            zip64_offset = Some(usize::try_from(offset).map_err(|_error| ArchiveError::Invalid)?);
        }
    }
    let (entries, central_size, central_offset, central_limit) = if let Some(offset) = zip64_offset
    {
        if read_u32_le(data, offset)? != 0x0606_4b50 {
            return Err(ArchiveError::Invalid);
        }
        let record_size = read_u64_le(data, offset.checked_add(4).ok_or(ArchiveError::Invalid)?)?;
        let record_end = offset
            .checked_add(12)
            .and_then(|value| value.checked_add(usize::try_from(record_size).ok()?))
            .ok_or(ArchiveError::Invalid)?;
        if record_size < 44 || record_end > data.len() {
            return Err(ArchiveError::Invalid);
        }
        let disk = read_u32_le(data, offset.checked_add(16).ok_or(ArchiveError::Invalid)?)?;
        let central_disk = read_u32_le(data, offset.checked_add(20).ok_or(ArchiveError::Invalid)?)?;
        let entries_disk = read_u64_le(data, offset.checked_add(24).ok_or(ArchiveError::Invalid)?)?;
        let entries = read_u64_le(data, offset.checked_add(32).ok_or(ArchiveError::Invalid)?)?;
        let central_size = read_u64_le(data, offset.checked_add(40).ok_or(ArchiveError::Invalid)?)?;
        let central_offset =
            read_u64_le(data, offset.checked_add(48).ok_or(ArchiveError::Invalid)?)?;
        if disk != 0 || central_disk != 0 || entries_disk != entries {
            return Err(ArchiveError::Unsupported("multi-disk ZIP64 archive"));
        }
        (entries, central_size, central_offset, offset)
    } else {
        if disk != 0
            || central_disk != 0
            || entries_disk != entries_total
            || entries_total == u16::MAX
            || central_size == u32::MAX
            || central_offset == u32::MAX
        {
            return Err(ArchiveError::Unsupported("multi-disk or ZIP64 archive"));
        }
        (
            u64::from(entries_total),
            u64::from(central_size),
            u64::from(central_offset),
            eocd,
        )
    };
    let entries = usize::try_from(entries).map_err(|_error| ArchiveError::Invalid)?;
    if entries > MAX_ARCHIVE_ENTRIES {
        return Err(ArchiveError::LimitExceeded("archive entry"));
    }
    let central_start = usize::try_from(central_offset).map_err(|_error| ArchiveError::Invalid)?;
    let central_len = usize::try_from(central_size).map_err(|_error| ArchiveError::Invalid)?;
    let central_end = central_start
        .checked_add(central_len)
        .ok_or(ArchiveError::Invalid)?;
    if central_end > central_limit || central_end > data.len() {
        return Err(ArchiveError::Invalid);
    }
    Ok(ZipDirectory {
        entries,
        central_start,
        central_end,
    })
}

fn resolve_zip64(
    data: &[u8],
    extra_start: usize,
    extra_end: usize,
    compressed: u32,
    uncompressed: u32,
    local_offset: u32,
) -> Result<(u64, u64, u64), ArchiveError> {
    if compressed != u32::MAX && uncompressed != u32::MAX && local_offset != u32::MAX {
        return Ok((
            u64::from(compressed),
            u64::from(uncompressed),
            u64::from(local_offset),
        ));
    }
    let mut position = extra_start;
    while position.checked_add(4).is_some_and(|end| end <= extra_end) {
        let id = read_u16_le(data, position)?;
        let size = usize::from(read_u16_le(
            data,
            position.checked_add(2).ok_or(ArchiveError::Invalid)?,
        )?);
        let body_start = position.checked_add(4).ok_or(ArchiveError::Invalid)?;
        let body_end = body_start.checked_add(size).ok_or(ArchiveError::Invalid)?;
        if body_end > extra_end {
            return Err(ArchiveError::Invalid);
        }
        if id == 0x0001 {
            let mut cursor = body_start;
            let mut uncompressed64 = u64::from(uncompressed);
            let mut compressed64 = u64::from(compressed);
            let mut offset64 = u64::from(local_offset);
            if uncompressed == u32::MAX {
                uncompressed64 = read_u64_le(data, cursor)?;
                cursor = cursor.checked_add(8).ok_or(ArchiveError::Invalid)?;
            }
            if compressed == u32::MAX {
                compressed64 = read_u64_le(data, cursor)?;
                cursor = cursor.checked_add(8).ok_or(ArchiveError::Invalid)?;
            }
            if local_offset == u32::MAX {
                offset64 = read_u64_le(data, cursor)?;
                cursor = cursor.checked_add(8).ok_or(ArchiveError::Invalid)?;
            }
            if cursor > body_end {
                return Err(ArchiveError::Invalid);
            }
            return Ok((compressed64, uncompressed64, offset64));
        }
        position = body_end;
    }
    Err(ArchiveError::Unsupported("ZIP64 extra field"))
}

fn find_zip_eocd(data: &[u8]) -> Result<usize, ArchiveError> {
    if data.len() < 22 {
        return Err(ArchiveError::Invalid);
    }
    let start = data.len().saturating_sub(65_557);
    for index in (start..=data.len().saturating_sub(4)).rev() {
        if data.get(index..index.saturating_add(4)) == Some(&[0x50, 0x4b, 0x05, 0x06]) {
            return Ok(index);
        }
    }
    Err(ArchiveError::Invalid)
}

fn read_u16_le(data: &[u8], offset: usize) -> Result<u16, ArchiveError> {
    let bytes = data
        .get(offset..offset.checked_add(2).ok_or(ArchiveError::Invalid)?)
        .ok_or(ArchiveError::Invalid)?;
    Ok(u16::from_le_bytes(
        bytes.try_into().map_err(|_| ArchiveError::Invalid)?,
    ))
}

fn read_u32_le(data: &[u8], offset: usize) -> Result<u32, ArchiveError> {
    let bytes = data
        .get(offset..offset.checked_add(4).ok_or(ArchiveError::Invalid)?)
        .ok_or(ArchiveError::Invalid)?;
    Ok(u32::from_le_bytes(
        bytes.try_into().map_err(|_| ArchiveError::Invalid)?,
    ))
}

fn read_u64_le(data: &[u8], offset: usize) -> Result<u64, ArchiveError> {
    let bytes = data
        .get(offset..offset.checked_add(8).ok_or(ArchiveError::Invalid)?)
        .ok_or(ArchiveError::Invalid)?;
    Ok(u64::from_le_bytes(
        bytes.try_into().map_err(|_| ArchiveError::Invalid)?,
    ))
}
#[allow(clippy::too_many_arguments)] // One classified archive entry.
fn classify_entry(
    audit: &mut ArchiveAudit,
    source: &Path,
    path: &str,
    entry: &[u8],
    policy: RiskPolicy,
    year: u32,
    trust_store: Option<&TrustStore>,
    revocation_store: Option<&RevocationStore>,
    required_policies: &[Vec<u8>],
    depth: usize,
) {
    let virtual_path = PathBuf::from(format!("{}!{path}", source.display()));
    if depth < MAX_ARCHIVE_DEPTH && looks_like_nested_archive(entry, path) {
        if let Ok(nested) = audit_archive_depth(
            entry,
            &virtual_path,
            policy,
            year,
            trust_store,
            revocation_store,
            required_policies,
            depth.saturating_add(1),
        ) {
            merge_nested(audit, nested);
            return;
        }
        push_warning(audit, format!("nested archive treated as a file: {path}"));
    }
    if let Ok(ders) = parse_certificate_bundle(entry) {
        audit.certificate_files.push(analyze_certificate_bundle(
            &virtual_path,
            &ders,
            policy,
            year,
            trust_store,
            revocation_store,
            required_policies,
        ));
        return;
    }
    if let Ok(text) = std::str::from_utf8(entry) {
        if let Some(config) = parse_config_file(&virtual_path, text) {
            audit.configs.push(config);
        }
    }
}

fn looks_like_nested_archive(entry: &[u8], path: &str) -> bool {
    entry.starts_with(&[0x1f, 0x8b])
        || entry.starts_with(b"PK\x03\x04")
        || entry.starts_with(b"PK\x05\x06")
        || entry.get(257..262) == Some(b"ustar")
        || Path::new(path)
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("tar"))
}

fn merge_nested(audit: &mut ArchiveAudit, nested: ArchiveAudit) {
    audit.entries = audit.entries.saturating_add(nested.entries);
    audit.regular_files = audit.regular_files.saturating_add(nested.regular_files);
    audit.bytes = audit.bytes.saturating_add(nested.bytes);
    audit.skipped_symlinks = audit
        .skipped_symlinks
        .saturating_add(nested.skipped_symlinks);
    audit.skipped_large = audit.skipped_large.saturating_add(nested.skipped_large);
    audit.limit_reached |= nested.limit_reached;
    audit.certificate_files.extend(nested.certificate_files);
    audit.configs.extend(nested.configs);
    audit.warnings.extend(nested.warnings);
}

fn verify_checksum(header: &[u8]) -> Result<(), ArchiveError> {
    let expected = parse_size(header, 148, 8)?;
    let mut sum = 0_u64;
    for (index, byte) in header.iter().enumerate() {
        let value = if (148..156).contains(&index) {
            u64::from(b' ')
        } else {
            u64::from(*byte)
        };
        sum = sum.saturating_add(value);
    }
    if sum != expected {
        return Err(ArchiveError::Invalid);
    }
    Ok(())
}

fn parse_size(header: &[u8], offset: usize, length: usize) -> Result<u64, ArchiveError> {
    let field = header
        .get(offset..offset.checked_add(length).ok_or(ArchiveError::Invalid)?)
        .ok_or(ArchiveError::Invalid)?;
    if field.first().is_some_and(|byte| byte & 0x80 != 0) {
        let mut value = 0_u64;
        for (index, byte) in field.iter().enumerate() {
            let byte = if index == 0 { *byte & 0x7f } else { *byte };
            value = value
                .checked_shl(8)
                .and_then(|value| value.checked_add(u64::from(byte)))
                .ok_or(ArchiveError::Invalid)?;
        }
        return Ok(value);
    }
    let text = std::str::from_utf8(field).map_err(|_error| ArchiveError::Invalid)?;
    let text = text.trim_matches(|character: char| character == '\0' || character == ' ');
    if text.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(text, 8).map_err(|_error| ArchiveError::Invalid)
}

fn header_path(header: &[u8]) -> String {
    let name = header
        .get(..HEADER_NAME)
        .and_then(|bytes| bytes.split(|byte| *byte == 0).next())
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
        .unwrap_or("");
    let prefix = header
        .get(HEADER_PREFIX..HEADER_PREFIX.saturating_add(HEADER_PREFIX_LEN))
        .and_then(|bytes| bytes.split(|byte| *byte == 0).next())
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
        .unwrap_or("");
    if prefix.is_empty() {
        name.to_owned()
    } else {
        format!("{prefix}/{name}")
    }
}

fn normalize_path(path: &str) -> String {
    path.trim_start_matches("./").to_owned()
}

fn parse_pax(
    body: &[u8],
    path: &mut Option<String>,
    size: &mut Option<u64>,
) -> Result<(), ArchiveError> {
    let mut position = 0_usize;
    while position < body.len() {
        let space = body
            .get(position..)
            .and_then(|tail| tail.iter().position(|byte| *byte == b' '))
            .and_then(|offset| position.checked_add(offset))
            .ok_or(ArchiveError::Invalid)?;
        let length_text = body
            .get(position..space)
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .ok_or(ArchiveError::Invalid)?;
        let length = usize::try_from(
            length_text
                .parse::<u64>()
                .map_err(|_error| ArchiveError::Invalid)?,
        )
        .map_err(|_error| ArchiveError::Invalid)?;
        if length == 0 {
            return Err(ArchiveError::Invalid);
        }
        let end = position.checked_add(length).ok_or(ArchiveError::Invalid)?;
        let record = body
            .get(position..end)
            .and_then(|record| record.get(space.saturating_sub(position).saturating_add(1)..))
            .ok_or(ArchiveError::Invalid)?;
        let record = std::str::from_utf8(record).map_err(|_error| ArchiveError::Invalid)?;
        let record = record.trim_end_matches('\n');
        if let Some(value) = record.strip_prefix("path=") {
            *path = Some(value.to_owned());
        } else if let Some(value) = record.strip_prefix("size=") {
            *size = Some(value.parse().map_err(|_error| ArchiveError::Invalid)?);
        }
        position = end;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )]

    use super::audit_tar_archive;
    use crate::risk::RiskPolicy;
    use std::path::Path;

    #[test]
    fn scans_certificate_and_config_entries() {
        let audit = audit_tar_archive(
            include_bytes!("../tests/fixtures/evidence.tar"),
            Path::new("evidence.tar"),
            RiskPolicy::default(),
            2026,
            None,
            None,
            &[],
        )
        .expect("archive");
        assert_eq!(audit.certificate_files().len(), 1);
        assert_eq!(audit.configs().len(), 1);
        assert!(audit.entries() >= 4);
        assert!(audit.configs().iter().any(|config| {
            config
                .findings()
                .iter()
                .any(|finding| finding.code() == "host_weak_ssh_cipher")
        }));
    }

    #[test]
    fn scans_zip_archive() {
        let audit = super::audit_archive(
            include_bytes!("../tests/fixtures/evidence.zip"),
            Path::new("evidence.zip"),
            RiskPolicy::default(),
            2026,
            None,
            None,
            &[],
        )
        .expect("zip archive");
        assert_eq!(audit.format(), super::ArchiveFormat::Zip);
        assert_eq!(audit.certificate_files().len(), 1);
        assert_eq!(audit.configs().len(), 1);
    }

    #[test]
    fn scans_nested_archive() {
        let audit = super::audit_archive(
            include_bytes!("../tests/fixtures/evidence_nested.tar.gz"),
            Path::new("evidence_nested.tar.gz"),
            RiskPolicy::default(),
            2026,
            None,
            None,
            &[],
        )
        .expect("nested archive");
        assert_eq!(audit.format(), super::ArchiveFormat::TarGz);
        assert_eq!(audit.certificate_files().len(), 1);
        assert_eq!(audit.configs().len(), 1);
        assert!(
            audit.certificate_files()[0]
                .path()
                .display()
                .to_string()
                .contains("inner.zip!etc/ssl/chain.pem")
        );
    }

    #[test]
    fn scans_zip64_archive() {
        let audit = super::audit_archive(
            include_bytes!("../tests/fixtures/evidence_zip64.zip"),
            Path::new("evidence_zip64.zip"),
            RiskPolicy::default(),
            2026,
            None,
            None,
            &[],
        )
        .expect("zip64 archive");
        assert_eq!(audit.format(), super::ArchiveFormat::Zip);
        assert_eq!(audit.entries(), 1);
        assert_eq!(audit.certificate_files().len(), 1);
    }

    fn encrypted_zip() -> Vec<u8> {
        let name = b"secret.txt";
        let mut data = Vec::new();
        data.extend_from_slice(&0x0403_4b50_u32.to_le_bytes());
        data.extend_from_slice(&20_u16.to_le_bytes());
        data.extend_from_slice(&1_u16.to_le_bytes());
        data.extend_from_slice(&0_u16.to_le_bytes());
        data.extend_from_slice(&0_u16.to_le_bytes());
        data.extend_from_slice(&0_u16.to_le_bytes());
        data.extend_from_slice(&0_u32.to_le_bytes());
        data.extend_from_slice(&0_u32.to_le_bytes());
        data.extend_from_slice(&0_u32.to_le_bytes());
        data.extend_from_slice(&u16::try_from(name.len()).expect("name").to_le_bytes());
        data.extend_from_slice(&0_u16.to_le_bytes());
        data.extend_from_slice(name);
        let central_offset = u32::try_from(data.len()).expect("offset");
        data.extend_from_slice(&0x0201_4b50_u32.to_le_bytes());
        data.extend_from_slice(&20_u16.to_le_bytes());
        data.extend_from_slice(&20_u16.to_le_bytes());
        data.extend_from_slice(&1_u16.to_le_bytes());
        data.extend_from_slice(&0_u16.to_le_bytes());
        data.extend_from_slice(&0_u16.to_le_bytes());
        data.extend_from_slice(&0_u16.to_le_bytes());
        data.extend_from_slice(&0_u32.to_le_bytes());
        data.extend_from_slice(&0_u32.to_le_bytes());
        data.extend_from_slice(&0_u32.to_le_bytes());
        data.extend_from_slice(&u16::try_from(name.len()).expect("name").to_le_bytes());
        data.extend_from_slice(&0_u16.to_le_bytes());
        data.extend_from_slice(&0_u16.to_le_bytes());
        data.extend_from_slice(&0_u16.to_le_bytes());
        data.extend_from_slice(&0_u16.to_le_bytes());
        data.extend_from_slice(&0_u32.to_le_bytes());
        data.extend_from_slice(&0_u32.to_le_bytes());
        data.extend_from_slice(name);
        let central_size = u32::try_from(
            data.len()
                .saturating_sub(usize::try_from(central_offset).expect("offset")),
        )
        .expect("size");
        data.extend_from_slice(&0x0605_4b50_u32.to_le_bytes());
        data.extend_from_slice(&0_u16.to_le_bytes());
        data.extend_from_slice(&0_u16.to_le_bytes());
        data.extend_from_slice(&1_u16.to_le_bytes());
        data.extend_from_slice(&1_u16.to_le_bytes());
        data.extend_from_slice(&central_size.to_le_bytes());
        data.extend_from_slice(&central_offset.to_le_bytes());
        data.extend_from_slice(&0_u16.to_le_bytes());
        data
    }

    #[test]
    fn rejects_encrypted_zip_entries_with_evidence() {
        let audit = super::audit_archive(
            &encrypted_zip(),
            Path::new("encrypted.zip"),
            RiskPolicy::default(),
            2026,
            None,
            None,
            &[],
        )
        .expect("encrypted zip");
        assert_eq!(audit.format(), super::ArchiveFormat::Zip);
        assert_eq!(audit.entries(), 1);
        assert_eq!(audit.encrypted_entries(), 1);
        assert!(
            audit
                .warnings()
                .iter()
                .any(|warning| warning.contains("encrypted entry rejected"))
        );
    }

    #[test]
    fn scans_gzip_compressed_tar() {
        let audit = audit_tar_archive(
            include_bytes!("../tests/fixtures/evidence.tar.gz"),
            Path::new("evidence.tar.gz"),
            RiskPolicy::default(),
            2026,
            None,
            None,
            &[],
        )
        .expect("gzip archive");
        assert_eq!(audit.format(), super::ArchiveFormat::TarGz);
        assert_eq!(audit.certificate_files().len(), 1);
        assert_eq!(audit.configs().len(), 1);
    }

    #[test]
    fn rejects_gzip_and_malformed_tar() {
        assert!(
            audit_tar_archive(
                &[0x1f, 0x8b, 0, 0],
                Path::new("x"),
                RiskPolicy::default(),
                2026,
                None,
                None,
                &[],
            )
            .is_err()
        );
        assert!(
            audit_tar_archive(
                b"not a tar file",
                Path::new("x"),
                RiskPolicy::default(),
                2026,
                None,
                None,
                &[],
            )
            .is_err()
        );
    }
}
