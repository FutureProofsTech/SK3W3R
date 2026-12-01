//! Bounded read-only inventory for NSS `cert9.db` and `key4.db` stores.
//!
//! The reader implements only the SQLite 3 table b-tree subset used by NSS.
//! Private-key blobs are counted and never decoded or emitted. Certificate
//! blobs are summarized with the normal offline certificate rules.

use std::path::{Path, PathBuf};

use crate::host_audit::{HostCertificateFile, analyze_certificate_bundle};
use crate::pki::TrustStore;
use crate::probe::summarize_certificate_chain_ders;
use crate::revocation::RevocationStore;
use crate::risk::{RiskPolicy, Severity};

/// Maximum NSS database size accepted.
pub const MAX_NSS_DB_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum SQLite pages traversed.
pub const MAX_NSS_PAGES: usize = 1_048_576;
/// Maximum table rows retained.
pub const MAX_NSS_RECORDS: usize = 100_000;
/// Maximum user tables retained.
pub const MAX_NSS_TABLES: usize = 128;
/// Maximum certificates retained.
pub const MAX_NSS_CERTIFICATES: usize = 4_096;
/// Maximum columns per record.
pub const MAX_NSS_COLUMNS: usize = 256;

/// NSS store failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum NssError {
    /// The SQLite framing or NSS schema is malformed.
    Invalid,
    /// A processing cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for NssError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid => formatter.write_str("invalid NSS database"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for NssError {}

/// NSS store kind inferred from its tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NssStoreKind {
    /// `cert9.db` with an `nssPublic` table.
    Certificates,
    /// `key4.db` with an `nssPrivate` table.
    Keys,
    /// A SQLite or NSS database without a recognized table.
    Other,
}

impl NssStoreKind {
    /// Returns the stable name.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Certificates => "cert9",
            Self::Keys => "key4",
            Self::Other => "other",
        }
    }
}

/// One NSS-store finding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct NssFinding {
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
}

impl NssFinding {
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

/// Parsed NSS store inventory.
#[derive(Debug)]
#[non_exhaustive]
pub struct NssStoreAudit {
    path: PathBuf,
    kind: NssStoreKind,
    page_size: usize,
    pages: usize,
    tables: Vec<String>,
    records: usize,
    public_objects: usize,
    private_objects: usize,
    certificate_files: Vec<HostCertificateFile>,
    findings: Vec<NssFinding>,
    warnings: Vec<String>,
}

impl NssStoreAudit {
    /// Returns the source path.
    #[inline]
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the inferred store kind.
    #[inline]
    #[must_use]
    pub const fn kind(&self) -> NssStoreKind {
        self.kind
    }

    /// Returns the SQLite page size.
    #[inline]
    #[must_use]
    pub const fn page_size(&self) -> usize {
        self.page_size
    }

    /// Returns the SQLite page count.
    #[inline]
    #[must_use]
    pub const fn pages(&self) -> usize {
        self.pages
    }

    /// Returns user table names.
    #[inline]
    #[must_use]
    pub fn tables(&self) -> &[String] {
        &self.tables
    }

    /// Returns the number of table rows traversed.
    #[inline]
    #[must_use]
    pub const fn records(&self) -> usize {
        self.records
    }

    /// Returns `nssPublic` row count.
    #[inline]
    #[must_use]
    pub const fn public_objects(&self) -> usize {
        self.public_objects
    }

    /// Returns `nssPrivate` row count.
    #[inline]
    #[must_use]
    pub const fn private_objects(&self) -> usize {
        self.private_objects
    }

    /// Returns certificate files built from embedded DER certificates.
    #[inline]
    #[must_use]
    pub fn certificate_files(&self) -> &[HostCertificateFile] {
        &self.certificate_files
    }

    /// Returns store-level findings.
    #[inline]
    #[must_use]
    pub fn findings(&self) -> &[NssFinding] {
        &self.findings
    }

    /// Returns non-fatal warnings.
    #[inline]
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }
}

/// Audits one NSS SQLite store.
///
/// # Errors
///
/// Returns [`NssError`] for malformed SQLite framing, unsupported encodings,
/// inconsistent page counts, or a cap violation.
#[inline]
#[allow(clippy::too_many_arguments)] // Mirrors the archive/local-host audit context.
#[must_use = "the result must be handled"]
pub fn audit_nss_store(
    path: &Path,
    data: &[u8],
    policy: RiskPolicy,
    year: u32,
    trust_store: Option<&TrustStore>,
    revocation_store: Option<&RevocationStore>,
    required_policies: &[Vec<u8>],
) -> Result<NssStoreAudit, NssError> {
    if u64::try_from(data.len()).unwrap_or(u64::MAX) > MAX_NSS_DB_BYTES {
        return Err(NssError::LimitExceeded("NSS database"));
    }
    let database = Sqlite::new(data)?;
    let tables = database.tables()?;
    let public_root = tables
        .iter()
        .find(|(name, _root)| name == "nssPublic")
        .map(|(_name, root)| *root);
    let private_root = tables
        .iter()
        .find(|(name, _root)| name == "nssPrivate")
        .map(|(_name, root)| *root);
    let kind = if public_root.is_some() {
        NssStoreKind::Certificates
    } else if private_root.is_some() {
        NssStoreKind::Keys
    } else {
        NssStoreKind::Other
    };
    let mut audit = NssStoreAudit {
        path: path.to_path_buf(),
        kind,
        page_size: database.page_size,
        pages: database.pages,
        tables: tables.iter().map(|(name, _root)| name.clone()).collect(),
        records: 0,
        public_objects: 0,
        private_objects: 0,
        certificate_files: Vec::new(),
        findings: Vec::new(),
        warnings: Vec::new(),
    };
    let mut ders: Vec<Vec<u8>> = Vec::new();
    if let Some(root) = public_root {
        let rows = database.rows(root)?;
        audit.public_objects = rows.len();
        collect_certificates(&rows, &mut ders, &mut audit.warnings)?;
    }
    if let Some(root) = private_root {
        let rows = database.rows(root)?;
        audit.private_objects = rows.len();
        collect_certificates(&rows, &mut ders, &mut audit.warnings)?;
    }
    audit.records = audit.public_objects.saturating_add(audit.private_objects);
    if !ders.is_empty() {
        audit.certificate_files.push(analyze_certificate_bundle(
            path,
            &ders,
            policy,
            year,
            trust_store,
            revocation_store,
            required_policies,
        ));
    }
    match kind {
        NssStoreKind::Keys => {
            audit.findings.push(finding(
                "nss_private_key_objects",
                "NSS key database contains private objects",
                Severity::Medium,
                format!(
                    "{} nssPrivate object(s); private-key bytes are not decoded or reported",
                    audit.private_objects
                ),
            ));
        }
        NssStoreKind::Certificates => {
            if ders.is_empty() {
                audit
                    .warnings
                    .push("nssPublic has no certificate blob that parsed as X.509".to_owned());
            }
        }
        NssStoreKind::Other => {
            audit.findings.push(finding(
                "nss_store_unrecognized",
                "NSS store has no recognized certificate or key table",
                Severity::Low,
                "SQLite parsed, but neither nssPublic nor nssPrivate was found".to_owned(),
            ));
        }
    }
    Ok(audit)
}

fn collect_certificates(
    rows: &[Vec<u8>],
    ders: &mut Vec<Vec<u8>>,
    warnings: &mut Vec<String>,
) -> Result<(), NssError> {
    for payload in rows {
        let columns = match Record::parse(payload) {
            Ok(columns) => columns,
            Err(_error) => {
                if warnings.len() < MAX_NSS_TABLES {
                    warnings.push("SQLite record skipped: malformed cell payload".to_owned());
                }
                continue;
            }
        };
        for column in columns.columns {
            if column.serial < 12 || column.serial % 2 == 1 {
                continue;
            }
            let Some(blob) = payload.get(column.offset..column.offset.saturating_add(column.len))
            else {
                continue;
            };
            if blob.first() != Some(&0x30) || blob.len() < 4 {
                continue;
            }
            if summarize_certificate_chain_ders(&[blob]).is_err() {
                continue;
            }
            if ders.iter().any(|existing| existing == blob) {
                continue;
            }
            if ders.len() >= MAX_NSS_CERTIFICATES {
                return Err(NssError::LimitExceeded("NSS certificate"));
            }
            ders.push(blob.to_vec());
        }
    }
    Ok(())
}

struct Sqlite<'a> {
    data: &'a [u8],
    page_size: usize,
    usable: usize,
    pages: usize,
}

impl<'a> Sqlite<'a> {
    fn new(data: &'a [u8]) -> Result<Self, NssError> {
        if data.len() < 100 || data.get(..16) != Some(b"SQLite format 3\0") {
            return Err(NssError::Invalid);
        }
        let raw_page_size = usize::from(be16(data, 16)?);
        let page_size = if raw_page_size == 1 {
            65_536
        } else {
            raw_page_size
        };
        if !(512..=65_536).contains(&page_size) || !page_size.is_power_of_two() {
            return Err(NssError::Invalid);
        }
        let reserved = usize::from(*data.get(20).ok_or(NssError::Invalid)?);
        let usable = page_size.checked_sub(reserved).ok_or(NssError::Invalid)?;
        if usable < 480 {
            return Err(NssError::Invalid);
        }
        let declared = usize::try_from(be32(data, 28)?).map_err(|_error| NssError::Invalid)?;
        let actual = data.len().checked_div(page_size).ok_or(NssError::Invalid)?;
        if actual == 0 {
            return Err(NssError::Invalid);
        }
        let pages = if declared == 0 {
            actual
        } else {
            if declared > actual {
                return Err(NssError::Invalid);
            }
            declared
        };
        if pages > MAX_NSS_PAGES {
            return Err(NssError::LimitExceeded("NSS page"));
        }
        let encoding = be32(data, 56)?;
        if matches!(encoding, 2 | 3) {
            return Err(NssError::Invalid);
        }
        Ok(Self {
            data,
            page_size,
            usable,
            pages,
        })
    }

    fn page(&self, number: usize) -> Result<&'a [u8], NssError> {
        if number == 0 || number > self.pages {
            return Err(NssError::Invalid);
        }
        let start = number
            .checked_sub(1)
            .and_then(|value| value.checked_mul(self.page_size))
            .ok_or(NssError::Invalid)?;
        let end = start.checked_add(self.page_size).ok_or(NssError::Invalid)?;
        self.data.get(start..end).ok_or(NssError::Invalid)
    }

    fn tables(&self) -> Result<Vec<(String, usize)>, NssError> {
        let mut rows = Vec::new();
        let mut visited = vec![false; self.pages.saturating_add(1)];
        self.read_table(1, &mut rows, &mut visited)?;
        let mut tables = Vec::new();
        for payload in &rows {
            let record = Record::parse(payload)?;
            let kind = record.text(payload, 0)?;
            let name = record.text(payload, 1)?;
            let root = record.integer(payload, 3)?;
            if kind != "table" || name.starts_with("sqlite_") {
                continue;
            }
            let root = usize::try_from(root).map_err(|_error| NssError::Invalid)?;
            if root == 0 {
                continue;
            }
            if tables.len() >= MAX_NSS_TABLES {
                return Err(NssError::LimitExceeded("NSS table"));
            }
            tables.push((name.to_owned(), root));
        }
        Ok(tables)
    }

    fn rows(&self, root: usize) -> Result<Vec<Vec<u8>>, NssError> {
        let mut rows = Vec::new();
        let mut visited = vec![false; self.pages.saturating_add(1)];
        self.read_table(root, &mut rows, &mut visited)?;
        Ok(rows)
    }

    fn read_table(
        &self,
        root: usize,
        rows: &mut Vec<Vec<u8>>,
        visited: &mut [bool],
    ) -> Result<(), NssError> {
        if root == 0 || root > self.pages {
            return Err(NssError::Invalid);
        }
        if visited.get(root).copied().unwrap_or(true) {
            return Ok(());
        }
        if let Some(slot) = visited.get_mut(root) {
            *slot = true;
        }
        let page = self.page(root)?;
        let header = if root == 1 { 100 } else { 0 };
        let kind = *page.get(header).ok_or(NssError::Invalid)?;
        let cell_count = usize::from(be16(page, header.saturating_add(3))?);
        let pointer_base = match kind {
            0x0d => header.saturating_add(8),
            0x05 => header.saturating_add(12),
            _ => return Err(NssError::Invalid),
        };
        let available = self.usable.saturating_sub(pointer_base) / 2;
        if cell_count > available {
            return Err(NssError::Invalid);
        }
        for index in 0..cell_count {
            if rows.len() >= MAX_NSS_RECORDS {
                return Err(NssError::LimitExceeded("NSS record"));
            }
            let pointer_offset = index
                .checked_mul(2)
                .and_then(|value| pointer_base.checked_add(value))
                .ok_or(NssError::Invalid)?;
            let pointer = usize::from(be16(page, pointer_offset)?);
            if pointer >= self.usable {
                return Err(NssError::Invalid);
            }
            if kind == 0x0d {
                rows.push(self.read_leaf_payload(page, pointer)?);
            } else {
                let child =
                    usize::try_from(be32(page, pointer)?).map_err(|_error| NssError::Invalid)?;
                self.read_table(child, rows, visited)?;
            }
        }
        if kind == 0x05 {
            let right = usize::try_from(be32(page, header.saturating_add(8))?)
                .map_err(|_error| NssError::Invalid)?;
            self.read_table(right, rows, visited)?;
        }
        Ok(())
    }

    fn read_leaf_payload(&self, page: &[u8], offset: usize) -> Result<Vec<u8>, NssError> {
        let (payload_length, payload_bytes) = varint(page, offset)?;
        let (_rowid, rowid_bytes) = varint(
            page,
            offset.checked_add(payload_bytes).ok_or(NssError::Invalid)?,
        )?;
        let payload_length = usize::try_from(payload_length).map_err(|_error| NssError::Invalid)?;
        let start = offset
            .checked_add(payload_bytes)
            .and_then(|value| value.checked_add(rowid_bytes))
            .ok_or(NssError::Invalid)?;
        let max_local = self.usable.saturating_sub(35);
        let min_local = self
            .usable
            .saturating_sub(12)
            .checked_mul(32)
            .and_then(|value| value.checked_div(255))
            .and_then(|value| value.checked_sub(23))
            .ok_or(NssError::Invalid)?;
        let local = if payload_length <= max_local {
            payload_length
        } else {
            min_local
                .checked_add(
                    payload_length
                        .saturating_sub(min_local)
                        .checked_rem(self.usable.saturating_sub(4))
                        .ok_or(NssError::Invalid)?,
                )
                .ok_or(NssError::Invalid)?
        };
        let local_end = start.checked_add(local).ok_or(NssError::Invalid)?;
        let mut payload = page
            .get(start..local_end)
            .ok_or(NssError::Invalid)?
            .to_vec();
        if payload.len() < payload_length {
            let mut next =
                usize::try_from(be32(page, local_end)?).map_err(|_error| NssError::Invalid)?;
            let mut pages_read = 0_usize;
            while payload.len() < payload_length {
                if next == 0 || next > self.pages || pages_read > self.pages {
                    return Err(NssError::Invalid);
                }
                pages_read = pages_read.saturating_add(1);
                let overflow = self.page(next)?;
                next = usize::try_from(be32(overflow, 0)?).map_err(|_error| NssError::Invalid)?;
                let take = payload_length
                    .saturating_sub(payload.len())
                    .min(self.usable.saturating_sub(4));
                let chunk_end = 4_usize.checked_add(take).ok_or(NssError::Invalid)?;
                payload.extend_from_slice(overflow.get(4..chunk_end).ok_or(NssError::Invalid)?);
            }
        }
        payload.truncate(payload_length);
        Ok(payload)
    }
}

struct Column {
    serial: u64,
    offset: usize,
    len: usize,
}

struct Record {
    columns: Vec<Column>,
}

impl Record {
    fn parse(payload: &[u8]) -> Result<Self, NssError> {
        let (header_length, header_bytes) = varint(payload, 0)?;
        let header_length = usize::try_from(header_length).map_err(|_error| NssError::Invalid)?;
        if header_length < header_bytes || header_length > payload.len() {
            return Err(NssError::Invalid);
        }
        let mut position = header_bytes;
        let mut body = header_length;
        let mut columns = Vec::new();
        while position < header_length {
            if columns.len() >= MAX_NSS_COLUMNS {
                return Err(NssError::LimitExceeded("NSS column"));
            }
            let (serial, used) = varint(payload, position)?;
            position = position.checked_add(used).ok_or(NssError::Invalid)?;
            let length = serial_length(serial)?;
            let end = body.checked_add(length).ok_or(NssError::Invalid)?;
            if end > payload.len() {
                return Err(NssError::Invalid);
            }
            columns.push(Column {
                serial,
                offset: body,
                len: length,
            });
            body = end;
        }
        Ok(Self { columns })
    }

    fn text<'a>(&self, payload: &'a [u8], index: usize) -> Result<&'a str, NssError> {
        let column = self.columns.get(index).ok_or(NssError::Invalid)?;
        if column.serial < 13 || column.serial % 2 == 0 {
            return Err(NssError::Invalid);
        }
        let bytes = payload
            .get(column.offset..column.offset.saturating_add(column.len))
            .ok_or(NssError::Invalid)?;
        std::str::from_utf8(bytes).map_err(|_error| NssError::Invalid)
    }

    fn integer(&self, payload: &[u8], index: usize) -> Result<u64, NssError> {
        let column = self.columns.get(index).ok_or(NssError::Invalid)?;
        let bytes = payload
            .get(column.offset..column.offset.saturating_add(column.len))
            .ok_or(NssError::Invalid)?;
        match column.serial {
            0 | 8 => Ok(0),
            1..=6 => {
                let mut value = 0_u64;
                for byte in bytes {
                    value = value
                        .checked_shl(8)
                        .and_then(|value| value.checked_add(u64::from(*byte)))
                        .ok_or(NssError::Invalid)?;
                }
                Ok(value)
            }
            9 => Ok(1),
            _ => Err(NssError::Invalid),
        }
    }
}

fn serial_length(serial: u64) -> Result<usize, NssError> {
    let length = match serial {
        0 | 8 | 9 => 0,
        1 => 1,
        2 => 2,
        3 => 3,
        4 => 4,
        5 => 6,
        6 | 7 => 8,
        10 | 11 => return Err(NssError::Invalid),
        value if value % 2 == 0 => value.saturating_sub(12) / 2,
        value => value.saturating_sub(13) / 2,
    };
    usize::try_from(length).map_err(|_error| NssError::Invalid)
}

fn varint(data: &[u8], offset: usize) -> Result<(u64, usize), NssError> {
    let mut value = 0_u64;
    for index in 0..8_usize {
        let byte = *data
            .get(offset.checked_add(index).ok_or(NssError::Invalid)?)
            .ok_or(NssError::Invalid)?;
        value = value
            .checked_shl(7)
            .and_then(|value| value.checked_add(u64::from(byte & 0x7f)))
            .ok_or(NssError::Invalid)?;
        if byte & 0x80 == 0 {
            return Ok((value, index.saturating_add(1)));
        }
    }
    let byte = *data
        .get(offset.checked_add(8).ok_or(NssError::Invalid)?)
        .ok_or(NssError::Invalid)?;
    value = value
        .checked_shl(8)
        .and_then(|value| value.checked_add(u64::from(byte)))
        .ok_or(NssError::Invalid)?;
    Ok((value, 9))
}

fn be16(data: &[u8], offset: usize) -> Result<u16, NssError> {
    let bytes = data
        .get(offset..offset.checked_add(2).ok_or(NssError::Invalid)?)
        .ok_or(NssError::Invalid)?;
    let bytes: [u8; 2] = bytes.try_into().map_err(|_error| NssError::Invalid)?;
    Ok(u16::from_be_bytes(bytes))
}

fn be32(data: &[u8], offset: usize) -> Result<u32, NssError> {
    let bytes = data
        .get(offset..offset.checked_add(4).ok_or(NssError::Invalid)?)
        .ok_or(NssError::Invalid)?;
    let bytes: [u8; 4] = bytes.try_into().map_err(|_error| NssError::Invalid)?;
    Ok(u32::from_be_bytes(bytes))
}

const fn finding(
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
) -> NssFinding {
    NssFinding {
        code,
        title,
        severity,
        detail,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

    use super::{NssError, NssStoreKind, audit_nss_store};
    use crate::risk::RiskPolicy;
    use std::path::Path;

    #[test]
    fn parses_cert9_database() {
        let audit = audit_nss_store(
            Path::new("cert9.db"),
            include_bytes!("../tests/fixtures/nss_cert9.db"),
            RiskPolicy::default(),
            2026,
            None,
            None,
            &[],
        )
        .expect("cert9");
        assert_eq!(audit.kind(), NssStoreKind::Certificates);
        assert_eq!(audit.public_objects(), 2);
        assert_eq!(audit.certificate_files().len(), 1);
        assert!(
            audit
                .certificate_files()
                .first()
                .is_some_and(|file| !file.certificates().is_empty())
        );
    }

    #[test]
    fn parses_key4_database_without_emitting_private_bytes() {
        let audit = audit_nss_store(
            Path::new("key4.db"),
            include_bytes!("../tests/fixtures/nss_key4.db"),
            RiskPolicy::default(),
            2026,
            None,
            None,
            &[],
        )
        .expect("key4");
        assert_eq!(audit.kind(), NssStoreKind::Keys);
        assert_eq!(audit.private_objects(), 1);
        assert!(
            audit
                .findings()
                .iter()
                .any(|finding| finding.code() == "nss_private_key_objects")
        );
    }

    #[test]
    fn rejects_non_sqlite_input() {
        assert!(matches!(
            audit_nss_store(
                Path::new("x"),
                b"not sqlite",
                RiskPolicy::default(),
                2026,
                None,
                None,
                &[],
            ),
            Err(NssError::Invalid)
        ));
    }
}
