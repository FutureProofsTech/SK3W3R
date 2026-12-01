//! Host-side library for SK3W3R.
//!
//! This crate owns the `std`-only surface: I/O, scheduling, discovery,
//! reporting, and output sanitization. The allocation-free parser and crypto
//! core lives in `sk3w3r-core`.

#![forbid(unsafe_code)]

pub mod aia;
pub mod algorithm_registry;
pub mod apk_signature;
pub mod apple_signature;
pub mod archive;
pub mod asset_graph;
pub mod authenticode;
pub mod binary_artifact;
pub mod ble_capture;
pub mod bundle;
pub mod can_capture;
pub mod capture;
pub mod cms;
pub mod code_audit;
pub mod container;
pub mod cose;
pub mod csr;
pub mod ct;
pub mod deb_signature;
pub mod dnssec_keys;
pub mod ech;
pub mod endpoint;
pub mod entropy;
pub mod fetch;
pub mod frame_capture;
pub mod gzip;
pub mod hardware_export;
pub mod host_audit;
pub mod host_key_audit;
pub mod iac;
pub mod imports;
pub mod jks;
pub mod jwk;
pub mod jwt;
pub mod manifest;
pub mod mtls;
pub mod net;
pub mod nfc_capture;
pub mod nss_store;
pub mod oci;
pub mod ocsp_client;
pub mod openpgp;
pub mod ops;
pub mod package_archive;
pub mod path;
pub mod pdl;
pub mod pdl_registry;
pub mod pem;
pub mod pkcs12;
pub mod pkcs8;
pub mod pki;
pub mod policy;
pub mod pqc;
pub mod probe;
pub mod public_key;
pub mod registry;
pub mod report;
pub mod revocation;
pub mod risk;
pub mod rpm_signature;
pub mod sanitize;
pub mod scan;
pub mod serial_capture;
pub mod serve;
pub mod sigstore;
pub mod smime;
pub mod ssh;
pub mod ssh_key;
pub mod standards;
pub mod starttls;
pub mod store_export;
pub mod targets;
pub mod tpm;
pub mod tpm_attest;
pub mod tpm_quote;
pub mod trust_store_audit;
pub mod wireguard;
pub mod zigbee_capture;
