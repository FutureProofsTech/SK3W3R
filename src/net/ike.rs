//! Bounded `IKEv2` `SA_INIT` and PSK-authenticated `IKE_AUTH` probing.

use std::fmt::Write as _;
use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use sk3w3r_core::crypto::cbc;
use sk3w3r_core::crypto::chacha20poly1305;
use sk3w3r_core::crypto::dh::{MAX_DH_BYTES, dh_public, dh_shared};
use sk3w3r_core::crypto::ecdsa::{
    ecdh_public_p256, ecdh_public_p384, ecdh_public_p521, ecdh_shared_p256, ecdh_shared_p384,
    ecdh_shared_p521,
};
use sk3w3r_core::crypto::gcm;
use sk3w3r_core::crypto::hmac::{hmac_sha1, hmac_sha256, hmac_sha384, hmac_sha512};
use sk3w3r_core::crypto::rsa::{Digest, verify_pkcs1_v1_5};
use sk3w3r_core::crypto::sha1::sha1;
use sk3w3r_core::crypto::sha256::sha256;
use sk3w3r_core::crypto::x25519::x25519;
use sk3w3r_core::x509::cert::Certificate;
use sk3w3r_core::x509::keys::RsaPublicKey;

use crate::endpoint::Target;
use crate::entropy::Entropy;
use crate::mtls::ClientAuth;
use crate::net::proxy::ProxyConfig;
use crate::net::resolve::{ResolveError, resolve_target};
use crate::net::stream::Deadline;
use crate::net::tls12::tls12_session_alpn_with_client_auth;

const HEADER_BYTES: usize = 28;
const MAX_IKE_BYTES: usize = 8_192;
const MAX_PAYLOADS: usize = 32;
const MAX_PROPOSALS: usize = 16;
const MAX_TRANSFORMS: usize = 32;

const PAYLOAD_SA: u8 = 33;
const PAYLOAD_KE: u8 = 34;
const PAYLOAD_NONCE: u8 = 40;
const PAYLOAD_NOTIFY: u8 = 41;
const PAYLOAD_ID: u8 = 35;
const PAYLOAD_IDR: u8 = 36;
const PAYLOAD_CERT: u8 = 37;
const PAYLOAD_AUTH: u8 = 39;
const PAYLOAD_TSI: u8 = 44;
const PAYLOAD_TSR: u8 = 45;
const PAYLOAD_CP: u8 = 47;
const PAYLOAD_EAP: u8 = 48;
const PAYLOAD_SK: u8 = 46;
const EXCHANGE_IKE_AUTH: u8 = 35;
const AUTH_METHOD_PSK: u8 = 2;

const EAP_CODE_REQUEST: u8 = 1;
const EAP_CODE_RESPONSE: u8 = 2;
const EAP_CODE_SUCCESS: u8 = 3;
const EAP_CODE_FAILURE: u8 = 4;
const EAP_TYPE_IDENTITY: u8 = 1;
const EAP_TYPE_TLS: u8 = 13;
const EAP_TLS_FLAG_LENGTH: u8 = 0x80;
const EAP_TLS_FLAG_MORE: u8 = 0x40;
const EAP_TLS_VERSION_MASK: u8 = 0x3f;
const MAX_EAP_TLS_FRAGMENT: usize = 1_024;
const MAX_EAP_TLS_MESSAGE: usize = 64 * 1024;
const MAX_EAP_TLS_FRAGMENTS: usize = 128;
// RFC 5216 (EAP-TLS with TLS 1.2) derives Key_Material with the
// "client EAP encryption" PRF label. RFC 9190's
// "EXPORTER_EAP_TLS_Key_Material" label and EAP-type context apply to
// TLS 1.3; this probe forces TLS 1.2 and must use the interoperable label.
const EAP_TLS_KEY_MATERIAL_LABEL: &[u8] = b"client EAP encryption";
const EAP_TLS_KEY_MATERIAL_BYTES: usize = 128;
const EAP_TLS_MSK_BYTES: usize = 64;
#[cfg(test)]
const EAP_TLS_TLS13_EXPORTER_LABEL: &[u8] = b"EXPORTER_EAP_TLS_Key_Material";

const TRANSFORM_ENCR: u8 = 1;
const TRANSFORM_PRF: u8 = 2;
const TRANSFORM_INTEG: u8 = 3;
const TRANSFORM_DH: u8 = 4;
const TRANSFORM_ESN: u8 = 5;

/// `IKE_SA_INIT` exchange type.
pub const EXCHANGE_IKE_SA_INIT: u8 = 34;
const FLAG_INITIATOR: u8 = 0x08;
/// `COOKIE` notification type.
pub const NOTIFY_COOKIE: u16 = 16_390;
/// `INVALID_KE_PAYLOAD` notification type.
pub const NOTIFY_INVALID_KE_PAYLOAD: u16 = 17;
/// `NO_PROPOSAL_CHOSEN` notification type.
pub const NOTIFY_NO_PROPOSAL_CHOSEN: u16 = 14;
const MAX_COOKIE_BYTES: usize = 64;
const MAX_COOKIE_RETRIES: usize = 2;
const MAX_KE_RETRIES: usize = 2;
const X25519_BASE: [u8; 32] = [
    9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];
const FLAG_RESPONSE: u8 = 0x20;
const VERSION_2: u8 = 0x20;
const GROUP_MODP_2048: u16 = 14;

const GROUP14: [u8; 256] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xC9, 0x0F, 0xDA, 0xA2, 0x21, 0x68, 0xC2, 0x34,
    0xC4, 0xC6, 0x62, 0x8B, 0x80, 0xDC, 0x1C, 0xD1, 0x29, 0x02, 0x4E, 0x08, 0x8A, 0x67, 0xCC, 0x74,
    0x02, 0x0B, 0xBE, 0xA6, 0x3B, 0x13, 0x9B, 0x22, 0x51, 0x4A, 0x08, 0x79, 0x8E, 0x34, 0x04, 0xDD,
    0xEF, 0x95, 0x19, 0xB3, 0xCD, 0x3A, 0x43, 0x1B, 0x30, 0x2B, 0x0A, 0x6D, 0xF2, 0x5F, 0x14, 0x37,
    0x4F, 0xE1, 0x35, 0x6D, 0x6D, 0x51, 0xC2, 0x45, 0xE4, 0x85, 0xB5, 0x76, 0x62, 0x5E, 0x7E, 0xC6,
    0xF4, 0x4C, 0x42, 0xE9, 0xA6, 0x37, 0xED, 0x6B, 0x0B, 0xFF, 0x5C, 0xB6, 0xF4, 0x06, 0xB7, 0xED,
    0xEE, 0x38, 0x6B, 0xFB, 0x5A, 0x89, 0x9F, 0xA5, 0xAE, 0x9F, 0x24, 0x11, 0x7C, 0x4B, 0x1F, 0xE6,
    0x49, 0x28, 0x66, 0x51, 0xEC, 0xE4, 0x5B, 0x3D, 0xC2, 0x00, 0x7C, 0xB8, 0xA1, 0x63, 0xBF, 0x05,
    0x98, 0xDA, 0x48, 0x36, 0x1C, 0x55, 0xD3, 0x9A, 0x69, 0x16, 0x3F, 0xA8, 0xFD, 0x24, 0xCF, 0x5F,
    0x83, 0x65, 0x5D, 0x23, 0xDC, 0xA3, 0xAD, 0x96, 0x1C, 0x62, 0xF3, 0x56, 0x20, 0x85, 0x52, 0xBB,
    0x9E, 0xD5, 0x29, 0x07, 0x70, 0x96, 0x96, 0x6D, 0x67, 0x0C, 0x35, 0x4E, 0x4A, 0xBC, 0x98, 0x04,
    0xF1, 0x74, 0x6C, 0x08, 0xCA, 0x18, 0x21, 0x7C, 0x32, 0x90, 0x5E, 0x46, 0x2E, 0x36, 0xCE, 0x3B,
    0xE3, 0x9E, 0x77, 0x2C, 0x18, 0x0E, 0x86, 0x03, 0x9B, 0x27, 0x83, 0xA2, 0xEC, 0x07, 0xA2, 0x8F,
    0xB5, 0xC5, 0x5D, 0xF0, 0x6F, 0x4C, 0x52, 0xC9, 0xDE, 0x2B, 0xCB, 0xF6, 0x95, 0x58, 0x17, 0x18,
    0x39, 0x95, 0x49, 0x7C, 0xEA, 0x95, 0x6A, 0xE5, 0x15, 0xD2, 0x26, 0x18, 0x98, 0xFA, 0x05, 0x10,
    0x15, 0x72, 0x8E, 0x5A, 0x8A, 0xAC, 0xAA, 0x68, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
];

const GROUP15: [u8; 384] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xC9, 0x0F, 0xDA, 0xA2, 0x21, 0x68, 0xC2, 0x34,
    0xC4, 0xC6, 0x62, 0x8B, 0x80, 0xDC, 0x1C, 0xD1, 0x29, 0x02, 0x4E, 0x08, 0x8A, 0x67, 0xCC, 0x74,
    0x02, 0x0B, 0xBE, 0xA6, 0x3B, 0x13, 0x9B, 0x22, 0x51, 0x4A, 0x08, 0x79, 0x8E, 0x34, 0x04, 0xDD,
    0xEF, 0x95, 0x19, 0xB3, 0xCD, 0x3A, 0x43, 0x1B, 0x30, 0x2B, 0x0A, 0x6D, 0xF2, 0x5F, 0x14, 0x37,
    0x4F, 0xE1, 0x35, 0x6D, 0x6D, 0x51, 0xC2, 0x45, 0xE4, 0x85, 0xB5, 0x76, 0x62, 0x5E, 0x7E, 0xC6,
    0xF4, 0x4C, 0x42, 0xE9, 0xA6, 0x37, 0xED, 0x6B, 0x0B, 0xFF, 0x5C, 0xB6, 0xF4, 0x06, 0xB7, 0xED,
    0xEE, 0x38, 0x6B, 0xFB, 0x5A, 0x89, 0x9F, 0xA5, 0xAE, 0x9F, 0x24, 0x11, 0x7C, 0x4B, 0x1F, 0xE6,
    0x49, 0x28, 0x66, 0x51, 0xEC, 0xE4, 0x5B, 0x3D, 0xC2, 0x00, 0x7C, 0xB8, 0xA1, 0x63, 0xBF, 0x05,
    0x98, 0xDA, 0x48, 0x36, 0x1C, 0x55, 0xD3, 0x9A, 0x69, 0x16, 0x3F, 0xA8, 0xFD, 0x24, 0xCF, 0x5F,
    0x83, 0x65, 0x5D, 0x23, 0xDC, 0xA3, 0xAD, 0x96, 0x1C, 0x62, 0xF3, 0x56, 0x20, 0x85, 0x52, 0xBB,
    0x9E, 0xD5, 0x29, 0x07, 0x70, 0x96, 0x96, 0x6D, 0x67, 0x0C, 0x35, 0x4E, 0x4A, 0xBC, 0x98, 0x04,
    0xF1, 0x74, 0x6C, 0x08, 0xCA, 0x18, 0x21, 0x7C, 0x32, 0x90, 0x5E, 0x46, 0x2E, 0x36, 0xCE, 0x3B,
    0xE3, 0x9E, 0x77, 0x2C, 0x18, 0x0E, 0x86, 0x03, 0x9B, 0x27, 0x83, 0xA2, 0xEC, 0x07, 0xA2, 0x8F,
    0xB5, 0xC5, 0x5D, 0xF0, 0x6F, 0x4C, 0x52, 0xC9, 0xDE, 0x2B, 0xCB, 0xF6, 0x95, 0x58, 0x17, 0x18,
    0x39, 0x95, 0x49, 0x7C, 0xEA, 0x95, 0x6A, 0xE5, 0x15, 0xD2, 0x26, 0x18, 0x98, 0xFA, 0x05, 0x10,
    0x15, 0x72, 0x8E, 0x5A, 0x8A, 0xAA, 0xC4, 0x2D, 0xAD, 0x33, 0x17, 0x0D, 0x04, 0x50, 0x7A, 0x33,
    0xA8, 0x55, 0x21, 0xAB, 0xDF, 0x1C, 0xBA, 0x64, 0xEC, 0xFB, 0x85, 0x04, 0x58, 0xDB, 0xEF, 0x0A,
    0x8A, 0xEA, 0x71, 0x57, 0x5D, 0x06, 0x0C, 0x7D, 0xB3, 0x97, 0x0F, 0x85, 0xA6, 0xE1, 0xE4, 0xC7,
    0xAB, 0xF5, 0xAE, 0x8C, 0xDB, 0x09, 0x33, 0xD7, 0x1E, 0x8C, 0x94, 0xE0, 0x4A, 0x25, 0x61, 0x9D,
    0xCE, 0xE3, 0xD2, 0x26, 0x1A, 0xD2, 0xEE, 0x6B, 0xF1, 0x2F, 0xFA, 0x06, 0xD9, 0x8A, 0x08, 0x64,
    0xD8, 0x76, 0x02, 0x73, 0x3E, 0xC8, 0x6A, 0x64, 0x52, 0x1F, 0x2B, 0x18, 0x17, 0x7B, 0x20, 0x0C,
    0xBB, 0xE1, 0x17, 0x57, 0x7A, 0x61, 0x5D, 0x6C, 0x77, 0x09, 0x88, 0xC0, 0xBA, 0xD9, 0x46, 0xE2,
    0x08, 0xE2, 0x4F, 0xA0, 0x74, 0xE5, 0xAB, 0x31, 0x43, 0xDB, 0x5B, 0xFC, 0xE0, 0xFD, 0x10, 0x8E,
    0x4B, 0x82, 0xD1, 0x20, 0xA9, 0x3A, 0xD2, 0xCA, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
];

const GROUP16: [u8; 512] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xC9, 0x0F, 0xDA, 0xA2, 0x21, 0x68, 0xC2, 0x34,
    0xC4, 0xC6, 0x62, 0x8B, 0x80, 0xDC, 0x1C, 0xD1, 0x29, 0x02, 0x4E, 0x08, 0x8A, 0x67, 0xCC, 0x74,
    0x02, 0x0B, 0xBE, 0xA6, 0x3B, 0x13, 0x9B, 0x22, 0x51, 0x4A, 0x08, 0x79, 0x8E, 0x34, 0x04, 0xDD,
    0xEF, 0x95, 0x19, 0xB3, 0xCD, 0x3A, 0x43, 0x1B, 0x30, 0x2B, 0x0A, 0x6D, 0xF2, 0x5F, 0x14, 0x37,
    0x4F, 0xE1, 0x35, 0x6D, 0x6D, 0x51, 0xC2, 0x45, 0xE4, 0x85, 0xB5, 0x76, 0x62, 0x5E, 0x7E, 0xC6,
    0xF4, 0x4C, 0x42, 0xE9, 0xA6, 0x37, 0xED, 0x6B, 0x0B, 0xFF, 0x5C, 0xB6, 0xF4, 0x06, 0xB7, 0xED,
    0xEE, 0x38, 0x6B, 0xFB, 0x5A, 0x89, 0x9F, 0xA5, 0xAE, 0x9F, 0x24, 0x11, 0x7C, 0x4B, 0x1F, 0xE6,
    0x49, 0x28, 0x66, 0x51, 0xEC, 0xE4, 0x5B, 0x3D, 0xC2, 0x00, 0x7C, 0xB8, 0xA1, 0x63, 0xBF, 0x05,
    0x98, 0xDA, 0x48, 0x36, 0x1C, 0x55, 0xD3, 0x9A, 0x69, 0x16, 0x3F, 0xA8, 0xFD, 0x24, 0xCF, 0x5F,
    0x83, 0x65, 0x5D, 0x23, 0xDC, 0xA3, 0xAD, 0x96, 0x1C, 0x62, 0xF3, 0x56, 0x20, 0x85, 0x52, 0xBB,
    0x9E, 0xD5, 0x29, 0x07, 0x70, 0x96, 0x96, 0x6D, 0x67, 0x0C, 0x35, 0x4E, 0x4A, 0xBC, 0x98, 0x04,
    0xF1, 0x74, 0x6C, 0x08, 0xCA, 0x18, 0x21, 0x7C, 0x32, 0x90, 0x5E, 0x46, 0x2E, 0x36, 0xCE, 0x3B,
    0xE3, 0x9E, 0x77, 0x2C, 0x18, 0x0E, 0x86, 0x03, 0x9B, 0x27, 0x83, 0xA2, 0xEC, 0x07, 0xA2, 0x8F,
    0xB5, 0xC5, 0x5D, 0xF0, 0x6F, 0x4C, 0x52, 0xC9, 0xDE, 0x2B, 0xCB, 0xF6, 0x95, 0x58, 0x17, 0x18,
    0x39, 0x95, 0x49, 0x7C, 0xEA, 0x95, 0x6A, 0xE5, 0x15, 0xD2, 0x26, 0x18, 0x98, 0xFA, 0x05, 0x10,
    0x15, 0x72, 0x8E, 0x5A, 0x8A, 0xAA, 0xC4, 0x2D, 0xAD, 0x33, 0x17, 0x0D, 0x04, 0x50, 0x7A, 0x33,
    0xA8, 0x55, 0x21, 0xAB, 0xDF, 0x1C, 0xBA, 0x64, 0xEC, 0xFB, 0x85, 0x04, 0x58, 0xDB, 0xEF, 0x0A,
    0x8A, 0xEA, 0x71, 0x57, 0x5D, 0x06, 0x0C, 0x7D, 0xB3, 0x97, 0x0F, 0x85, 0xA6, 0xE1, 0xE4, 0xC7,
    0xAB, 0xF5, 0xAE, 0x8C, 0xDB, 0x09, 0x33, 0xD7, 0x1E, 0x8C, 0x94, 0xE0, 0x4A, 0x25, 0x61, 0x9D,
    0xCE, 0xE3, 0xD2, 0x26, 0x1A, 0xD2, 0xEE, 0x6B, 0xF1, 0x2F, 0xFA, 0x06, 0xD9, 0x8A, 0x08, 0x64,
    0xD8, 0x76, 0x02, 0x73, 0x3E, 0xC8, 0x6A, 0x64, 0x52, 0x1F, 0x2B, 0x18, 0x17, 0x7B, 0x20, 0x0C,
    0xBB, 0xE1, 0x17, 0x57, 0x7A, 0x61, 0x5D, 0x6C, 0x77, 0x09, 0x88, 0xC0, 0xBA, 0xD9, 0x46, 0xE2,
    0x08, 0xE2, 0x4F, 0xA0, 0x74, 0xE5, 0xAB, 0x31, 0x43, 0xDB, 0x5B, 0xFC, 0xE0, 0xFD, 0x10, 0x8E,
    0x4B, 0x82, 0xD1, 0x20, 0xA9, 0x21, 0x08, 0x01, 0x1A, 0x72, 0x3C, 0x12, 0xA7, 0x87, 0xE6, 0xD7,
    0x88, 0x71, 0x9A, 0x10, 0xBD, 0xBA, 0x5B, 0x26, 0x99, 0xC3, 0x27, 0x18, 0x6A, 0xF4, 0xE2, 0x3C,
    0x1A, 0x94, 0x68, 0x34, 0xB6, 0x15, 0x0B, 0xDA, 0x25, 0x83, 0xE9, 0xCA, 0x2A, 0xD4, 0x4C, 0xE8,
    0xDB, 0xBB, 0xC2, 0xDB, 0x04, 0xDE, 0x8E, 0xF9, 0x2E, 0x8E, 0xFC, 0x14, 0x1F, 0xBE, 0xCA, 0xA6,
    0x28, 0x7C, 0x59, 0x47, 0x4E, 0x6B, 0xC0, 0x5D, 0x99, 0xB2, 0x96, 0x4F, 0xA0, 0x90, 0xC3, 0xA2,
    0x23, 0x3B, 0xA1, 0x86, 0x51, 0x5B, 0xE7, 0xED, 0x1F, 0x61, 0x29, 0x70, 0xCE, 0xE2, 0xD7, 0xAF,
    0xB8, 0x1B, 0xDD, 0x76, 0x21, 0x70, 0x48, 0x1C, 0xD0, 0x06, 0x91, 0x27, 0xD5, 0xB0, 0x5A, 0xA9,
    0x93, 0xB4, 0xEA, 0x98, 0x8D, 0x8F, 0xDD, 0xC1, 0x86, 0xFF, 0xB7, 0xDC, 0x90, 0xA6, 0xC0, 0x8F,
    0x4D, 0xF4, 0x35, 0xC9, 0x34, 0x06, 0x31, 0x99, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
];

/// One `IKEv2` transform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct IkeTransform {
    transform_type: u8,
    id: u16,
    key_length_bits: Option<u16>,
}

impl IkeTransform {
    /// Returns the transform type.
    #[inline]
    #[must_use]
    pub const fn transform_type(&self) -> u8 {
        self.transform_type
    }

    /// Returns the transform identifier.
    #[inline]
    #[must_use]
    pub const fn id(&self) -> u16 {
        self.id
    }

    /// Returns the `KEY_LENGTH` attribute in bits when present.
    #[inline]
    #[must_use]
    pub const fn key_length_bits(&self) -> Option<u16> {
        self.key_length_bits
    }
}

/// One `IKEv2` proposal.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct IkeProposal {
    version: u8,
    protocol: u8,
    spi: Vec<u8>,
    transforms: Vec<IkeTransform>,
}

impl IkeProposal {
    /// Returns the security protocol identifier.
    #[inline]
    #[must_use]
    pub const fn protocol(&self) -> u8 {
        self.protocol
    }

    /// Returns the proposal SPI.
    #[inline]
    #[must_use]
    pub fn spi(&self) -> &[u8] {
        &self.spi
    }

    /// Returns the proposal SPI as lowercase hexadecimal.
    #[inline]
    #[must_use]
    pub fn spi_display(&self) -> String {
        let mut output = String::with_capacity(self.spi.len().saturating_mul(2));
        for byte in &self.spi {
            let _ = write!(output, "{byte:02x}");
        }
        output
    }

    /// Returns the transforms.
    #[inline]
    #[must_use]
    pub fn transforms(&self) -> &[IkeTransform] {
        &self.transforms
    }

    /// Returns encryption transform identifiers.
    #[inline]
    pub fn encryption(&self) -> impl Iterator<Item = u16> + '_ {
        self.ids(TRANSFORM_ENCR).map(|id| {
            if self.version == 1 && self.protocol == V1_PROTOCOL_ISAKMP {
                v1_isakmp_encryption_id(id)
            } else {
                id
            }
        })
    }

    /// Returns pseudo-random-function transform identifiers.
    #[inline]
    pub fn prf(&self) -> impl Iterator<Item = u16> + '_ {
        self.ids(TRANSFORM_PRF)
    }

    /// Returns integrity transform identifiers.
    #[inline]
    pub fn integrity(&self) -> impl Iterator<Item = u16> + '_ {
        self.ids(TRANSFORM_INTEG)
    }

    /// Returns Diffie-Hellman transform identifiers.
    #[inline]
    pub fn diffie_hellman(&self) -> impl Iterator<Item = u16> + '_ {
        self.ids(TRANSFORM_DH)
    }

    /// Returns a compact, human-readable algorithm summary.
    #[inline]
    #[must_use]
    pub fn algorithm_summary(&self) -> String {
        let version = if self.version == 1 && self.protocol == V1_PROTOCOL_ISAKMP {
            1
        } else {
            2
        };
        self.transforms
            .iter()
            .map(|transform| {
                format!(
                    "{}={}",
                    transform_type_name(version, transform.transform_type()),
                    transform_id_name(version, transform.transform_type(), transform.id())
                )
            })
            .collect::<Vec<_>>()
            .join(",")
    }

    fn ids(&self, transform_type: u8) -> impl Iterator<Item = u16> + '_ {
        self.transforms
            .iter()
            .filter(move |transform| transform.transform_type() == transform_type)
            .map(IkeTransform::id)
    }
}

/// `IKEv2` configuration payload (CP) result.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct IkeConfiguration {
    kind: u8,
    addresses: Vec<String>,
    dns: Vec<String>,
    application_version: Option<String>,
}

impl IkeConfiguration {
    /// Returns the CP type (`1` request, `2` reply, `3` ACK).
    #[inline]
    #[must_use]
    pub const fn kind(&self) -> u8 {
        self.kind
    }

    /// Returns assigned internal addresses.
    #[inline]
    #[must_use]
    pub fn addresses(&self) -> &[String] {
        &self.addresses
    }

    /// Returns assigned DNS servers.
    #[inline]
    #[must_use]
    pub fn dns(&self) -> &[String] {
        &self.dns
    }

    /// Returns the responder application version.
    #[inline]
    #[must_use]
    pub fn application_version(&self) -> Option<&str> {
        self.application_version.as_deref()
    }
}

/// Parsed `IKEv2` `SA_INIT`/`IKE_AUTH` result.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[allow(clippy::struct_excessive_bools)] // Independent protocol flags are part of the report.
pub struct IkeOutcome {
    version: u8,
    exchange: u8,
    flags: u8,
    proposals: Vec<IkeProposal>,
    notify: Option<u16>,
    notify_data: Vec<u8>,
    spi_initiator: [u8; 8],
    spi_responder: [u8; 8],
    responder_public: Vec<u8>,
    responder_nonce: Vec<u8>,
    auth_attempted: bool,
    authenticated: bool,
    auth_method: Option<u8>,
    responder_id_type: Option<u8>,
    responder_id: Vec<u8>,
    child_proposals: Vec<IkeProposal>,
    auth_notify: Option<u16>,
    configuration: Option<IkeConfiguration>,
    certificate_encoding: Option<u8>,
    certificate: Option<Vec<u8>>,
    eap_code: Option<u8>,
    eap_method: Option<u8>,
    eap_identifier: Option<u8>,
    eap_tls: bool,
    phase2_attempted: bool,
    phase2_authenticated: bool,
    child_spi: Option<[u8; 4]>,
}

impl IkeOutcome {
    /// Returns the major version.
    #[inline]
    #[must_use]
    pub const fn major_version(&self) -> u8 {
        self.version >> 4
    }

    /// Returns the minor version.
    #[inline]
    #[must_use]
    pub const fn minor_version(&self) -> u8 {
        self.version & 0x0f
    }

    /// Returns the exchange type.
    #[inline]
    #[must_use]
    pub const fn exchange(&self) -> u8 {
        self.exchange
    }

    /// Returns the IKE flags.
    #[inline]
    #[must_use]
    pub const fn flags(&self) -> u8 {
        self.flags
    }

    /// Returns the selected proposals.
    #[inline]
    #[must_use]
    pub fn proposals(&self) -> &[IkeProposal] {
        &self.proposals
    }

    /// Returns the first Notify type when present.
    #[inline]
    #[must_use]
    pub const fn notify(&self) -> Option<u16> {
        self.notify
    }

    /// Returns the first notification data, excluding the SPI.
    #[inline]
    #[must_use]
    pub fn notify_data(&self) -> &[u8] {
        &self.notify_data
    }

    /// Returns the cookie challenge data when the response carries one.
    #[inline]
    #[must_use]
    pub fn cookie(&self) -> Option<&[u8]> {
        if self.notify == Some(NOTIFY_COOKIE) && !self.notify_data.is_empty() {
            Some(&self.notify_data)
        } else {
            None
        }
    }

    /// Returns the initiator SPI.
    #[inline]
    #[must_use]
    pub const fn spi_initiator(&self) -> &[u8; 8] {
        &self.spi_initiator
    }

    /// Returns the responder SPI.
    #[inline]
    #[must_use]
    pub const fn spi_responder(&self) -> &[u8; 8] {
        &self.spi_responder
    }

    /// Returns the responder key-exchange public value.
    #[inline]
    #[must_use]
    pub fn responder_public(&self) -> &[u8] {
        &self.responder_public
    }

    /// Returns the responder nonce.
    #[inline]
    #[must_use]
    pub fn responder_nonce(&self) -> &[u8] {
        &self.responder_nonce
    }

    /// Returns whether an `IKE_AUTH` exchange was attempted.
    #[inline]
    #[must_use]
    pub const fn auth_attempted(&self) -> bool {
        self.auth_attempted
    }

    /// Returns whether the responder was authenticated.
    #[inline]
    #[must_use]
    pub const fn authenticated(&self) -> bool {
        self.authenticated
    }

    /// Returns the responder authentication method.
    #[inline]
    #[must_use]
    pub const fn auth_method(&self) -> Option<u8> {
        self.auth_method
    }

    /// Returns the responder authentication method name.
    #[inline]
    #[must_use]
    pub const fn auth_method_name(&self) -> Option<&'static str> {
        if self.eap_tls {
            return Some("EAP-TLS");
        }
        match self.auth_method {
            Some(1) => Some("RSA"),
            Some(2) => Some("PSK"),
            Some(3) => Some("ECDSA"),
            Some(4) => Some("EdDSA"),
            Some(5) => Some("EAP"),
            _ => None,
        }
    }

    /// Returns the responder identity type.
    #[inline]
    #[must_use]
    pub const fn responder_id_type(&self) -> Option<u8> {
        self.responder_id_type
    }

    /// Returns the responder identity bytes.
    #[inline]
    #[must_use]
    pub fn responder_id(&self) -> &[u8] {
        &self.responder_id
    }

    /// Returns the negotiated child-SA proposals.
    #[inline]
    #[must_use]
    pub fn child_proposals(&self) -> &[IkeProposal] {
        &self.child_proposals
    }

    /// Returns a printable responder identity.
    #[inline]
    #[must_use]
    pub fn responder_id_display(&self) -> String {
        if self.responder_id_type == Some(2) {
            return String::from_utf8_lossy(&self.responder_id).into_owned();
        }
        let mut output = String::with_capacity(self.responder_id.len().saturating_mul(2));
        for byte in &self.responder_id {
            let _ = write!(output, "{byte:02x}");
        }
        output
    }

    /// Returns whether an `IKEv1` Quick Mode exchange was attempted.
    #[inline]
    #[must_use]
    pub const fn phase2_attempted(&self) -> bool {
        self.phase2_attempted
    }

    /// Returns whether the `IKEv1` Quick Mode hashes were verified.
    #[inline]
    #[must_use]
    pub const fn phase2_authenticated(&self) -> bool {
        self.phase2_authenticated
    }

    /// Returns the responder child-SA SPI when present.
    #[inline]
    #[must_use]
    pub const fn child_spi(&self) -> Option<&[u8; 4]> {
        self.child_spi.as_ref()
    }

    /// Returns configuration payload data when present.
    #[inline]
    #[must_use]
    pub const fn configuration(&self) -> Option<&IkeConfiguration> {
        self.configuration.as_ref()
    }

    /// Returns the responder certificate encoding and DER when present.
    #[inline]
    #[must_use]
    pub fn certificate(&self) -> Option<(u8, &[u8])> {
        self.certificate_encoding.zip(self.certificate.as_deref())
    }

    /// Returns the EAP code and method type when present.
    #[inline]
    #[must_use]
    pub fn eap(&self) -> Option<(u8, u8)> {
        self.eap_code.zip(self.eap_method)
    }

    /// Returns whether the exchange completed EAP-TLS with a derived MSK.
    #[inline]
    #[must_use]
    pub const fn eap_tls(&self) -> bool {
        self.eap_tls
    }

    /// Returns the `IKE_AUTH` notify type when present.
    #[inline]
    #[must_use]
    pub const fn auth_notify(&self) -> Option<u16> {
        self.auth_notify
    }

    /// Returns the suggested DH group from `INVALID_KE_PAYLOAD`.
    #[inline]
    #[must_use]
    pub fn invalid_ke_group(&self) -> Option<u16> {
        if self.notify != Some(NOTIFY_INVALID_KE_PAYLOAD) {
            return None;
        }
        self.notify_data
            .get(..2)
            .and_then(|bytes| <[u8; 2]>::try_from(bytes).ok())
            .map(u16::from_be_bytes)
    }
}

/// Completed `IKEv2` probe of one target.
#[derive(Debug)]
#[non_exhaustive]
pub struct IkeProbeResult {
    target: Target,
    address: SocketAddr,
    outcome: IkeOutcome,
}

impl IkeProbeResult {
    /// Returns the target.
    #[inline]
    #[must_use]
    pub const fn target(&self) -> &Target {
        &self.target
    }

    /// Returns the responder address.
    #[inline]
    #[must_use]
    pub const fn address(&self) -> SocketAddr {
        self.address
    }

    /// Returns the parsed response.
    #[inline]
    #[must_use]
    pub const fn outcome(&self) -> &IkeOutcome {
        &self.outcome
    }
}

/// IKE probing errors.
#[derive(Debug)]
#[non_exhaustive]
pub enum IkeError {
    /// Resolution or address policy failed.
    Resolve(ResolveError),
    /// Socket I/O failed.
    Io(io::Error),
    /// The deadline expired.
    Deadline,
    /// The response was malformed.
    Invalid,
    /// A response or payload exceeded a cap.
    TooLarge,
    /// UDP probes cannot use the configured TCP proxy.
    ProxyUnsupported,
    /// Entropy was unavailable.
    Entropy,
    /// An integrity check or AUTH payload failed.
    AuthenticationFailed,
    /// The negotiated algorithms are not implemented.
    Unsupported,
    /// An internal invariant was violated.
    Invariant,
    /// Every address failed.
    AllAddressesFailed,
}

impl std::fmt::Display for IkeError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Resolve(error) => write!(formatter, "IKE resolution failed: {error}"),
            Self::Io(error) => write!(formatter, "IKE I/O failed: {error}"),
            Self::Deadline => formatter.write_str("IKE deadline expired"),
            Self::Invalid => formatter.write_str("invalid IKE response"),
            Self::TooLarge => formatter.write_str("IKE response exceeds a size cap"),
            Self::ProxyUnsupported => formatter.write_str("IKE cannot use a TCP proxy"),
            Self::Entropy => formatter.write_str("IKE entropy unavailable"),
            Self::AuthenticationFailed => formatter.write_str("IKE authentication failed"),
            Self::Unsupported => formatter.write_str("unsupported IKE parameters"),
            Self::Invariant => formatter.write_str("IKE internal invariant violated"),
            Self::AllAddressesFailed => formatter.write_str("all IKE addresses failed"),
        }
    }
}

impl std::error::Error for IkeError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Resolve(error) => Some(error),
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<ResolveError> for IkeError {
    #[inline]
    fn from(error: ResolveError) -> Self {
        Self::Resolve(error)
    }
}

impl From<io::Error> for IkeError {
    #[inline]
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DhGroup {
    Modp2048,
    Modp3072,
    Modp4096,
    Ecp256,
    Ecp384,
    Ecp521,
    X25519,
}

impl DhGroup {
    const fn id(self) -> u16 {
        match self {
            Self::Modp2048 => GROUP_MODP_2048,
            Self::Modp3072 => 15,
            Self::Modp4096 => 16,
            Self::Ecp256 => 19,
            Self::Ecp384 => 20,
            Self::Ecp521 => 21,
            Self::X25519 => 31,
        }
    }

    const fn from_id(id: u16) -> Option<Self> {
        match id {
            GROUP_MODP_2048 => Some(Self::Modp2048),
            15 => Some(Self::Modp3072),
            16 => Some(Self::Modp4096),
            19 => Some(Self::Ecp256),
            20 => Some(Self::Ecp384),
            21 => Some(Self::Ecp521),
            31 => Some(Self::X25519),
            _ => None,
        }
    }

    const fn secret_len(self) -> usize {
        match self {
            Self::Modp2048 | Self::Modp3072 | Self::Modp4096 | Self::Ecp256 | Self::X25519 => 32,
            Self::Ecp384 => 48,
            Self::Ecp521 => 66,
        }
    }

    fn shared(self, secret: &[u8; 66], peer: &[u8]) -> Result<Vec<u8>, IkeError> {
        let secret = secret.get(..self.secret_len()).ok_or(IkeError::Invalid)?;
        match self {
            Self::Modp2048 => modp_shared(&GROUP14, secret, peer),
            Self::Modp3072 => modp_shared(&GROUP15, secret, peer),
            Self::Modp4096 => modp_shared(&GROUP16, secret, peer),
            Self::Ecp256 => {
                let point = ecp_point(peer, 64)?;
                ecdh_shared_p256(secret, &point)
                    .map(|value| value.to_vec())
                    .map_err(|_| IkeError::Invalid)
            }
            Self::Ecp384 => {
                let point = ecp_point(peer, 96)?;
                ecdh_shared_p384(secret, &point)
                    .map(|value| value.to_vec())
                    .map_err(|_| IkeError::Invalid)
            }
            Self::Ecp521 => {
                let point = ecp_point(peer, 132)?;
                ecdh_shared_p521(secret, &point)
                    .map(|value| value.to_vec())
                    .map_err(|_| IkeError::Invalid)
            }
            Self::X25519 => {
                let scalar: [u8; 32] = secret.try_into().map_err(|_| IkeError::Invalid)?;
                let peer: [u8; 32] = peer.try_into().map_err(|_| IkeError::Invalid)?;
                Ok(x25519(&scalar, &peer).to_vec())
            }
        }
    }

    fn public(self, secret: &[u8; 66]) -> Result<Vec<u8>, IkeError> {
        let secret = secret.get(..self.secret_len()).ok_or(IkeError::Invalid)?;
        match self {
            Self::Modp2048 => modp_public(&GROUP14, secret),
            Self::Modp3072 => modp_public(&GROUP15, secret),
            Self::Modp4096 => modp_public(&GROUP16, secret),
            Self::Ecp256 => ecdh_public_p256(secret)
                .map(|point| point.get(1..).unwrap_or(&[]).to_vec())
                .map_err(|_| IkeError::Invalid),
            Self::Ecp384 => ecdh_public_p384(secret)
                .map(|point| point.get(1..).unwrap_or(&[]).to_vec())
                .map_err(|_| IkeError::Invalid),
            Self::Ecp521 => ecdh_public_p521(secret)
                .map(|point| point.get(1..).unwrap_or(&[]).to_vec())
                .map_err(|_| IkeError::Invalid),
            Self::X25519 => {
                let scalar: [u8; 32] = secret.try_into().map_err(|_| IkeError::Invalid)?;
                Ok(x25519(&scalar, &X25519_BASE).to_vec())
            }
        }
    }
}

fn ecp_point(peer: &[u8], coordinate_bytes: usize) -> Result<Vec<u8>, IkeError> {
    if peer.len() != coordinate_bytes {
        return Err(IkeError::Invalid);
    }
    let mut point = Vec::with_capacity(coordinate_bytes.saturating_add(1));
    point.push(4);
    point.extend_from_slice(peer);
    Ok(point)
}

fn modp_shared(prime: &[u8], secret: &[u8], peer: &[u8]) -> Result<Vec<u8>, IkeError> {
    if peer.is_empty() || peer.len() > prime.len() {
        return Err(IkeError::Invalid);
    }
    let mut output = [0_u8; MAX_DH_BYTES];
    let length = dh_shared(prime, peer, secret, &mut output).map_err(|_| IkeError::Invalid)?;
    let raw = output.get(..length).ok_or(IkeError::Invalid)?;
    let mut padded = vec![0_u8; prime.len()];
    let offset = padded.len().saturating_sub(raw.len());
    padded
        .get_mut(offset..)
        .ok_or(IkeError::Invalid)?
        .copy_from_slice(raw);
    Ok(padded)
}

fn modp_public(prime: &[u8], secret: &[u8]) -> Result<Vec<u8>, IkeError> {
    let mut output = [0_u8; MAX_DH_BYTES];
    let length = dh_public(prime, &[2], secret, &mut output).map_err(|_| IkeError::Invalid)?;
    let raw = output.get(..length).ok_or(IkeError::Invalid)?;
    let mut padded = vec![0_u8; prime.len()];
    let offset = padded.len().saturating_sub(raw.len());
    padded
        .get_mut(offset..)
        .ok_or(IkeError::Invalid)?
        .copy_from_slice(raw);
    Ok(padded)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IkePrf {
    Sha256,
    Sha384,
}

impl IkePrf {
    const fn from_id(id: u16) -> Option<Self> {
        match id {
            5 => Some(Self::Sha256),
            6 => Some(Self::Sha384),
            _ => None,
        }
    }

    const fn output_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
        }
    }

    fn mac(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => hmac_sha256(key, data).to_vec(),
            Self::Sha384 => hmac_sha384(key, data).to_vec(),
        }
    }

    fn plus(self, seed: &[u8], input: &[u8], output: &mut [u8]) {
        let mut previous: Vec<u8> = Vec::new();
        let mut offset = 0_usize;
        let mut counter = 1_u8;
        while offset < output.len() {
            let mut data =
                Vec::with_capacity(previous.len().saturating_add(input.len()).saturating_add(1));
            data.extend_from_slice(&previous);
            data.extend_from_slice(input);
            data.push(counter);
            let block = self.mac(seed, &data);
            let take = output.len().saturating_sub(offset).min(block.len());
            if let (Some(target), Some(source)) = (
                output.get_mut(offset..offset.saturating_add(take)),
                block.get(..take),
            ) {
                target.copy_from_slice(source);
            }
            offset = offset.saturating_add(take);
            previous = block;
            counter = counter.saturating_add(1);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IkeEncryption {
    AesCbc { key_len: usize },
    AesGcm { key_len: usize },
    ChaCha20Poly1305,
}

impl IkeEncryption {
    #[allow(clippy::trivially_copy_pass_by_ref)] // Transform is borrowed in a loop.
    fn from_transform(transform: &IkeTransform) -> Result<Self, IkeError> {
        let key_len = usize::from(transform.key_length_bits().unwrap_or(128))
            .checked_div(8)
            .ok_or(IkeError::Invalid)?;
        match transform.id() {
            12 if key_len == 16 || key_len == 32 => Ok(Self::AesCbc { key_len }),
            20 if key_len == 16 || key_len == 32 => Ok(Self::AesGcm { key_len }),
            28 => Ok(Self::ChaCha20Poly1305),
            _ => Err(IkeError::Unsupported),
        }
    }

    const fn is_aead(self) -> bool {
        matches!(self, Self::AesGcm { .. } | Self::ChaCha20Poly1305)
    }

    const fn key_material_len(self) -> usize {
        match self {
            Self::AesCbc { key_len } => key_len,
            Self::AesGcm { key_len } => key_len.saturating_add(4),
            Self::ChaCha20Poly1305 => 36,
        }
    }

    const fn key_len(self) -> usize {
        match self {
            Self::AesCbc { key_len } | Self::AesGcm { key_len } => key_len,
            Self::ChaCha20Poly1305 => 32,
        }
    }

    const fn id(self) -> u16 {
        match self {
            Self::AesCbc { .. } => 12,
            Self::AesGcm { .. } => 20,
            Self::ChaCha20Poly1305 => 28,
        }
    }

    fn key_length_bits(self) -> Option<u16> {
        match self {
            Self::AesCbc { key_len } | Self::AesGcm { key_len } => {
                Some(u16::try_from(key_len.saturating_mul(8)).unwrap_or(0))
            }
            Self::ChaCha20Poly1305 => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IkeIntegrity {
    HmacSha256_128,
    HmacSha512_256,
}

impl IkeIntegrity {
    const fn from_id(id: u16) -> Option<Self> {
        match id {
            12 => Some(Self::HmacSha256_128),
            13 => Some(Self::HmacSha512_256),
            _ => None,
        }
    }

    const fn key_len(self) -> usize {
        match self {
            Self::HmacSha256_128 => 32,
            Self::HmacSha512_256 => 64,
        }
    }

    const fn icv_len(self) -> usize {
        match self {
            Self::HmacSha256_128 => 16,
            Self::HmacSha512_256 => 32,
        }
    }

    const fn id(self) -> u16 {
        match self {
            Self::HmacSha256_128 => 12,
            Self::HmacSha512_256 => 13,
        }
    }

    fn mac(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        match self {
            Self::HmacSha256_128 => hmac_sha256(key, data).get(..16).unwrap_or(&[]).to_vec(),
            Self::HmacSha512_256 => hmac_sha512(key, data).get(..32).unwrap_or(&[]).to_vec(),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct IkeSelection {
    prf: IkePrf,
    encryption: IkeEncryption,
    integrity: Option<IkeIntegrity>,
}

impl IkeSelection {
    fn from_outcome(outcome: &IkeOutcome) -> Result<(Self, DhGroup), IkeError> {
        let proposal = outcome
            .proposals
            .iter()
            .find(|proposal| proposal.protocol == 1)
            .ok_or(IkeError::Invalid)?;
        let mut encryption = None;
        let mut prf = None;
        let mut integrity = None;
        let mut group = None;
        for transform in &proposal.transforms {
            match transform.transform_type {
                TRANSFORM_ENCR if encryption.is_none() => {
                    encryption = Some(IkeEncryption::from_transform(transform)?);
                }
                TRANSFORM_PRF if prf.is_none() => {
                    prf = IkePrf::from_id(transform.id());
                }
                TRANSFORM_INTEG if transform.id() != 0 && integrity.is_none() => {
                    integrity = IkeIntegrity::from_id(transform.id());
                }
                TRANSFORM_DH if group.is_none() => {
                    group = DhGroup::from_id(transform.id());
                }
                _ => {}
            }
        }
        let encryption = encryption.ok_or(IkeError::Unsupported)?;
        let prf = prf.ok_or(IkeError::Unsupported)?;
        let group = group.ok_or(IkeError::Unsupported)?;
        if encryption.is_aead() {
            if integrity.is_some() {
                return Err(IkeError::Unsupported);
            }
        } else if integrity.is_none() {
            return Err(IkeError::Unsupported);
        }
        Ok((
            Self {
                prf,
                encryption,
                integrity,
            },
            group,
        ))
    }
}

struct IkeKeys {
    sk_ai: Vec<u8>,
    sk_ar: Vec<u8>,
    sk_ei: Vec<u8>,
    sk_er: Vec<u8>,
    sk_pi: Vec<u8>,
    sk_pr: Vec<u8>,
    prf: IkePrf,
    encryption: IkeEncryption,
    integrity: Option<IkeIntegrity>,
}

impl IkeKeys {
    #[allow(clippy::similar_names, clippy::trivially_copy_pass_by_ref)] // Protocol-defined key and SPI names.
    fn derive(
        selection: IkeSelection,
        shared: &[u8],
        nonce_i: &[u8],
        nonce_r: &[u8],
        spi_i: &[u8; 8],
        spi_r: &[u8; 8],
    ) -> Result<Self, IkeError> {
        let mut nonces = Vec::with_capacity(nonce_i.len().saturating_add(nonce_r.len()));
        nonces.extend_from_slice(nonce_i);
        nonces.extend_from_slice(nonce_r);
        let skeyseed = selection.prf.mac(&nonces, shared);
        let mut input = Vec::with_capacity(nonces.len().saturating_add(16));
        input.extend_from_slice(&nonces);
        input.extend_from_slice(spi_i);
        input.extend_from_slice(spi_r);
        let integrity_len = selection.integrity.map_or(0, IkeIntegrity::key_len);
        let prf_len = selection.prf.output_len();
        let encryption_len = selection.encryption.key_material_len();
        let total = prf_len
            .checked_mul(3)
            .and_then(|value| value.checked_add(integrity_len.checked_mul(2)?))
            .and_then(|value| value.checked_add(encryption_len.checked_mul(2)?))
            .ok_or(IkeError::TooLarge)?;
        let mut material = vec![0_u8; total];
        selection.prf.plus(&skeyseed, &input, &mut material);
        let mut offset = 0_usize;
        let mut take = |length: usize| -> Result<Vec<u8>, IkeError> {
            let end = offset.checked_add(length).ok_or(IkeError::TooLarge)?;
            let slice = material.get(offset..end).ok_or(IkeError::Invalid)?.to_vec();
            offset = end;
            Ok(slice)
        };
        let _sk_d = take(prf_len)?;
        let sk_ai = take(integrity_len)?;
        let sk_ar = take(integrity_len)?;
        let sk_ei = take(encryption_len)?;
        let sk_er = take(encryption_len)?;
        let sk_pi = take(prf_len)?;
        let sk_pr = take(prf_len)?;
        Ok(Self {
            sk_ai,
            sk_ar,
            sk_ei,
            sk_er,
            sk_pi,
            sk_pr,
            prf: selection.prf,
            encryption: selection.encryption,
            integrity: selection.integrity,
        })
    }

    fn key_and_salt(&self, initiator: bool) -> (Vec<u8>, Vec<u8>) {
        let material = if initiator { &self.sk_ei } else { &self.sk_er };
        let key_len = self.encryption.key_len();
        let key = material.get(..key_len).unwrap_or(&[]).to_vec();
        let salt = material.get(key_len..).unwrap_or(&[]).to_vec();
        (key, salt)
    }

    fn integrity_key(&self, initiator: bool) -> &[u8] {
        if initiator { &self.sk_ai } else { &self.sk_ar }
    }
}

fn constant_time_equal_ike(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0_u8;
    for (left, right) in left.iter().zip(right.iter()) {
        difference |= left ^ right;
    }
    difference == 0
}

#[allow(clippy::trivially_copy_pass_by_ref)] // SPIs are protocol arrays.
fn build_ike_header(
    spi_i: &[u8; 8],
    spi_r: &[u8; 8],
    next: u8,
    exchange: u8,
    flags: u8,
    message_id: u32,
    length: usize,
) -> Result<Vec<u8>, IkeError> {
    let length = u32::try_from(length).map_err(|_| IkeError::TooLarge)?;
    let mut header = Vec::with_capacity(HEADER_BYTES);
    header.extend_from_slice(spi_i);
    header.extend_from_slice(spi_r);
    header.push(next);
    header.push(VERSION_2);
    header.push(exchange);
    header.push(flags);
    header.extend_from_slice(&message_id.to_be_bytes());
    header.extend_from_slice(&length.to_be_bytes());
    Ok(header)
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::trivially_copy_pass_by_ref
)] // Protocol fields and SPIs are explicit at the crypto boundary.
fn crypt_ike_message(
    keys: &IkeKeys,
    initiator: bool,
    spi_i: &[u8; 8],
    spi_r: &[u8; 8],
    exchange: u8,
    flags: u8,
    message_id: u32,
    first_payload: u8,
    inner: &[u8],
    iv: &[u8],
) -> Result<Vec<u8>, IkeError> {
    let integrity_len = keys.integrity.map_or(0, IkeIntegrity::icv_len);
    let (iv_len, plaintext_len, padding) = match keys.encryption {
        IkeEncryption::AesCbc { .. } => {
            let block = 16_usize;
            let padding = block
                .checked_sub((inner.len().saturating_add(1)) % block)
                .ok_or(IkeError::Invariant)?;
            (
                block,
                inner.len().saturating_add(padding).saturating_add(1),
                padding,
            )
        }
        IkeEncryption::AesGcm { .. } | IkeEncryption::ChaCha20Poly1305 => {
            (8, inner.len().saturating_add(1), 0)
        }
    };
    if iv.len() != iv_len {
        return Err(IkeError::Invalid);
    }
    let ciphertext_len = match keys.encryption {
        IkeEncryption::AesCbc { .. } => plaintext_len,
        IkeEncryption::AesGcm { .. } | IkeEncryption::ChaCha20Poly1305 => {
            plaintext_len.saturating_add(16)
        }
    };
    let sk_length = 4_usize
        .checked_add(iv_len)
        .and_then(|value| value.checked_add(ciphertext_len))
        .and_then(|value| value.checked_add(integrity_len))
        .ok_or(IkeError::TooLarge)?;
    let total = HEADER_BYTES
        .checked_add(sk_length)
        .ok_or(IkeError::TooLarge)?;
    let header = build_ike_header(spi_i, spi_r, PAYLOAD_SK, exchange, flags, message_id, total)?;
    let mut sk = vec![first_payload, 0];
    sk.extend_from_slice(
        &u16::try_from(sk_length)
            .map_err(|_| IkeError::TooLarge)?
            .to_be_bytes(),
    );
    let mut plaintext = Vec::with_capacity(plaintext_len);
    plaintext.extend_from_slice(inner);
    if padding > 0 {
        plaintext.resize(plaintext.len().saturating_add(padding), 0);
    }
    let pad_length = u8::try_from(padding).map_err(|_| IkeError::TooLarge)?;
    plaintext.push(pad_length);

    match keys.encryption {
        IkeEncryption::AesCbc { .. } => {
            let (key, _salt) = keys.key_and_salt(initiator);
            let iv: [u8; 16] = iv.try_into().map_err(|_| IkeError::Invalid)?;
            let mut ciphertext = plaintext;
            if key.len() == 16 {
                let key: [u8; 16] = key.try_into().map_err(|_| IkeError::Invalid)?;
                cbc::encrypt_aes128(&key, &iv, &mut ciphertext).map_err(|_| IkeError::Invalid)?;
            } else {
                let key: [u8; 32] = key.try_into().map_err(|_| IkeError::Invalid)?;
                cbc::encrypt_aes256(&key, &iv, &mut ciphertext).map_err(|_| IkeError::Invalid)?;
            }
            let mut message = header;
            message.extend_from_slice(&sk);
            message.extend_from_slice(iv.as_slice());
            message.extend_from_slice(&ciphertext);
            let integrity = keys.integrity.ok_or(IkeError::Unsupported)?;
            let icv = integrity.mac(keys.integrity_key(initiator), &message);
            message.extend_from_slice(&icv);
            Ok(message)
        }
        IkeEncryption::AesGcm { .. } => {
            let (key, salt) = keys.key_and_salt(initiator);
            let mut nonce = [0_u8; 12];
            nonce
                .get_mut(..4)
                .ok_or(IkeError::Invariant)?
                .copy_from_slice(salt.get(..4).ok_or(IkeError::Invalid)?);
            nonce
                .get_mut(4..)
                .ok_or(IkeError::Invariant)?
                .copy_from_slice(iv);
            let mut aad = header;
            aad.extend_from_slice(&sk);
            let mut ciphertext = vec![0_u8; plaintext.len()];
            let tag = if key.len() == 16 {
                let key: [u8; 16] = key.try_into().map_err(|_| IkeError::Invalid)?;
                gcm::seal(&key, &nonce, &aad, &plaintext, &mut ciphertext)
                    .map_err(|_| IkeError::Invalid)?
            } else {
                let key: [u8; 32] = key.try_into().map_err(|_| IkeError::Invalid)?;
                gcm::seal_256(&key, &nonce, &aad, &plaintext, &mut ciphertext)
                    .map_err(|_| IkeError::Invalid)?
            };
            let mut message = aad;
            message.extend_from_slice(iv);
            message.extend_from_slice(&ciphertext);
            message.extend_from_slice(&tag);
            Ok(message)
        }
        IkeEncryption::ChaCha20Poly1305 => {
            let (key, salt) = keys.key_and_salt(initiator);
            let key: [u8; 32] = key.try_into().map_err(|_| IkeError::Invalid)?;
            let mut nonce = [0_u8; 12];
            nonce
                .get_mut(..4)
                .ok_or(IkeError::Invariant)?
                .copy_from_slice(salt.get(..4).ok_or(IkeError::Invalid)?);
            nonce
                .get_mut(4..)
                .ok_or(IkeError::Invariant)?
                .copy_from_slice(iv);
            let mut aad = header;
            aad.extend_from_slice(&sk);
            let mut ciphertext = vec![0_u8; plaintext.len()];
            let tag = chacha20poly1305::seal(&key, &nonce, &aad, &plaintext, &mut ciphertext)
                .map_err(|_| IkeError::Invalid)?;
            let mut message = aad;
            message.extend_from_slice(iv);
            message.extend_from_slice(&ciphertext);
            message.extend_from_slice(&tag);
            Ok(message)
        }
    }
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::trivially_copy_pass_by_ref
)] // Protocol fields and SPIs are explicit at the crypto boundary.
fn decrypt_ike_message(
    keys: &IkeKeys,
    initiator: bool,
    message: &[u8],
    expected_exchange: u8,
    expected_message_id: u32,
    spi_i: &[u8; 8],
    spi_r: &[u8; 8],
) -> Result<(u8, Vec<u8>), IkeError> {
    if message.len() < HEADER_BYTES || message.len() > MAX_IKE_BYTES {
        return Err(IkeError::Invalid);
    }
    if message.get(..8) != Some(spi_i)
        || message.get(8..16) != Some(spi_r)
        || message.get(17) != Some(&VERSION_2)
        || message.get(18) != Some(&expected_exchange)
        || message
            .get(19)
            .is_none_or(|flags| flags & FLAG_RESPONSE == 0)
    {
        return Err(IkeError::Invalid);
    }
    let message_id = u32::from_be_bytes(
        message
            .get(20..24)
            .ok_or(IkeError::Invalid)?
            .try_into()
            .map_err(|_| IkeError::Invalid)?,
    );
    if message_id != expected_message_id {
        return Err(IkeError::Invalid);
    }
    let length = u32::from_be_bytes(
        message
            .get(24..28)
            .ok_or(IkeError::Invalid)?
            .try_into()
            .map_err(|_| IkeError::Invalid)?,
    );
    let length = usize::try_from(length).map_err(|_| IkeError::Invalid)?;
    if length != message.len() {
        return Err(IkeError::Invalid);
    }
    let mut next = *message.get(16).ok_or(IkeError::Invalid)?;
    let mut offset = HEADER_BYTES;
    let mut sk_offset = None;
    let mut count = 0_usize;
    while next != 0 {
        if count >= MAX_PAYLOADS || offset.saturating_add(4) > length {
            return Err(IkeError::TooLarge);
        }
        count = count.saturating_add(1);
        let next_payload = *message.get(offset).ok_or(IkeError::Invalid)?;
        let payload_length = usize::from(u16::from_be_bytes(
            message
                .get(offset.saturating_add(2)..offset.saturating_add(4))
                .ok_or(IkeError::Invalid)?
                .try_into()
                .map_err(|_| IkeError::Invalid)?,
        ));
        if payload_length < 4 || offset.saturating_add(payload_length) > length {
            return Err(IkeError::Invalid);
        }
        if next == PAYLOAD_SK {
            if offset.saturating_add(payload_length) != length {
                return Err(IkeError::Invalid);
            }
            sk_offset = Some((offset, payload_length));
            break;
        }
        offset = offset.saturating_add(payload_length);
        next = next_payload;
    }
    let (sk_offset, sk_length) = sk_offset.ok_or(IkeError::Invalid)?;
    let sk_header = message
        .get(sk_offset..sk_offset.saturating_add(4))
        .ok_or(IkeError::Invalid)?;
    let first_payload = *sk_header.first().ok_or(IkeError::Invalid)?;
    let payload = message
        .get(sk_offset.saturating_add(4)..sk_offset.saturating_add(sk_length))
        .ok_or(IkeError::Invalid)?;
    match keys.encryption {
        IkeEncryption::AesCbc { .. } => {
            let integrity = keys.integrity.ok_or(IkeError::Unsupported)?;
            let icv_length = integrity.icv_len();
            if payload.len() <= 16_usize.saturating_add(icv_length) {
                return Err(IkeError::Invalid);
            }
            let icv_start = message.len().saturating_sub(icv_length);
            let received = message.get(icv_start..).ok_or(IkeError::Invalid)?;
            let expected = integrity.mac(
                keys.integrity_key(initiator),
                message.get(..icv_start).ok_or(IkeError::Invalid)?,
            );
            if !constant_time_equal_ike(received, &expected) {
                return Err(IkeError::AuthenticationFailed);
            }
            let iv: [u8; 16] = payload
                .get(..16)
                .ok_or(IkeError::Invalid)?
                .try_into()
                .map_err(|_| IkeError::Invalid)?;
            let mut plaintext = payload
                .get(16..icv_start.saturating_sub(sk_offset.saturating_add(4)))
                .ok_or(IkeError::Invalid)?
                .to_vec();
            let (key, _salt) = keys.key_and_salt(initiator);
            if key.len() == 16 {
                let key: [u8; 16] = key.try_into().map_err(|_| IkeError::Invalid)?;
                cbc::decrypt_aes128(&key, &iv, &mut plaintext).map_err(|_| IkeError::Invalid)?;
            } else {
                let key: [u8; 32] = key.try_into().map_err(|_| IkeError::Invalid)?;
                cbc::decrypt_aes256(&key, &iv, &mut plaintext).map_err(|_| IkeError::Invalid)?;
            }
            let pad_length = usize::from(*plaintext.last().ok_or(IkeError::Invalid)?);
            if pad_length.saturating_add(1) > plaintext.len() {
                return Err(IkeError::Invalid);
            }
            let end = plaintext.len().saturating_sub(pad_length.saturating_add(1));
            let plaintext = plaintext.get(..end).ok_or(IkeError::Invalid)?.to_vec();
            Ok((first_payload, plaintext))
        }
        IkeEncryption::AesGcm { .. } | IkeEncryption::ChaCha20Poly1305 => {
            if payload.len() < 8_usize.saturating_add(16) {
                return Err(IkeError::Invalid);
            }
            let iv = payload.get(..8).ok_or(IkeError::Invalid)?;
            let ciphertext_end = payload.len().saturating_sub(16);
            let ciphertext = payload.get(8..ciphertext_end).ok_or(IkeError::Invalid)?;
            let tag: [u8; 16] = payload
                .get(ciphertext_end..)
                .ok_or(IkeError::Invalid)?
                .try_into()
                .map_err(|_| IkeError::Invalid)?;
            let (key, salt) = keys.key_and_salt(initiator);
            let mut nonce = [0_u8; 12];
            nonce
                .get_mut(..4)
                .ok_or(IkeError::Invariant)?
                .copy_from_slice(salt.get(..4).ok_or(IkeError::Invalid)?);
            nonce
                .get_mut(4..)
                .ok_or(IkeError::Invariant)?
                .copy_from_slice(iv);
            let aad = message
                .get(..sk_offset.saturating_add(4))
                .ok_or(IkeError::Invalid)?;
            let mut plaintext = vec![0_u8; ciphertext.len()];
            match keys.encryption {
                IkeEncryption::AesGcm { .. } if key.len() == 16 => {
                    let key: [u8; 16] = key.try_into().map_err(|_| IkeError::Invalid)?;
                    gcm::open(&key, &nonce, aad, ciphertext, &tag, &mut plaintext)
                        .map_err(|_| IkeError::AuthenticationFailed)?;
                }
                IkeEncryption::AesGcm { .. } => {
                    let key: [u8; 32] = key.try_into().map_err(|_| IkeError::Invalid)?;
                    gcm::open_256(&key, &nonce, aad, ciphertext, &tag, &mut plaintext)
                        .map_err(|_| IkeError::AuthenticationFailed)?;
                }
                _ => {
                    let key: [u8; 32] = key.try_into().map_err(|_| IkeError::Invalid)?;
                    chacha20poly1305::open(&key, &nonce, aad, ciphertext, &tag, &mut plaintext)
                        .map_err(|_| IkeError::AuthenticationFailed)?;
                }
            }
            let pad_length = usize::from(*plaintext.last().ok_or(IkeError::Invalid)?);
            if pad_length.saturating_add(1) > plaintext.len() {
                return Err(IkeError::Invalid);
            }
            let end = plaintext.len().saturating_sub(pad_length.saturating_add(1));
            let plaintext = plaintext.get(..end).ok_or(IkeError::Invalid)?.to_vec();
            Ok((first_payload, plaintext))
        }
    }
}

/// Resolves, sends `IKE_SA_INIT`, and optionally completes `IKE_AUTH`.
///
/// A configured PSK enables the authenticated exchange; without it the probe
/// returns the `SA_INIT` inventory only.
///
/// # Errors
///
/// Returns [`IkeError`] for resolution, I/O, deadline, entropy, proxy,
/// malformed-response, or authentication failures.
#[inline]
#[must_use = "the result must be handled"]
#[allow(clippy::too_many_arguments, clippy::too_many_lines)] // Bounded SA_INIT/IKE_AUTH state machine.
pub fn probe_ike_target(
    target: &Target,
    proxy: Option<&ProxyConfig>,
    allow_private: bool,
    timeout: Duration,
    psk: Option<&[u8]>,
    identity: Option<&str>,
    trust_store: Option<&crate::pki::TrustStore>,
    client_auth: Option<&ClientAuth>,
    eap_tls: bool,
) -> Result<IkeProbeResult, IkeError> {
    if proxy.is_some() {
        return Err(IkeError::ProxyUnsupported);
    }
    if eap_tls && (client_auth.is_none() || trust_store.is_none()) {
        return Err(IkeError::Unsupported);
    }
    let addresses = resolve_target(target, allow_private)?;
    let deadline = Deadline::after(timeout).ok_or(IkeError::Deadline)?;
    let mut entropy = Entropy::open().map_err(|_| IkeError::Entropy)?;
    let spi: [u8; 8] = entropy.random_array().map_err(|_| IkeError::Entropy)?;
    let secret: [u8; 66] = entropy.random_array().map_err(|_| IkeError::Entropy)?;
    let nonce: [u8; 32] = entropy.random_array().map_err(|_| IkeError::Entropy)?;

    let mut last_error = None;
    for address in addresses {
        let socket = connect_ike(address)?;
        let mut group = DhGroup::X25519;
        let mut cookie: Option<Vec<u8>> = None;
        let mut public = group.public(&secret)?;
        let mut request =
            build_request_with_cookie(spi, group, &public, &nonce, cookie.as_deref())?;
        let mut retries = 0_usize;
        loop {
            let response = match exchange(&socket, &request, deadline) {
                Ok(response) => response,
                Err(error) => {
                    last_error = Some(error);
                    break;
                }
            };
            let mut outcome = parse_response(&response)?;
            if let Some(value) = outcome.cookie().map(<[u8]>::to_vec) {
                if retries >= MAX_COOKIE_RETRIES {
                    break;
                }
                retries = retries.checked_add(1).ok_or(IkeError::TooLarge)?;
                cookie = Some(value);
                request =
                    build_request_with_cookie(spi, group, &public, &nonce, cookie.as_deref())?;
                continue;
            }
            if let Some(next) = outcome.invalid_ke_group().and_then(DhGroup::from_id) {
                if next != group && retries < MAX_KE_RETRIES {
                    retries = retries.checked_add(1).ok_or(IkeError::TooLarge)?;
                    group = next;
                    public = group.public(&secret)?;
                    request =
                        build_request_with_cookie(spi, group, &public, &nonce, cookie.as_deref())?;
                    continue;
                }
            }
            if !outcome.proposals().is_empty() {
                let (selection, selected_group) = IkeSelection::from_outcome(&outcome)?;
                let shared = selected_group.shared(&secret, outcome.responder_public())?;
                let keys = IkeKeys::derive(
                    selection,
                    &shared,
                    &nonce,
                    outcome.responder_nonce(),
                    &spi,
                    outcome.spi_responder(),
                )?;
                let child_spi: [u8; 4] = entropy.random_array().map_err(|_| IkeError::Entropy)?;
                let iv_length = match keys.encryption {
                    IkeEncryption::AesCbc { .. } => 16,
                    IkeEncryption::AesGcm { .. } | IkeEncryption::ChaCha20Poly1305 => 8,
                };
                let mut iv = vec![0_u8; iv_length];
                entropy.fill(&mut iv).map_err(|_| IkeError::Entropy)?;
                let (id_type, identity) = ike_identity(target, identity);
                let auth_request = if eap_tls {
                    build_eap_init_request(
                        &keys,
                        &spi,
                        outcome.spi_responder(),
                        id_type,
                        &identity,
                        selection,
                        &child_spi,
                        &iv,
                    )?
                } else if let Some(psk) = psk {
                    build_auth_request(
                        &keys,
                        &spi,
                        outcome.spi_responder(),
                        id_type,
                        &identity,
                        psk,
                        &request,
                        outcome.responder_nonce(),
                        selection,
                        &child_spi,
                        &iv,
                    )?
                } else if let Some(client_auth) = client_auth {
                    build_cert_auth_request(
                        &keys,
                        &spi,
                        outcome.spi_responder(),
                        id_type,
                        &identity,
                        client_auth,
                        &request,
                        outcome.responder_nonce(),
                        selection,
                        &child_spi,
                        &iv,
                    )?
                } else {
                    build_eap_init_request(
                        &keys,
                        &spi,
                        outcome.spi_responder(),
                        id_type,
                        &identity,
                        selection,
                        &child_spi,
                        &iv,
                    )?
                };
                let auth_response = exchange(&socket, &auth_request, deadline)?;
                let auth = parse_auth_response(
                    &auth_response,
                    &keys,
                    &response,
                    &nonce,
                    psk,
                    None,
                    &spi,
                    outcome.spi_responder(),
                    trust_store,
                    None,
                    1,
                )?;
                apply_auth_result(&mut outcome, &auth);
                if eap_tls {
                    let (Some(client_auth), Some(trust_store)) = (client_auth, trust_store) else {
                        return Err(IkeError::Unsupported);
                    };
                    let mut start_auth = auth;
                    let next_message_id = if start_auth.eap_code == Some(EAP_CODE_REQUEST)
                        && start_auth.eap_method == Some(EAP_TYPE_IDENTITY)
                    {
                        let Some(identifier) = start_auth.eap_identifier else {
                            return Ok(IkeProbeResult {
                                target: target.clone(),
                                address,
                                outcome,
                            });
                        };
                        let mut iv = vec![0_u8; iv_length];
                        entropy.fill(&mut iv).map_err(|_| IkeError::Entropy)?;
                        let identity_request = build_eap_identity_request(
                            &keys,
                            &spi,
                            outcome.spi_responder(),
                            identifier,
                            &identity,
                            2,
                            &iv,
                        )?;
                        let eap_response = exchange(&socket, &identity_request, deadline)?;
                        let second = parse_auth_response(
                            &eap_response,
                            &keys,
                            &response,
                            &nonce,
                            None,
                            None,
                            &spi,
                            outcome.spi_responder(),
                            Some(trust_store),
                            outcome
                                .responder_id_type
                                .map(|id_type| (id_type, outcome.responder_id.as_slice())),
                            2,
                        )?;
                        apply_auth_result(&mut outcome, &second);
                        start_auth = second;
                        3_u32
                    } else {
                        2_u32
                    };
                    if start_auth.eap_code == Some(EAP_CODE_REQUEST)
                        && start_auth.eap_method == Some(EAP_TYPE_TLS)
                    {
                        let start = parse_eap_packet(&start_auth.eap_data)?;
                        if start.code != EAP_CODE_REQUEST
                            || start.method != Some(EAP_TYPE_TLS)
                            || !start.tls_data.is_empty()
                        {
                            return Err(IkeError::Invalid);
                        }
                        let final_auth = run_eap_tls(
                            &socket,
                            deadline,
                            &keys,
                            &spi,
                            outcome.spi_responder(),
                            &request,
                            &response,
                            &nonce,
                            outcome.responder_nonce(),
                            id_type,
                            &identity,
                            outcome.responder_id_type,
                            &outcome.responder_id,
                            trust_store,
                            client_auth,
                            target.host(),
                            &mut entropy,
                            iv_length,
                            next_message_id,
                            start.identifier,
                        )?;
                        apply_auth_result(&mut outcome, &final_auth);
                        outcome.authenticated = final_auth.authenticated;
                        outcome.eap_code = Some(EAP_CODE_SUCCESS);
                        outcome.eap_method = None;
                        outcome.eap_identifier = Some(start.identifier);
                        outcome.eap_tls = true;
                    }
                    return Ok(IkeProbeResult {
                        target: target.clone(),
                        address,
                        outcome,
                    });
                }
                if auth.eap_code == Some(1)
                    && auth.eap_method == Some(1)
                    && let Some(identifier) = auth.eap_identifier
                {
                    let mut iv = vec![0_u8; iv_length];
                    entropy.fill(&mut iv).map_err(|_| IkeError::Entropy)?;
                    let request = build_eap_identity_request(
                        &keys,
                        &spi,
                        outcome.spi_responder(),
                        identifier,
                        &identity,
                        2,
                        &iv,
                    )?;
                    let eap_response = exchange(&socket, &request, deadline)?;
                    let second = parse_auth_response(
                        &eap_response,
                        &keys,
                        &response,
                        &nonce,
                        None,
                        None,
                        &spi,
                        outcome.spi_responder(),
                        trust_store,
                        None,
                        2,
                    )?;
                    outcome.eap_code = second.eap_code;
                    outcome.eap_method = second.eap_method;
                    outcome.eap_identifier = second.eap_identifier;
                }
            }
            return Ok(IkeProbeResult {
                target: target.clone(),
                address,
                outcome,
            });
        }
    }
    last_error.map_or(Err(IkeError::AllAddressesFailed), Err)
}

fn ike_identity(target: &Target, identity: Option<&str>) -> (u8, Vec<u8>) {
    if let Some(identity) = identity {
        return (2, identity.as_bytes().to_vec());
    }
    match target.host().parse::<IpAddr>() {
        Ok(IpAddr::V4(address)) => (1, address.octets().to_vec()),
        Ok(IpAddr::V6(address)) => (5, address.octets().to_vec()),
        Err(_) => (2, target.host().as_bytes().to_vec()),
    }
}

fn connect_ike(address: SocketAddr) -> Result<UdpSocket, IkeError> {
    let bind = if address.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind)?;
    socket.connect(address)?;
    Ok(socket)
}

fn exchange(socket: &UdpSocket, request: &[u8], deadline: Deadline) -> Result<Vec<u8>, IkeError> {
    let remaining = deadline.remaining().ok_or(IkeError::Deadline)?;
    socket.set_read_timeout(Some(remaining))?;
    socket.send(request)?;
    let mut buffer = [0_u8; MAX_IKE_BYTES];
    let length = match socket.recv(&mut buffer) {
        Ok(length) => length,
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) =>
        {
            return Err(IkeError::Deadline);
        }
        Err(error) => return Err(IkeError::Io(error)),
    };
    buffer
        .get(..length)
        .map(<[u8]>::to_vec)
        .ok_or(IkeError::Invalid)
}

#[cfg(test)]
fn build_request(
    spi: [u8; 8],
    group: DhGroup,
    public: &[u8],
    nonce: &[u8],
) -> Result<Vec<u8>, IkeError> {
    build_request_with_cookie(spi, group, public, nonce, None)
}

fn build_request_with_cookie(
    spi: [u8; 8],
    group: DhGroup,
    public: &[u8],
    nonce: &[u8],
    cookie: Option<&[u8]>,
) -> Result<Vec<u8>, IkeError> {
    let proposals = build_proposals()?;
    let sa = payload(PAYLOAD_KE, &proposals)?;

    let mut ke = Vec::new();
    ke.extend_from_slice(&group.id().to_be_bytes());
    ke.extend_from_slice(&[0_u8; 2]);
    ke.extend_from_slice(public);
    let ke = payload(PAYLOAD_NONCE, &ke)?;
    let nonce = payload(0, nonce)?;

    let cookie_payload = if let Some(cookie) = cookie {
        if cookie.is_empty() || cookie.len() > MAX_COOKIE_BYTES {
            return Err(IkeError::Invalid);
        }
        let mut content = vec![0, 0];
        content.extend_from_slice(&NOTIFY_COOKIE.to_be_bytes());
        content.extend_from_slice(cookie);
        Some(payload(PAYLOAD_SA, &content)?)
    } else {
        None
    };

    let total = HEADER_BYTES
        .checked_add(cookie_payload.as_ref().map_or(0, Vec::len))
        .and_then(|value| value.checked_add(sa.len()))
        .and_then(|value| value.checked_add(ke.len()))
        .and_then(|value| value.checked_add(nonce.len()))
        .ok_or(IkeError::TooLarge)?;
    let mut request = Vec::with_capacity(total);
    request.extend_from_slice(&spi);
    request.extend_from_slice(&[0_u8; 8]);
    request.push(if cookie_payload.is_some() {
        PAYLOAD_NOTIFY
    } else {
        PAYLOAD_SA
    });
    request.push(VERSION_2);
    request.push(EXCHANGE_IKE_SA_INIT);
    request.push(FLAG_INITIATOR);
    request.extend_from_slice(&0_u32.to_be_bytes());
    request.extend_from_slice(
        &u32::try_from(total)
            .map_err(|_| IkeError::TooLarge)?
            .to_be_bytes(),
    );
    if let Some(cookie) = cookie_payload {
        request.extend_from_slice(&cookie);
    }
    request.extend_from_slice(&sa);
    request.extend_from_slice(&ke);
    request.extend_from_slice(&nonce);
    Ok(request)
}

fn build_proposals() -> Result<Vec<u8>, IkeError> {
    let key_length_128 = [0x80, 0x0e, 0x00, 0x80];
    let key_length_256 = [0x80, 0x0e, 0x01, 0x00];
    let dh = [
        (TRANSFORM_DH, 31),
        (TRANSFORM_DH, 19),
        (TRANSFORM_DH, 20),
        (TRANSFORM_DH, 21),
        (TRANSFORM_DH, 14),
        (TRANSFORM_DH, 15),
        (TRANSFORM_DH, 16),
    ];
    let cbc = build_proposal(
        1,
        &[
            (TRANSFORM_ENCR, 12, &key_length_128[..]),
            (TRANSFORM_ENCR, 12, &key_length_256[..]),
            (TRANSFORM_PRF, 5, &[][..]),
            (TRANSFORM_PRF, 6, &[][..]),
            (TRANSFORM_INTEG, 12, &[][..]),
            (TRANSFORM_INTEG, 13, &[][..]),
        ],
        &dh,
        2,
    )?;
    let gcm = build_proposal(
        2,
        &[
            (TRANSFORM_ENCR, 20, &key_length_128[..]),
            (TRANSFORM_ENCR, 20, &key_length_256[..]),
            (TRANSFORM_PRF, 5, &[][..]),
            (TRANSFORM_PRF, 6, &[][..]),
            (TRANSFORM_INTEG, 0, &[][..]),
        ],
        &dh,
        2,
    )?;
    let chacha = build_proposal(
        3,
        &[
            (TRANSFORM_ENCR, 28, &[][..]),
            (TRANSFORM_PRF, 5, &[][..]),
            (TRANSFORM_PRF, 6, &[][..]),
            (TRANSFORM_INTEG, 0, &[][..]),
        ],
        &dh,
        0,
    )?;
    let mut output = Vec::with_capacity(
        cbc.len()
            .saturating_add(gcm.len())
            .saturating_add(chacha.len()),
    );
    output.extend_from_slice(&cbc);
    output.extend_from_slice(&gcm);
    output.extend_from_slice(&chacha);
    Ok(output)
}

fn build_proposal(
    number: u8,
    transforms: &[(u8, u16, &[u8])],
    dh: &[(u8, u16)],
    last: u8,
) -> Result<Vec<u8>, IkeError> {
    let mut encoded = Vec::new();
    let mut offsets = Vec::new();
    for (transform_type, id, attributes) in transforms {
        offsets.push(encoded.len());
        encoded.extend_from_slice(&transform(*transform_type, *id, attributes));
    }
    for (transform_type, id) in dh {
        offsets.push(encoded.len());
        encoded.extend_from_slice(&transform(*transform_type, *id, &[]));
    }
    for offset in offsets.iter().take(offsets.len().saturating_sub(1)) {
        if let Some(value) = encoded.get_mut(*offset) {
            *value = 3;
        }
    }
    let transform_count = u8::try_from(offsets.len()).map_err(|_| IkeError::TooLarge)?;
    let mut content = vec![last, 0, 0, 0, number, 1, 0, transform_count];
    content.extend_from_slice(&encoded);
    let length = u16::try_from(content.len()).map_err(|_| IkeError::TooLarge)?;
    content
        .get_mut(2..4)
        .ok_or(IkeError::Invariant)?
        .copy_from_slice(&length.to_be_bytes());
    Ok(content)
}

fn transform(transform_type: u8, id: u16, attributes: &[u8]) -> Vec<u8> {
    let length = 8_usize.saturating_add(attributes.len());
    let mut output = Vec::with_capacity(length);
    output.push(0);
    output.push(0);
    output.extend_from_slice(&u16::try_from(length).unwrap_or(u16::MAX).to_be_bytes());
    output.push(transform_type);
    output.push(0);
    output.extend_from_slice(&id.to_be_bytes());
    output.extend_from_slice(attributes);
    output
}

fn payload(next: u8, content: &[u8]) -> Result<Vec<u8>, IkeError> {
    let length = 4_usize
        .checked_add(content.len())
        .ok_or(IkeError::TooLarge)?;
    let mut output = Vec::with_capacity(length);
    output.push(next);
    output.push(0);
    output.extend_from_slice(
        &u16::try_from(length)
            .map_err(|_| IkeError::TooLarge)?
            .to_be_bytes(),
    );
    output.extend_from_slice(content);
    Ok(output)
}

#[allow(clippy::trivially_copy_pass_by_ref)] // Child SPI is a protocol array.
fn build_child_sa(selection: IkeSelection, spi: &[u8; 4]) -> Result<Vec<u8>, IkeError> {
    let mut transforms = Vec::new();
    let mut offsets = Vec::new();
    offsets.push(transforms.len());
    let key_length = selection
        .encryption
        .key_length_bits()
        .map_or_else(Vec::new, |bits| {
            let mut attribute = Vec::with_capacity(4);
            attribute.extend_from_slice(&(0x8000_u16 | 0x000e).to_be_bytes());
            attribute.extend_from_slice(&bits.to_be_bytes());
            attribute
        });
    transforms.extend_from_slice(&transform(
        TRANSFORM_ENCR,
        selection.encryption.id(),
        &key_length,
    ));
    if let Some(integrity) = selection.integrity {
        offsets.push(transforms.len());
        transforms.extend_from_slice(&transform(TRANSFORM_INTEG, integrity.id(), &[]));
    }
    offsets.push(transforms.len());
    transforms.extend_from_slice(&transform(TRANSFORM_ESN, 0, &[]));
    for offset in offsets.iter().take(offsets.len().saturating_sub(1)) {
        if let Some(last) = transforms.get_mut(*offset) {
            *last = 3;
        }
    }
    let transform_count = u8::try_from(offsets.len()).map_err(|_| IkeError::TooLarge)?;
    let mut content = vec![0, 0, 0, 0, 1, 3, 4, transform_count];
    content.extend_from_slice(spi);
    content.extend_from_slice(&transforms);
    let length = u16::try_from(content.len()).map_err(|_| IkeError::TooLarge)?;
    content
        .get_mut(2..4)
        .ok_or(IkeError::Invariant)?
        .copy_from_slice(&length.to_be_bytes());
    payload(PAYLOAD_TSI, &content)
}

fn traffic_selector(next: u8) -> Result<Vec<u8>, IkeError> {
    let mut content = vec![1, 0, 0, 0];
    content.push(7);
    content.push(0);
    content.extend_from_slice(&16_u16.to_be_bytes());
    content.extend_from_slice(&0_u16.to_be_bytes());
    content.extend_from_slice(&u16::MAX.to_be_bytes());
    content.extend_from_slice(&[0, 0, 0, 0]);
    content.extend_from_slice(&[255, 255, 255, 255]);
    payload(next, &content)
}

fn id_payload(next: u8, id_type: u8, id: &[u8]) -> Result<Vec<u8>, IkeError> {
    let mut content = vec![id_type, 0, 0, 0];
    content.extend_from_slice(id);
    payload(next, &content)
}

fn auth_payload(next: u8, method: u8, data: &[u8]) -> Result<Vec<u8>, IkeError> {
    let mut content = vec![method, 0, 0, 0];
    content.extend_from_slice(data);
    payload(next, &content)
}

#[allow(clippy::too_many_arguments, clippy::trivially_copy_pass_by_ref)] // One request needs the negotiated context.
fn build_auth_request(
    keys: &IkeKeys,
    spi_i: &[u8; 8],
    spi_r: &[u8; 8],
    id_type: u8,
    id: &[u8],
    psk: &[u8],
    real_message1: &[u8],
    nonce_r: &[u8],
    selection: IkeSelection,
    child_spi: &[u8; 4],
    iv: &[u8],
) -> Result<Vec<u8>, IkeError> {
    let tsr = traffic_selector(0)?;
    let tsi = traffic_selector(PAYLOAD_TSR)?;
    let sa = build_child_sa(selection, child_spi)?;
    let padded = keys.prf.mac(psk, b"Key Pad for IKEv2");
    let id_content = {
        let mut content = vec![id_type, 0, 0, 0];
        content.extend_from_slice(id);
        content
    };
    let maced_id = keys.prf.mac(&keys.sk_pi, &id_content);
    let mut signed = Vec::with_capacity(
        real_message1
            .len()
            .saturating_add(nonce_r.len())
            .saturating_add(maced_id.len()),
    );
    signed.extend_from_slice(real_message1);
    signed.extend_from_slice(nonce_r);
    signed.extend_from_slice(&maced_id);
    let authentication = keys.prf.mac(&padded, &signed);
    let auth = auth_payload(PAYLOAD_SA, AUTH_METHOD_PSK, &authentication)?;
    let id_payload = id_payload(PAYLOAD_AUTH, id_type, id)?;
    let mut inner = Vec::with_capacity(
        id_payload
            .len()
            .saturating_add(auth.len())
            .saturating_add(sa.len())
            .saturating_add(tsi.len())
            .saturating_add(tsr.len()),
    );
    inner.extend_from_slice(&id_payload);
    inner.extend_from_slice(&auth);
    inner.extend_from_slice(&sa);
    inner.extend_from_slice(&tsi);
    inner.extend_from_slice(&tsr);
    crypt_ike_message(
        keys,
        true,
        spi_i,
        spi_r,
        EXCHANGE_IKE_AUTH,
        FLAG_INITIATOR,
        1,
        PAYLOAD_ID,
        &inner,
        iv,
    )
}

#[allow(clippy::too_many_arguments, clippy::trivially_copy_pass_by_ref)]
fn build_cert_auth_request(
    keys: &IkeKeys,
    spi_i: &[u8; 8],
    spi_r: &[u8; 8],
    id_type: u8,
    id: &[u8],
    client_auth: &ClientAuth,
    real_message1: &[u8],
    nonce_r: &[u8],
    selection: IkeSelection,
    child_spi: &[u8; 4],
    iv: &[u8],
) -> Result<Vec<u8>, IkeError> {
    let tsr = traffic_selector(0)?;
    let tsi = traffic_selector(PAYLOAD_TSR)?;
    let sa = build_child_sa(selection, child_spi)?;
    let id_content = {
        let mut content = vec![id_type, 0, 0, 0];
        content.extend_from_slice(id);
        content
    };
    let maced_id = keys.prf.mac(&keys.sk_pi, &id_content);
    let mut signed = Vec::with_capacity(
        real_message1
            .len()
            .saturating_add(nonce_r.len())
            .saturating_add(maced_id.len()),
    );
    signed.extend_from_slice(real_message1);
    signed.extend_from_slice(nonce_r);
    signed.extend_from_slice(&maced_id);
    let mut signature = vec![0_u8; client_auth.signature_size(0x0401)];
    let length = client_auth
        .sign_ike_auth(&signed, &mut signature)
        .map_err(|_| IkeError::AuthenticationFailed)?;
    let certificate = client_auth
        .certificates()
        .first()
        .ok_or(IkeError::AuthenticationFailed)?;
    let mut cert_content = vec![4];
    cert_content.extend_from_slice(certificate);
    let cert = payload(PAYLOAD_AUTH, &cert_content)?;
    let auth = auth_payload(
        PAYLOAD_SA,
        1,
        signature.get(..length).ok_or(IkeError::Invalid)?,
    )?;
    let id_payload = id_payload(PAYLOAD_CERT, id_type, id)?;
    let mut inner = Vec::with_capacity(
        id_payload
            .len()
            .saturating_add(cert.len())
            .saturating_add(auth.len())
            .saturating_add(sa.len())
            .saturating_add(tsi.len())
            .saturating_add(tsr.len()),
    );
    inner.extend_from_slice(&id_payload);
    inner.extend_from_slice(&cert);
    inner.extend_from_slice(&auth);
    inner.extend_from_slice(&sa);
    inner.extend_from_slice(&tsi);
    inner.extend_from_slice(&tsr);
    crypt_ike_message(
        keys,
        true,
        spi_i,
        spi_r,
        EXCHANGE_IKE_AUTH,
        FLAG_INITIATOR,
        1,
        PAYLOAD_ID,
        &inner,
        iv,
    )
}

fn verify_ike_certificate_auth(
    certificate_der: &[u8],
    signed: &[u8],
    signature: &[u8],
    trust_store: Option<&crate::pki::TrustStore>,
) -> Option<bool> {
    let certificate = Certificate::parse(certificate_der).ok()?;
    let spki = certificate.tbs().subject_public_key_info();
    let key = RsaPublicKey::parse(spki.algorithm().oid(), spki.key().bytes()).ok()?;
    if verify_pkcs1_v1_5(
        key.modulus(),
        key.exponent(),
        Digest::Sha1,
        signed,
        signature,
    )
    .ok()
        != Some(true)
    {
        return Some(false);
    }
    let Some(store) = trust_store else {
        return Some(false);
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| {
            i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
        });
    Some(!crate::path::validate_paths(&[certificate_der.to_vec()], &[], store, now, &[]).is_empty())
}

#[allow(clippy::too_many_arguments, clippy::trivially_copy_pass_by_ref)]
fn build_eap_init_request(
    keys: &IkeKeys,
    spi_i: &[u8; 8],
    spi_r: &[u8; 8],
    id_type: u8,
    id: &[u8],
    selection: IkeSelection,
    child_spi: &[u8; 4],
    iv: &[u8],
) -> Result<Vec<u8>, IkeError> {
    let tsr = traffic_selector(0)?;
    let tsi = traffic_selector(PAYLOAD_TSR)?;
    let sa = build_child_sa(selection, child_spi)?;
    let id_payload = id_payload(PAYLOAD_SA, id_type, id)?;
    let mut inner = Vec::with_capacity(
        id_payload
            .len()
            .saturating_add(sa.len())
            .saturating_add(tsi.len())
            .saturating_add(tsr.len()),
    );
    inner.extend_from_slice(&id_payload);
    inner.extend_from_slice(&sa);
    inner.extend_from_slice(&tsi);
    inner.extend_from_slice(&tsr);
    crypt_ike_message(
        keys,
        true,
        spi_i,
        spi_r,
        EXCHANGE_IKE_AUTH,
        FLAG_INITIATOR,
        1,
        PAYLOAD_ID,
        &inner,
        iv,
    )
}

#[allow(clippy::too_many_arguments, clippy::trivially_copy_pass_by_ref)]
fn build_eap_request(
    keys: &IkeKeys,
    spi_i: &[u8; 8],
    spi_r: &[u8; 8],
    eap: &[u8],
    message_id: u32,
    iv: &[u8],
) -> Result<Vec<u8>, IkeError> {
    let eap_payload = payload(0, eap)?;
    crypt_ike_message(
        keys,
        true,
        spi_i,
        spi_r,
        EXCHANGE_IKE_AUTH,
        FLAG_INITIATOR,
        message_id,
        PAYLOAD_EAP,
        &eap_payload,
        iv,
    )
}

#[allow(clippy::too_many_arguments, clippy::trivially_copy_pass_by_ref)]
fn build_eap_identity_request(
    keys: &IkeKeys,
    spi_i: &[u8; 8],
    spi_r: &[u8; 8],
    identifier: u8,
    identity: &[u8],
    message_id: u32,
    iv: &[u8],
) -> Result<Vec<u8>, IkeError> {
    let length =
        u16::try_from(5_usize.saturating_add(identity.len())).map_err(|_| IkeError::TooLarge)?;
    let mut eap = Vec::with_capacity(usize::from(length));
    eap.push(EAP_CODE_RESPONSE);
    eap.push(identifier);
    eap.extend_from_slice(&length.to_be_bytes());
    eap.push(EAP_TYPE_IDENTITY);
    eap.extend_from_slice(identity);
    build_eap_request(keys, spi_i, spi_r, &eap, message_id, iv)
}

fn eap_tls_auth_value(
    keys: &IkeKeys,
    id_type: u8,
    id: &[u8],
    msk: &[u8],
    real_message1: &[u8],
    nonce_r: &[u8],
) -> Vec<u8> {
    let id_content = {
        let mut content = vec![id_type, 0, 0, 0];
        content.extend_from_slice(id);
        content
    };
    let padded = keys.prf.mac(msk, b"Key Pad for IKEv2");
    let maced_id = keys.prf.mac(&keys.sk_pi, &id_content);
    let mut signed = Vec::with_capacity(
        real_message1
            .len()
            .saturating_add(nonce_r.len())
            .saturating_add(maced_id.len()),
    );
    signed.extend_from_slice(real_message1);
    signed.extend_from_slice(nonce_r);
    signed.extend_from_slice(&maced_id);
    keys.prf.mac(&padded, &signed)
}

#[allow(clippy::too_many_arguments, clippy::trivially_copy_pass_by_ref)]
fn build_eap_tls_auth_request(
    keys: &IkeKeys,
    spi_i: &[u8; 8],
    spi_r: &[u8; 8],
    id_type: u8,
    id: &[u8],
    msk: &[u8],
    real_message1: &[u8],
    nonce_r: &[u8],
    message_id: u32,
    iv: &[u8],
) -> Result<Vec<u8>, IkeError> {
    let authentication = eap_tls_auth_value(keys, id_type, id, msk, real_message1, nonce_r);
    let auth = auth_payload(0, AUTH_METHOD_PSK, &authentication)?;
    crypt_ike_message(
        keys,
        true,
        spi_i,
        spi_r,
        EXCHANGE_IKE_AUTH,
        FLAG_INITIATOR,
        message_id,
        PAYLOAD_AUTH,
        &auth,
        iv,
    )
}

fn eap_tls_response(
    identifier: u8,
    flags: u8,
    total: Option<usize>,
    data: &[u8],
) -> Result<Vec<u8>, IkeError> {
    let length_prefix = if total.is_some() { 4 } else { 0 };
    let length = u16::try_from(
        6_usize
            .checked_add(length_prefix)
            .and_then(|value| value.checked_add(data.len()))
            .ok_or(IkeError::TooLarge)?,
    )
    .map_err(|_| IkeError::TooLarge)?;
    let mut eap = Vec::with_capacity(usize::from(length));
    eap.push(EAP_CODE_RESPONSE);
    eap.push(identifier);
    eap.extend_from_slice(&length.to_be_bytes());
    eap.push(EAP_TYPE_TLS);
    eap.push(flags);
    if let Some(total) = total {
        eap.extend_from_slice(
            &u32::try_from(total)
                .map_err(|_| IkeError::TooLarge)?
                .to_be_bytes(),
        );
    }
    eap.extend_from_slice(data);
    Ok(eap)
}

#[derive(Debug)]
struct IkeAuthResult {
    authenticated: bool,
    auth_method: Option<u8>,
    responder_id_type: Option<u8>,
    responder_id: Vec<u8>,
    child_proposals: Vec<IkeProposal>,
    notify: Option<u16>,
    configuration: Option<IkeConfiguration>,
    certificate_encoding: Option<u8>,
    certificate: Option<Vec<u8>>,
    eap_code: Option<u8>,
    eap_method: Option<u8>,
    eap_identifier: Option<u8>,
    eap_data: Vec<u8>,
}

fn apply_auth_result(outcome: &mut IkeOutcome, auth: &IkeAuthResult) {
    outcome.auth_attempted = true;
    outcome.authenticated = auth.authenticated;
    if auth.auth_method.is_some() {
        outcome.auth_method = auth.auth_method;
    }
    if auth.responder_id_type.is_some() {
        outcome.responder_id_type = auth.responder_id_type;
    }
    if !auth.responder_id.is_empty() {
        outcome.responder_id.clone_from(&auth.responder_id);
    }
    if !auth.child_proposals.is_empty() {
        outcome.child_proposals.clone_from(&auth.child_proposals);
    }
    if auth.notify.is_some() {
        outcome.auth_notify = auth.notify;
    }
    if auth.configuration.is_some() {
        outcome.configuration.clone_from(&auth.configuration);
    }
    if auth.certificate_encoding.is_some() {
        outcome.certificate_encoding = auth.certificate_encoding;
    }
    if auth.certificate.is_some() {
        outcome.certificate.clone_from(&auth.certificate);
    }
    outcome.eap_code = auth.eap_code;
    outcome.eap_method = auth.eap_method;
    outcome.eap_identifier = auth.eap_identifier;
}

fn ipv4_text(value: &[u8]) -> Result<String, IkeError> {
    let octets: [u8; 4] = value.try_into().map_err(|_| IkeError::Invalid)?;
    Ok(format!(
        "{}.{}.{}.{}",
        octets[0], octets[1], octets[2], octets[3]
    ))
}

fn parse_configuration(content: &[u8]) -> Result<Option<IkeConfiguration>, IkeError> {
    if content.len() < 4 {
        return Ok(None);
    }
    let kind = *content.first().ok_or(IkeError::Invalid)?;
    let mut addresses = Vec::new();
    let mut dns = Vec::new();
    let mut application_version = None;
    let mut position = 4_usize;
    while position.saturating_add(4) <= content.len() {
        let attribute = u16::from_be_bytes(
            content
                .get(position..position.saturating_add(2))
                .ok_or(IkeError::Invalid)?
                .try_into()
                .map_err(|_| IkeError::Invalid)?,
        );
        let length = usize::from(u16::from_be_bytes(
            content
                .get(position.saturating_add(2)..position.saturating_add(4))
                .ok_or(IkeError::Invalid)?
                .try_into()
                .map_err(|_| IkeError::Invalid)?,
        ));
        let start = position.saturating_add(4);
        let end = start.saturating_add(length);
        let value = content.get(start..end).ok_or(IkeError::Invalid)?;
        match attribute {
            1 => addresses.push(ipv4_text(value)?),
            3 => dns.push(ipv4_text(value)?),
            7 => application_version = Some(String::from_utf8_lossy(value).into_owned()),
            _ => {}
        }
        position = end;
    }
    Ok(Some(IkeConfiguration {
        kind,
        addresses,
        dns,
        application_version,
    }))
}

#[allow(
    clippy::suspicious_operation_groupings,
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::trivially_copy_pass_by_ref
)] // Offset comparisons use payload slices; protocol arrays are explicit.
fn parse_auth_response(
    message: &[u8],
    keys: &IkeKeys,
    real_message2: &[u8],
    nonce_i: &[u8],
    psk: Option<&[u8]>,
    expected_remote_id: Option<&str>,
    spi_i: &[u8; 8],
    spi_r: &[u8; 8],
    trust_store: Option<&crate::pki::TrustStore>,
    known_id: Option<(u8, &[u8])>,
    message_id: u32,
) -> Result<IkeAuthResult, IkeError> {
    if message.len() < HEADER_BYTES {
        return Err(IkeError::Invalid);
    }
    if message.get(..8) != Some(spi_i) || message.get(8..16) != Some(spi_r) {
        return Err(IkeError::Invalid);
    }
    let mut first = *message.get(16).ok_or(IkeError::Invalid)?;
    let mut offset = HEADER_BYTES;
    let length = usize::try_from(u32::from_be_bytes(
        message
            .get(24..28)
            .ok_or(IkeError::Invalid)?
            .try_into()
            .map_err(|_| IkeError::Invalid)?,
    ))
    .map_err(|_| IkeError::Invalid)?;
    if length < HEADER_BYTES || length > message.len() {
        return Err(IkeError::Invalid);
    }
    let mut outer_notify = None;
    let mut sk_present = false;
    let mut count = 0_usize;
    while first != 0 {
        if count >= MAX_PAYLOADS || offset.saturating_add(4) > length {
            return Err(IkeError::TooLarge);
        }
        count = count.saturating_add(1);
        let next = *message.get(offset).ok_or(IkeError::Invalid)?;
        let payload_length = usize::from(u16::from_be_bytes(
            message
                .get(offset.saturating_add(2)..offset.saturating_add(4))
                .ok_or(IkeError::Invalid)?
                .try_into()
                .map_err(|_| IkeError::Invalid)?,
        ));
        if payload_length < 4 || offset.saturating_add(payload_length) > length {
            return Err(IkeError::Invalid);
        }
        if first == PAYLOAD_NOTIFY {
            let content = message
                .get(offset.saturating_add(4)..offset.saturating_add(payload_length))
                .ok_or(IkeError::Invalid)?;
            let (notify, _) = parse_notify(content)?;
            outer_notify = Some(notify);
        }
        if first == PAYLOAD_SK {
            sk_present = true;
            break;
        }
        offset = offset.saturating_add(payload_length);
        first = next;
    }
    if !sk_present {
        return Ok(IkeAuthResult {
            authenticated: false,
            auth_method: None,
            responder_id_type: None,
            responder_id: Vec::new(),
            child_proposals: Vec::new(),
            notify: outer_notify,
            configuration: None,
            certificate_encoding: None,
            certificate: None,
            eap_code: None,
            eap_method: None,
            eap_identifier: None,
            eap_data: Vec::new(),
        });
    }
    let (first_inner, inner) = decrypt_ike_message(
        keys,
        false,
        message,
        EXCHANGE_IKE_AUTH,
        message_id,
        spi_i,
        spi_r,
    )?;
    let mut payload_type = first_inner;
    let mut position = 0_usize;
    let mut responder_id_type = None;
    let mut responder_id = Vec::new();
    let mut id_content = Vec::new();
    let mut auth_method = None;
    let mut auth_data = Vec::new();
    let mut child_proposals = Vec::new();
    let mut configuration = None;
    let mut certificate_encoding = None;
    let mut certificate = None;
    let mut eap_code = None;
    let mut eap_method = None;
    let mut eap_identifier = None;
    let mut eap_data = Vec::new();
    let mut notify = outer_notify;
    let mut payload_count = 0_usize;
    while payload_type != 0 {
        if payload_count >= MAX_PAYLOADS || position.saturating_add(4) > inner.len() {
            return Err(IkeError::TooLarge);
        }
        payload_count = payload_count.saturating_add(1);
        let next = *inner.get(position).ok_or(IkeError::Invalid)?;
        let payload_length = usize::from(u16::from_be_bytes(
            inner
                .get(position.saturating_add(2)..position.saturating_add(4))
                .ok_or(IkeError::Invalid)?
                .try_into()
                .map_err(|_| IkeError::Invalid)?,
        ));
        if payload_length < 4 || position.saturating_add(payload_length) > inner.len() {
            return Err(IkeError::Invalid);
        }
        let content = inner
            .get(position.saturating_add(4)..position.saturating_add(payload_length))
            .ok_or(IkeError::Invalid)?;
        match payload_type {
            PAYLOAD_ID | PAYLOAD_IDR if content.len() >= 4 => {
                responder_id_type = content.first().copied();
                responder_id = content.get(4..).ok_or(IkeError::Invalid)?.to_vec();
                id_content = content.to_vec();
            }
            PAYLOAD_AUTH if content.len() >= 4 => {
                auth_method = content.first().copied();
                auth_data = content.get(4..).ok_or(IkeError::Invalid)?.to_vec();
            }
            PAYLOAD_SA => child_proposals = parse_sa(content, 2)?,
            PAYLOAD_CP => configuration = parse_configuration(content)?,
            PAYLOAD_CERT if !content.is_empty() => {
                let encoding = *content.first().ok_or(IkeError::Invalid)?;
                certificate_encoding = Some(encoding);
                certificate = Some(content.get(1..).ok_or(IkeError::Invalid)?.to_vec());
            }
            PAYLOAD_EAP if content.len() >= 4 => {
                eap_code = Some(*content.first().ok_or(IkeError::Invalid)?);
                eap_identifier = content.get(1).copied();
                eap_method = content.get(4).copied();
                eap_data = content.to_vec();
            }
            PAYLOAD_NOTIFY => {
                let (notify_type, _) = parse_notify(content)?;
                notify = Some(notify_type);
            }
            _ => {}
        }
        position = position.saturating_add(payload_length);
        payload_type = next;
    }

    let mut authenticated = false;
    if responder_id.is_empty()
        && let Some((known_type, known)) = known_id
    {
        responder_id_type = Some(known_type);
        responder_id = known.to_vec();
        let mut content = vec![known_type, 0, 0, 0];
        content.extend_from_slice(known);
        id_content = content;
    }
    if let Some(psk) = psk {
        if auth_method == Some(AUTH_METHOD_PSK) && !auth_data.is_empty() {
            let expected_remote = expected_remote_id.map(str::as_bytes);
            if expected_remote.is_some_and(|expected| responder_id != expected) {
                return Err(IkeError::AuthenticationFailed);
            }
            let padded = keys.prf.mac(psk, b"Key Pad for IKEv2");
            let maced_id = keys.prf.mac(&keys.sk_pr, &id_content);
            let mut signed = Vec::with_capacity(
                real_message2
                    .len()
                    .saturating_add(nonce_i.len())
                    .saturating_add(maced_id.len()),
            );
            signed.extend_from_slice(real_message2);
            signed.extend_from_slice(nonce_i);
            signed.extend_from_slice(&maced_id);
            let expected = keys.prf.mac(&padded, &signed);
            if !constant_time_equal_ike(&auth_data, &expected) {
                return Err(IkeError::AuthenticationFailed);
            }
            authenticated = true;
        }
    }
    if let (Some(1), Some(certificate)) = (auth_method, certificate.as_deref()) {
        if auth_data.is_empty() {
            return Err(IkeError::AuthenticationFailed);
        }
        let maced_id = keys.prf.mac(&keys.sk_pr, &id_content);
        let mut signed = Vec::with_capacity(
            real_message2
                .len()
                .saturating_add(nonce_i.len())
                .saturating_add(maced_id.len()),
        );
        signed.extend_from_slice(real_message2);
        signed.extend_from_slice(nonce_i);
        signed.extend_from_slice(&maced_id);
        authenticated = verify_ike_certificate_auth(certificate, &signed, &auth_data, trust_store)
            == Some(true);
    }

    Ok(IkeAuthResult {
        authenticated,
        auth_method,
        responder_id_type,
        responder_id,
        child_proposals,
        notify,
        configuration,
        certificate_encoding,
        certificate,
        eap_code,
        eap_method,
        eap_identifier,
        eap_data,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct EapPacketOwned {
    code: u8,
    identifier: u8,
    method: Option<u8>,
    flags: u8,
    tls_data: Vec<u8>,
}

fn parse_eap_packet(payload: &[u8]) -> Result<EapPacketOwned, IkeError> {
    if payload.len() < 4 {
        return Err(IkeError::Invalid);
    }
    let code = *payload.first().ok_or(IkeError::Invalid)?;
    let identifier = *payload.get(1).ok_or(IkeError::Invalid)?;
    let length = usize::from(u16::from_be_bytes(
        payload
            .get(2..4)
            .ok_or(IkeError::Invalid)?
            .try_into()
            .map_err(|_| IkeError::Invalid)?,
    ));
    if length < 4 || length > payload.len() {
        return Err(IkeError::Invalid);
    }
    let body = payload.get(4..length).ok_or(IkeError::Invalid)?;
    match code {
        EAP_CODE_REQUEST | EAP_CODE_RESPONSE => {
            let method = *body.first().ok_or(IkeError::Invalid)?;
            if method == EAP_TYPE_TLS {
                let flags = *body.get(1).ok_or(IkeError::Invalid)?;
                let tls_data = body.get(2..).ok_or(IkeError::Invalid)?.to_vec();
                Ok(EapPacketOwned {
                    code,
                    identifier,
                    method: Some(method),
                    flags,
                    tls_data,
                })
            } else {
                Ok(EapPacketOwned {
                    code,
                    identifier,
                    method: Some(method),
                    flags: 0,
                    tls_data: Vec::new(),
                })
            }
        }
        EAP_CODE_SUCCESS | EAP_CODE_FAILURE => {
            if !body.is_empty() {
                return Err(IkeError::Invalid);
            }
            Ok(EapPacketOwned {
                code,
                identifier,
                method: None,
                flags: 0,
                tls_data: Vec::new(),
            })
        }
        _ => Err(IkeError::Invalid),
    }
}

#[derive(Debug, Default)]
struct EapTlsReassembler {
    expected: Option<usize>,
    data: Vec<u8>,
}

impl EapTlsReassembler {
    fn clear(&mut self) {
        self.expected = None;
        self.data.clear();
    }

    /// Pushes one EAP-TLS fragment and returns the complete TLS message once
    /// the final fragment has arrived.
    fn push(&mut self, flags: u8, fragment: &[u8]) -> Result<Option<Vec<u8>>, IkeError> {
        let more = flags & EAP_TLS_FLAG_MORE != 0;
        let length_included = flags & EAP_TLS_FLAG_LENGTH != 0;
        if flags & EAP_TLS_VERSION_MASK > 1 {
            return Err(IkeError::Unsupported);
        }
        let mut payload = fragment;
        if length_included {
            if self.expected.is_some() || !self.data.is_empty() {
                return Err(IkeError::Invalid);
            }
            let total = usize::try_from(u32::from_be_bytes(
                fragment
                    .get(..4)
                    .ok_or(IkeError::Invalid)?
                    .try_into()
                    .map_err(|_| IkeError::Invalid)?,
            ))
            .map_err(|_| IkeError::TooLarge)?;
            if total == 0 || total > MAX_EAP_TLS_MESSAGE {
                return Err(IkeError::TooLarge);
            }
            self.expected = Some(total);
            payload = fragment.get(4..).ok_or(IkeError::Invalid)?;
        } else if self.expected.is_none() && more {
            return Err(IkeError::Invalid);
        }
        if let Some(expected) = self.expected {
            let length = self
                .data
                .len()
                .checked_add(payload.len())
                .ok_or(IkeError::TooLarge)?;
            if length > expected {
                return Err(IkeError::Invalid);
            }
            self.data.extend_from_slice(payload);
            if more {
                if length >= expected {
                    return Err(IkeError::Invalid);
                }
                return Ok(None);
            }
            if length != expected {
                return Err(IkeError::Invalid);
            }
            let output = std::mem::take(&mut self.data);
            self.expected = None;
            return Ok(Some(output));
        }
        if payload.len() > MAX_EAP_TLS_MESSAGE {
            return Err(IkeError::TooLarge);
        }
        Ok(Some(payload.to_vec()))
    }
}

const fn eap_tls_fragment_flags(index: usize, count: usize) -> u8 {
    let mut flags = 0_u8;
    if index == 0 && count > 1 {
        flags |= EAP_TLS_FLAG_LENGTH;
    }
    if index.saturating_add(1) < count {
        flags |= EAP_TLS_FLAG_MORE;
    }
    flags
}

#[derive(Debug)]
enum EapTlsEvent {
    Output(Vec<u8>),
    NeedInput,
    Finished(Result<Vec<u8>, IkeError>),
}

enum TlsStep {
    NeedInput,
    Finished(Result<Vec<u8>, IkeError>),
}

struct EapTlsStream {
    events: mpsc::Sender<EapTlsEvent>,
    inbound: mpsc::Receiver<Vec<u8>>,
    pending: Vec<u8>,
}

impl std::io::Read for EapTlsStream {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if self.pending.is_empty() {
            self.events
                .send(EapTlsEvent::NeedInput)
                .map_err(|_error| io::Error::new(io::ErrorKind::BrokenPipe, "TLS pump gone"))?;
            let data = self
                .inbound
                .recv()
                .map_err(|_error| io::Error::new(io::ErrorKind::UnexpectedEof, "TLS pump gone"))?;
            if data.is_empty() {
                return Ok(0);
            }
            self.pending = data;
        }
        let take = output.len().min(self.pending.len());
        output
            .get_mut(..take)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "TLS read buffer"))?
            .copy_from_slice(
                self.pending
                    .get(..take)
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "TLS read data"))?,
            );
        self.pending.drain(..take);
        Ok(take)
    }
}

impl std::io::Write for EapTlsStream {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        self.events
            .send(EapTlsEvent::Output(input.to_vec()))
            .map_err(|_error| io::Error::new(io::ErrorKind::BrokenPipe, "TLS pump gone"))?;
        Ok(input.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

const fn map_tls_error(error: &crate::net::https::HttpsError) -> IkeError {
    match error {
        crate::net::https::HttpsError::AuthenticationFailed
        | crate::net::https::HttpsError::Untrusted
        | crate::net::https::HttpsError::HostnameMismatch => IkeError::AuthenticationFailed,
        crate::net::https::HttpsError::TooLarge => IkeError::TooLarge,
        crate::net::https::HttpsError::Unsupported(_)
        | crate::net::https::HttpsError::Tls12Required => IkeError::Unsupported,
        _ => IkeError::Invalid,
    }
}

#[allow(clippy::trivially_copy_pass_by_ref)] // SPIs are protocol arrays.
struct EapTlsExchange<'a> {
    socket: &'a UdpSocket,
    deadline: Deadline,
    keys: &'a IkeKeys,
    spi_i: &'a [u8; 8],
    spi_r: &'a [u8; 8],
    real_message1: &'a [u8],
    real_message2: &'a [u8],
    nonce_i: &'a [u8],
    nonce_r: &'a [u8],
    id_type: u8,
    identity: &'a [u8],
    trust_store: &'a crate::pki::TrustStore,
    entropy: &'a mut Entropy,
    iv_len: usize,
    next_message_id: u32,
    reassembler: EapTlsReassembler,
    known_id_type: Option<u8>,
    known_id: Vec<u8>,
}

impl EapTlsExchange<'_> {
    fn next_request(&mut self) -> Result<(u32, Vec<u8>), IkeError> {
        let message_id = self.next_message_id;
        self.next_message_id = self
            .next_message_id
            .checked_add(1)
            .ok_or(IkeError::TooLarge)?;
        let mut iv = vec![0_u8; self.iv_len];
        self.entropy.fill(&mut iv).map_err(|_| IkeError::Entropy)?;
        Ok((message_id, iv))
    }

    fn send_response(
        &mut self,
        identifier: u8,
        flags: u8,
        total: Option<usize>,
        data: &[u8],
    ) -> Result<IkeAuthResult, IkeError> {
        let eap = eap_tls_response(identifier, flags, total, data)?;
        let (message_id, iv) = self.next_request()?;
        let request = build_eap_request(self.keys, self.spi_i, self.spi_r, &eap, message_id, &iv)?;
        let response = exchange(self.socket, &request, self.deadline)?;
        let result = parse_auth_response(
            &response,
            self.keys,
            self.real_message2,
            self.nonce_i,
            None,
            None,
            self.spi_i,
            self.spi_r,
            Some(self.trust_store),
            None,
            message_id,
        )?;
        if !result.responder_id.is_empty() {
            self.known_id_type = result.responder_id_type;
            self.known_id.clone_from(&result.responder_id);
        }
        if result.eap_data.is_empty() && result.notify.is_some() {
            return Err(IkeError::AuthenticationFailed);
        }
        Ok(result)
    }

    fn send_tls_flight(
        &mut self,
        mut identifier: u8,
        bytes: &[u8],
    ) -> Result<IkeAuthResult, IkeError> {
        if bytes.is_empty() || bytes.len() > MAX_EAP_TLS_MESSAGE {
            return Err(IkeError::TooLarge);
        }
        let count = bytes.len().div_ceil(MAX_EAP_TLS_FRAGMENT);
        if count == 0 || count > MAX_EAP_TLS_FRAGMENTS {
            return Err(IkeError::TooLarge);
        }
        for (index, fragment) in bytes.chunks(MAX_EAP_TLS_FRAGMENT).enumerate() {
            let flags = eap_tls_fragment_flags(index, count);
            let total = if index == 0 && count > 1 {
                Some(bytes.len())
            } else {
                None
            };
            let result = self.send_response(identifier, flags, total, fragment)?;
            if index.saturating_add(1) == count {
                return Ok(result);
            }
            let eap = parse_eap_packet(&result.eap_data)?;
            if eap.code != EAP_CODE_REQUEST
                || eap.method != Some(EAP_TYPE_TLS)
                || eap.flags & EAP_TLS_FLAG_MORE != 0
                || !eap.tls_data.is_empty()
            {
                return Err(IkeError::Invalid);
            }
            identifier = eap.identifier;
        }
        Err(IkeError::Invariant)
    }

    fn receive_tls_flight(&mut self, mut result: IkeAuthResult) -> Result<(Vec<u8>, u8), IkeError> {
        loop {
            let eap = parse_eap_packet(&result.eap_data)?;
            match eap.code {
                EAP_CODE_FAILURE => return Err(IkeError::AuthenticationFailed),
                EAP_CODE_REQUEST => {}
                _ => return Err(IkeError::Invalid),
            }
            if eap.method != Some(EAP_TYPE_TLS) || eap.tls_data.is_empty() {
                return Err(IkeError::Invalid);
            }
            if let Some(tls) = self.reassembler.push(eap.flags, &eap.tls_data)? {
                return Ok((tls, eap.identifier));
            }
            result = self.send_response(eap.identifier, 0, None, &[])?;
        }
    }
}

fn wait_for_tls_event(
    events: &mpsc::Receiver<EapTlsEvent>,
    outbound: &mut Vec<u8>,
) -> Result<TlsStep, IkeError> {
    loop {
        match events.recv() {
            Ok(EapTlsEvent::Output(bytes)) => outbound.extend_from_slice(&bytes),
            Ok(EapTlsEvent::NeedInput) => return Ok(TlsStep::NeedInput),
            Ok(EapTlsEvent::Finished(result)) => return Ok(TlsStep::Finished(result)),
            Err(_error) => return Err(IkeError::Invariant),
        }
    }
}

fn eap_tls_handshake(
    state: &mut EapTlsExchange<'_>,
    events: &mpsc::Receiver<EapTlsEvent>,
    inbound: &mpsc::Sender<Vec<u8>>,
    start_identifier: u8,
) -> Result<IkeAuthResult, IkeError> {
    let mut outbound = Vec::new();
    match wait_for_tls_event(events, &mut outbound)? {
        TlsStep::NeedInput => {}
        TlsStep::Finished(result) => {
            let _ = result?;
            return Err(IkeError::Invariant);
        }
    }
    if outbound.is_empty() {
        return Err(IkeError::Invariant);
    }
    let mut response = state.send_tls_flight(start_identifier, &outbound)?;
    loop {
        let (tls, identifier) = state.receive_tls_flight(response)?;
        state.reassembler.clear();
        inbound.send(tls).map_err(|_| IkeError::Invariant)?;
        outbound.clear();
        match wait_for_tls_event(events, &mut outbound)? {
            TlsStep::NeedInput => {
                if outbound.is_empty() {
                    return Err(IkeError::Invariant);
                }
                response = state.send_tls_flight(identifier, &outbound)?;
            }
            TlsStep::Finished(result) => {
                if !outbound.is_empty() {
                    return Err(IkeError::Invariant);
                }
                let material = result?;
                let msk = material
                    .get(..EAP_TLS_MSK_BYTES)
                    .ok_or(IkeError::Invariant)?;
                let success = state.send_response(identifier, 0, None, &[])?;
                let eap = parse_eap_packet(&success.eap_data)?;
                if eap.code != EAP_CODE_SUCCESS {
                    return Err(IkeError::AuthenticationFailed);
                }
                let (message_id, iv) = state.next_request()?;
                let request = build_eap_tls_auth_request(
                    state.keys,
                    state.spi_i,
                    state.spi_r,
                    state.id_type,
                    state.identity,
                    msk,
                    state.real_message1,
                    state.nonce_r,
                    message_id,
                    &iv,
                )?;
                let auth_response = exchange(state.socket, &request, state.deadline)?;
                let known_id = state
                    .known_id_type
                    .map(|id_type| (id_type, state.known_id.as_slice()));
                let auth = parse_auth_response(
                    &auth_response,
                    state.keys,
                    state.real_message2,
                    state.nonce_i,
                    Some(msk),
                    None,
                    state.spi_i,
                    state.spi_r,
                    Some(state.trust_store),
                    known_id,
                    message_id,
                )?;
                if !auth.authenticated {
                    return Err(IkeError::AuthenticationFailed);
                }
                return Ok(auth);
            }
        }
    }
}

#[allow(clippy::too_many_arguments, clippy::trivially_copy_pass_by_ref)] // Protocol fields and SPIs are explicit at the crypto boundary.
fn run_eap_tls(
    socket: &UdpSocket,
    deadline: Deadline,
    keys: &IkeKeys,
    spi_i: &[u8; 8],
    spi_r: &[u8; 8],
    real_message1: &[u8],
    real_message2: &[u8],
    nonce_i: &[u8],
    nonce_r: &[u8],
    id_type: u8,
    identity: &[u8],
    responder_id_type: Option<u8>,
    responder_id: &[u8],
    trust_store: &crate::pki::TrustStore,
    client_auth: &ClientAuth,
    peer_name: &str,
    entropy: &mut Entropy,
    iv_len: usize,
    next_message_id: u32,
    start_identifier: u8,
) -> Result<IkeAuthResult, IkeError> {
    let (events_tx, events_rx) = mpsc::channel();
    let (inbound_tx, inbound_rx) = mpsc::channel();
    thread::scope(|scope| {
        scope.spawn(move || {
            let mut io = EapTlsStream {
                events: events_tx,
                inbound: inbound_rx,
                pending: Vec::new(),
            };
            let result = tls12_session_alpn_with_client_auth(
                &mut io,
                peer_name,
                trust_store,
                &[],
                Some(client_auth),
            )
            .map_err(|error| map_tls_error(&error))
            .and_then(|session| {
                if !session.client_authenticated() {
                    return Err(IkeError::AuthenticationFailed);
                }
                let mut material = vec![0_u8; EAP_TLS_KEY_MATERIAL_BYTES];
                session
                    .export_keying_material(EAP_TLS_KEY_MATERIAL_LABEL, &[], &mut material)
                    .map_err(|error| map_tls_error(&error))?;
                Ok(material)
            });
            let _ = io.events.send(EapTlsEvent::Finished(result));
        });
        let mut state = EapTlsExchange {
            socket,
            deadline,
            keys,
            spi_i,
            spi_r,
            real_message1,
            real_message2,
            nonce_i,
            nonce_r,
            id_type,
            identity,
            trust_store,
            entropy,
            iv_len,
            next_message_id,
            reassembler: EapTlsReassembler::default(),
            known_id_type: responder_id_type,
            known_id: responder_id.to_vec(),
        };
        let result = eap_tls_handshake(&mut state, &events_rx, &inbound_tx, start_identifier);
        drop(inbound_tx);
        result
    })
}

/// Probes an `IKEv1` responder with a bounded Main Mode SA offer.
///
/// # Errors
///
/// Returns [`IkeError`] for resolution, proxy, I/O, deadline, entropy, or
/// malformed-response failures.
#[inline]
#[must_use = "the result must be handled"]
pub fn probe_ikev1_target(
    target: &Target,
    proxy: Option<&ProxyConfig>,
    allow_private: bool,
    timeout: Duration,
    psk: Option<&[u8]>,
    identity: Option<&str>,
    aggressive: bool,
) -> Result<IkeProbeResult, IkeError> {
    if proxy.is_some() {
        return Err(IkeError::ProxyUnsupported);
    }
    let addresses = resolve_target(target, allow_private)?;
    let deadline = Deadline::after(timeout).ok_or(IkeError::Deadline)?;
    let mut entropy = Entropy::open().map_err(|_| IkeError::Entropy)?;
    let spi: [u8; 8] = entropy.random_array().map_err(|_| IkeError::Entropy)?;
    let request = build_v1_request(spi);
    let mut last_error = None;
    for address in addresses {
        let socket = connect_ike(address)?;
        let result = psk.map_or_else(
            || {
                exchange(&socket, &request, deadline)
                    .and_then(|response| parse_v1_response(&response))
            },
            |psk| {
                v1_authenticated_exchange(
                    &socket,
                    target,
                    address,
                    deadline,
                    &mut entropy,
                    psk,
                    identity,
                    aggressive,
                )
            },
        );
        match result {
            Ok(outcome) => {
                return Ok(IkeProbeResult {
                    target: target.clone(),
                    address,
                    outcome,
                });
            }
            Err(error) => last_error = Some(error),
        }
    }
    last_error.map_or(Err(IkeError::AllAddressesFailed), Err)
}

fn build_v1_request(spi: [u8; 8]) -> Vec<u8> {
    let mut attributes = Vec::with_capacity(28);
    for (kind, value) in [
        (1_u16, 7_u16),
        (14, 128),
        (2, 2),
        (3, 1),
        (4, 14),
        (11, 1),
        (12, 28_800),
    ] {
        attributes.extend_from_slice(&[0x80 | u8::try_from(kind >> 8).unwrap_or(0)]);
        attributes.push(u8::try_from(kind & 0xff).unwrap_or(0));
        attributes.extend_from_slice(&value.to_be_bytes());
    }
    let transform_length = u16::try_from(8_usize.saturating_add(attributes.len()))
        .unwrap_or(u16::MAX)
        .to_be_bytes();
    let mut transform = Vec::with_capacity(usize::from(u16::from_be_bytes(transform_length)));
    transform.push(0);
    transform.push(0);
    transform.extend_from_slice(&transform_length);
    transform.extend_from_slice(&[0x00, 0x01, 0x00, 0x00]);
    transform.extend_from_slice(&attributes);
    let proposal_length = u16::try_from(8_usize.saturating_add(transform.len()))
        .unwrap_or(u16::MAX)
        .to_be_bytes();
    let mut proposal = Vec::with_capacity(usize::from(u16::from_be_bytes(proposal_length)));
    proposal.push(0);
    proposal.push(0);
    proposal.extend_from_slice(&proposal_length);
    proposal.extend_from_slice(&[0x01, 0x01, 0x00, 0x01]);
    proposal.extend_from_slice(&transform);
    let sa_length = u16::try_from(12_usize.saturating_add(proposal.len()))
        .unwrap_or(u16::MAX)
        .to_be_bytes();
    let mut sa = Vec::with_capacity(usize::from(u16::from_be_bytes(sa_length)));
    sa.push(0);
    sa.push(0);
    sa.extend_from_slice(&sa_length);
    sa.extend_from_slice(&1_u32.to_be_bytes());
    sa.extend_from_slice(&1_u32.to_be_bytes());
    sa.extend_from_slice(&proposal);
    let total = u32::try_from(HEADER_BYTES.saturating_add(sa.len())).unwrap_or(u32::MAX);
    let mut packet = Vec::with_capacity(usize::try_from(total).unwrap_or(MAX_IKE_BYTES));
    packet.extend_from_slice(&spi);
    packet.extend_from_slice(&[0_u8; 8]);
    packet.push(1);
    packet.push(0x10);
    packet.push(2);
    packet.push(0);
    packet.extend_from_slice(&0_u32.to_be_bytes());
    packet.extend_from_slice(&total.to_be_bytes());
    packet.extend_from_slice(&sa);
    packet
}

fn parse_v1_response(data: &[u8]) -> Result<IkeOutcome, IkeError> {
    if data.len() < HEADER_BYTES || data.len() > MAX_IKE_BYTES {
        return Err(IkeError::Invalid);
    }
    let version = *data.get(17).ok_or(IkeError::Invalid)?;
    let exchange = *data.get(18).ok_or(IkeError::Invalid)?;
    let flags = *data.get(19).ok_or(IkeError::Invalid)?;
    if version >> 4 != 1 || exchange != 2 {
        return Err(IkeError::Invalid);
    }
    let length = u32::from_be_bytes(
        data.get(24..28)
            .ok_or(IkeError::Invalid)?
            .try_into()
            .map_err(|_| IkeError::Invalid)?,
    );
    let message_length = usize::try_from(length).map_err(|_| IkeError::Invalid)?;
    if message_length < HEADER_BYTES || message_length > data.len() {
        return Err(IkeError::Invalid);
    }
    let spi_initiator: [u8; 8] = data
        .get(..8)
        .ok_or(IkeError::Invalid)?
        .try_into()
        .map_err(|_| IkeError::Invalid)?;
    let spi_responder: [u8; 8] = data
        .get(8..16)
        .ok_or(IkeError::Invalid)?
        .try_into()
        .map_err(|_| IkeError::Invalid)?;
    let mut next = *data.get(16).ok_or(IkeError::Invalid)?;
    let mut offset = HEADER_BYTES;
    let mut proposals = Vec::new();
    let mut count = 0_usize;
    while next != 0 {
        if count >= MAX_PAYLOADS || offset.saturating_add(4) > message_length {
            return Err(IkeError::Invalid);
        }
        let payload_type = next;
        next = *data.get(offset).ok_or(IkeError::Invalid)?;
        let payload_length = usize::from(u16::from_be_bytes(
            data.get(offset.saturating_add(2)..offset.saturating_add(4))
                .ok_or(IkeError::Invalid)?
                .try_into()
                .map_err(|_| IkeError::Invalid)?,
        ));
        if payload_length < 4 || offset.saturating_add(payload_length) > message_length {
            return Err(IkeError::Invalid);
        }
        let content = data
            .get(offset.saturating_add(4)..offset.saturating_add(payload_length))
            .ok_or(IkeError::Invalid)?;
        if payload_type == 1 {
            proposals = parse_v1_sa(content)?;
        }
        offset = offset.saturating_add(payload_length);
        count = count.saturating_add(1);
    }
    Ok(IkeOutcome {
        version,
        exchange,
        flags,
        proposals,
        notify: None,
        notify_data: Vec::new(),
        spi_initiator,
        spi_responder,
        responder_public: Vec::new(),
        responder_nonce: Vec::new(),
        auth_attempted: false,
        authenticated: false,
        auth_method: None,
        responder_id_type: None,
        responder_id: Vec::new(),
        child_proposals: Vec::new(),
        auth_notify: None,
        configuration: None,
        certificate_encoding: None,
        certificate: None,
        eap_code: None,
        eap_method: None,
        eap_identifier: None,
        eap_tls: false,
        phase2_attempted: false,
        phase2_authenticated: false,
        child_spi: None,
    })
}

fn parse_v1_sa(content: &[u8]) -> Result<Vec<IkeProposal>, IkeError> {
    if content.len() < 8 {
        return Err(IkeError::Invalid);
    }
    let mut proposals = Vec::new();
    let mut position = 8_usize;
    while position < content.len() {
        if proposals.len() >= MAX_PROPOSALS || position.saturating_add(8) > content.len() {
            return Err(IkeError::TooLarge);
        }
        let last = *content.get(position).ok_or(IkeError::Invalid)?;
        let length = usize::from(u16::from_be_bytes(
            content
                .get(position.saturating_add(2)..position.saturating_add(4))
                .ok_or(IkeError::Invalid)?
                .try_into()
                .map_err(|_| IkeError::Invalid)?,
        ));
        if length < 8 || position.saturating_add(length) > content.len() {
            return Err(IkeError::Invalid);
        }
        let proposal = content
            .get(position..position.saturating_add(length))
            .ok_or(IkeError::Invalid)?;
        let protocol = *proposal.get(5).ok_or(IkeError::Invalid)?;
        if protocol == V1_PROTOCOL_ISAKMP {
            proposals.push(parse_v1_proposal(proposal)?);
        } else {
            proposals.push(parse_v1_ipsec_proposal(proposal)?);
        }
        position = position.saturating_add(length);
        if last == 0 {
            break;
        }
    }
    Ok(proposals)
}

#[allow(clippy::too_many_lines)] // IKEv1 attributes are parsed linearly.
fn parse_v1_ipsec_proposal(proposal: &[u8]) -> Result<IkeProposal, IkeError> {
    let protocol = *proposal.get(5).ok_or(IkeError::Invalid)?;
    let spi_size = usize::from(*proposal.get(6).ok_or(IkeError::Invalid)?);
    let transform_count = usize::from(*proposal.get(7).ok_or(IkeError::Invalid)?);
    let mut position = 8_usize.checked_add(spi_size).ok_or(IkeError::TooLarge)?;
    let spi = proposal.get(8..position).ok_or(IkeError::Invalid)?.to_vec();
    let mut transforms = Vec::new();
    for _ in 0..transform_count {
        if transform_count > MAX_TRANSFORMS
            || position
                .checked_add(8)
                .is_none_or(|value| value > proposal.len())
        {
            return Err(IkeError::Invalid);
        }
        let last = *proposal.get(position).ok_or(IkeError::Invalid)?;
        let length = usize::from(u16::from_be_bytes([
            *proposal
                .get(position.saturating_add(2))
                .ok_or(IkeError::Invalid)?,
            *proposal
                .get(position.saturating_add(3))
                .ok_or(IkeError::Invalid)?,
        ]));
        if length < 8 {
            return Err(IkeError::Invalid);
        }
        let end = position.checked_add(length).ok_or(IkeError::TooLarge)?;
        if end > proposal.len() {
            return Err(IkeError::Invalid);
        }
        let transform_id = *proposal
            .get(position.saturating_add(5))
            .ok_or(IkeError::Invalid)?;
        let mut key_length = None;
        let mut auth = None;
        let mut attribute = position.saturating_add(8);
        while attribute.checked_add(4).is_some_and(|value| value <= end) {
            let raw = u16::from_be_bytes([
                *proposal.get(attribute).ok_or(IkeError::Invalid)?,
                *proposal
                    .get(attribute.saturating_add(1))
                    .ok_or(IkeError::Invalid)?,
            ]);
            let kind = raw & 0x7fff;
            let (value, next) = if raw & 0x8000 != 0 {
                (
                    u16::from_be_bytes([
                        *proposal
                            .get(attribute.saturating_add(2))
                            .ok_or(IkeError::Invalid)?,
                        *proposal
                            .get(attribute.saturating_add(3))
                            .ok_or(IkeError::Invalid)?,
                    ]),
                    attribute.saturating_add(4),
                )
            } else {
                let item_length = usize::from(u16::from_be_bytes([
                    *proposal
                        .get(attribute.saturating_add(2))
                        .ok_or(IkeError::Invalid)?,
                    *proposal
                        .get(attribute.saturating_add(3))
                        .ok_or(IkeError::Invalid)?,
                ]));
                let value = if item_length >= 2 {
                    u16::from_be_bytes([
                        *proposal
                            .get(attribute.saturating_add(4))
                            .ok_or(IkeError::Invalid)?,
                        *proposal
                            .get(attribute.saturating_add(5))
                            .ok_or(IkeError::Invalid)?,
                    ])
                } else {
                    0
                };
                (
                    value,
                    attribute.saturating_add(4).saturating_add(item_length),
                )
            };
            if next > end {
                return Err(IkeError::Invalid);
            }
            match kind {
                V1_ATTR_ESP_KEY_LENGTH => key_length = Some(value),
                V1_ATTR_ESP_AUTH_ALGORITHM => auth = Some(value),
                _ => {}
            }
            attribute = next;
        }
        if let Some(id) = v1_ipsec_encryption_id(transform_id) {
            transforms.push(IkeTransform {
                transform_type: TRANSFORM_ENCR,
                id,
                key_length_bits: key_length,
            });
        }
        if let Some(id) = auth {
            transforms.push(IkeTransform {
                transform_type: TRANSFORM_INTEG,
                id,
                key_length_bits: None,
            });
        }
        position = end;
        if last == 0 {
            break;
        }
    }
    Ok(IkeProposal {
        version: 1,
        protocol,
        spi,
        transforms,
    })
}

const fn v1_isakmp_encryption_id(id: u16) -> u16 {
    match id {
        1 => 1,
        2 => 5,
        3 => 7,
        4 => 4,
        5 => 2,
        6 => 6,
        7 => 12,
        _ => id,
    }
}

const fn v1_ipsec_encryption_id(transform_id: u8) -> Option<u16> {
    match transform_id {
        1 | 2 => Some(1),
        3 => Some(2),
        11 => Some(11),
        12 => Some(12),
        _ => None,
    }
}

#[allow(clippy::too_many_lines)] // IKEv1 attributes are parsed linearly.
fn parse_v1_proposal(proposal: &[u8]) -> Result<IkeProposal, IkeError> {
    let protocol = *proposal.get(5).ok_or(IkeError::Invalid)?;
    let spi_size = usize::from(*proposal.get(6).ok_or(IkeError::Invalid)?);
    let transform_count = usize::from(*proposal.get(7).ok_or(IkeError::Invalid)?);
    let mut position = 8_usize.checked_add(spi_size).ok_or(IkeError::TooLarge)?;
    if position > proposal.len() || transform_count > MAX_TRANSFORMS {
        return Err(IkeError::Invalid);
    }
    let spi = proposal.get(8..position).ok_or(IkeError::Invalid)?.to_vec();
    let mut transforms = Vec::with_capacity(transform_count);
    for _ in 0..transform_count {
        if position.saturating_add(8) > proposal.len() {
            return Err(IkeError::Invalid);
        }
        let last = *proposal.get(position).ok_or(IkeError::Invalid)?;
        let length = usize::from(u16::from_be_bytes(
            proposal
                .get(position.saturating_add(2)..position.saturating_add(4))
                .ok_or(IkeError::Invalid)?
                .try_into()
                .map_err(|_| IkeError::Invalid)?,
        ));
        if length < 8 || position.saturating_add(length) > proposal.len() {
            return Err(IkeError::Invalid);
        }
        let transform_id = *proposal
            .get(position.saturating_add(5))
            .ok_or(IkeError::Invalid)?;
        if transform_id == 0 {
            return Err(IkeError::Invalid);
        }
        let transform_end = position.saturating_add(length);
        let mut attribute_offset = position.saturating_add(8);
        while attribute_offset.saturating_add(4) <= transform_end {
            let raw = u16::from_be_bytes(
                proposal
                    .get(attribute_offset..attribute_offset.saturating_add(2))
                    .ok_or(IkeError::Invalid)?
                    .try_into()
                    .map_err(|_| IkeError::Invalid)?,
            );
            let attribute_type = raw & 0x7fff;
            let (value, next_offset) = if raw & 0x8000 != 0 {
                (
                    u16::from_be_bytes(
                        proposal
                            .get(
                                attribute_offset.saturating_add(2)
                                    ..attribute_offset.saturating_add(4),
                            )
                            .ok_or(IkeError::Invalid)?
                            .try_into()
                            .map_err(|_| IkeError::Invalid)?,
                    ),
                    attribute_offset.saturating_add(4),
                )
            } else {
                let length = usize::from(u16::from_be_bytes(
                    proposal
                        .get(attribute_offset.saturating_add(2)..attribute_offset.saturating_add(4))
                        .ok_or(IkeError::Invalid)?
                        .try_into()
                        .map_err(|_| IkeError::Invalid)?,
                ));
                let value = if length >= 2 {
                    u16::from_be_bytes(
                        proposal
                            .get(
                                attribute_offset.saturating_add(4)
                                    ..attribute_offset.saturating_add(6),
                            )
                            .ok_or(IkeError::Invalid)?
                            .try_into()
                            .map_err(|_| IkeError::Invalid)?,
                    )
                } else {
                    0
                };
                (
                    value,
                    attribute_offset.saturating_add(4).saturating_add(length),
                )
            };
            if next_offset > transform_end {
                return Err(IkeError::Invalid);
            }
            transforms.push(IkeTransform {
                transform_type: u8::try_from(attribute_type).map_err(|_| IkeError::Invalid)?,
                id: value,
                key_length_bits: (attribute_type == 14).then_some(value),
            });
            attribute_offset = next_offset;
        }
        position = position.saturating_add(length);
        if last == 0 {
            break;
        }
    }
    Ok(IkeProposal {
        version: 1,
        protocol,
        spi,
        transforms,
    })
}

const V1_EXCHANGE_MAIN: u8 = 2;
const V1_EXCHANGE_AGGRESSIVE: u8 = 4;
const V1_EXCHANGE_QUICK: u8 = 32;
const V1_PAYLOAD_SA: u8 = 1;
const V1_PAYLOAD_TRANSFORM: u8 = 3;
const V1_PAYLOAD_KE: u8 = 4;
const V1_PAYLOAD_ID: u8 = 5;
const V1_PAYLOAD_HASH: u8 = 8;
const V1_PAYLOAD_NONCE: u8 = 10;
const V1_PROTOCOL_ISAKMP: u8 = 1;
const V1_PROTOCOL_ESP: u8 = 3;
const V1_TRANSFORM_ISAKMP: u8 = 1;
const V1_TRANSFORM_ESP: u8 = 12;
const V1_ENCR_AES_CBC: u16 = 7;
const V1_HASH_SHA1: u16 = 2;
const V1_HASH_SHA256: u16 = 4;
const V1_AUTH_PSK: u16 = 1;
const V1_GROUP_MODP2048: u16 = 14;
const V1_ATTR_ENCRYPTION: u16 = 1;
const V1_ATTR_HASH: u16 = 2;
const V1_ATTR_AUTHENTICATION: u16 = 3;
const V1_ATTR_GROUP: u16 = 4;
const V1_ATTR_LIFE_TYPE: u16 = 11;
const V1_ATTR_LIFE_DURATION: u16 = 12;
const V1_ATTR_KEY_LENGTH: u16 = 14;
const V1_LIFE_SECONDS: u16 = 1;
const V1_ATTR_SA_LIFE_TYPE: u16 = 1;
const V1_ATTR_SA_LIFE_DURATION: u16 = 2;
const V1_ATTR_ESP_ENCAPSULATION: u16 = 4;
const V1_ATTR_ESP_AUTH_ALGORITHM: u16 = 5;
const V1_ATTR_ESP_KEY_LENGTH: u16 = 6;
const FLAG_ENCRYPTED: u8 = 0x01;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum V1Hash {
    Sha1,
    Sha256,
}

impl V1Hash {
    const fn from_id(id: u16) -> Option<Self> {
        match id {
            V1_HASH_SHA1 => Some(Self::Sha1),
            V1_HASH_SHA256 => Some(Self::Sha256),
            _ => None,
        }
    }

    const fn output_len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
        }
    }

    fn hash(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha1 => sha1(data).to_vec(),
            Self::Sha256 => sha256(data).to_vec(),
        }
    }

    fn prf(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha1 => hmac_sha1(key, data).to_vec(),
            Self::Sha256 => hmac_sha256(key, data).to_vec(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum V1Encryption {
    AesCbc128,
    AesCbc256,
}

impl V1Encryption {
    const fn key_len(self) -> usize {
        match self {
            Self::AesCbc128 => 16,
            Self::AesCbc256 => 32,
        }
    }

    const fn from_bits(bits: u16) -> Option<Self> {
        match bits {
            128 => Some(Self::AesCbc128),
            256 => Some(Self::AesCbc256),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct V1Selection {
    encryption: V1Encryption,
    hash: V1Hash,
}

#[derive(Debug, Clone)]
struct V1Keys {
    hash: V1Hash,
    skeyid: Vec<u8>,
    skeyid_a: Vec<u8>,
    encryption_key: Vec<u8>,
}

impl V1Keys {
    #[allow(clippy::trivially_copy_pass_by_ref)] // Protocol cookies are arrays.
    fn derive(
        selection: V1Selection,
        psk: &[u8],
        shared: &[u8],
        nonce_i: &[u8],
        nonce_r: &[u8],
        spi_i: &[u8; 8],
        spi_r: &[u8; 8],
    ) -> Self {
        let hash = selection.hash;
        let mut nonce_pair = Vec::with_capacity(nonce_i.len().saturating_add(nonce_r.len()));
        nonce_pair.extend_from_slice(nonce_i);
        nonce_pair.extend_from_slice(nonce_r);
        let skeyid = hash.prf(psk, &nonce_pair);
        let mut data = Vec::with_capacity(shared.len().saturating_add(16).saturating_add(1));
        data.extend_from_slice(shared);
        data.extend_from_slice(spi_i);
        data.extend_from_slice(spi_r);
        data.push(0);
        let skeyid_d = hash.prf(&skeyid, &data);
        let data = {
            let mut value = Vec::with_capacity(
                skeyid_d
                    .len()
                    .saturating_add(shared.len())
                    .saturating_add(17),
            );
            value.extend_from_slice(&skeyid_d);
            value.extend_from_slice(shared);
            value.extend_from_slice(spi_i);
            value.extend_from_slice(spi_r);
            value.push(1);
            value
        };
        let skeyid_a = hash.prf(&skeyid, &data);
        let data = {
            let mut value = Vec::with_capacity(
                skeyid_a
                    .len()
                    .saturating_add(shared.len())
                    .saturating_add(17),
            );
            value.extend_from_slice(&skeyid_a);
            value.extend_from_slice(shared);
            value.extend_from_slice(spi_i);
            value.extend_from_slice(spi_r);
            value.push(2);
            value
        };
        let skeyid_e = hash.prf(&skeyid, &data);
        let encryption_key = v1_expand_key(hash, &skeyid_e, selection.encryption.key_len());
        Self {
            hash,
            skeyid,
            skeyid_a,
            encryption_key,
        }
    }

    #[allow(clippy::trivially_copy_pass_by_ref)] // Protocol cookies are arrays.
    fn hash_i(
        &self,
        public_i: &[u8],
        public_r: &[u8],
        spi_i: &[u8; 8],
        spi_r: &[u8; 8],
        sa_body: &[u8],
        id_body: &[u8],
    ) -> Vec<u8> {
        let mut data = Vec::with_capacity(
            public_i
                .len()
                .saturating_add(public_r.len())
                .saturating_add(16)
                .saturating_add(sa_body.len())
                .saturating_add(id_body.len()),
        );
        data.extend_from_slice(public_i);
        data.extend_from_slice(public_r);
        data.extend_from_slice(spi_i);
        data.extend_from_slice(spi_r);
        data.extend_from_slice(sa_body);
        data.extend_from_slice(id_body);
        self.hash.prf(&self.skeyid, &data)
    }

    #[allow(clippy::trivially_copy_pass_by_ref)] // Protocol cookies are arrays.
    fn hash_r(
        &self,
        public_i: &[u8],
        public_r: &[u8],
        spi_i: &[u8; 8],
        spi_r: &[u8; 8],
        sa_body: &[u8],
        id_body: &[u8],
    ) -> Vec<u8> {
        let mut data = Vec::with_capacity(
            public_i
                .len()
                .saturating_add(public_r.len())
                .saturating_add(16)
                .saturating_add(sa_body.len())
                .saturating_add(id_body.len()),
        );
        data.extend_from_slice(public_r);
        data.extend_from_slice(public_i);
        data.extend_from_slice(spi_r);
        data.extend_from_slice(spi_i);
        data.extend_from_slice(sa_body);
        data.extend_from_slice(id_body);
        self.hash.prf(&self.skeyid, &data)
    }

    fn encrypt(&self, iv: &[u8; 16], plaintext: &[u8]) -> Result<Vec<u8>, IkeError> {
        let block = 16_usize;
        let length = plaintext
            .len()
            .checked_add(block.checked_sub(1).ok_or(IkeError::Invariant)?)
            .ok_or(IkeError::TooLarge)?
            .checked_div(block)
            .ok_or(IkeError::Invariant)?
            .checked_mul(block)
            .ok_or(IkeError::TooLarge)?;
        let mut buffer = vec![0_u8; length];
        buffer
            .get_mut(..plaintext.len())
            .ok_or(IkeError::Invariant)?
            .copy_from_slice(plaintext);
        match self.encryption_key.len() {
            16 => {
                let key: [u8; 16] = self
                    .encryption_key
                    .get(..16)
                    .ok_or(IkeError::Invariant)?
                    .try_into()
                    .map_err(|_| IkeError::Invariant)?;
                cbc::encrypt_aes128(&key, iv, &mut buffer).map_err(|_| IkeError::Invalid)?;
            }
            32 => {
                let key: [u8; 32] = self
                    .encryption_key
                    .get(..32)
                    .ok_or(IkeError::Invariant)?
                    .try_into()
                    .map_err(|_| IkeError::Invariant)?;
                cbc::encrypt_aes256(&key, iv, &mut buffer).map_err(|_| IkeError::Invalid)?;
            }
            _ => return Err(IkeError::Invariant),
        }
        Ok(buffer)
    }

    fn decrypt(&self, iv: &[u8; 16], ciphertext: &[u8]) -> Result<Vec<u8>, IkeError> {
        if ciphertext.is_empty() || ciphertext.len() % 16 != 0 {
            return Err(IkeError::Invalid);
        }
        let mut buffer = ciphertext.to_vec();
        match self.encryption_key.len() {
            16 => {
                let key: [u8; 16] = self
                    .encryption_key
                    .get(..16)
                    .ok_or(IkeError::Invariant)?
                    .try_into()
                    .map_err(|_| IkeError::Invariant)?;
                cbc::decrypt_aes128(&key, iv, &mut buffer).map_err(|_| IkeError::Invalid)?;
            }
            32 => {
                let key: [u8; 32] = self
                    .encryption_key
                    .get(..32)
                    .ok_or(IkeError::Invariant)?
                    .try_into()
                    .map_err(|_| IkeError::Invariant)?;
                cbc::decrypt_aes256(&key, iv, &mut buffer).map_err(|_| IkeError::Invalid)?;
            }
            _ => return Err(IkeError::Invariant),
        }
        Ok(buffer)
    }
}

fn v1_expand_key(hash: V1Hash, seed: &[u8], length: usize) -> Vec<u8> {
    if seed.len() >= length {
        return seed.get(..length).unwrap_or(seed).to_vec();
    }
    let mut output = Vec::with_capacity(length.saturating_add(hash.output_len()));
    let mut block = hash.prf(seed, &[0]);
    loop {
        output.extend_from_slice(&block);
        if output.len() >= length {
            output.truncate(length);
            return output;
        }
        block = hash.prf(seed, &block);
    }
}

#[derive(Debug, Clone, Copy)]
struct V1Header {
    spi_i: [u8; 8],
    spi_r: [u8; 8],
    next: u8,
    exchange: u8,
    flags: u8,
    message_id: u32,
    length: usize,
}

#[derive(Debug, Clone, Copy)]
struct V1Payload<'a> {
    kind: u8,
    body: &'a [u8],
    raw: &'a [u8],
}

fn parse_v1_header(data: &[u8]) -> Result<V1Header, IkeError> {
    if data.len() < HEADER_BYTES || data.len() > MAX_IKE_BYTES {
        return Err(IkeError::Invalid);
    }
    let version = *data.get(17).ok_or(IkeError::Invalid)?;
    if version >> 4 != 1 {
        return Err(IkeError::Invalid);
    }
    let length = u32::from_be_bytes(
        data.get(24..28)
            .ok_or(IkeError::Invalid)?
            .try_into()
            .map_err(|_| IkeError::Invalid)?,
    );
    let length = usize::try_from(length).map_err(|_| IkeError::Invalid)?;
    if length < HEADER_BYTES || length > data.len() {
        return Err(IkeError::Invalid);
    }
    Ok(V1Header {
        spi_i: data
            .get(..8)
            .ok_or(IkeError::Invalid)?
            .try_into()
            .map_err(|_| IkeError::Invalid)?,
        spi_r: data
            .get(8..16)
            .ok_or(IkeError::Invalid)?
            .try_into()
            .map_err(|_| IkeError::Invalid)?,
        next: *data.get(16).ok_or(IkeError::Invalid)?,
        exchange: *data.get(18).ok_or(IkeError::Invalid)?,
        flags: *data.get(19).ok_or(IkeError::Invalid)?,
        message_id: u32::from_be_bytes(
            data.get(20..24)
                .ok_or(IkeError::Invalid)?
                .try_into()
                .map_err(|_| IkeError::Invalid)?,
        ),
        length,
    })
}

#[allow(clippy::trivially_copy_pass_by_ref)] // Protocol cookies are arrays.
fn v1_header(
    spi_i: &[u8; 8],
    spi_r: &[u8; 8],
    next: u8,
    exchange: u8,
    flags: u8,
    message_id: u32,
    length: usize,
) -> Result<Vec<u8>, IkeError> {
    let length = u32::try_from(length).map_err(|_| IkeError::TooLarge)?;
    let mut output = Vec::with_capacity(HEADER_BYTES);
    output.extend_from_slice(spi_i);
    output.extend_from_slice(spi_r);
    output.push(next);
    output.push(0x10);
    output.push(exchange);
    output.push(flags);
    output.extend_from_slice(&message_id.to_be_bytes());
    output.extend_from_slice(&length.to_be_bytes());
    Ok(output)
}

#[allow(clippy::trivially_copy_pass_by_ref)] // Protocol cookies are arrays.
fn v1_message(
    spi_i: &[u8; 8],
    spi_r: &[u8; 8],
    next: u8,
    exchange: u8,
    flags: u8,
    message_id: u32,
    payloads: &[u8],
) -> Result<Vec<u8>, IkeError> {
    let length = HEADER_BYTES
        .checked_add(payloads.len())
        .ok_or(IkeError::TooLarge)?;
    let mut message = v1_header(spi_i, spi_r, next, exchange, flags, message_id, length)?;
    message.extend_from_slice(payloads);
    Ok(message)
}

fn v1_payload(next: u8, body: &[u8]) -> Result<Vec<u8>, IkeError> {
    let length = 4_usize.checked_add(body.len()).ok_or(IkeError::TooLarge)?;
    let mut output = Vec::with_capacity(length);
    output.push(next);
    output.push(0);
    output.extend_from_slice(
        &u16::try_from(length)
            .map_err(|_| IkeError::TooLarge)?
            .to_be_bytes(),
    );
    output.extend_from_slice(body);
    Ok(output)
}

fn parse_v1_payloads(
    data: &[u8],
    start: usize,
    next: u8,
    end: usize,
) -> Result<Vec<V1Payload<'_>>, IkeError> {
    let mut payloads = Vec::new();
    let mut kind = next;
    let mut offset = start;
    while kind != 0 {
        if payloads.len() >= MAX_PAYLOADS {
            return Err(IkeError::TooLarge);
        }
        let header_end = offset.checked_add(4).ok_or(IkeError::TooLarge)?;
        if header_end > end {
            return Err(IkeError::Invalid);
        }
        let raw_header = data.get(offset..header_end).ok_or(IkeError::Invalid)?;
        let next_kind = *raw_header.first().ok_or(IkeError::Invalid)?;
        let length = usize::from(u16::from_be_bytes([
            *raw_header.get(2).ok_or(IkeError::Invalid)?,
            *raw_header.get(3).ok_or(IkeError::Invalid)?,
        ]));
        if length < 4 {
            return Err(IkeError::Invalid);
        }
        let payload_end = offset.checked_add(length).ok_or(IkeError::TooLarge)?;
        if payload_end > end {
            return Err(IkeError::Invalid);
        }
        let raw = data.get(offset..payload_end).ok_or(IkeError::Invalid)?;
        payloads.push(V1Payload {
            kind,
            body: raw.get(4..).ok_or(IkeError::Invalid)?,
            raw,
        });
        offset = payload_end;
        kind = next_kind;
    }
    Ok(payloads)
}

fn v1_find<'a>(payloads: &'a [V1Payload<'a>], kind: u8) -> Option<&'a V1Payload<'a>> {
    payloads.iter().find(|payload| payload.kind == kind)
}

fn v1_tv_attribute(kind: u16, value: u16) -> Vec<u8> {
    let mut output = Vec::with_capacity(4);
    output.extend_from_slice(&(0x8000_u16 | (kind & 0x7fff)).to_be_bytes());
    output.extend_from_slice(&value.to_be_bytes());
    output
}

fn v1_transform(next: u8, number: u8, id: u8, attributes: &[u8]) -> Result<Vec<u8>, IkeError> {
    let length = 8_usize
        .checked_add(attributes.len())
        .ok_or(IkeError::TooLarge)?;
    let mut output = Vec::with_capacity(length);
    output.push(next);
    output.push(0);
    output.extend_from_slice(
        &u16::try_from(length)
            .map_err(|_| IkeError::TooLarge)?
            .to_be_bytes(),
    );
    output.push(number);
    output.push(id);
    output.push(0);
    output.push(0);
    output.extend_from_slice(attributes);
    Ok(output)
}

fn v1_proposal(
    next: u8,
    number: u8,
    protocol: u8,
    spi: &[u8],
    transform_count: u8,
    transforms: &[u8],
) -> Result<Vec<u8>, IkeError> {
    let length = 8_usize
        .checked_add(spi.len())
        .and_then(|value| value.checked_add(transforms.len()))
        .ok_or(IkeError::TooLarge)?;
    let spi_size = u8::try_from(spi.len()).map_err(|_| IkeError::TooLarge)?;
    let mut output = Vec::with_capacity(length);
    output.push(next);
    output.push(0);
    output.extend_from_slice(
        &u16::try_from(length)
            .map_err(|_| IkeError::TooLarge)?
            .to_be_bytes(),
    );
    output.push(number);
    output.push(protocol);
    output.push(spi_size);
    output.push(transform_count);
    output.extend_from_slice(spi);
    output.extend_from_slice(transforms);
    Ok(output)
}

fn v1_sa_body(protocol: u8, spi: &[u8], transforms: &[u8], count: u8) -> Result<Vec<u8>, IkeError> {
    let proposal = v1_proposal(0, 1, protocol, spi, count, transforms)?;
    let mut body = Vec::with_capacity(8_usize.saturating_add(proposal.len()));
    body.extend_from_slice(&1_u32.to_be_bytes());
    body.extend_from_slice(&1_u32.to_be_bytes());
    body.extend_from_slice(&proposal);
    Ok(body)
}

fn v1_isakmp_offer() -> Result<(Vec<u8>, Vec<u8>), IkeError> {
    let attributes = |hash: u16, key_bits: u16| {
        let mut output = Vec::with_capacity(28);
        output.extend_from_slice(&v1_tv_attribute(V1_ATTR_ENCRYPTION, V1_ENCR_AES_CBC));
        output.extend_from_slice(&v1_tv_attribute(V1_ATTR_KEY_LENGTH, key_bits));
        output.extend_from_slice(&v1_tv_attribute(V1_ATTR_HASH, hash));
        output.extend_from_slice(&v1_tv_attribute(V1_ATTR_AUTHENTICATION, V1_AUTH_PSK));
        output.extend_from_slice(&v1_tv_attribute(V1_ATTR_GROUP, V1_GROUP_MODP2048));
        output.extend_from_slice(&v1_tv_attribute(V1_ATTR_LIFE_TYPE, V1_LIFE_SECONDS));
        output.extend_from_slice(&v1_tv_attribute(V1_ATTR_LIFE_DURATION, 28_800));
        output
    };
    let first = v1_transform(
        V1_PAYLOAD_TRANSFORM,
        1,
        V1_TRANSFORM_ISAKMP,
        &attributes(V1_HASH_SHA1, 128),
    )?;
    let second = v1_transform(0, 2, V1_TRANSFORM_ISAKMP, &attributes(V1_HASH_SHA256, 128))?;
    let mut transforms = Vec::with_capacity(first.len().saturating_add(second.len()));
    transforms.extend_from_slice(&first);
    transforms.extend_from_slice(&second);
    let body = v1_sa_body(V1_PROTOCOL_ISAKMP, &[], &transforms, 2)?;
    let payload = v1_payload(0, &body)?;
    Ok((payload, body))
}

fn parse_v1_selection(payloads: &[V1Payload<'_>]) -> Result<V1Selection, IkeError> {
    let sa = v1_find(payloads, V1_PAYLOAD_SA).ok_or(IkeError::Invalid)?;
    if sa.body.len() < 8 {
        return Err(IkeError::Invalid);
    }
    let mut position = 8_usize;
    while position < sa.body.len() {
        if position
            .checked_add(8)
            .is_none_or(|value| value > sa.body.len())
        {
            return Err(IkeError::Invalid);
        }
        let next = *sa.body.get(position).ok_or(IkeError::Invalid)?;
        let length = usize::from(u16::from_be_bytes([
            *sa.body
                .get(position.saturating_add(2))
                .ok_or(IkeError::Invalid)?,
            *sa.body
                .get(position.saturating_add(3))
                .ok_or(IkeError::Invalid)?,
        ]));
        if length < 8 {
            return Err(IkeError::Invalid);
        }
        let end = position.checked_add(length).ok_or(IkeError::TooLarge)?;
        if end > sa.body.len() {
            return Err(IkeError::Invalid);
        }
        let proposal = sa.body.get(position..end).ok_or(IkeError::Invalid)?;
        let protocol = *proposal.get(5).ok_or(IkeError::Invalid)?;
        let spi_size = usize::from(*proposal.get(6).ok_or(IkeError::Invalid)?);
        let transform_count = usize::from(*proposal.get(7).ok_or(IkeError::Invalid)?);
        if transform_count > MAX_TRANSFORMS {
            return Err(IkeError::TooLarge);
        }
        let mut transform_offset = 8_usize.checked_add(spi_size).ok_or(IkeError::TooLarge)?;
        for _ in 0..transform_count {
            if transform_offset
                .checked_add(8)
                .is_none_or(|value| value > proposal.len())
            {
                return Err(IkeError::Invalid);
            }
            let transform_next = *proposal.get(transform_offset).ok_or(IkeError::Invalid)?;
            let transform_length = usize::from(u16::from_be_bytes([
                *proposal
                    .get(transform_offset.saturating_add(2))
                    .ok_or(IkeError::Invalid)?,
                *proposal
                    .get(transform_offset.saturating_add(3))
                    .ok_or(IkeError::Invalid)?,
            ]));
            if transform_length < 8 {
                return Err(IkeError::Invalid);
            }
            let transform_end = transform_offset
                .checked_add(transform_length)
                .ok_or(IkeError::TooLarge)?;
            if transform_end > proposal.len() {
                return Err(IkeError::Invalid);
            }
            let transform_id = *proposal
                .get(transform_offset.saturating_add(5))
                .ok_or(IkeError::Invalid)?;
            if protocol == V1_PROTOCOL_ISAKMP
                && transform_id == V1_TRANSFORM_ISAKMP
                && let Some(selection) = parse_v1_isakmp_transform(
                    proposal
                        .get(transform_offset..transform_end)
                        .ok_or(IkeError::Invalid)?,
                )
            {
                return Ok(selection);
            }
            transform_offset = transform_end;
            if transform_next == 0 {
                break;
            }
        }
        position = end;
        if next == 0 {
            break;
        }
    }
    Err(IkeError::Unsupported)
}

fn parse_v1_isakmp_transform(transform: &[u8]) -> Option<V1Selection> {
    let mut offset = 8_usize;
    let mut encryption = None;
    let mut key_bits = None;
    let mut hash = None;
    let mut auth = None;
    let mut group = None;
    while offset.checked_add(4)? <= transform.len() {
        let raw = u16::from_be_bytes([
            *transform.get(offset)?,
            *transform.get(offset.checked_add(1)?)?,
        ]);
        let kind = raw & 0x7fff;
        let (value, next) = if raw & 0x8000 != 0 {
            (
                u16::from_be_bytes([
                    *transform.get(offset.checked_add(2)?)?,
                    *transform.get(offset.checked_add(3)?)?,
                ]),
                offset.checked_add(4)?,
            )
        } else {
            let length = usize::from(u16::from_be_bytes([
                *transform.get(offset.checked_add(2)?)?,
                *transform.get(offset.checked_add(3)?)?,
            ]));
            let value = if length >= 2 {
                u16::from_be_bytes([
                    *transform.get(offset.checked_add(4)?)?,
                    *transform.get(offset.checked_add(5)?)?,
                ])
            } else {
                0
            };
            (value, offset.checked_add(4)?.checked_add(length)?)
        };
        if next > transform.len() {
            return None;
        }
        match kind {
            V1_ATTR_ENCRYPTION => encryption = Some(value),
            V1_ATTR_KEY_LENGTH => key_bits = Some(value),
            V1_ATTR_HASH => hash = Some(value),
            V1_ATTR_AUTHENTICATION => auth = Some(value),
            V1_ATTR_GROUP => group = Some(value),
            _ => {}
        }
        offset = next;
    }
    if encryption != Some(V1_ENCR_AES_CBC)
        || auth != Some(V1_AUTH_PSK)
        || group != Some(V1_GROUP_MODP2048)
    {
        return None;
    }
    Some(V1Selection {
        encryption: V1Encryption::from_bits(key_bits.unwrap_or(128))?,
        hash: V1Hash::from_id(hash?)?,
    })
}

fn v1_identity(target: &Target, address: SocketAddr, identity: Option<&str>) -> (u8, Vec<u8>) {
    if let Some(identity) = identity {
        if let Ok(ipv4) = identity.parse::<std::net::Ipv4Addr>() {
            return (1, ipv4.octets().to_vec());
        }
        if identity.len() <= 255 {
            return (2, identity.as_bytes().to_vec());
        }
    }
    if let SocketAddr::V4(address) = address {
        return (1, address.ip().octets().to_vec());
    }
    (2, target.host().as_bytes().to_vec())
}

fn v1_id_body(id_type: u8, id: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(4_usize.saturating_add(id.len()));
    body.push(id_type);
    body.push(0);
    body.extend_from_slice(&0_u16.to_be_bytes());
    body.extend_from_slice(id);
    body
}

fn v1_hash_iv(hash: V1Hash, public_i: &[u8], public_r: &[u8]) -> [u8; 16] {
    let mut data = Vec::with_capacity(public_i.len().saturating_add(public_r.len()));
    data.extend_from_slice(public_i);
    data.extend_from_slice(public_r);
    let digest = hash.hash(&data);
    let mut iv = [0_u8; 16];
    let take = digest.len().min(16);
    if let (Some(target), Some(source)) = (iv.get_mut(..take), digest.get(..take)) {
        target.copy_from_slice(source);
    }
    iv
}

fn v1_hash_iv_message(hash: V1Hash, block: &[u8], message_id: u32) -> [u8; 16] {
    let mut data = Vec::with_capacity(block.len().saturating_add(4));
    data.extend_from_slice(block);
    data.extend_from_slice(&message_id.to_be_bytes());
    let digest = hash.hash(&data);
    let mut iv = [0_u8; 16];
    let take = digest.len().min(16);
    if let (Some(target), Some(source)) = (iv.get_mut(..take), digest.get(..take)) {
        target.copy_from_slice(source);
    }
    iv
}

#[allow(clippy::trivially_copy_pass_by_ref, clippy::too_many_arguments)] // Protocol cookies are arrays.
fn v1_encrypted_message(
    keys: &V1Keys,
    spi_i: &[u8; 8],
    spi_r: &[u8; 8],
    exchange: u8,
    message_id: u32,
    next: u8,
    iv: &[u8; 16],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; 16]), IkeError> {
    let ciphertext = keys.encrypt(iv, plaintext)?;
    let last = ciphertext
        .get(ciphertext.len().saturating_sub(16)..)
        .ok_or(IkeError::Invariant)?
        .try_into()
        .map_err(|_| IkeError::Invariant)?;
    let message = v1_message(
        spi_i,
        spi_r,
        next,
        exchange,
        FLAG_ENCRYPTED,
        message_id,
        &ciphertext,
    )?;
    Ok((message, last))
}

fn v1_decrypt_message(
    keys: &V1Keys,
    message: &[u8],
    header: &V1Header,
    iv: &[u8; 16],
) -> Result<(Vec<u8>, [u8; 16]), IkeError> {
    if header.flags & FLAG_ENCRYPTED == 0 {
        return Err(IkeError::Invalid);
    }
    let ciphertext = message
        .get(HEADER_BYTES..header.length)
        .ok_or(IkeError::Invalid)?;
    let plaintext = keys.decrypt(iv, ciphertext)?;
    let last = ciphertext
        .get(ciphertext.len().saturating_sub(16)..)
        .ok_or(IkeError::Invalid)?
        .try_into()
        .map_err(|_| IkeError::Invalid)?;
    Ok((plaintext, last))
}

#[allow(clippy::trivially_copy_pass_by_ref)] // Protocol cookies are arrays.
fn v1_exchange(
    socket: &UdpSocket,
    request: &[u8],
    deadline: Deadline,
    exchange: u8,
    message_id: u32,
    spi_i: &[u8; 8],
    spi_r: Option<&[u8; 8]>,
) -> Result<Vec<u8>, IkeError> {
    let remaining = deadline.remaining().ok_or(IkeError::Deadline)?;
    socket.set_read_timeout(Some(remaining))?;
    socket.send(request)?;
    let mut buffer = [0_u8; MAX_IKE_BYTES];
    for _ in 0..MAX_PAYLOADS {
        let remaining = deadline.remaining().ok_or(IkeError::Deadline)?;
        socket.set_read_timeout(Some(remaining))?;
        let length = match socket.recv(&mut buffer) {
            Ok(length) => length,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Err(IkeError::Deadline);
            }
            Err(error) => return Err(IkeError::Io(error)),
        };
        let data = buffer.get(..length).ok_or(IkeError::Invalid)?;
        let Ok(header) = parse_v1_header(data) else {
            continue;
        };
        if header.exchange != exchange || header.message_id != message_id || header.spi_i != *spi_i
        {
            continue;
        }
        if let Some(spi_r) = spi_r {
            if header.spi_r != *spi_r {
                continue;
            }
        } else if header.spi_r.iter().all(|byte| *byte == 0) {
            continue;
        }
        return Ok(data.to_vec());
    }
    Err(IkeError::Invalid)
}

#[allow(clippy::too_many_arguments)] // One authenticated exchange needs the negotiated context.
#[allow(clippy::trivially_copy_pass_by_ref)] // Protocol cookies are arrays.
fn v1_outcome(
    header: &V1Header,
    exchange: u8,
    sa_body: &[u8],
    responder_public: Vec<u8>,
    responder_nonce: Vec<u8>,
    responder_id: &[u8],
) -> Result<IkeOutcome, IkeError> {
    let proposals = parse_v1_sa(sa_body)?;
    let (id_type, id) = if responder_id.len() >= 4 {
        (
            responder_id.first().copied(),
            responder_id.get(4..).unwrap_or(&[]).to_vec(),
        )
    } else {
        (None, Vec::new())
    };
    Ok(IkeOutcome {
        version: 0x10,
        exchange,
        flags: header.flags,
        proposals,
        notify: None,
        notify_data: Vec::new(),
        spi_initiator: header.spi_i,
        spi_responder: header.spi_r,
        responder_public,
        responder_nonce,
        auth_attempted: true,
        authenticated: true,
        auth_method: Some(2),
        responder_id_type: id_type,
        responder_id: id,
        child_proposals: Vec::new(),
        auth_notify: None,
        configuration: None,
        certificate_encoding: None,
        certificate: None,
        eap_code: None,
        eap_method: None,
        eap_identifier: None,
        eap_tls: false,
        phase2_attempted: false,
        phase2_authenticated: false,
        child_spi: None,
    })
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)] // The Quick Mode context is explicit.
#[allow(clippy::trivially_copy_pass_by_ref)] // Protocol cookies are arrays.
fn v1_quick_mode(
    socket: &UdpSocket,
    deadline: Deadline,
    keys: &V1Keys,
    spi_i: &[u8; 8],
    spi_r: &[u8; 8],
    phase1_last_block: &[u8; 16],
    outcome: &mut IkeOutcome,
    entropy: &mut Entropy,
) -> Result<(), IkeError> {
    outcome.phase2_attempted = true;
    let message_id = loop {
        let value = u32::from_be_bytes(entropy.random_array::<4>().map_err(|_| IkeError::Entropy)?);
        if value != 0 {
            break value;
        }
    };
    let nonce_i: [u8; 32] = entropy.random_array().map_err(|_| IkeError::Entropy)?;
    let child_spi: [u8; 4] = entropy.random_array().map_err(|_| IkeError::Entropy)?;
    let attributes = {
        let mut value = Vec::with_capacity(28);
        value.extend_from_slice(&v1_tv_attribute(V1_ATTR_ESP_KEY_LENGTH, 128));
        value.extend_from_slice(&v1_tv_attribute(V1_ATTR_ESP_AUTH_ALGORITHM, 2));
        value.extend_from_slice(&v1_tv_attribute(V1_ATTR_SA_LIFE_TYPE, V1_LIFE_SECONDS));
        value.extend_from_slice(&v1_tv_attribute(V1_ATTR_SA_LIFE_DURATION, 3_600));
        value.extend_from_slice(&v1_tv_attribute(V1_ATTR_ESP_ENCAPSULATION, 1));
        value
    };
    let transform = v1_transform(0, 1, V1_TRANSFORM_ESP, &attributes)?;
    let sa_body = v1_sa_body(V1_PROTOCOL_ESP, &child_spi, &transform, 1)?;
    let sa_payload = v1_payload(V1_PAYLOAD_NONCE, &sa_body)?;
    let nonce_payload = v1_payload(0, &nonce_i)?;
    let hash1_data = {
        let mut value = Vec::with_capacity(
            4_usize
                .saturating_add(sa_payload.len())
                .saturating_add(nonce_payload.len()),
        );
        value.extend_from_slice(&message_id.to_be_bytes());
        value.extend_from_slice(&sa_payload);
        value.extend_from_slice(&nonce_payload);
        value
    };
    let hash1 = keys.hash.prf(&keys.skeyid_a, &hash1_data);
    let hash1_payload = v1_payload(V1_PAYLOAD_SA, &hash1)?;
    let mut plaintext = Vec::with_capacity(
        hash1_payload
            .len()
            .saturating_add(sa_payload.len())
            .saturating_add(nonce_payload.len()),
    );
    plaintext.extend_from_slice(&hash1_payload);
    plaintext.extend_from_slice(&sa_payload);
    plaintext.extend_from_slice(&nonce_payload);
    let iv = v1_hash_iv_message(keys.hash, phase1_last_block, message_id);
    let (request, request_last_block) = v1_encrypted_message(
        keys,
        spi_i,
        spi_r,
        V1_EXCHANGE_QUICK,
        message_id,
        V1_PAYLOAD_HASH,
        &iv,
        &plaintext,
    )?;
    let response = v1_exchange(
        socket,
        &request,
        deadline,
        V1_EXCHANGE_QUICK,
        message_id,
        spi_i,
        Some(spi_r),
    )?;
    let header = parse_v1_header(&response)?;
    let (plaintext, response_last_block) =
        v1_decrypt_message(keys, &response, &header, &request_last_block)?;
    let payloads = parse_v1_payloads(&plaintext, 0, header.next, plaintext.len())?;
    let hash2 = payloads
        .first()
        .filter(|payload| payload.kind == V1_PAYLOAD_HASH)
        .ok_or(IkeError::Invalid)?;
    let hash2_data = {
        let mut value = Vec::with_capacity(
            4_usize
                .saturating_add(nonce_i.len())
                .saturating_add(plaintext.len()),
        );
        value.extend_from_slice(&message_id.to_be_bytes());
        value.extend_from_slice(&nonce_i);
        for payload in payloads.iter().skip(1) {
            value.extend_from_slice(payload.raw);
        }
        value
    };
    let expected = keys.hash.prf(&keys.skeyid_a, &hash2_data);
    if expected != hash2.body {
        return Err(IkeError::AuthenticationFailed);
    }
    let nonce_r = v1_find(&payloads, V1_PAYLOAD_NONCE)
        .ok_or(IkeError::Invalid)?
        .body;
    let child_sa = v1_find(&payloads, V1_PAYLOAD_SA).ok_or(IkeError::Invalid)?;
    let proposals = parse_v1_sa(child_sa.body)?;
    let hash3_data = {
        let mut value = Vec::with_capacity(
            1_usize
                .saturating_add(4)
                .saturating_add(nonce_i.len())
                .saturating_add(nonce_r.len()),
        );
        value.push(0);
        value.extend_from_slice(&message_id.to_be_bytes());
        value.extend_from_slice(&nonce_i);
        value.extend_from_slice(nonce_r);
        value
    };
    let hash3 = keys.hash.prf(&keys.skeyid_a, &hash3_data);
    let hash3_payload = v1_payload(0, &hash3)?;
    let iv = response_last_block;
    let (final_message, _) = v1_encrypted_message(
        keys,
        spi_i,
        spi_r,
        V1_EXCHANGE_QUICK,
        message_id,
        V1_PAYLOAD_HASH,
        &iv,
        &hash3_payload,
    )?;
    socket.send(&final_message)?;
    outcome.child_spi = proposals
        .first()
        .and_then(|proposal| proposal.spi().try_into().ok());
    outcome.child_proposals = proposals;
    outcome.phase2_authenticated = true;
    Ok(())
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)] // One bounded IKEv1 exchange.
fn v1_authenticated_exchange(
    socket: &UdpSocket,
    target: &Target,
    address: SocketAddr,
    deadline: Deadline,
    entropy: &mut Entropy,
    psk: &[u8],
    identity: Option<&str>,
    aggressive: bool,
) -> Result<IkeOutcome, IkeError> {
    let spi_i: [u8; 8] = entropy.random_array().map_err(|_| IkeError::Entropy)?;
    let zero_spi = [0_u8; 8];
    let mut secret = [0_u8; 66];
    entropy
        .fill(&mut secret[..32])
        .map_err(|_| IkeError::Entropy)?;
    let public_i = DhGroup::Modp2048.public(&secret)?;
    let nonce_i: [u8; 32] = entropy.random_array().map_err(|_| IkeError::Entropy)?;
    let (id_type, id) = v1_identity(target, address, identity);
    let id_body = v1_id_body(id_type, &id);
    let (_, sa_body) = v1_isakmp_offer()?;
    let exchange = if aggressive {
        V1_EXCHANGE_AGGRESSIVE
    } else {
        V1_EXCHANGE_MAIN
    };

    if aggressive {
        let sa_payload = v1_payload(V1_PAYLOAD_KE, &sa_body)?;
        let ke_payload = v1_payload(V1_PAYLOAD_NONCE, &public_i)?;
        let nonce_payload = v1_payload(V1_PAYLOAD_ID, &nonce_i)?;
        let id_payload = v1_payload(0, &id_body)?;
        let mut payloads = Vec::with_capacity(
            sa_payload
                .len()
                .saturating_add(ke_payload.len())
                .saturating_add(nonce_payload.len())
                .saturating_add(id_payload.len()),
        );
        payloads.extend_from_slice(&sa_payload);
        payloads.extend_from_slice(&ke_payload);
        payloads.extend_from_slice(&nonce_payload);
        payloads.extend_from_slice(&id_payload);
        let request = v1_message(&spi_i, &zero_spi, V1_PAYLOAD_SA, exchange, 0, 0, &payloads)?;
        let response = v1_exchange(socket, &request, deadline, exchange, 0, &spi_i, None)?;
        let header = parse_v1_header(&response)?;
        let spi_r = header.spi_r;
        let payloads = parse_v1_payloads(&response, HEADER_BYTES, header.next, header.length)?;
        let selection = parse_v1_selection(&payloads)?;
        let responder_public = v1_find(&payloads, V1_PAYLOAD_KE)
            .ok_or(IkeError::Invalid)?
            .body;
        let responder_nonce = v1_find(&payloads, V1_PAYLOAD_NONCE)
            .ok_or(IkeError::Invalid)?
            .body;
        let responder_id = v1_find(&payloads, V1_PAYLOAD_ID)
            .ok_or(IkeError::Invalid)?
            .body;
        let hash_r = v1_find(&payloads, V1_PAYLOAD_HASH)
            .ok_or(IkeError::Invalid)?
            .body;
        let shared = DhGroup::Modp2048.shared(&secret, responder_public)?;
        let keys = V1Keys::derive(
            selection,
            psk,
            &shared,
            &nonce_i,
            responder_nonce,
            &spi_i,
            &spi_r,
        );
        let expected = keys.hash_r(
            &public_i,
            responder_public,
            &spi_i,
            &spi_r,
            &sa_body,
            responder_id,
        );
        if expected != hash_r {
            return Err(IkeError::AuthenticationFailed);
        }
        let hash_i = keys.hash_i(
            &public_i,
            responder_public,
            &spi_i,
            &spi_r,
            &sa_body,
            &id_body,
        );
        let hash_payload = v1_payload(0, &hash_i)?;
        let iv = v1_hash_iv(selection.hash, &public_i, responder_public);
        let (final_message, final_block) = v1_encrypted_message(
            &keys,
            &spi_i,
            &spi_r,
            exchange,
            0,
            V1_PAYLOAD_HASH,
            &iv,
            &hash_payload,
        )?;
        socket.send(&final_message)?;
        let mut outcome = v1_outcome(
            &header,
            exchange,
            &sa_body,
            responder_public.to_vec(),
            responder_nonce.to_vec(),
            responder_id,
        )?;
        v1_quick_mode(
            socket,
            deadline,
            &keys,
            &spi_i,
            &spi_r,
            &final_block,
            &mut outcome,
            entropy,
        )?;
        return Ok(outcome);
    }

    let sa_payload = v1_payload(0, &sa_body)?;
    let request = v1_message(
        &spi_i,
        &zero_spi,
        V1_PAYLOAD_SA,
        exchange,
        0,
        0,
        &sa_payload,
    )?;
    let response = v1_exchange(socket, &request, deadline, exchange, 0, &spi_i, None)?;
    let header = parse_v1_header(&response)?;
    let spi_r = header.spi_r;
    let payloads = parse_v1_payloads(&response, HEADER_BYTES, header.next, header.length)?;
    let selection = parse_v1_selection(&payloads)?;
    let responder_sa = v1_find(&payloads, V1_PAYLOAD_SA)
        .ok_or(IkeError::Invalid)?
        .body
        .to_vec();

    let ke_payload = v1_payload(V1_PAYLOAD_NONCE, &public_i)?;
    let nonce_payload = v1_payload(0, &nonce_i)?;
    let mut payloads = Vec::with_capacity(ke_payload.len().saturating_add(nonce_payload.len()));
    payloads.extend_from_slice(&ke_payload);
    payloads.extend_from_slice(&nonce_payload);
    let request = v1_message(&spi_i, &spi_r, V1_PAYLOAD_KE, exchange, 0, 0, &payloads)?;
    let response = v1_exchange(
        socket,
        &request,
        deadline,
        exchange,
        0,
        &spi_i,
        Some(&spi_r),
    )?;
    let header = parse_v1_header(&response)?;
    let payloads = parse_v1_payloads(&response, HEADER_BYTES, header.next, header.length)?;
    let responder_public = v1_find(&payloads, V1_PAYLOAD_KE)
        .ok_or(IkeError::Invalid)?
        .body;
    let responder_nonce = v1_find(&payloads, V1_PAYLOAD_NONCE)
        .ok_or(IkeError::Invalid)?
        .body;
    let shared = DhGroup::Modp2048.shared(&secret, responder_public)?;
    let keys = V1Keys::derive(
        selection,
        psk,
        &shared,
        &nonce_i,
        responder_nonce,
        &spi_i,
        &spi_r,
    );

    let id_payload = v1_payload(V1_PAYLOAD_HASH, &id_body)?;
    let hash_i = keys.hash_i(
        &public_i,
        responder_public,
        &spi_i,
        &spi_r,
        &sa_body,
        &id_body,
    );
    let hash_payload = v1_payload(0, &hash_i)?;
    let mut plaintext = Vec::with_capacity(id_payload.len().saturating_add(hash_payload.len()));
    plaintext.extend_from_slice(&id_payload);
    plaintext.extend_from_slice(&hash_payload);
    let iv = v1_hash_iv(selection.hash, &public_i, responder_public);
    let (request, request_last_block) = v1_encrypted_message(
        &keys,
        &spi_i,
        &spi_r,
        exchange,
        0,
        V1_PAYLOAD_ID,
        &iv,
        &plaintext,
    )?;
    let response = v1_exchange(
        socket,
        &request,
        deadline,
        exchange,
        0,
        &spi_i,
        Some(&spi_r),
    )?;
    let header = parse_v1_header(&response)?;
    let (plaintext, response_last_block) =
        v1_decrypt_message(&keys, &response, &header, &request_last_block)?;
    let payloads = parse_v1_payloads(&plaintext, 0, header.next, plaintext.len())?;
    let responder_id = v1_find(&payloads, V1_PAYLOAD_ID)
        .ok_or(IkeError::Invalid)?
        .body;
    let hash_r = v1_find(&payloads, V1_PAYLOAD_HASH)
        .ok_or(IkeError::Invalid)?
        .body;
    let expected = keys.hash_r(
        &public_i,
        responder_public,
        &spi_i,
        &spi_r,
        &sa_body,
        responder_id,
    );
    if expected != hash_r {
        return Err(IkeError::AuthenticationFailed);
    }
    let mut outcome = v1_outcome(
        &header,
        exchange,
        &responder_sa,
        responder_public.to_vec(),
        responder_nonce.to_vec(),
        responder_id,
    )?;
    v1_quick_mode(
        socket,
        deadline,
        &keys,
        &spi_i,
        &spi_r,
        &response_last_block,
        &mut outcome,
        entropy,
    )?;
    Ok(outcome)
}

#[allow(clippy::too_many_lines)] // Bounded SA_INIT payload parser.
fn parse_response(data: &[u8]) -> Result<IkeOutcome, IkeError> {
    if data.len() < HEADER_BYTES || data.len() > MAX_IKE_BYTES {
        return Err(IkeError::Invalid);
    }
    let version = *data.get(17).ok_or(IkeError::Invalid)?;
    let exchange = *data.get(18).ok_or(IkeError::Invalid)?;
    let flags = *data.get(19).ok_or(IkeError::Invalid)?;
    if version >> 4 != 2 || exchange != EXCHANGE_IKE_SA_INIT || flags & FLAG_RESPONSE == 0 {
        return Err(IkeError::Invalid);
    }
    let length = u32::from_be_bytes(
        data.get(24..28)
            .ok_or(IkeError::Invalid)?
            .try_into()
            .map_err(|_| IkeError::Invalid)?,
    );
    let message_length = usize::try_from(length).map_err(|_| IkeError::Invalid)?;
    if message_length < HEADER_BYTES || message_length > data.len() {
        return Err(IkeError::Invalid);
    }

    let mut next = *data.get(16).ok_or(IkeError::Invalid)?;
    let mut offset = HEADER_BYTES;
    let mut proposals = Vec::new();
    let mut notify = None;
    let mut notify_data = Vec::new();
    let mut responder_public = Vec::new();
    let mut responder_nonce = Vec::new();
    let spi_initiator: [u8; 8] = data
        .get(..8)
        .ok_or(IkeError::Invalid)?
        .try_into()
        .map_err(|_| IkeError::Invalid)?;
    let spi_responder: [u8; 8] = data
        .get(8..16)
        .ok_or(IkeError::Invalid)?
        .try_into()
        .map_err(|_| IkeError::Invalid)?;
    let mut count = 0_usize;
    while next != 0 {
        if count >= MAX_PAYLOADS || offset.saturating_add(4) > message_length {
            return Err(IkeError::TooLarge);
        }
        count = count.checked_add(1).ok_or(IkeError::TooLarge)?;
        let next_payload = *data.get(offset).ok_or(IkeError::Invalid)?;
        let payload_length = usize::from(u16::from_be_bytes(
            data.get(offset.saturating_add(2)..offset.saturating_add(4))
                .ok_or(IkeError::Invalid)?
                .try_into()
                .map_err(|_| IkeError::Invalid)?,
        ));
        if payload_length < 4 || offset.saturating_add(payload_length) > message_length {
            return Err(IkeError::Invalid);
        }
        let content = data
            .get(offset.saturating_add(4)..offset.saturating_add(payload_length))
            .ok_or(IkeError::Invalid)?;
        match next {
            PAYLOAD_SA => proposals = parse_sa(content, 2)?,
            PAYLOAD_NOTIFY => {
                let (notify_type, data) = parse_notify(content)?;
                if notify_type == NOTIFY_COOKIE || notify.is_none() {
                    notify = Some(notify_type);
                    notify_data = data;
                }
            }
            PAYLOAD_KE => {
                if content.len() > 4 {
                    responder_public = content.get(4..).ok_or(IkeError::Invalid)?.to_vec();
                }
            }
            PAYLOAD_NONCE => responder_nonce = content.to_vec(),
            _ => {}
        }
        offset = offset.saturating_add(payload_length);
        next = next_payload;
    }
    Ok(IkeOutcome {
        version,
        exchange,
        flags,
        proposals,
        notify,
        notify_data,
        spi_initiator,
        spi_responder,
        responder_public,
        responder_nonce,
        auth_attempted: false,
        authenticated: false,
        auth_method: None,
        responder_id_type: None,
        responder_id: Vec::new(),
        child_proposals: Vec::new(),
        auth_notify: None,
        configuration: None,
        certificate_encoding: None,
        certificate: None,
        eap_code: None,
        eap_method: None,
        eap_identifier: None,
        eap_tls: false,
        phase2_attempted: false,
        phase2_authenticated: false,
        child_spi: None,
    })
}

fn parse_sa(content: &[u8], version: u8) -> Result<Vec<IkeProposal>, IkeError> {
    let mut proposals = Vec::new();
    let mut position = 0_usize;
    while position < content.len() {
        if proposals.len() >= MAX_PROPOSALS || position.saturating_add(8) > content.len() {
            return Err(IkeError::TooLarge);
        }
        let last = *content.get(position).ok_or(IkeError::Invalid)?;
        let length = usize::from(u16::from_be_bytes(
            content
                .get(position.saturating_add(2)..position.saturating_add(4))
                .ok_or(IkeError::Invalid)?
                .try_into()
                .map_err(|_| IkeError::Invalid)?,
        ));
        if length < 8 || position.saturating_add(length) > content.len() {
            return Err(IkeError::Invalid);
        }
        let proposal = content
            .get(position..position.saturating_add(length))
            .ok_or(IkeError::Invalid)?;
        proposals.push(parse_proposal(proposal, version)?);
        position = position.saturating_add(length);
        if last == 0 {
            break;
        }
    }
    Ok(proposals)
}

#[allow(clippy::too_many_lines)] // Transform attributes are parsed linearly.
fn parse_proposal(proposal: &[u8], version: u8) -> Result<IkeProposal, IkeError> {
    let protocol = *proposal.get(5).ok_or(IkeError::Invalid)?;
    let spi_size = usize::from(*proposal.get(6).ok_or(IkeError::Invalid)?);
    let transform_count = usize::from(*proposal.get(7).ok_or(IkeError::Invalid)?);
    let mut position = 8_usize.checked_add(spi_size).ok_or(IkeError::TooLarge)?;
    if position > proposal.len() || transform_count > MAX_TRANSFORMS {
        return Err(IkeError::Invalid);
    }
    let spi = proposal.get(8..position).ok_or(IkeError::Invalid)?.to_vec();
    let mut transforms = Vec::with_capacity(transform_count);
    for _ in 0..transform_count {
        if position.saturating_add(8) > proposal.len() {
            return Err(IkeError::Invalid);
        }
        let last = *proposal.get(position).ok_or(IkeError::Invalid)?;
        let length = usize::from(u16::from_be_bytes(
            proposal
                .get(position.saturating_add(2)..position.saturating_add(4))
                .ok_or(IkeError::Invalid)?
                .try_into()
                .map_err(|_| IkeError::Invalid)?,
        ));
        if length < 8 || position.saturating_add(length) > proposal.len() {
            return Err(IkeError::Invalid);
        }
        let transform_type = *proposal
            .get(position.saturating_add(4))
            .ok_or(IkeError::Invalid)?;
        let id = u16::from_be_bytes(
            proposal
                .get(position.saturating_add(6)..position.saturating_add(8))
                .ok_or(IkeError::Invalid)?
                .try_into()
                .map_err(|_| IkeError::Invalid)?,
        );
        let transform_end = position.saturating_add(length);
        let mut attribute_offset = position.saturating_add(8);
        let mut key_length_bits = None;
        while attribute_offset.saturating_add(4) <= transform_end {
            let raw = u16::from_be_bytes(
                proposal
                    .get(attribute_offset..attribute_offset.saturating_add(2))
                    .ok_or(IkeError::Invalid)?
                    .try_into()
                    .map_err(|_| IkeError::Invalid)?,
            );
            let attribute_type = raw & 0x7fff;
            if raw & 0x8000 != 0 {
                let value_end = attribute_offset.saturating_add(4);
                if value_end > transform_end {
                    return Err(IkeError::Invalid);
                }
                if attribute_type == 14 {
                    key_length_bits = Some(u16::from_be_bytes(
                        proposal
                            .get(attribute_offset.saturating_add(2)..value_end)
                            .ok_or(IkeError::Invalid)?
                            .try_into()
                            .map_err(|_| IkeError::Invalid)?,
                    ));
                }
                attribute_offset = value_end;
            } else {
                let attribute_length = usize::from(u16::from_be_bytes(
                    proposal
                        .get(attribute_offset.saturating_add(2)..attribute_offset.saturating_add(4))
                        .ok_or(IkeError::Invalid)?
                        .try_into()
                        .map_err(|_| IkeError::Invalid)?,
                ));
                let value_start = attribute_offset.saturating_add(4);
                let value_end = value_start
                    .checked_add(attribute_length)
                    .ok_or(IkeError::TooLarge)?;
                if value_end > transform_end {
                    return Err(IkeError::Invalid);
                }
                if attribute_type == 14 && attribute_length == 2 {
                    key_length_bits = Some(u16::from_be_bytes(
                        proposal
                            .get(value_start..value_end)
                            .ok_or(IkeError::Invalid)?
                            .try_into()
                            .map_err(|_| IkeError::Invalid)?,
                    ));
                }
                attribute_offset = value_end;
            }
        }
        transforms.push(IkeTransform {
            transform_type,
            id,
            key_length_bits,
        });
        position = position.saturating_add(length);
        if last == 0 {
            break;
        }
    }
    Ok(IkeProposal {
        version,
        protocol,
        spi,
        transforms,
    })
}

fn parse_notify(content: &[u8]) -> Result<(u16, Vec<u8>), IkeError> {
    if content.len() < 4 {
        return Err(IkeError::Invalid);
    }
    let spi_size = usize::from(*content.get(1).ok_or(IkeError::Invalid)?);
    let data_start = 4_usize.checked_add(spi_size).ok_or(IkeError::TooLarge)?;
    let data = content.get(data_start..).ok_or(IkeError::Invalid)?.to_vec();
    let notify_type = u16::from_be_bytes(
        content
            .get(2..4)
            .ok_or(IkeError::Invalid)?
            .try_into()
            .map_err(|_| IkeError::Invalid)?,
    );
    Ok((notify_type, data))
}

const fn transform_type_name(version: u8, transform_type: u8) -> &'static str {
    if version == 1 {
        return match transform_type {
            1 => "encr",
            2 => "hash",
            3 => "auth",
            4 => "dh",
            11 => "lifetime",
            12 => "duration",
            14 => "keylen",
            _ => "attribute",
        };
    }
    match transform_type {
        TRANSFORM_ENCR => "encr",
        TRANSFORM_PRF => "prf",
        TRANSFORM_INTEG => "integ",
        TRANSFORM_DH => "dh",
        TRANSFORM_ESN => "esn",
        _ => "transform",
    }
}

const fn transform_id_name(version: u8, transform_type: u8, id: u16) -> &'static str {
    if version == 1 {
        return match (transform_type, id) {
            (1, 1) => "DES-CBC",
            (1, 2) => "IDEA-CBC",
            (1, 3) => "Blowfish-CBC",
            (1, 4) => "RC5-CBC",
            (1, 5) => "3DES-CBC",
            (1, 6) => "CAST-CBC",
            (1, 7) => "AES-CBC",
            (2, 1) => "MD5",
            (2, 2) => "SHA1",
            (2, 3) => "TIGER",
            (2, 4) => "SHA2-256",
            (2, 5) => "SHA2-384",
            (2, 6) => "SHA2-512",
            (3, 1) => "PSK",
            (3, 2) => "DSS",
            (3, 3) => "RSA-SIG",
            (3, 4) => "RSA-ENC",
            (3, 5) => "Revised-RSA",
            (3, 6) => "ECDSA",
            (4, 1) => "MODP-768",
            (4, 2) => "MODP-1024",
            (4, 5) => "MODP-1536",
            (4, 14) => "MODP-2048",
            (4, 15) => "MODP-3072",
            (4, 16) => "MODP-4096",
            (4, 19) => "ECP-256",
            (4, 20) => "ECP-384",
            (4, 21) => "ECP-521",
            (11 | 12 | 14, _) => "value",
            _ => "unknown",
        };
    }
    match (transform_type, id) {
        (TRANSFORM_ENCR, 1) => "DES-IV64",
        (TRANSFORM_ENCR, 2) => "DES",
        (TRANSFORM_ENCR, 3) => "3DES",
        (TRANSFORM_ENCR, 4) => "RC5",
        (TRANSFORM_ENCR, 5) => "IDEA",
        (TRANSFORM_ENCR, 6) => "CAST",
        (TRANSFORM_ENCR, 7) => "Blowfish",
        (TRANSFORM_ENCR, 8) => "3IDEA",
        (TRANSFORM_ENCR, 11) => "NULL",
        (TRANSFORM_ENCR, 12) => "AES-CBC",
        (TRANSFORM_ENCR, 13) => "AES-CTR",
        (TRANSFORM_ENCR, 14) => "AES-CCM-8",
        (TRANSFORM_ENCR, 15) => "AES-CCM-12",
        (TRANSFORM_ENCR, 16) => "AES-CCM-16",
        (TRANSFORM_ENCR, 18) => "AES-GCM-8",
        (TRANSFORM_ENCR, 19) => "AES-GCM-12",
        (TRANSFORM_ENCR, 20) => "AES-GCM-16",
        (TRANSFORM_ENCR, 28) => "ChaCha20-Poly1305",
        (TRANSFORM_PRF, 1) => "HMAC-MD5",
        (TRANSFORM_PRF, 2) => "HMAC-SHA1",
        (TRANSFORM_PRF, 3) => "HMAC-Tiger",
        (TRANSFORM_PRF, 4) => "AES128-XCBC",
        (TRANSFORM_PRF, 5) => "HMAC-SHA2-256",
        (TRANSFORM_PRF, 6) => "HMAC-SHA2-384",
        (TRANSFORM_PRF, 7) => "HMAC-SHA2-512",
        (TRANSFORM_PRF, 8) => "AES128-CMAC",
        (TRANSFORM_INTEG, 0) => "NONE",
        (TRANSFORM_INTEG, 1) => "HMAC-MD5-96",
        (TRANSFORM_INTEG, 2) => "HMAC-SHA1-96",
        (TRANSFORM_INTEG, 3) => "DES-MAC",
        (TRANSFORM_INTEG, 4) => "KPDK-MD5",
        (TRANSFORM_INTEG, 5) => "AES-XCBC-96",
        (TRANSFORM_INTEG, 6) => "HMAC-MD5-128",
        (TRANSFORM_INTEG, 7) => "HMAC-SHA1-128",
        (TRANSFORM_INTEG, 8) => "AES-CMAC-96",
        (TRANSFORM_INTEG, 9) => "AES-128-GMAC",
        (TRANSFORM_INTEG, 10) => "AES-192-GMAC",
        (TRANSFORM_INTEG, 11) => "AES-256-GMAC",
        (TRANSFORM_INTEG, 12) => "HMAC-SHA2-256-128",
        (TRANSFORM_INTEG, 13) => "HMAC-SHA2-384-192",
        (TRANSFORM_INTEG, 14) => "HMAC-SHA2-512-256",
        (TRANSFORM_DH, 1) => "MODP-768",
        (TRANSFORM_DH, 2) => "MODP-1024",
        (TRANSFORM_DH, 5) => "MODP-1536",
        (TRANSFORM_DH, 14) => "MODP-2048",
        (TRANSFORM_DH, 15) => "MODP-3072",
        (TRANSFORM_DH, 16) => "MODP-4096",
        (TRANSFORM_DH, 17) => "MODP-6144",
        (TRANSFORM_DH, 18) => "MODP-8192",
        (TRANSFORM_DH, 19) => "ECP-256",
        (TRANSFORM_DH, 20) => "ECP-384",
        (TRANSFORM_DH, 21) => "ECP-521",
        (TRANSFORM_DH, 31) => "X25519",
        (TRANSFORM_DH, 32) => "X448",
        (TRANSFORM_ESN, 0) => "no-ESN",
        (TRANSFORM_ESN, 1) => "ESN",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::expect_used,
        clippy::float_arithmetic,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::std_instead_of_alloc,
        clippy::unwrap_used
    )]

    use super::{
        AUTH_METHOD_PSK, DhGroup, EXCHANGE_IKE_AUTH, FLAG_RESPONSE, IkeEncryption, IkeIntegrity,
        IkeKeys, IkePrf, IkeSelection, PAYLOAD_AUTH, PAYLOAD_IDR, PAYLOAD_SA, PAYLOAD_TSR,
        V1Encryption, V1Hash, V1Keys, V1Selection, build_child_sa, build_request,
        build_request_with_cookie, build_v1_request, crypt_ike_message, decrypt_ike_message,
        id_payload, parse_auth_response, parse_response, parse_v1_ipsec_proposal,
        parse_v1_payloads, parse_v1_response, parse_v1_selection, payload, traffic_selector,
        v1_expand_key, v1_hash_iv, v1_isakmp_offer, v1_payload, v1_sa_body, v1_transform,
        v1_tv_attribute,
    };
    use sk3w3r_core::crypto::hmac::hmac_sha1;
    use std::vec;

    fn hex(bytes: &[u8]) -> String {
        let mut output = String::with_capacity(bytes.len().saturating_mul(2));
        for byte in bytes {
            let _ = std::fmt::Write::write_fmt(&mut output, format_args!("{byte:02x}"));
        }
        output
    }

    #[test]
    fn builds_and_parses_ike_sa_init() {
        let request =
            build_request([1; 8], DhGroup::Modp2048, &[2; 256], &[3; 32]).expect("request");
        assert_eq!(request.get(16), Some(&33));
        assert_eq!(request.get(17), Some(&0x20));
        assert_eq!(request.get(18), Some(&34));

        let mut response = request;
        if let Some(flags) = response.get_mut(19) {
            *flags = 0x20;
        }
        if let Some(spi) = response.get_mut(8..16) {
            spi.copy_from_slice(&[4; 8]);
        }
        let outcome = parse_response(&response).expect("response");
        assert_eq!(outcome.major_version(), 2);
        assert_eq!(outcome.exchange(), 34);
        assert_eq!(outcome.proposals().len(), 3);
        assert_eq!(outcome.proposals()[0].transforms().len(), 13);
        assert_eq!(outcome.notify(), None);
    }

    fn response_with_notify(notify_type: u16, data: &[u8]) -> Vec<u8> {
        let mut content = vec![0, 0];
        content.extend_from_slice(&notify_type.to_be_bytes());
        content.extend_from_slice(data);
        let notify = payload(0, &content).expect("notify");
        let total = 28 + notify.len();
        let mut response = vec![0_u8; 8];
        response.extend_from_slice(&[0_u8; 8]);
        response.push(41);
        response.push(0x20);
        response.push(34);
        response.push(0x20);
        response.extend_from_slice(&[0_u8; 4]);
        response.extend_from_slice(&u32::try_from(total).expect("length").to_be_bytes());
        response.extend_from_slice(&notify);
        response
    }

    fn test_keys(encryption: IkeEncryption) -> IkeKeys {
        IkeKeys {
            sk_ai: vec![0x11; 32],
            sk_ar: vec![0x22; 32],
            sk_ei: vec![0x33; encryption.key_material_len()],
            sk_er: vec![0x44; encryption.key_material_len()],
            sk_pi: vec![0x55; 32],
            sk_pr: vec![0x66; 32],
            prf: IkePrf::Sha256,
            encryption,
            integrity: if encryption.is_aead() {
                None
            } else {
                Some(IkeIntegrity::HmacSha256_128)
            },
        }
    }

    #[test]
    fn matches_rfc_7634_chacha20_ike_vector() {
        let keys = IkeKeys {
            sk_ai: Vec::new(),
            sk_ar: Vec::new(),
            sk_ei: {
                let mut material = vec![
                    0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c,
                    0x8d, 0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99,
                    0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f,
                ];
                material.extend_from_slice(&[0xa0, 0xa1, 0xa2, 0xa3]);
                material
            },
            sk_er: Vec::new(),
            sk_pi: Vec::new(),
            sk_pr: Vec::new(),
            prf: IkePrf::Sha256,
            encryption: IkeEncryption::ChaCha20Poly1305,
            integrity: None,
        };
        let spi_i = [0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7];
        let spi_r = [0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7];
        let notify = payload(0, &[0, 0, 0x40, 0x01, 0, 0, 0, 0x0a]).expect("notify");
        let iv = [0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17];
        let message = crypt_ike_message(&keys, true, &spi_i, &spi_r, 37, 0, 9, 41, &notify, &iv)
            .expect("encrypt");
        let expected = concat!(
            "c0c1c2c3c4c5c6c7d0d1d2d3d4d5d6d7",
            "2e2025000000000900000045",
            "29000029",
            "1011121314151617",
            "610394701f8d017f7c12924889",
            "6b71bfe25236efd7cdc67066906315b2"
        );
        let mut buffer = vec![0_u8; expected.len() / 2];
        let length =
            sk3w3r_core::encoding::decode_hex_into(expected.as_bytes(), &mut buffer).expect("hex");
        assert_eq!(message, buffer.get(..length).expect("hex bytes"));
    }

    #[test]
    fn encrypted_payloads_round_trip_per_cipher() {
        let spi_i = [1; 8];
        let spi_r = [2; 8];
        for encryption in [
            IkeEncryption::AesCbc { key_len: 16 },
            IkeEncryption::AesGcm { key_len: 16 },
            IkeEncryption::ChaCha20Poly1305,
        ] {
            let keys = test_keys(encryption);
            let inner = id_payload(0, 2, b"client.example").expect("id");
            let iv_length = if encryption.is_aead() { 8 } else { 16 };
            let iv = vec![0x77; iv_length];
            let message = crypt_ike_message(
                &keys,
                true,
                &spi_i,
                &spi_r,
                EXCHANGE_IKE_AUTH,
                FLAG_RESPONSE,
                1,
                35,
                &inner,
                &iv,
            )
            .expect("encrypt");
            let (first, plaintext) =
                decrypt_ike_message(&keys, true, &message, EXCHANGE_IKE_AUTH, 1, &spi_i, &spi_r)
                    .expect("decrypt");
            assert_eq!(first, 35);
            assert_eq!(plaintext, inner);
        }
    }

    #[test]
    fn verifies_psk_auth_response_and_child_sa() {
        let keys = test_keys(IkeEncryption::AesCbc { key_len: 16 });
        let selection = IkeSelection {
            prf: IkePrf::Sha256,
            encryption: IkeEncryption::AesCbc { key_len: 16 },
            integrity: Some(IkeIntegrity::HmacSha256_128),
        };
        let spi_i = [1; 8];
        let spi_r = [2; 8];
        let nonce_i = [3_u8; 32];
        let real_message2 = b"sa-init-response";
        let psk = b"test-psk-1234";
        let child_spi = [9_u8; 4];
        let sa = build_child_sa(selection, &child_spi).expect("child sa");
        let tsi = traffic_selector(PAYLOAD_TSR).expect("tsi");
        let tsr = traffic_selector(0).expect("tsr");
        let id_content = {
            let mut content = vec![2, 0, 0, 0];
            content.extend_from_slice(b"server.example");
            content
        };
        let padded = keys.prf.mac(psk, b"Key Pad for IKEv2");
        let maced = keys.prf.mac(&keys.sk_pr, &id_content);
        let mut signed = Vec::new();
        signed.extend_from_slice(real_message2);
        signed.extend_from_slice(&nonce_i);
        signed.extend_from_slice(&maced);
        let authentication = keys.prf.mac(&padded, &signed);
        let idr = id_payload(PAYLOAD_AUTH, 2, b"server.example").expect("idr");
        let auth = super::auth_payload(PAYLOAD_SA, AUTH_METHOD_PSK, &authentication).expect("auth");
        let mut inner = Vec::new();
        inner.extend_from_slice(&idr);
        inner.extend_from_slice(&auth);
        inner.extend_from_slice(&sa);
        inner.extend_from_slice(&tsi);
        inner.extend_from_slice(&tsr);
        let message = crypt_ike_message(
            &keys,
            false,
            &spi_i,
            &spi_r,
            EXCHANGE_IKE_AUTH,
            FLAG_RESPONSE,
            1,
            PAYLOAD_IDR,
            &inner,
            &[0x55; 16],
        )
        .expect("response");
        let result = parse_auth_response(
            &message,
            &keys,
            real_message2,
            &nonce_i,
            Some(psk),
            Some("server.example"),
            &spi_i,
            &spi_r,
            None,
            None,
            1,
        )
        .expect("auth response");
        assert!(result.authenticated);
        assert_eq!(result.auth_method, Some(AUTH_METHOD_PSK));
        assert_eq!(result.responder_id, b"server.example");
        assert_eq!(result.child_proposals.len(), 1);

        let mut tampered = message;
        if let Some(byte) = tampered.last_mut() {
            *byte ^= 0x80;
        }
        assert!(matches!(
            parse_auth_response(
                &tampered,
                &keys,
                real_message2,
                &nonce_i,
                Some(psk),
                Some("server.example"),
                &spi_i,
                &spi_r,
                None,
                None,
                1,
            ),
            Err(super::IkeError::AuthenticationFailed)
        ));
    }

    #[test]
    fn builds_cookie_retry_with_notify_first() {
        let request = build_request_with_cookie(
            [1; 8],
            DhGroup::Modp2048,
            &[2; 256],
            &[3; 32],
            Some(&[9; 16]),
        )
        .expect("request");
        assert_eq!(request.get(16), Some(&41));
        assert_eq!(request.get(28), Some(&33));
        assert_eq!(
            u16::from_be_bytes(request.get(34..36).expect("type").try_into().expect("type")),
            16_390
        );
        assert_eq!(request.get(36..52), Some(&[9; 16][..]));
        assert!(
            build_request_with_cookie([1; 8], DhGroup::Modp2048, &[2; 256], &[3; 32], Some(&[]))
                .is_err()
        );
        assert!(
            build_request_with_cookie(
                [1; 8],
                DhGroup::Modp2048,
                &[2; 256],
                &[3; 32],
                Some(&[0; 65])
            )
            .is_err()
        );
    }

    #[test]
    fn verifies_ike_certificate_auth_signature_and_trust() {
        let cert = include_bytes!("../../tests/fixtures/mtls_rsa2048_cert.der");
        let key = include_bytes!("../../tests/fixtures/mtls_rsa2048_key.der");
        let auth = crate::mtls::ClientAuth::parse(cert, key).expect("client auth");
        let message = b"ikev2 certificate auth";
        let mut signature = vec![0_u8; auth.signature_size(0x0401)];
        let length = auth.sign_ike_auth(message, &mut signature).expect("sign");
        let store = crate::pki::TrustStore::from_der_certificates(vec![cert.to_vec()])
            .expect("trust store");
        assert_eq!(
            super::verify_ike_certificate_auth(
                cert,
                message,
                signature.get(..length).expect("signature"),
                Some(&store)
            ),
            Some(true)
        );
        let mut tampered = signature;
        if let Some(byte) = tampered.last_mut() {
            *byte ^= 1;
        }
        assert_eq!(
            super::verify_ike_certificate_auth(
                cert,
                message,
                tampered.get(..length).expect("signature"),
                Some(&store)
            ),
            Some(false)
        );
    }

    #[test]
    fn parses_configuration_payload_attributes() {
        let mut content = vec![2, 0, 0, 0];
        content.extend_from_slice(&[0, 1, 0, 4, 10, 0, 0, 1]);
        content.extend_from_slice(&[0, 3, 0, 4, 1, 1, 1, 1]);
        content.extend_from_slice(&[0, 7, 0, 3]);
        content.extend_from_slice(b"1.0");
        let configuration = super::parse_configuration(&content)
            .expect("cp")
            .expect("configuration");
        assert_eq!(configuration.kind(), 2);
        assert_eq!(configuration.addresses(), &["10.0.0.1"]);
        assert_eq!(configuration.dns(), &["1.1.1.1"]);
        assert_eq!(configuration.application_version(), Some("1.0"));
    }

    #[test]
    fn parses_cookie_and_error_notifies() {
        let cookie = response_with_notify(16_390, &[7, 8, 9]);
        let outcome = parse_response(&cookie).expect("cookie");
        assert_eq!(outcome.notify(), Some(16_390));
        assert_eq!(outcome.cookie(), Some(&[7, 8, 9][..]));

        let invalid = response_with_notify(17, &[0, 14]);
        let outcome = parse_response(&invalid).expect("invalid-ke");
        assert_eq!(outcome.notify(), Some(17));
        assert_eq!(outcome.cookie(), None);
        assert_eq!(outcome.notify_data(), &[0, 14]);
    }

    #[test]
    fn generates_all_supported_group_public_values() {
        let secret = [0x55_u8; 66];
        for (group, length) in [
            (DhGroup::Modp2048, 256),
            (DhGroup::Modp3072, 384),
            (DhGroup::Modp4096, 512),
            (DhGroup::Ecp256, 64),
            (DhGroup::Ecp384, 96),
            (DhGroup::Ecp521, 132),
            (DhGroup::X25519, 32),
        ] {
            let public = group.public(&secret).expect("public value");
            assert_eq!(public.len(), length);
            assert_eq!(DhGroup::from_id(group.id()), Some(group));
        }
    }

    #[test]
    fn builds_x25519_ke_payload() {
        let secret = [0x44_u8; 66];
        let public = DhGroup::X25519.public(&secret).expect("x25519 public");
        assert_eq!(public.len(), 32);
        let request = build_request([1; 8], DhGroup::X25519, &public, &[3; 32]).expect("request");
        let sa_length = usize::from(u16::from_be_bytes(
            request
                .get(30..32)
                .expect("sa length")
                .try_into()
                .expect("length"),
        ));
        let ke_start = 28 + sa_length;
        assert_eq!(
            request.get(ke_start + 4..ke_start + 6),
            Some(&31_u16.to_be_bytes()[..])
        );
        assert_eq!(request.get(ke_start + 8..ke_start + 40), Some(&public[..]));
    }

    #[test]
    fn derives_ikev1_keys_and_hashes() {
        let psk = b"secret";
        let shared: Vec<u8> = (0_u8..=255)
            .map(|value| value.wrapping_mul(7).wrapping_add(3))
            .collect();
        let nonce_i: Vec<u8> = (0_u8..32).collect();
        let nonce_r: Vec<u8> = (32_u8..64).collect();
        let spi_i = [0, 1, 2, 3, 4, 5, 6, 7];
        let spi_r = [8, 9, 10, 11, 12, 13, 14, 15];
        let keys = V1Keys::derive(
            V1Selection {
                encryption: V1Encryption::AesCbc128,
                hash: V1Hash::Sha1,
            },
            psk,
            &shared,
            &nonce_i,
            &nonce_r,
            &spi_i,
            &spi_r,
        );
        assert_eq!(
            hex(&keys.skeyid),
            "afe9485a34cf04a78c4f0101a2a08974b912de08"
        );
        assert_eq!(
            hex(&keys.encryption_key),
            "dca68b3091125bd88b926d26a7afe2d8"
        );
        let public_i: Vec<u8> = (0_u8..=255).collect();
        let public_r: Vec<u8> = (0_u8..=255).rev().collect();
        let sa_body = [
            0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 44, 1, 1, 0, 1, 1, 0, 0, 0, 0, 0, 0, 28, 1, 1, 0, 0,
            0x80, 1, 0, 7, 0x80, 14, 0, 128, 0x80, 2, 0, 2, 0x80, 3, 0, 1,
        ];
        let id_body = [1, 0, 0, 0, 127, 0, 0, 1];
        assert_eq!(
            hex(&keys.hash_i(&public_i, &public_r, &spi_i, &spi_r, &sa_body, &id_body)),
            "718e3bf0d57145d22e5cb97c5fff0b6544e7e54c"
        );
        assert_eq!(
            hex(&keys.hash_r(&public_i, &public_r, &spi_i, &spi_r, &sa_body, &id_body)),
            "834f913e8c13e18e7a18cda52678c822a28348f5"
        );
        assert_eq!(
            hex(&v1_hash_iv(V1Hash::Sha1, &public_i, &public_r)),
            "967cf8a6c7bef8d19680bc8e04a42e85"
        );
    }

    #[test]
    fn expands_ikev1_keys_only_when_needed() {
        let seed = [0xaa_u8; 20];
        assert_eq!(
            v1_expand_key(V1Hash::Sha1, &seed, 16),
            seed.get(..16).expect("prefix").to_vec()
        );
        let expanded = v1_expand_key(V1Hash::Sha1, &seed, 32);
        let first = hmac_sha1(&seed, &[0]);
        assert_eq!(expanded.get(..20), Some(first.as_slice()));
        assert_eq!(expanded.len(), 32);
    }

    #[test]
    fn parses_ikev1_isakmp_selection() {
        let (offer, _) = v1_isakmp_offer().expect("offer");
        let payloads = parse_v1_payloads(&offer, 0, 1, offer.len()).expect("payloads");
        assert_eq!(
            parse_v1_selection(&payloads).expect("offer selection"),
            V1Selection {
                encryption: V1Encryption::AesCbc128,
                hash: V1Hash::Sha1,
            }
        );
        let attributes = {
            let mut value = Vec::new();
            value.extend_from_slice(&v1_tv_attribute(1, 7));
            value.extend_from_slice(&v1_tv_attribute(14, 128));
            value.extend_from_slice(&v1_tv_attribute(2, 2));
            value.extend_from_slice(&v1_tv_attribute(3, 1));
            value.extend_from_slice(&v1_tv_attribute(4, 14));
            value
        };
        let transform = v1_transform(0, 1, 1, &attributes).expect("transform");
        let body = v1_sa_body(1, &[], &transform, 1).expect("sa body");
        let response = v1_payload(0, &body).expect("payload");
        let payloads =
            parse_v1_payloads(&response, 0, 1, response.len()).expect("response payloads");
        assert_eq!(
            parse_v1_selection(&payloads).expect("selection"),
            V1Selection {
                encryption: V1Encryption::AesCbc128,
                hash: V1Hash::Sha1,
            }
        );
    }

    #[test]
    fn parses_ikev1_ipsec_proposal() {
        let attributes = {
            let mut value = Vec::new();
            value.extend_from_slice(&v1_tv_attribute(6, 128));
            value.extend_from_slice(&v1_tv_attribute(5, 2));
            value
        };
        let transform = v1_transform(0, 1, 12, &attributes).expect("transform");
        let proposal = {
            let mut value = Vec::new();
            value.push(0);
            value.push(0);
            value.extend_from_slice(
                &u16::try_from(12_usize.saturating_add(transform.len()))
                    .expect("length")
                    .to_be_bytes(),
            );
            value.push(1);
            value.push(3);
            value.push(4);
            value.push(1);
            value.extend_from_slice(&[1, 2, 3, 4]);
            value.extend_from_slice(&transform);
            value
        };
        let parsed = parse_v1_ipsec_proposal(&proposal).expect("proposal");
        assert_eq!(parsed.protocol(), 3);
        assert_eq!(parsed.spi(), [1, 2, 3, 4]);
        assert_eq!(parsed.encryption().collect::<Vec<_>>(), [12]);
        assert_eq!(parsed.integrity().collect::<Vec<_>>(), [2]);
    }

    #[test]
    fn builds_and_parses_ikev1_sa() {
        let request = build_v1_request([7; 8]);
        let outcome = parse_v1_response(&request).expect("ikev1 response");
        assert_eq!(outcome.major_version(), 1);
        assert_eq!(outcome.exchange(), 2);
        assert_eq!(outcome.proposals().len(), 1);
        let transforms = outcome.proposals()[0].transforms();
        assert_eq!(transforms.len(), 7);
        assert_eq!(transforms[0].transform_type(), 1);
        assert_eq!(transforms[0].id(), 7);
        assert_eq!(transforms[1].transform_type(), 14);
        assert_eq!(transforms[1].key_length_bits(), Some(128));
    }

    #[test]
    fn rejects_malformed_ikev1_responses() {
        let request = build_v1_request([7; 8]);
        for length in 0..request.len() {
            assert!(parse_v1_response(&request[..length]).is_err());
        }
        let mut corrupt = request;
        if let Some(version) = corrupt.get_mut(17) {
            *version = 0x20;
        }
        assert!(parse_v1_response(&corrupt).is_err());
    }

    #[test]
    fn parses_invalid_ke_group() {
        let response = response_with_notify(17, &[0, 19]);
        let outcome = parse_response(&response).expect("invalid-ke");
        assert_eq!(outcome.invalid_ke_group(), Some(19));
        assert_eq!(outcome.cookie(), None);
    }

    #[test]
    fn rejects_malformed_ike_responses() {
        assert!(parse_response(&[]).is_err());
        let request =
            build_request([1; 8], DhGroup::Modp2048, &[2; 256], &[3; 32]).expect("request");
        assert!(parse_response(&request).is_err());
        let mut response = request;
        if let Some(flags) = response.get_mut(19) {
            *flags = 0x20;
        }
        if let Some(length) = response.get_mut(27) {
            *length = 0xff;
        }
        assert!(parse_response(&response).is_err());
        let _ = vec![0_u8; 0];
    }

    #[test]
    fn parses_eap_success_payload_without_type_field() {
        let keys = test_keys(IkeEncryption::AesCbc { key_len: 16 });
        let spi_i = [1; 8];
        let spi_r = [2; 8];
        let eap = super::payload(0, &[super::EAP_CODE_SUCCESS, 7, 0, 4]).expect("eap payload");
        let message = crypt_ike_message(
            &keys,
            false,
            &spi_i,
            &spi_r,
            EXCHANGE_IKE_AUTH,
            FLAG_RESPONSE,
            5,
            super::PAYLOAD_EAP,
            &eap,
            &[0x55; 16],
        )
        .expect("response");
        let result = parse_auth_response(
            &message,
            &keys,
            b"sa-init-response",
            &[3; 32],
            None,
            None,
            &spi_i,
            &spi_r,
            None,
            None,
            5,
        )
        .expect("auth response");
        assert_eq!(result.eap_code, Some(super::EAP_CODE_SUCCESS));
        assert_eq!(result.eap_method, None);
        assert_eq!(result.eap_identifier, Some(7));
        assert_eq!(result.eap_data, vec![super::EAP_CODE_SUCCESS, 7, 0, 4]);
    }

    #[test]
    fn reassembles_eap_tls_fragments_with_length_and_more_flags() {
        let message = b"fragmented eap-tls message";
        let total = u32::try_from(message.len()).expect("length");
        let mut first = total.to_be_bytes().to_vec();
        first.extend_from_slice(message.get(..10).expect("first"));
        let mut reassembler = super::EapTlsReassembler::default();
        assert_eq!(
            reassembler
                .push(
                    super::EAP_TLS_FLAG_LENGTH | super::EAP_TLS_FLAG_MORE,
                    &first
                )
                .expect("first"),
            None
        );
        assert_eq!(
            reassembler
                .push(
                    super::EAP_TLS_FLAG_MORE,
                    message.get(10..20).expect("second")
                )
                .expect("second"),
            None
        );
        assert_eq!(
            reassembler
                .push(0, message.get(20..).expect("last"))
                .expect("last"),
            Some(message.to_vec())
        );
        assert_eq!(
            reassembler.push(0, b"unfragmented").expect("unfragmented"),
            Some(b"unfragmented".to_vec())
        );
        assert_eq!(
            reassembler.push(0, b"with-length").expect("length"),
            Some(b"with-length".to_vec())
        );
    }

    #[test]
    fn accepts_eap_tls_fragment_with_length_but_no_more_flag() {
        let mut reassembler = super::EapTlsReassembler::default();
        let mut fragment = 5_u32.to_be_bytes().to_vec();
        fragment.extend_from_slice(b"hello");
        assert_eq!(
            reassembler
                .push(super::EAP_TLS_FLAG_LENGTH, &fragment)
                .expect("fragment"),
            Some(b"hello".to_vec())
        );
    }

    #[test]
    fn rejects_hostile_eap_tls_fragments() {
        let mut reassembler = super::EapTlsReassembler::default();
        assert!(matches!(
            reassembler.push(super::EAP_TLS_FLAG_MORE, b"orphan"),
            Err(super::IkeError::Invalid)
        ));
        assert!(matches!(
            reassembler.push(super::EAP_TLS_FLAG_LENGTH, &[0, 0, 1]),
            Err(super::IkeError::Invalid)
        ));
        assert!(matches!(
            reassembler.push(super::EAP_TLS_FLAG_LENGTH, &[0, 0, 0, 0]),
            Err(super::IkeError::TooLarge)
        ));
        assert!(matches!(
            reassembler.push(super::EAP_TLS_FLAG_LENGTH, &[0, 0, 0, 5, 1, 2]),
            Err(super::IkeError::Invalid)
        ));
        assert!(matches!(
            reassembler.push(super::EAP_TLS_FLAG_LENGTH, &[0, 0, 0, 8, 1, 2, 3, 4]),
            Err(super::IkeError::Invalid)
        ));
        let mut reassembler = super::EapTlsReassembler::default();
        let mut first = 8_u32.to_be_bytes().to_vec();
        first.extend_from_slice(&[1, 2, 3, 4]);
        assert_eq!(
            reassembler
                .push(
                    super::EAP_TLS_FLAG_LENGTH | super::EAP_TLS_FLAG_MORE,
                    &first
                )
                .expect("first"),
            None
        );
        assert!(matches!(
            reassembler.push(super::EAP_TLS_FLAG_LENGTH, &[0, 0, 0, 8, 5, 6, 7, 8]),
            Err(super::IkeError::Invalid)
        ));
        let mut reassembler = super::EapTlsReassembler::default();
        let mut complete_but_more = 4_u32.to_be_bytes().to_vec();
        complete_but_more.extend_from_slice(&[1, 2, 3, 4]);
        assert!(matches!(
            reassembler.push(
                super::EAP_TLS_FLAG_LENGTH | super::EAP_TLS_FLAG_MORE,
                &complete_but_more
            ),
            Err(super::IkeError::Invalid)
        ));
        assert!(matches!(
            reassembler.push(0x02, b"bad-version"),
            Err(super::IkeError::Unsupported)
        ));
        let oversized = vec![0_u8; super::MAX_EAP_TLS_MESSAGE.saturating_add(1)];
        let mut reassembler = super::EapTlsReassembler::default();
        assert!(matches!(
            reassembler.push(0, &oversized),
            Err(super::IkeError::TooLarge)
        ));
    }

    #[test]
    fn plans_eap_tls_fragment_flags_and_length_prefix() {
        assert_eq!(super::eap_tls_fragment_flags(0, 1), 0);
        assert_eq!(
            super::eap_tls_fragment_flags(0, 3),
            super::EAP_TLS_FLAG_LENGTH | super::EAP_TLS_FLAG_MORE
        );
        assert_eq!(
            super::eap_tls_fragment_flags(1, 3),
            super::EAP_TLS_FLAG_MORE
        );
        assert_eq!(super::eap_tls_fragment_flags(2, 3), 0);
        let eap = super::eap_tls_response(7, 0, None, b"abc").expect("eap");
        assert_eq!(eap, vec![2, 7, 0, 9, 13, 0, b'a', b'b', b'c']);
        let eap = super::eap_tls_response(
            9,
            super::EAP_TLS_FLAG_LENGTH | super::EAP_TLS_FLAG_MORE,
            Some(258),
            b"abc",
        )
        .expect("eap");
        assert_eq!(
            eap,
            vec![2, 9, 0, 13, 13, 0xc0, 0, 0, 1, 2, b'a', b'b', b'c']
        );
    }

    #[test]
    fn parses_eap_tls_packets_and_rejects_malformed_headers() {
        let request = super::eap_tls_response(3, super::EAP_TLS_FLAG_MORE, None, b"tls-data")
            .expect("request");
        let mut request = request;
        if let Some(code) = request.first_mut() {
            *code = super::EAP_CODE_REQUEST;
        }
        let parsed = super::parse_eap_packet(&request).expect("packet");
        assert_eq!(parsed.code, super::EAP_CODE_REQUEST);
        assert_eq!(parsed.identifier, 3);
        assert_eq!(parsed.method, Some(super::EAP_TYPE_TLS));
        assert_eq!(parsed.flags, super::EAP_TLS_FLAG_MORE);
        assert_eq!(parsed.tls_data, b"tls-data");

        let success = vec![super::EAP_CODE_SUCCESS, 4, 0, 4];
        let parsed = super::parse_eap_packet(&success).expect("success");
        assert_eq!(parsed.code, super::EAP_CODE_SUCCESS);
        assert_eq!(parsed.method, None);
        assert!(super::parse_eap_packet(&[super::EAP_CODE_REQUEST, 4, 0, 9, 13, 0]).is_err());
        assert!(super::parse_eap_packet(&[super::EAP_CODE_SUCCESS, 4, 0, 5]).is_err());
        let failure = vec![super::EAP_CODE_FAILURE, 5, 0, 4];
        assert_eq!(
            super::parse_eap_packet(&failure).expect("failure").code,
            super::EAP_CODE_FAILURE
        );
    }

    #[test]
    fn documents_eap_tls_exporter_labels() {
        assert_eq!(
            super::EAP_TLS_TLS13_EXPORTER_LABEL,
            b"EXPORTER_EAP_TLS_Key_Material"
        );
        assert_eq!(super::EAP_TLS_KEY_MATERIAL_LABEL, b"client EAP encryption");
        assert_eq!(super::EAP_TLS_KEY_MATERIAL_BYTES, 128);
        assert_eq!(super::EAP_TLS_MSK_BYTES, 64);
    }

    #[test]
    fn verifies_eap_tls_final_auth_with_known_responder_id() {
        let keys = test_keys(IkeEncryption::AesCbc { key_len: 16 });
        let spi_i = [1; 8];
        let spi_r = [2; 8];
        let nonce_i = [3_u8; 32];
        let real_message2 = b"sa-init-response";
        let msk = [0x5a_u8; 64];
        let id = b"server.example";
        let id_content = {
            let mut content = vec![2, 0, 0, 0];
            content.extend_from_slice(id);
            content
        };
        let padded = keys.prf.mac(&msk, b"Key Pad for IKEv2");
        let maced = keys.prf.mac(&keys.sk_pr, &id_content);
        let mut signed = real_message2.to_vec();
        signed.extend_from_slice(&nonce_i);
        signed.extend_from_slice(&maced);
        let authentication = keys.prf.mac(&padded, &signed);
        let auth = super::auth_payload(0, AUTH_METHOD_PSK, &authentication).expect("auth");
        let message = crypt_ike_message(
            &keys,
            false,
            &spi_i,
            &spi_r,
            EXCHANGE_IKE_AUTH,
            FLAG_RESPONSE,
            9,
            PAYLOAD_AUTH,
            &auth,
            &[0x55; 16],
        )
        .expect("response");
        let result = parse_auth_response(
            &message,
            &keys,
            real_message2,
            &nonce_i,
            Some(&msk),
            None,
            &spi_i,
            &spi_r,
            None,
            Some((2, id)),
            9,
        )
        .expect("auth response");
        assert!(result.authenticated);
        assert_eq!(result.auth_method, Some(AUTH_METHOD_PSK));
        assert_eq!(result.responder_id_type, Some(2));
        assert_eq!(result.responder_id, id);
        let without_id = parse_auth_response(
            &message,
            &keys,
            real_message2,
            &nonce_i,
            Some(&msk),
            None,
            &spi_i,
            &spi_r,
            None,
            None,
            9,
        );
        assert!(matches!(
            without_id,
            Err(super::IkeError::AuthenticationFailed)
        ));
    }

    #[test]
    fn builds_eap_tls_auth_request_with_msk() {
        let keys = test_keys(IkeEncryption::AesCbc { key_len: 16 });
        let spi_i = [1; 8];
        let spi_r = [2; 8];
        let real_message1 = b"sa-init-request";
        let nonce_r = [7_u8; 32];
        let msk = [0x9a_u8; 64];
        let identity = b"client.example";
        let request = super::build_eap_tls_auth_request(
            &keys,
            &spi_i,
            &spi_r,
            2,
            identity,
            &msk,
            real_message1,
            &nonce_r,
            9,
            &[0x33; 16],
        )
        .expect("auth request");
        assert_eq!(request.get(16), Some(&super::PAYLOAD_SK));
        assert_eq!(request.get(28), Some(&PAYLOAD_AUTH));
        assert_eq!(request.get(18), Some(&EXCHANGE_IKE_AUTH));
        assert_eq!(request.get(19), Some(&super::FLAG_INITIATOR));
        assert_eq!(
            request.get(20..24),
            Some(&9_u32.to_be_bytes()[..]),
            "message id"
        );
        let id_content = {
            let mut content = vec![2, 0, 0, 0];
            content.extend_from_slice(identity);
            content
        };
        let padded = keys.prf.mac(&msk, b"Key Pad for IKEv2");
        let maced = keys.prf.mac(&keys.sk_pi, &id_content);
        let mut signed = real_message1.to_vec();
        signed.extend_from_slice(&nonce_r);
        signed.extend_from_slice(&maced);
        let expected = keys.prf.mac(&padded, &signed);
        assert_eq!(
            super::eap_tls_auth_value(&keys, 2, identity, &msk, real_message1, &nonce_r),
            expected
        );
    }
}
