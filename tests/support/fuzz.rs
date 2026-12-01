//! Deterministic parser fuzz support shared by short and long tests.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::expect_used,
    clippy::float_arithmetic,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::std_instead_of_alloc,
    clippy::unwrap_used
)]

use sk3w3r_core::bytes::Reader;
use sk3w3r_core::capture::CaptureReader;
use sk3w3r_core::capture::link::parse_transport;
use sk3w3r_core::crypto::dh::{dh_public, dh_shared};
use sk3w3r_core::crypto::ml_dsa::{
    ParameterSet as MlDsaParameterSet, PreHash as MlDsaPreHash, verify as verify_ml_dsa,
    verify_prehash as verify_ml_dsa_prehash, verify_with_context as verify_ml_dsa_context,
};
use sk3w3r_core::crypto::ml_kem::{
    ParameterSet as MlKemParameterSet, decaps_internal, encaps_internal, keygen_internal,
    validate_decapsulation_key, validate_encapsulation_key,
};
use sk3w3r_core::crypto::shake::{shake128, shake256};
use sk3w3r_core::crypto::slh_dsa::{
    ParameterSet as SlhDsaParameterSet, verify as verify_slh_dsa,
    verify_prehash as verify_slh_dsa_prehash, verify_with_context as verify_slh_dsa_context,
};
use sk3w3r_core::limits::MAX_TLS_RECORD_PAYLOAD;
use sk3w3r_core::wire::dns::DnsMessage;
use sk3w3r_core::wire::tls::certificate::CertificateMessage;
use sk3w3r_core::wire::tls::certificate_request::{
    Tls12CertificateRequest, Tls13CertificateRequest,
};
use sk3w3r_core::wire::tls::certificate_status::CertificateStatus;
use sk3w3r_core::wire::tls::handshake::Handshake;
use sk3w3r_core::wire::tls::record::Record;
use sk3w3r_core::wire::tls::server_hello::ServerHello;
use sk3w3r_core::wire::tls::server_key_exchange::ServerKeyExchange;
use sk3w3r_core::x509::cert::Certificate;
use sk3w3r_core::x509::crl::Crl;
use sk3w3r_core::x509::der::{DerCursor, read_tlv};
use sk3w3r_core::x509::extensions::{
    AuthorityInfoAccess, CertificatePolicies, CrlDistributionPoints, Extensions, PolicyMappings,
    SubjectAltName,
};
use sk3w3r_core::x509::name::Name;
use sk3w3r_core::x509::ocsp::OcspResponse;
use sk3w3r_core::x509::pkcs7::Pkcs7Certificates;
use std::vec::Vec;

pub fn run(iterations: u64) {
    let mut random = Rng(0x9e37_79b9_7f4a_7c15);
    let mut kem_public_key = [0_u8; 1_184];
    let mut kem_private_key = [0_u8; 2_400];
    keygen_internal(
        MlKemParameterSet::MlKem768,
        &[0x11; 32],
        &[0x22; 32],
        &mut kem_public_key,
        &mut kem_private_key,
    )
    .expect("ML-KEM fuzz keygen");

    for iteration in 0..iterations {
        let exercise_mlkem = iteration % 128 == 0;
        let mut data = generate(&mut random);
        exercise(&data, &kem_public_key, &kem_private_key, exercise_mlkem);
        mutate(&mut random, &mut data);
        exercise(&data, &kem_public_key, &kem_private_key, exercise_mlkem);
    }
}

#[allow(clippy::too_many_lines)] // One shared corpus exercises every parser.
fn exercise(data: &[u8], kem_public_key: &[u8], kem_private_key: &[u8], exercise_mlkem: bool) {
    let mut shake_output = [0_u8; 64];
    shake128(data, &mut shake_output);
    shake256(data, &mut shake_output);
    let _ = verify_ml_dsa(MlDsaParameterSet::MlDsa44, data, data, data);
    let _ = verify_ml_dsa_context(MlDsaParameterSet::MlDsa44, data, data, data, data);
    let _ = verify_ml_dsa_prehash(
        MlDsaParameterSet::MlDsa44,
        data,
        data,
        data,
        data,
        MlDsaPreHash::Sha512,
    );
    let _ = verify_slh_dsa(SlhDsaParameterSet::Sha2_128s, data, data, data);
    let _ = verify_slh_dsa_context(SlhDsaParameterSet::Sha2_128s, data, data, data, data);
    let _ = verify_slh_dsa_prehash(
        SlhDsaParameterSet::Sha2_128s,
        data,
        data,
        data,
        data,
        MlDsaPreHash::Sha256,
    );
    if exercise_mlkem {
        let mut mlkem_ciphertext = [0_u8; 1_088];
        for (slot, byte) in mlkem_ciphertext.iter_mut().zip(data.iter()) {
            *slot = *byte;
        }
        let mut mlkem_secret = [0_u8; 32];
        let _ = decaps_internal(
            MlKemParameterSet::MlKem768,
            kem_private_key,
            &mlkem_ciphertext,
            &mut mlkem_secret,
        );
        let _ = encaps_internal(
            MlKemParameterSet::MlKem768,
            kem_public_key,
            &[0x33; 32],
            &mut mlkem_secret,
            &mut mlkem_ciphertext,
        );
        let _ = decaps_internal(
            MlKemParameterSet::MlKem768,
            data,
            &mlkem_ciphertext,
            &mut mlkem_secret,
        );
        let _ = encaps_internal(
            MlKemParameterSet::MlKem768,
            data,
            &[0x44; 32],
            &mut mlkem_secret,
            &mut mlkem_ciphertext,
        );
        let _ = validate_encapsulation_key(MlKemParameterSet::MlKem768, data);
        let _ = validate_decapsulation_key(MlKemParameterSet::MlKem768, data);
    }
    let mut record_reader = Reader::new(data);
    let _ = Record::read(&mut record_reader, MAX_TLS_RECORD_PAYLOAD);
    if let Ok(mut capture) = CaptureReader::new(data) {
        for _ in 0..4 {
            match capture.next_packet() {
                Ok(Some(packet)) => {
                    let _ = parse_transport(packet.link_type(), packet.data());
                }
                Ok(None) | Err(_) => break,
            }
        }
    }
    for link_type in [1_u16, 12, 101, 113, 228, 229, 276] {
        let _ = parse_transport(link_type, data);
    }
    let _ = ServerHello::parse(data);
    let _ = DnsMessage::parse(data);
    if data.len() <= 16 {
        let mut dh_output = [0_u8; 512];
        let _ = dh_public(&[23], &[5], data, &mut dh_output);
        let _ = dh_shared(&[23], data, &[5], &mut dh_output);
    }
    let _ = ServerKeyExchange::parse(data, 0x009e);
    let _ = ServerKeyExchange::parse(data, 0xc02f);
    let _ = Handshake::read(&mut Reader::new(data), 65_536);
    let _ = CertificateMessage::parse(data);
    let _ = CertificateStatus::parse(data);
    let _ = Tls13CertificateRequest::parse(data);
    let _ = Tls12CertificateRequest::parse(data);
    let _ = Certificate::parse(data);
    let _ = sk3w3r::gzip::gunzip(data, 1_000_000);
    let _ = sk3w3r::imports::json::parse(data);
    let _ = sk3w3r::imports::cyclonedx::parse_bom(data);
    let _ = SubjectAltName::parse(data);
    let _ = CertificatePolicies::parse(data);
    let _ = PolicyMappings::parse(data);
    let _ = CrlDistributionPoints::parse(data);
    let _ = AuthorityInfoAccess::parse(data);
    let _ = OcspResponse::parse(data);
    let _ = Pkcs7Certificates::parse(data);
    let _ = Crl::parse(data);

    let mut reader = Reader::new(data);
    if let Ok(tlv) = read_tlv(&mut reader) {
        let _ = Name::parse(tlv);
        let _ = Extensions::parse(tlv);
        let mut cursor = DerCursor::new(tlv.value());
        for _ in 0..32 {
            let Ok(child) = cursor.read_tlv() else {
                break;
            };
            if child.tag().is_constructed() && cursor.enter(child).is_ok() {
                let _ = cursor.exit();
            }
        }
    }
}

fn generate(random: &mut Rng) -> Vec<u8> {
    let length = usize::try_from(random.next() % 1_024).unwrap_or(0);
    let mut data = vec![0_u8; length];
    for byte in &mut data {
        *byte = u8::try_from(random.next() & 0xff).unwrap_or(0);
    }
    data
}

fn mutate(random: &mut Rng, data: &mut Vec<u8>) {
    if data.is_empty() {
        return;
    }

    match random.next() % 4 {
        0 => {
            let index = usize::try_from(random.next() % u64::try_from(data.len()).unwrap_or(1))
                .unwrap_or(0);
            if let Some(byte) = data.get_mut(index) {
                *byte ^= 0x80;
            }
        }
        1 => {
            let keep = usize::try_from(random.next() % u64::try_from(data.len()).unwrap_or(1))
                .unwrap_or(0);
            data.truncate(keep);
        }
        2 => {
            let index = usize::try_from(random.next() % u64::try_from(data.len()).unwrap_or(1))
                .unwrap_or(0);
            if let Some(value) = data.get(index).copied() {
                data.push(value);
            }
        }
        _ => {
            let index = usize::try_from(random.next() % u64::try_from(data.len()).unwrap_or(1))
                .unwrap_or(0);
            data.insert(index, u8::try_from(random.next() & 0xff).unwrap_or(0));
        }
    }
}

struct Rng(u64);

impl Rng {
    const fn next(&mut self) -> u64 {
        let mut value = self.0;
        value ^= value << 13;
        value ^= value >> 7;
        value ^= value << 17;
        self.0 = value;
        value
    }
}
