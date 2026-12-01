//! Test-only DER construction helpers.
//!
//! These helpers use `std`/`Vec` and are compiled only for tests. Product code
//! never allocates or links them.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::expect_used,
    clippy::float_arithmetic,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::std_instead_of_alloc,
    clippy::unwrap_used,
    dead_code
)]

use std::vec::Vec;

pub fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut output = Vec::new();
    output.push(tag);
    push_length(&mut output, value.len());
    output.extend_from_slice(value);
    output
}

pub fn seq(value: &[u8]) -> Vec<u8> {
    tlv(0x30, value)
}

pub fn set(value: &[u8]) -> Vec<u8> {
    tlv(0x31, value)
}

pub fn context(number: u8, constructed: bool, value: &[u8]) -> Vec<u8> {
    let tag = if constructed {
        0xa0 | number
    } else {
        0x80 | number
    };
    tlv(tag, value)
}

pub fn oid(value: &[u8]) -> Vec<u8> {
    tlv(0x06, value)
}

pub fn integer(value: &[u8]) -> Vec<u8> {
    tlv(0x02, value)
}

pub fn null() -> Vec<u8> {
    tlv(0x05, &[])
}

pub fn utf8(value: &str) -> Vec<u8> {
    tlv(0x0c, value.as_bytes())
}

pub fn boolean(value: bool) -> Vec<u8> {
    tlv(0x01, &[if value { 0xff } else { 0x00 }])
}

pub fn octet_string(value: &[u8]) -> Vec<u8> {
    tlv(0x04, value)
}

pub fn bit_string(unused_bits: u8, value: &[u8]) -> Vec<u8> {
    let mut content = Vec::new();
    content.push(unused_bits);
    content.extend_from_slice(value);
    tlv(0x03, &content)
}

pub fn utc_time(value: &str) -> Vec<u8> {
    tlv(0x17, value.as_bytes())
}

pub fn generalized_time(value: &str) -> Vec<u8> {
    tlv(0x18, value.as_bytes())
}

pub fn concat(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut output = Vec::new();
    for part in parts {
        output.extend_from_slice(part);
    }
    output
}

fn push_length(output: &mut Vec<u8>, length: usize) {
    if length < 0x80 {
        output.push(u8::try_from(length).expect("short DER length"));
        return;
    }

    let bytes = length.to_be_bytes();
    let first = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or_else(|| bytes.len().saturating_sub(1));
    let significant = &bytes[first..];
    output.push(0x80 | u8::try_from(significant.len()).expect("length octet count"));
    output.extend_from_slice(significant);
}
