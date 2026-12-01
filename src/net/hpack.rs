//! Bounded HPACK response-header decoding.
//!
//! Supports indexed fields, literals with and without indexing, dynamic table
//! size updates, the static table, and canonical Huffman strings. Dynamic
//! state is retained across header blocks on one connection.

use crate::net::https::HttpsError;

const MAX_HEADER_BLOCK_BYTES: usize = 64 * 1024;
const MAX_HEADER_COUNT: usize = 128;
const MAX_DYNAMIC_TABLE_BYTES: usize = 4_096;
const MAX_STRING_BYTES: usize = 16_384;

const STATIC_TABLE: [(&[u8], &[u8]); 61] = [
    (b":authority", b""),
    (b":method", b"GET"),
    (b":method", b"POST"),
    (b":path", b"/"),
    (b":path", b"/index.html"),
    (b":scheme", b"http"),
    (b":scheme", b"https"),
    (b":status", b"200"),
    (b":status", b"204"),
    (b":status", b"206"),
    (b":status", b"304"),
    (b":status", b"400"),
    (b":status", b"404"),
    (b":status", b"500"),
    (b"accept-charset", b""),
    (b"accept-encoding", b"gzip, deflate"),
    (b"accept-language", b""),
    (b"accept-ranges", b""),
    (b"accept", b""),
    (b"access-control-allow-origin", b""),
    (b"age", b""),
    (b"allow", b""),
    (b"authorization", b""),
    (b"cache-control", b""),
    (b"content-disposition", b""),
    (b"content-encoding", b""),
    (b"content-language", b""),
    (b"content-length", b""),
    (b"content-location", b""),
    (b"content-range", b""),
    (b"content-type", b""),
    (b"cookie", b""),
    (b"date", b""),
    (b"etag", b""),
    (b"expect", b""),
    (b"expires", b""),
    (b"from", b""),
    (b"host", b""),
    (b"if-match", b""),
    (b"if-modified-since", b""),
    (b"if-none-match", b""),
    (b"if-range", b""),
    (b"if-unmodified-since", b""),
    (b"last-modified", b""),
    (b"link", b""),
    (b"location", b""),
    (b"max-forwards", b""),
    (b"proxy-authenticate", b""),
    (b"proxy-authorization", b""),
    (b"range", b""),
    (b"referer", b""),
    (b"refresh", b""),
    (b"retry-after", b""),
    (b"server", b""),
    (b"set-cookie", b""),
    (b"strict-transport-security", b""),
    (b"transfer-encoding", b""),
    (b"user-agent", b""),
    (b"vary", b""),
    (b"via", b""),
    (b"www-authenticate", b""),
];

struct HeaderField {
    name: Vec<u8>,
    value: Vec<u8>,
}

struct DynamicTable {
    entries: Vec<HeaderField>,
    size: usize,
    max_size: usize,
}

impl DynamicTable {
    const fn new() -> Self {
        Self {
            entries: Vec::new(),
            size: 0,
            max_size: MAX_DYNAMIC_TABLE_BYTES,
        }
    }

    fn set_max_size(&mut self, max_size: usize) {
        self.max_size = max_size;
        self.evict();
    }

    fn evict(&mut self) {
        while self.size > self.max_size {
            let Some(entry) = self.entries.pop() else {
                self.size = 0;
                return;
            };
            self.size = self
                .size
                .saturating_sub(entry.name.len())
                .saturating_sub(entry.value.len())
                .saturating_sub(32);
        }
    }

    fn insert(&mut self, name: Vec<u8>, value: Vec<u8>) -> Result<(), HttpsError> {
        let entry_size = name
            .len()
            .checked_add(value.len())
            .and_then(|size| size.checked_add(32))
            .ok_or(HttpsError::TooLarge)?;
        if entry_size > self.max_size {
            self.entries.clear();
            self.size = 0;
            return Ok(());
        }
        self.size = self
            .size
            .checked_add(entry_size)
            .ok_or(HttpsError::TooLarge)?;
        self.entries.insert(0, HeaderField { name, value });
        self.evict();
        Ok(())
    }

    fn lookup(&self, index: usize) -> Result<(Vec<u8>, Vec<u8>), HttpsError> {
        let base = STATIC_TABLE
            .len()
            .checked_add(1)
            .ok_or(HttpsError::TooLarge)?;
        if index == 0 {
            return Err(HttpsError::InvalidResponse);
        }
        if let Some((name, value)) = STATIC_TABLE.get(index.saturating_sub(1)) {
            return Ok((name.to_vec(), value.to_vec()));
        }
        let dynamic = index.checked_sub(base).ok_or(HttpsError::InvalidResponse)?;
        let entry = self
            .entries
            .get(dynamic)
            .ok_or(HttpsError::InvalidResponse)?;
        Ok((entry.name.clone(), entry.value.clone()))
    }
}

/// Connection-scoped HPACK decoder.
pub struct Decoder {
    table: DynamicTable,
    position: usize,
    header_count: usize,
    decoded_bytes: usize,
    status: Option<u16>,
    saw_field: bool,
    saw_regular: bool,
}

impl Decoder {
    /// Creates a decoder with the default dynamic-table size.
    #[inline]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            table: DynamicTable::new(),
            position: 0,
            header_count: 0,
            decoded_bytes: 0,
            status: None,
            saw_field: false,
            saw_regular: false,
        }
    }

    /// Decodes one complete header block and returns its `:status` value.
    ///
    /// # Errors
    ///
    /// Returns [`HttpsError::InvalidResponse`] for malformed or ambiguous
    /// encoding and [`HttpsError::TooLarge`] for exceeded caps.
    pub fn decode_fields(&mut self, block: &[u8]) -> Result<Option<u16>, HttpsError> {
        if block.len() > MAX_HEADER_BLOCK_BYTES {
            return Err(HttpsError::TooLarge);
        }
        self.position = 0;
        self.header_count = 0;
        self.decoded_bytes = 0;
        self.status = None;
        self.saw_field = false;
        self.saw_regular = false;

        while self.position < block.len() {
            let first = *block
                .get(self.position)
                .ok_or(HttpsError::InvalidResponse)?;
            if first & 0x80 != 0 {
                self.indexed(block)?;
            } else if first & 0x40 != 0 {
                self.literal(block, 6, true)?;
            } else if first & 0x20 != 0 {
                self.size_update(block)?;
            } else {
                self.literal(block, 4, false)?;
            }
        }
        Ok(self.status)
    }

    fn indexed(&mut self, block: &[u8]) -> Result<(), HttpsError> {
        let index = decode_integer(block, &mut self.position, 7)?;
        let (name, value) = self.table.lookup(index)?;
        self.emit(&name, &value)
    }

    fn literal(&mut self, block: &[u8], prefix: u8, index: bool) -> Result<(), HttpsError> {
        let name_index = decode_integer(block, &mut self.position, prefix)?;
        let name = if name_index == 0 {
            decode_string(block, &mut self.position)?
        } else {
            self.table.lookup(name_index)?.0
        };
        let value = decode_string(block, &mut self.position)?;
        self.emit(&name, &value)?;
        if index {
            self.table.insert(name, value)?;
        }
        Ok(())
    }

    fn size_update(&mut self, block: &[u8]) -> Result<(), HttpsError> {
        if self.saw_field {
            return Err(HttpsError::InvalidResponse);
        }
        let size = decode_integer(block, &mut self.position, 5)?;
        if size > MAX_DYNAMIC_TABLE_BYTES {
            return Err(HttpsError::TooLarge);
        }
        self.table.set_max_size(size);
        Ok(())
    }

    fn emit(&mut self, name: &[u8], value: &[u8]) -> Result<(), HttpsError> {
        if name.is_empty() {
            return Err(HttpsError::InvalidResponse);
        }
        let is_pseudo = name.first() == Some(&b':');
        if is_pseudo && self.saw_regular {
            return Err(HttpsError::InvalidResponse);
        }
        if !is_pseudo {
            self.saw_regular = true;
        }
        if name == b":status" {
            if self.status.is_some() {
                return Err(HttpsError::InvalidResponse);
            }
            self.status = Some(parse_status(value)?);
        }
        self.header_count = self
            .header_count
            .checked_add(1)
            .ok_or(HttpsError::TooLarge)?;
        if self.header_count > MAX_HEADER_COUNT {
            return Err(HttpsError::TooLarge);
        }
        self.decoded_bytes = self
            .decoded_bytes
            .checked_add(name.len())
            .and_then(|size| size.checked_add(value.len()))
            .ok_or(HttpsError::TooLarge)?;
        if self.decoded_bytes > MAX_HEADER_BLOCK_BYTES {
            return Err(HttpsError::TooLarge);
        }
        self.saw_field = true;
        Ok(())
    }
}

fn decode_integer(
    input: &[u8],
    position: &mut usize,
    prefix_bits: u8,
) -> Result<usize, HttpsError> {
    let first = *input.get(*position).ok_or(HttpsError::InvalidResponse)?;
    *position = position.checked_add(1).ok_or(HttpsError::TooLarge)?;
    let mask = 1_usize
        .checked_shl(u32::from(prefix_bits))
        .and_then(|value| value.checked_sub(1))
        .ok_or(HttpsError::InvalidResponse)?;
    let mut value = usize::from(first) & mask;
    if value < mask {
        return Ok(value);
    }
    let mut shift = 0_u32;
    loop {
        let byte = *input.get(*position).ok_or(HttpsError::InvalidResponse)?;
        *position = position.checked_add(1).ok_or(HttpsError::TooLarge)?;
        let chunk = usize::from(byte & 0x7f)
            .checked_shl(shift)
            .ok_or(HttpsError::TooLarge)?;
        value = value.checked_add(chunk).ok_or(HttpsError::TooLarge)?;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
        shift = shift.checked_add(7).ok_or(HttpsError::TooLarge)?;
        if shift > 28 {
            return Err(HttpsError::TooLarge);
        }
    }
}

fn decode_string(input: &[u8], position: &mut usize) -> Result<Vec<u8>, HttpsError> {
    let first = *input.get(*position).ok_or(HttpsError::InvalidResponse)?;
    let huffman = first & 0x80 != 0;
    let length = decode_integer(input, position, 7)?;
    if length > MAX_STRING_BYTES {
        return Err(HttpsError::TooLarge);
    }
    let end = position.checked_add(length).ok_or(HttpsError::TooLarge)?;
    let bytes = input
        .get(*position..end)
        .ok_or(HttpsError::InvalidResponse)?;
    *position = end;
    if huffman {
        decode_huffman(bytes)
    } else {
        Ok(bytes.to_vec())
    }
}

pub fn decode_huffman(input: &[u8]) -> Result<Vec<u8>, HttpsError> {
    let mut output = Vec::new();
    let mut node = 0_usize;
    let mut pending_bits = 0_u32;
    let mut pending_ones = true;
    for byte in input {
        for shift in (0_u32..8).rev() {
            let bit = usize::from((byte >> shift) & 1);
            let index = node
                .checked_mul(2)
                .and_then(|value| value.checked_add(bit))
                .ok_or(HttpsError::InvalidResponse)?;
            let child = *HUFFMAN_TREE.get(index).ok_or(HttpsError::InvalidResponse)?;
            if child < 0 {
                let encoded = child.checked_neg().ok_or(HttpsError::InvalidResponse)?;
                let symbol = encoded.checked_sub(1).ok_or(HttpsError::InvalidResponse)?;
                if symbol == 256 {
                    return Err(HttpsError::InvalidResponse);
                }
                output.push(u8::try_from(symbol).map_err(|_error| HttpsError::InvalidResponse)?);
                if output.len() > MAX_STRING_BYTES {
                    return Err(HttpsError::TooLarge);
                }
                node = 0;
                pending_bits = 0;
                pending_ones = true;
            } else {
                node = usize::try_from(child).map_err(|_error| HttpsError::InvalidResponse)?;
                pending_bits = pending_bits
                    .checked_add(1)
                    .ok_or(HttpsError::InvalidResponse)?;
                if bit == 0 {
                    pending_ones = false;
                }
            }
        }
    }
    if node != 0 && (pending_bits >= 8 || !pending_ones) {
        return Err(HttpsError::InvalidResponse);
    }
    Ok(output)
}

fn parse_status(value: &[u8]) -> Result<u16, HttpsError> {
    if value.len() != 3 {
        return Err(HttpsError::InvalidResponse);
    }
    let mut status = 0_u16;
    for byte in value {
        if !byte.is_ascii_digit() {
            return Err(HttpsError::InvalidResponse);
        }
        status = status
            .checked_mul(10)
            .and_then(|value| value.checked_add(u16::from(byte.saturating_sub(b'0'))))
            .ok_or(HttpsError::InvalidResponse)?;
    }
    if !(100..=599).contains(&status) {
        return Err(HttpsError::InvalidResponse);
    }
    Ok(status)
}

const HUFFMAN_TREE: [i16; 512] = [
    66, 1, 93, 2, 104, 3, 119, 4, 144, 5, 75, 6, 123, 7, 71, 8, 77, 9, 73, 10, 11, 13, 12, 102, -1,
    -37, 127, 14, 128, 15, 98, 16, -124, 17, 124, 18, 150, 19, 20, 25, 199, 21, 216, 22, 23, 162,
    24, 161, -2, -136, 167, 26, 41, 27, 191, 28, 211, 29, 229, 30, 31, 45, 32, 38, 33, 35, -255,
    34, -3, -4, 36, 37, -5, -6, -7, -8, 39, 52, 40, 51, -9, -12, 208, 42, 43, 165, -240, 44, -10,
    -143, 55, 46, 63, 47, 147, 48, -250, 49, 50, 59, -11, -14, -13, -15, 53, 54, -16, -17, -18,
    -19, 56, 60, 57, 58, -20, -21, -22, -24, -23, -257, 61, 62, -25, -26, -27, -28, 64, 65, -29,
    -30, -31, -32, 85, 67, 68, 82, 143, 69, 70, 81, -33, -38, 72, 79, -34, -35, -125, 74, -36, -63,
    76, 80, -39, -43, -64, 78, -40, -44, -41, -42, -45, -60, -46, -47, 83, 90, 84, 89, -48, -52,
    86, 130, 87, 88, -49, -50, -51, -98, -53, -54, 91, 92, -55, -56, -57, -58, 99, 94, 138, 95,
    142, 96, 97, 103, -59, -67, -61, -97, 100, 132, 101, 129, -62, -66, -65, -92, -68, -69, 105,
    112, 106, 109, 107, 108, -70, -71, -72, -73, 110, 111, -74, -75, -76, -77, 113, 116, 114, 115,
    -78, -79, -80, -81, 117, 118, -82, -83, -84, -85, 120, 136, 121, 122, -86, -87, -88, -90, -89,
    -91, 125, 155, 126, 148, -93, -196, -94, -127, -95, -126, -96, -99, 131, 135, -100, -102, 133,
    134, -101, -103, -104, -105, -106, -112, 137, 141, -107, -108, 139, 140, -109, -110, -111,
    -113, -114, -119, -115, -118, -116, -117, 145, 146, -120, -121, -122, -123, -128, -221, -209,
    149, -129, -131, 196, 151, 152, 178, 153, 158, -231, 154, -130, -133, 156, 175, 157, 204, -132,
    -163, 159, 160, -134, -135, -137, -147, -138, -139, 163, 164, -140, -141, -142, -144, 166, 171,
    -145, -146, 168, 185, 169, 173, 170, 172, -148, -150, -149, -160, -151, -152, 174, 181, -153,
    -156, 241, 176, 177, 188, -154, -162, 179, 183, 180, 182, -155, -157, -158, -159, -161, -164,
    184, 190, -165, -170, 186, 194, 187, 189, -166, -167, -168, -173, -169, -175, -171, -174, 192,
    218, 193, 234, -172, -207, 195, 203, -176, -181, 197, 235, 198, 202, -177, -178, 200, 206, 201,
    205, -179, -182, -180, -210, -183, -184, -185, -195, -186, -187, 207, 210, -188, -190, 209,
    215, -189, -192, -191, -197, 212, 224, 213, 222, 214, 221, -193, -194, -198, -232, 217, 243,
    -199, -229, 245, 219, 220, 244, -200, -208, -201, -202, 223, 228, -203, -206, 237, 225, 248,
    226, -256, 227, -204, -205, -211, -214, 230, 249, 231, 239, 232, 233, -212, -213, -215, -222,
    -216, -226, 236, 242, -217, -218, 238, 246, -219, -220, 240, 247, -223, -224, -225, -227, -228,
    -230, -233, -234, -235, -236, -237, -238, -239, -241, -242, -245, -243, -244, 250, 253, 251,
    252, -246, -247, -248, -249, 254, 255, -251, -252, -253, -254,
];

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::expect_used,
        clippy::float_arithmetic,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )]

    use super::{Decoder, decode_huffman};

    #[test]
    fn decodes_static_status() {
        let mut decoder = Decoder::new();
        assert_eq!(decoder.decode_fields(&[0x88]).expect("status"), Some(200));
        assert_eq!(decoder.decode_fields(&[0x8d]).expect("status"), Some(404));
    }

    #[test]
    fn decodes_huffman_literal_with_indexing() {
        let mut decoder = Decoder::new();
        let block = [
            0x48, 0x82, 0x64, 0x02, 0x58, 0x85, 0xae, 0xc3, 0x77, 0x1a, 0x4b, 0x61, 0x96, 0xd0,
            0x7a, 0xbe, 0x94, 0x10, 0x54, 0xd4, 0x44, 0xa8, 0x20, 0x05, 0x95, 0x04, 0x0b, 0x81,
            0x66, 0xe0, 0x82, 0xa6, 0x2d, 0x1b, 0xff, 0x6e, 0x91, 0x9d, 0x29, 0xad, 0x17, 0x18,
            0x63, 0xc7, 0x8f, 0x0b, 0x97, 0xc8, 0xe9, 0xae, 0x82, 0xae, 0x43, 0xd3,
        ];
        assert_eq!(decoder.decode_fields(&block).expect("status"), Some(302));
    }

    #[test]
    fn decodes_huffman_authority_across_blocks() {
        let mut decoder = Decoder::new();
        let first = [
            0x82, 0x86, 0x84, 0x41, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab,
            0x90, 0xf4, 0xff,
        ];
        assert_eq!(decoder.decode_fields(&first).expect("first"), None);
        // Uses dynamic index 62 for :authority and a literal cache-control.
        let second = [
            0x82, 0x86, 0x84, 0xbe, 0x58, 0x86, 0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf,
        ];
        assert_eq!(decoder.decode_fields(&second).expect("second"), None);
        assert_eq!(
            decode_huffman(&[
                0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff
            ])
            .expect("huffman"),
            b"www.example.com"
        );
    }

    #[test]
    fn fuzzes_bounded_inputs() {
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for length in 0_usize..256 {
            for _ in 0..16 {
                let mut block = vec![0_u8; length];
                for byte in &mut block {
                    *byte = u8::try_from(next() & 0xff).unwrap_or(0);
                }
                let mut decoder = Decoder::new();
                let _ = decoder.decode_fields(&block);
            }
        }
    }

    #[test]
    fn rejects_malformed_blocks() {
        let mut decoder = Decoder::new();
        assert!(decoder.decode_fields(&[0x80]).is_err());
        assert!(decoder.decode_fields(&[0x48, 0x82, 0x64]).is_err());
        assert!(decoder.decode_fields(&[0x88, 0x88]).is_err());
        assert!(decoder.decode_fields(&[0x20, 0x1f, 0xff]).is_err());
        assert!(decoder.decode_fields(&[0x00, 0x81, 0xff]).is_err());
        assert!(decoder.decode_fields(&[0x88, 0x00]).is_err());
    }
}
