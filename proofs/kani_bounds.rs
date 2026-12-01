//! Kani harnesses for bounded reader and parser invariants.
//!
//! Run with `scripts/kani.sh` when Kani is installed.

#[cfg(kani)]
mod harnesses {
    use sk3w3r_core::bytes::Reader;

    #[kani::proof]
    fn reader_never_reads_past_length() {
        let data: [u8; 8] = kani::any();
        let offset: usize = kani::any();
        let mut reader = Reader::new(&data);
        let _ = reader.take(offset);
        assert!(reader.position() <= data.len());
    }
}
