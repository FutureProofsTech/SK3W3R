//! Allocation-free, panic-free foundation for SK3W3R.
//!
//! `sk3w3r-core` is `#![no_std]` and uses only `core`. It contains bounded
//! byte readers, encoding primitives, resource limits, and the shared error
//! taxonomy. It performs no I/O, never allocates, and never reads a clock or
//! global state.
//!
//! The `std` host crate owns sockets, threads, files, entropy, and reporting.

#![no_std]
#![forbid(unsafe_code)]
// Level 1: deny the default lax patterns.
#![deny(clippy::all)]
#![deny(clippy::pedantic)]
#![deny(clippy::nursery)]
#![deny(clippy::cargo)]
// Level 2: no_std isolation. Core only; never the std host.
#![deny(clippy::alloc_instead_of_core)]
#![deny(clippy::std_instead_of_core)]
#![deny(clippy::std_instead_of_alloc)]
// Level 3: no panic paths.
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]
#![deny(clippy::indexing_slicing)]
#![deny(clippy::panic)]
#![deny(clippy::panic_in_result_fn)]
#![deny(clippy::todo)]
#![deny(clippy::unimplemented)]
#![deny(clippy::unreachable)]
// Level 4: explicit conversions and deterministic arithmetic.
#![deny(clippy::as_conversions)]
#![deny(clippy::cast_lossless)]
#![deny(clippy::cast_possible_truncation)]
#![deny(clippy::cast_possible_wrap)]
#![deny(clippy::cast_sign_loss)]
#![deny(clippy::float_arithmetic)]
#![deny(clippy::arithmetic_side_effects)]
// Level 5: explicit public API shape.
#![deny(clippy::missing_inline_in_public_items)]
#![deny(clippy::exhaustive_structs)]
#![deny(clippy::exhaustive_enums)]
// Documentation and API hygiene.
#![deny(missing_docs)]
#![deny(missing_debug_implementations)]
#![deny(rustdoc::broken_intra_doc_links)]

#[cfg(test)]
extern crate std;

pub mod bytes;
pub mod capture;
pub mod crypto;
pub mod encoding;
pub mod error;
pub mod limits;
pub mod wire;
pub mod x509;

pub use bytes::Reader;
pub use error::Error;
