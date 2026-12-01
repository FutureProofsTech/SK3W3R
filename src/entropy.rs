//! Operating-system entropy for probe randoms and ephemeral material.

use std::io;

#[cfg(unix)]
use std::fs::File;
#[cfg(unix)]
use std::io::Read;

/// A handle to the platform entropy source.
#[derive(Debug)]
#[non_exhaustive]
pub struct Entropy {
    #[cfg(unix)]
    source: File,
}

impl Entropy {
    /// Opens the platform CSPRNG source.
    ///
    /// Unix uses `/dev/urandom`. Other platforms currently return
    /// [`io::ErrorKind::Unsupported`] rather than silently using weak
    /// randomness.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the source cannot be opened.
    #[inline]
    pub fn open() -> io::Result<Self> {
        #[cfg(unix)]
        {
            let source = File::open("/dev/urandom")?;
            Ok(Self { source })
        }
        #[cfg(not(unix))]
        {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "no std-only CSPRNG source on this platform",
            ))
        }
    }

    /// Fills a buffer with random bytes.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the source cannot supply enough bytes.
    #[inline]
    pub fn fill(&mut self, buffer: &mut [u8]) -> io::Result<()> {
        #[cfg(unix)]
        {
            self.source.read_exact(buffer)
        }
        #[cfg(not(unix))]
        {
            let _ = buffer;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "no std-only CSPRNG source on this platform",
            ))
        }
    }

    /// Returns a fixed-size random array.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the source cannot supply enough bytes.
    #[inline]
    pub fn random_array<const N: usize>(&mut self) -> io::Result<[u8; N]> {
        let mut output = [0_u8; N];
        self.fill(&mut output)?;
        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::expect_used,
        clippy::float_arithmetic,
        clippy::panic,
        clippy::unwrap_used
    )]

    use super::Entropy;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn fills_random_buffers() {
        let mut entropy = Entropy::open().expect("entropy");
        let first: [u8; 32] = entropy.random_array().expect("random");
        let second: [u8; 32] = entropy.random_array().expect("random");

        assert_ne!(first, second);
        assert!(first.iter().any(|byte| *byte != 0));
        let mut third = [0_u8; 16];
        entropy.fill(&mut third).expect("fill");
        assert!(third.iter().any(|byte| *byte != 0));
    }

    #[test]
    fn time_is_available_for_deadlines() {
        assert!(SystemTime::now().duration_since(UNIX_EPOCH).is_ok());
    }
}
