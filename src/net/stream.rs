//! Deadline-bounded TCP streams.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

/// An absolute wall-clock deadline.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct Deadline {
    expires: Instant,
}

impl Deadline {
    /// Creates a deadline `duration` from now.
    #[inline]
    #[must_use]
    pub fn after(duration: Duration) -> Option<Self> {
        Instant::now()
            .checked_add(duration)
            .map(|expires| Self { expires })
    }

    /// Returns the remaining budget, or `None` when expired.
    #[inline]
    #[must_use]
    pub fn remaining(&self) -> Option<Duration> {
        self.expires.checked_duration_since(Instant::now())
    }

    /// Returns `true` when the deadline has passed.
    #[inline]
    #[must_use]
    pub fn is_expired(&self) -> bool {
        self.remaining().is_none_or(|remaining| remaining.is_zero())
    }
}

/// Transport errors.
#[derive(Debug)]
#[non_exhaustive]
pub enum NetError {
    /// A socket operation failed.
    Io(io::Error),
    /// The deadline expired before the connection or I/O completed.
    Deadline,
}

impl std::fmt::Display for NetError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "network I/O failed: {error}"),
            Self::Deadline => formatter.write_str("network deadline expired"),
        }
    }
}

impl std::error::Error for NetError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Deadline => None,
        }
    }
}

impl From<io::Error> for NetError {
    #[inline]
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// A `TcpStream` whose reads and writes respect one absolute deadline.
#[derive(Debug)]
#[non_exhaustive]
pub struct DeadlineStream {
    stream: TcpStream,
    deadline: Deadline,
}

impl DeadlineStream {
    /// Connects to a previously validated socket address.
    ///
    /// # Errors
    ///
    /// Returns [`NetError::Deadline`] when the budget is already exhausted,
    /// or [`NetError::Io`] for socket setup and connection failures.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn connect(address: SocketAddr, deadline: Deadline) -> Result<Self, NetError> {
        let remaining = remaining_budget(deadline)?;
        let stream = TcpStream::connect_timeout(&address, remaining)?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(remaining))?;
        stream.set_write_timeout(Some(remaining))?;

        Ok(Self { stream, deadline })
    }

    /// Returns the local socket address.
    ///
    /// # Errors
    ///
    /// Returns the underlying socket error.
    #[inline]
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.stream.local_addr()
    }

    /// Returns the peer socket address.
    ///
    /// # Errors
    ///
    /// Returns the underlying socket error.
    #[inline]
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.stream.peer_addr()
    }

    fn refresh_read(&self) -> io::Result<Duration> {
        let remaining = remaining_budget(self.deadline)
            .map_err(|_error| io::Error::new(io::ErrorKind::TimedOut, "deadline expired"))?;
        self.stream.set_read_timeout(Some(remaining))?;
        Ok(remaining)
    }

    fn refresh_write(&self) -> io::Result<Duration> {
        let remaining = remaining_budget(self.deadline)
            .map_err(|_error| io::Error::new(io::ErrorKind::TimedOut, "deadline expired"))?;
        self.stream.set_write_timeout(Some(remaining))?;
        Ok(remaining)
    }
}

impl Read for DeadlineStream {
    #[inline]
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let _remaining = self.refresh_read()?;
        match self.stream.read(buffer) {
            Ok(count) => Ok(count),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "read deadline expired",
                ))
            }
            Err(error) => Err(error),
        }
    }
}

impl Write for DeadlineStream {
    #[inline]
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let _remaining = self.refresh_write()?;
        match self.stream.write(buffer) {
            Ok(count) => Ok(count),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "write deadline expired",
                ))
            }
            Err(error) => Err(error),
        }
    }

    #[inline]
    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

fn remaining_budget(deadline: Deadline) -> Result<Duration, NetError> {
    deadline
        .remaining()
        .filter(|remaining| !remaining.is_zero())
        .ok_or(NetError::Deadline)
}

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

    use super::{Deadline, DeadlineStream, NetError};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;
    use std::time::Duration;

    #[test]
    fn reads_from_deadline_stream() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let address = listener.local_addr().expect("address");
        let server = thread::spawn(move || {
            let (mut stream, _peer) = listener.accept().expect("accept");
            stream.write_all(b"hello").expect("write");
        });

        let deadline = Deadline::after(Duration::from_secs(2)).expect("deadline");
        let mut stream = DeadlineStream::connect(address, deadline).expect("connect");
        let mut buffer = [0_u8; 5];
        stream.read_exact(&mut buffer).expect("read");
        assert_eq!(&buffer, b"hello");
        assert_eq!(stream.peer_addr().expect("peer").port(), address.port());

        server.join().expect("server");
    }

    #[test]
    fn rejects_expired_deadlines() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let address = listener.local_addr().expect("address");
        let deadline = Deadline::after(Duration::ZERO).expect("deadline");
        assert!(deadline.is_expired());
        assert!(matches!(
            DeadlineStream::connect(address, deadline),
            Err(NetError::Deadline)
        ));
    }

    #[test]
    fn deadline_reports_remaining_budget() {
        let deadline = Deadline::after(Duration::from_secs(1)).expect("deadline");
        assert!(!deadline.is_expired());
        assert!(deadline.remaining().is_some());
    }
}
