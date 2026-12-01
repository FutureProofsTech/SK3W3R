//! Local authenticated JSON API.
//!
//! The server is intentionally small: one connection at a time, bounded
//! requests, bearer-token authentication, and a fixed offline-analysis surface.
//! It does not expose arbitrary filesystem paths or launch live network scans.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use sk3w3r_core::encoding::base64;

use crate::imports::json::{JsonValue, parse as parse_json};
use crate::imports::nessus::parse_nessus;
use crate::imports::trivy::parse_trivy;
use crate::report::nessus::{self as nessus_report, NessusFileResult};
use crate::report::sigstore::{self as sigstore_report, SigstoreResult};
use crate::report::trivy::{self as trivy_report, TrivyFileResult};
use crate::sigstore::verify_sigstore_bundle;

/// Maximum header bytes.
pub const MAX_HEADER_BYTES: usize = 16 * 1024;
/// Maximum request target bytes.
pub const MAX_TARGET_BYTES: usize = 2_048;
/// Maximum request body bytes by default.
pub const DEFAULT_MAX_REQUEST_BYTES: usize = 8 * 1024 * 1024;

/// API server configuration.
#[derive(Debug)]
#[non_exhaustive]
pub struct ServeConfig {
    /// Bind address.
    pub listen: SocketAddr,
    /// Bearer token.
    pub token: String,
    /// Maximum request body.
    pub max_request_bytes: usize,
    /// Requests allowed per 60-second window.
    pub rate_limit: usize,
}

impl ServeConfig {
    /// Creates a server configuration.
    #[inline]
    #[must_use]
    pub const fn new(
        listen: SocketAddr,
        token: String,
        max_request_bytes: usize,
        rate_limit: usize,
    ) -> Self {
        Self {
            listen,
            token,
            max_request_bytes,
            rate_limit,
        }
    }
}

/// Bounded in-memory job queue.
struct JobQueue {
    sender: mpsc::Sender<(u64, JobKind, Vec<u8>)>,
    jobs: Arc<Mutex<BTreeMap<u64, JobRecord>>>,
    next_id: u64,
}

#[derive(Debug, Clone, Copy)]
enum JobKind {
    Trivy,
    Nessus,
    Sigstore,
}

impl JobKind {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "trivy" => Some(Self::Trivy),
            "nessus" => Some(Self::Nessus),
            "sigstore" => Some(Self::Sigstore),
            _ => None,
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Trivy => "trivy",
            Self::Nessus => "nessus",
            Self::Sigstore => "sigstore",
        }
    }
}

#[derive(Debug, Clone)]
struct JobRecord {
    state: &'static str,
    result: Option<String>,
    error: Option<String>,
}

impl JobQueue {
    fn new() -> Self {
        let (sender, receiver) = mpsc::channel::<(u64, JobKind, Vec<u8>)>();
        let jobs: Arc<Mutex<BTreeMap<u64, JobRecord>>> = Arc::new(Mutex::new(BTreeMap::new()));
        let worker_jobs = Arc::clone(&jobs);
        let _worker = std::thread::spawn(move || {
            while let Ok((id, kind, body)) = receiver.recv() {
                {
                    let mut guard = lock(&worker_jobs);
                    if let Some(record) = guard.get_mut(&id) {
                        record.state = "running";
                    }
                }
                let result = analyze_job(kind, &body);
                let mut guard = lock(&worker_jobs);
                if let Some(record) = guard.get_mut(&id) {
                    match result {
                        Ok(body) => {
                            record.state = "done";
                            record.result = Some(body);
                        }
                        Err(error) => {
                            record.state = "failed";
                            record.error = Some(error);
                        }
                    }
                }
            }
        });
        Self {
            sender,
            jobs,
            next_id: 1,
        }
    }

    fn enqueue(&mut self, kind: JobKind, body: Vec<u8>) -> Option<u64> {
        let id = self.next_id;
        let mut guard = lock(&self.jobs);
        if guard.len() >= 64 {
            return None;
        }
        guard.insert(
            id,
            JobRecord {
                state: "queued",
                result: None,
                error: None,
            },
        );
        drop(guard);
        if self.sender.send((id, kind, body)).is_err() {
            return None;
        }
        self.next_id = self.next_id.saturating_add(1);
        Some(id)
    }

    fn get(&self, id: u64) -> Option<JobRecord> {
        lock(&self.jobs).get(&id).cloned()
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn analyze_job(kind: JobKind, body: &[u8]) -> Result<String, String> {
    match kind {
        JobKind::Trivy => {
            let document = parse_trivy(body).map_err(|error| error.to_string())?;
            Ok(trivy_report::render_json_report(&[TrivyFileResult::new(
                "<job>".into(),
                document,
            )]))
        }
        JobKind::Nessus => {
            let document = parse_nessus(body).map_err(|error| error.to_string())?;
            Ok(nessus_report::render_json_report(&[NessusFileResult::new(
                "<job>".into(),
                document,
            )]))
        }
        JobKind::Sigstore => {
            let (status, body) = analyze_sigstore(body);
            if status == 200 {
                Ok(body)
            } else {
                Err("sigstore analysis failed".to_owned())
            }
        }
    }
}

/// API server failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum ServeError {
    /// Binding or serving failed.
    Io(std::io::Error),
}

impl std::fmt::Display for ServeError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "serve I/O error: {error}"),
        }
    }
}

impl std::error::Error for ServeError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
        }
    }
}

impl From<std::io::Error> for ServeError {
    #[inline]
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

/// Runs the API server until the process is stopped.
///
/// # Errors
///
/// Returns [`ServeError`] if the listener cannot bind or accept connections.
#[inline]
pub fn run(config: &ServeConfig) -> Result<(), ServeError> {
    if config.token.is_empty() || config.max_request_bytes == 0 || config.rate_limit == 0 {
        return Err(ServeError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid serve configuration",
        )));
    }
    let listener = TcpListener::bind(config.listen)?;
    let mut limiter = RateLimiter::new(config.rate_limit);
    let mut queue = JobQueue::new();
    for stream in listener.incoming() {
        let mut stream = stream?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
        handle_connection(&mut stream, config, &mut limiter, &mut queue)?;
    }
    Ok(())
}

struct RateLimiter {
    limit: usize,
    window: Instant,
    count: usize,
}

impl RateLimiter {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            window: Instant::now(),
            count: 0,
        }
    }

    fn allow(&mut self) -> bool {
        if self.window.elapsed() >= Duration::from_secs(60) {
            self.window = Instant::now();
            self.count = 0;
        }
        if self.count >= self.limit {
            return false;
        }
        self.count = self.count.saturating_add(1);
        true
    }
}

fn handle_connection(
    stream: &mut TcpStream,
    config: &ServeConfig,
    limiter: &mut RateLimiter,
    queue: &mut JobQueue,
) -> std::io::Result<()> {
    let request = match read_request(stream, config.max_request_bytes) {
        Ok(request) => request,
        Err(status) => return respond(stream, status, "{\"error\":\"request rejected\"}"),
    };
    if !limiter.allow() {
        return respond(stream, 429, "{\"error\":\"rate limit exceeded\"}");
    }
    if request.path == "/healthz" && request.method == "GET" {
        return respond(stream, 200, "{\"status\":\"ok\"}");
    }
    let Some(token) = request.header("authorization") else {
        return respond(stream, 401, "{\"error\":\"missing bearer token\"}");
    };
    let token = token.strip_prefix("Bearer ").unwrap_or("");
    if !constant_time_equal(token.as_bytes(), config.token.as_bytes()) {
        return respond(stream, 401, "{\"error\":\"invalid bearer token\"}");
    }
    let (status, body) = route(&request, queue);
    respond(stream, status, &body)
}

fn route(request: &Request, queue: &mut JobQueue) -> (u16, String) {
    if let Some(kind) = request
        .path
        .strip_prefix("/v1/jobs/")
        .filter(|_| request.method == "POST")
        .and_then(JobKind::parse)
    {
        return queue.enqueue(kind, request.body.clone()).map_or_else(
            || (429, error_json("job queue is full")),
            |id| {
                (
                    202,
                    format!(
                        "{{\"id\":{id},\"status\":\"queued\",\"type\":\"{}\"}}",
                        kind.as_str()
                    ),
                )
            },
        );
    }
    if let Some(id) = request
        .path
        .strip_prefix("/v1/jobs/")
        .filter(|_| request.method == "GET")
        .and_then(|value| value.parse::<u64>().ok())
    {
        return match queue.get(id) {
            Some(record) => (
                200,
                format!(
                    "{{\"id\":{id},\"state\":\"{}\",\"result\":{},\"error\":{}}}",
                    record.state,
                    record
                        .result
                        .as_deref()
                        .map_or_else(|| "null".to_owned(), json_string),
                    record
                        .error
                        .as_deref()
                        .map_or_else(|| "null".to_owned(), json_string)
                ),
            ),
            None => (404, error_json("job not found")),
        };
    }
    match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/v1/version") => (
            200,
            format!(
                "{{\"name\":\"sk3w3r\",\"version\":\"{}\"}}",
                env!("CARGO_PKG_VERSION")
            ),
        ),
        ("POST", "/v1/analyze/trivy") => {
            let document = match parse_trivy(&request.body) {
                Ok(document) => document,
                Err(error) => return (400, error_json(&error.to_string())),
            };
            let result = TrivyFileResult::new("<api>".into(), document);
            (200, trivy_report::render_json_report(&[result]))
        }
        ("POST", "/v1/analyze/nessus") => {
            let document = match parse_nessus(&request.body) {
                Ok(document) => document,
                Err(error) => return (400, error_json(&error.to_string())),
            };
            let result = NessusFileResult::new("<api>".into(), document);
            (200, nessus_report::render_json_report(&[result]))
        }
        ("POST", "/v1/analyze/sigstore") => analyze_sigstore(&request.body),
        _ => (404, error_json("not found")),
    }
}

fn analyze_sigstore(body: &[u8]) -> (u16, String) {
    let Ok(document) = parse_json(body) else {
        return (400, error_json("invalid JSON"));
    };
    let Some(bundle) = document.get("bundle").and_then(JsonValue::as_str) else {
        return (400, error_json("bundle is required"));
    };
    let Ok(bundle) = decode_base64(bundle) else {
        return (400, error_json("bundle base64 is invalid"));
    };
    let artifact = match document.get("artifact").and_then(JsonValue::as_str) {
        Some(value) => match decode_base64(value) {
            Ok(data) => Some(data),
            Err(()) => return (400, error_json("artifact base64 is invalid")),
        },
        None => None,
    };
    let audit = match verify_sigstore_bundle(&bundle, artifact.as_deref()) {
        Ok(audit) => audit,
        Err(error) => return (400, error_json(&error.to_string())),
    };
    let result = SigstoreResult::new("<api>".into(), None, audit);
    (200, sigstore_report::render_json_report(&result))
}

fn decode_base64(value: &str) -> Result<Vec<u8>, ()> {
    let capacity = value
        .len()
        .checked_mul(3)
        .and_then(|value| value.checked_div(4))
        .and_then(|value| value.checked_add(3))
        .ok_or(())?;
    let mut output = vec![0_u8; capacity];
    let length = base64::decode_into(value.as_bytes(), &mut output).map_err(|_| ())?;
    output.truncate(length);
    Ok(output)
}

struct Request {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _value)| key.eq_ignore_ascii_case(name))
            .map(|(_key, value)| value.as_str())
    }
}

fn read_request(stream: &mut TcpStream, max_body: usize) -> Result<Request, u16> {
    let mut reader = BufReader::new(stream);
    let mut total = 0_usize;
    let mut line = String::new();
    if reader.read_line(&mut line).map_err(|_| 400_u16)? == 0 {
        return Err(400_u16);
    }
    total = total.saturating_add(line.len());
    let mut parts = line.split_whitespace();
    let method = parts.next().ok_or(400_u16)?.to_owned();
    let path = parts.next().ok_or(400_u16)?.to_owned();
    let version = parts.next().ok_or(400_u16)?;
    if parts.next().is_some()
        || method.is_empty()
        || !matches!(method.as_str(), "GET" | "POST")
        || path.len() > MAX_TARGET_BYTES
        || !matches!(version, "HTTP/1.0" | "HTTP/1.1")
    {
        return Err(400_u16);
    }
    let mut headers = Vec::new();
    loop {
        line.clear();
        if reader.read_line(&mut line).map_err(|_| 400_u16)? == 0 {
            return Err(400_u16);
        }
        total = total.saturating_add(line.len());
        if total > MAX_HEADER_BYTES {
            return Err(431_u16);
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        let Some((key, value)) = line.split_once(':') else {
            return Err(400_u16);
        };
        let key = key.trim().to_owned();
        let value = value.trim().to_owned();
        if key.is_empty() || key.len() > 64 || value.len() > 4_096 {
            return Err(400_u16);
        }
        headers.push((key, value));
    }
    let length = headers
        .iter()
        .find(|(key, _value)| key.eq_ignore_ascii_case("content-length"))
        .map(|(_key, value)| value.parse::<usize>().map_err(|_| 400_u16))
        .transpose()?
        .unwrap_or(0);
    if length > max_body {
        return Err(413_u16);
    }
    if method == "POST" && length == 0 {
        return Err(411_u16);
    }
    let mut body = vec![0_u8; length];
    if length > 0 {
        reader.read_exact(&mut body).map_err(|_| 400_u16)?;
    }
    Ok(Request {
        method,
        path,
        headers,
        body,
    })
}

fn respond(stream: &mut TcpStream, status: u16, body: &str) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        411 => "Length Required",
        413 => "Content Too Large",
        415 => "Unsupported Media Type",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        _ => "Error",
    };
    let retry = if status == 429 {
        "Retry-After: 60\r\n"
    } else {
        ""
    };
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{retry}Connection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes())?;
    stream.flush()
}

fn json_string(value: &str) -> String {
    let escaped = value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace(['\n', '\r'], " ");
    format!("\"{escaped}\"")
}

fn error_json(message: &str) -> String {
    let escaped = message
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace(['\n', '\r'], " ");
    format!("{{\"error\":\"{escaped}\"}}")
}

fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    let mut difference = left.len() ^ right.len();
    let length = left.len().max(right.len());
    for index in 0..length {
        let a = left.get(index).copied().unwrap_or(0);
        let b = right.get(index).copied().unwrap_or(0);
        difference |= usize::from(a ^ b);
    }
    difference == 0
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

    use super::constant_time_equal;

    #[test]
    fn compares_tokens_without_prefix_acceptance() {
        assert!(constant_time_equal(b"abcd", b"abcd"));
        assert!(!constant_time_equal(b"abcd", b"abce"));
        assert!(!constant_time_equal(b"abc", b"abcd"));
    }
}
