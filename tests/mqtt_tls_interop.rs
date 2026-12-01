//! Real MQTT-over-TLS interoperability test.
//!
//! This test is ignored by default because it needs OpenSSL and Python 3. It
//! creates a temporary CA and server certificate, runs a Python TLS server
//! that speaks MQTT `CONNACK`, and requires the binary to complete the TLS
//! handshake and MQTT inventory.
//!
//! Run explicitly with:
//!
//! ```text
//! cargo test --offline --test mqtt_tls_interop -- --ignored --nocapture
//! ```

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const PORT: u16 = 18_883;

const fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_sk3w3r")
}

fn temp_dir() -> PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let path = std::env::temp_dir().join(format!("sk3w3r-mqtt-tls-{stamp}"));
    fs::create_dir_all(&path).expect("temp dir");
    path
}

fn command_available(program: &str, arguments: &[&str]) -> bool {
    Command::new(program)
        .args(arguments)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

fn run(command: &mut Command) {
    let output: Output = command.output().expect("command execution");
    assert!(
        output.status.success(),
        "command failed: {:?}\nstdout: {}\nstderr: {}",
        command,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

struct ServerGuard(Child);

impl Drop for ServerGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn wait_for_port(server: &mut Child) {
    for _ in 0..100 {
        if TcpListener::bind(("127.0.0.1", PORT)).is_err() {
            return;
        }
        if let Ok(Some(status)) = server.try_wait() {
            panic!("MQTT TLS server exited early: {status}");
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("MQTT TLS server did not bind port {PORT}");
}

fn write(path: &Path, contents: &str) {
    fs::write(path, contents).expect("write");
}

#[test]
#[ignore = "requires OpenSSL, Python 3, and a free TCP port 18883"]
#[allow(clippy::too_many_lines)] // One explicit external-server setup.
fn mqtt_tls_inventory_with_python_openssl_server() {
    if !command_available("openssl", &["version"]) {
        eprintln!("skip: openssl is not installed");
        return;
    }
    if !command_available("python3", &["--version"]) {
        eprintln!("skip: python3 is not installed");
        return;
    }
    let root = temp_dir();
    let ca_key = root.join("ca.key");
    let ca = root.join("ca.pem");
    let server_key = root.join("server.key");
    let server_csr = root.join("server.csr");
    let server = root.join("server.pem");
    let server_ext = root.join("server.ext");
    run(Command::new("openssl").args([
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        ca_key.to_str().expect("ca key"),
        "-out",
        ca.to_str().expect("ca"),
        "-days",
        "1",
        "-subj",
        "/CN=MQTT Test CA",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
    ]));
    run(Command::new("openssl").args([
        "req",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        server_key.to_str().expect("server key"),
        "-out",
        server_csr.to_str().expect("server csr"),
        "-subj",
        "/CN=localhost",
    ]));
    write(
        &server_ext,
        "subjectAltName=DNS:localhost,IP:127.0.0.1\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n",
    );
    run(Command::new("openssl").args([
        "x509",
        "-req",
        "-in",
        server_csr.to_str().expect("server csr"),
        "-CA",
        ca.to_str().expect("ca"),
        "-CAkey",
        ca_key.to_str().expect("ca key"),
        "-CAcreateserial",
        "-out",
        server.to_str().expect("server"),
        "-days",
        "1",
        "-extfile",
        server_ext.to_str().expect("ext"),
    ]));
    let script = root.join("server.py");
    write(
        &script,
        &format!(
            "import socket, ssl\nctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)\nctx.load_cert_chain({server:?}, {key:?})\ns = socket.socket()\ns.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\ns.bind(('127.0.0.1', {PORT}))\ns.listen(1)\nc, _ = s.accept()\nc = ctx.wrap_socket(c, server_side=True)\ndata = c.recv(128)\nassert data[:1] == b'\\x10', data\nc.sendall(bytes([0x20, 0x02, 0x01, 0x00]))\nc.close()\ns.close()\n",
            server = server.to_str().expect("server"),
            key = server_key.to_str().expect("key"),
        ),
    );
    let mut server_process = Command::new("python3")
        .arg(&script)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start MQTT TLS server");
    wait_for_port(&mut server_process);
    let guard = ServerGuard(server_process);
    let output = Command::new(binary())
        .args([
            &format!("localhost:{PORT}"),
            "--protocol",
            "mqtts",
            "--ca-bundle",
            ca.to_str().expect("ca"),
            "--allow-private",
            "--timeout",
            "10",
        ])
        .output()
        .expect("client execution");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(0),
        "MQTT TLS client failed\nstdout: {stdout}\nstderr: {stderr}"
    );
    for marker in [
        "service=mqtt transport=tls",
        "protocol=MQTT 3.1.1",
        "code=0",
        "session_present=true",
    ] {
        assert!(
            stdout.contains(marker),
            "missing {marker}\nstdout: {stdout}"
        );
    }
    drop(guard);
}
