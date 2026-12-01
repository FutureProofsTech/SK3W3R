//! Real `DTLS` 1.3 interoperability test against Pion DTLS.
//!
//! This test is ignored by default because it needs Go, network access to
//! fetch `github.com/pion/dtls/v4`, and a free UDP port. It builds a small
//! DTLS 1.3 server with certificate authentication, then requires the release
//! binary to complete the handshake through a cookie `HelloRetryRequest`.
//!
//! Run explicitly with:
//!
//! ```text
//! cargo test --offline --test dtls13_interop -- --ignored --nocapture
//! ```

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

use std::fs;
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const PORT: u16 = 14_443;

const fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_sk3w3r")
}

fn temp_dir() -> PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let path = std::env::temp_dir().join(format!("sk3w3r-dtls13-interop-{stamp}"));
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

fn port_is_free() -> bool {
    UdpSocket::bind(("127.0.0.1", PORT)).is_ok()
}

fn wait_for_port(server: &mut Child) {
    for _ in 0..200 {
        if !port_is_free() {
            return;
        }
        if let Ok(Some(status)) = server.try_wait() {
            panic!("DTLS 1.3 server exited early: {status}");
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("DTLS 1.3 server did not bind udp/{PORT}");
}

struct ServerGuard(Child);

impl Drop for ServerGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn write(path: &Path, contents: &str) {
    fs::write(path, contents).expect("write file");
}

fn run_go(module: &Path, arguments: &[&str]) -> Output {
    Command::new("go")
        .args(arguments)
        .current_dir(module)
        .env("GOWORK", "off")
        .output()
        .expect("go execution")
}

#[test]
#[ignore = "requires Go, network access for pion/dtls/v4, and a free udp/14443"]
#[allow(clippy::too_many_lines)] // One explicit external-server setup.
fn dtls13_handshake_with_pion_hrr_and_certificate_auth() {
    if !command_available("go", &["version"]) {
        eprintln!("skip: go is not installed");
        return;
    }
    if !port_is_free() {
        eprintln!("skip: udp/{PORT} is already in use");
        return;
    }
    let module = temp_dir();
    write(
        &module.join("go.mod"),
        "module dtls13interop\n\ngo 1.24\n\nrequire github.com/pion/dtls/v4 v4.0.2\n",
    );
    write(
        &module.join("main.go"),
        r#"package main

import (
    "fmt"
    "net"
    "time"

    "github.com/pion/dtls/v4"
    "github.com/pion/dtls/v4/pkg/crypto/selfsign"
    "github.com/pion/dtls/v4/pkg/protocol"
)

func main() {
    certificate, err := selfsign.GenerateSelfSigned()
    if err != nil { panic(err) }
    address := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 14443}
    listener, err := dtls.ListenAddr("udp", address,
        dtls.WithCertificates(certificate),
        dtls.WithMinVersion(protocol.Version1_3),
    )
    if err != nil { panic(err) }
    fmt.Println("listening")
    for {
        connection, err := listener.Accept()
        if err != nil { continue }
        fmt.Println("accepted")
        go func(conn net.Conn) {
            defer conn.Close()
            _ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
            buffer := make([]byte, 64)
            _, _ = conn.Read(buffer)
            _, _ = conn.Write([]byte("ok"))
        }(connection)
    }
}
"#,
    );
    let tidy = run_go(&module, &["mod", "tidy"]);
    if !tidy.status.success() {
        eprintln!(
            "skip: go mod tidy failed (network unavailable?)\n{}",
            String::from_utf8_lossy(&tidy.stderr)
        );
        return;
    }
    let build = run_go(&module, &["build", "-o", "server", "."]);
    assert!(
        build.status.success(),
        "go build failed: {}",
        String::from_utf8_lossy(&build.stderr)
    );
    let mut server = Command::new(module.join("server"))
        .current_dir(&module)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("start DTLS 1.3 server");
    wait_for_port(&mut server);
    let guard = ServerGuard(server);
    let output = Command::new(binary())
        .args([
            &format!("127.0.0.1:{PORT}"),
            "--protocol",
            "dtls",
            "--dtls13",
            "--allow-private",
            "--timeout",
            "15",
        ])
        .output()
        .expect("client execution");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(0),
        "DTLS 1.3 client failed\nstdout: {stdout}\nstderr: {stderr}"
    );
    for marker in [
        "version=0xfefc",
        "cipher=0x1301",
        "certs=1",
        "cookie=true",
        "finished=true",
        "client_finished=true",
    ] {
        assert!(
            stdout.contains(marker),
            "missing {marker}\nstdout: {stdout}"
        );
    }
    drop(guard);
}
