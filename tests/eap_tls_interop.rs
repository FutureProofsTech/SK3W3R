//! Real `IKEv2` EAP-TLS interoperability test.
//!
//! This test is ignored by default because it needs root, OpenSSL, NSS tools,
//! and a locally installed Libreswan (`ipsec pluto`). It configures a temporary
//! EAP-TLS responder on loopback, runs the release gate binary against it with
//! `--ike-eap-tls`, and requires a verified `IKE_AUTH` and EAP-TLS MSK.
//!
//! Run it explicitly with:
//!
//! ```text
//! sudo cargo test --offline --test eap_tls_interop -- --ignored --nocapture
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

const fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_sk3w3r")
}

fn temp_dir() -> PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let path = std::env::temp_dir().join(format!("sk3w3r-eap-tls-interop-{stamp}"));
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

fn tool_available(program: &str) -> bool {
    command_available("which", &[program])
}

fn is_root() -> bool {
    Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .is_some_and(|uid| uid.trim() == "0")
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

fn write(path: &Path, contents: &str) {
    fs::write(path, contents).expect("write file");
}

fn openssl(arguments: &[&str]) {
    run(Command::new("openssl").args(arguments));
}

#[test]
#[ignore = "requires root, OpenSSL, NSS tools, and Libreswan (ipsec pluto)"]
#[allow(clippy::too_many_lines)] // One explicit external-server setup.
fn ikev2_eap_tls_interop_with_libreswan() {
    if !command_available("ipsec", &["version"]) {
        eprintln!("skip: ipsec is not installed");
        return;
    }
    let version = Command::new("ipsec")
        .arg("version")
        .output()
        .expect("ipsec version");
    let version_text = String::from_utf8_lossy(&version.stdout);
    if !version_text.contains("Libreswan") {
        eprintln!("skip: this harness configures Libreswan, found: {version_text}");
        return;
    }
    if !is_root() {
        eprintln!("skip: root is required to start pluto");
        return;
    }
    for tool in ["openssl", "certutil", "pk12util"] {
        if !tool_available(tool) {
            eprintln!("skip: {tool} is not installed");
            return;
        }
    }
    if UdpSocket::bind("127.0.0.1:500").is_err() {
        eprintln!("skip: udp/500 is already in use (an IPsec daemon is running)");
        return;
    }

    let root = temp_dir();
    let nss = root.join("nss");
    fs::create_dir_all(&nss).expect("nss dir");
    let ca_key = root.join("ca.key");
    let ca = root.join("ca.pem");
    let server_key = root.join("server.key");
    let server_csr = root.join("server.csr");
    let server = root.join("server.pem");
    let server_ext = root.join("server.ext");
    let server_p12 = root.join("server.p12");
    let client_key = root.join("client.key");
    let client_csr = root.join("client.csr");
    let client = root.join("client.pem");
    let client_ext = root.join("client.ext");
    let config = root.join("ipsec.conf");
    let secrets = root.join("ipsec.secrets");
    let run_dir = root.join("run");
    fs::create_dir_all(&run_dir).expect("run dir");

    openssl(&[
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        ca_key.to_str().expect("path"),
        "-out",
        ca.to_str().expect("path"),
        "-days",
        "1",
        "-subj",
        "/CN=SK3W3R Test CA",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
    ]);
    openssl(&[
        "req",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        server_key.to_str().expect("path"),
        "-out",
        server_csr.to_str().expect("path"),
        "-subj",
        "/CN=server.example",
    ]);
    write(
        &server_ext,
        "subjectAltName=DNS:server.example,IP:127.0.0.1\nextendedKeyUsage=serverAuth\nkeyUsage=digitalSignature,keyEncipherment\n",
    );
    openssl(&[
        "x509",
        "-req",
        "-in",
        server_csr.to_str().expect("path"),
        "-CA",
        ca.to_str().expect("path"),
        "-CAkey",
        ca_key.to_str().expect("path"),
        "-CAcreateserial",
        "-out",
        server.to_str().expect("path"),
        "-days",
        "1",
        "-extfile",
        server_ext.to_str().expect("path"),
    ]);
    openssl(&[
        "req",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        client_key.to_str().expect("path"),
        "-out",
        client_csr.to_str().expect("path"),
        "-subj",
        "/CN=client.example",
    ]);
    write(
        &client_ext,
        "subjectAltName=DNS:client.example\nextendedKeyUsage=clientAuth\nkeyUsage=digitalSignature,keyEncipherment\n",
    );
    openssl(&[
        "x509",
        "-req",
        "-in",
        client_csr.to_str().expect("path"),
        "-CA",
        ca.to_str().expect("path"),
        "-CAkey",
        ca_key.to_str().expect("path"),
        "-CAcreateserial",
        "-out",
        client.to_str().expect("path"),
        "-days",
        "1",
        "-extfile",
        client_ext.to_str().expect("path"),
    ]);
    openssl(&[
        "pkcs12",
        "-export",
        "-in",
        server.to_str().expect("path"),
        "-inkey",
        server_key.to_str().expect("path"),
        "-certfile",
        ca.to_str().expect("path"),
        "-out",
        server_p12.to_str().expect("path"),
        "-passout",
        "pass:secret",
        "-name",
        "server",
    ]);

    run(Command::new("certutil").args([
        "-N",
        "-d",
        &format!("sql:{}", nss.display()),
        "--empty-password",
    ]));
    run(Command::new("certutil").args([
        "-A",
        "-d",
        &format!("sql:{}", nss.display()),
        "-n",
        "SK3W3R Test CA",
        "-t",
        "CT,C,C",
        "-i",
        ca.to_str().expect("path"),
    ]));
    run(Command::new("pk12util").args([
        "-d",
        &format!("sql:{}", nss.display()),
        "-i",
        server_p12.to_str().expect("path"),
        "-W",
        "secret",
    ]));

    write(&secrets, "");
    write(
        &config,
        "config setup\n    protostack=netkey\n\nconn eaptls\n    left=127.0.0.1\n    leftid=@server.example\n    leftcert=server\n    leftsendcert=always\n    leftauth=eaponly\n    leftautheap=tls\n    leftsubnet=0.0.0.0/0\n    right=%any\n    rightid=%fromcert\n    rightauth=eaponly\n    rightautheap=tls\n    rightca=\"CN=SK3W3R Test CA\"\n    rightsubnet=0.0.0.0/0\n    auto=add\n    fragmentation=yes\n    ikelifetime=1h\n    salifetime=1h\n",
    );

    let server_process = Command::new("ipsec")
        .args([
            "pluto",
            "--nofork",
            "--config",
            config.to_str().expect("path"),
            "--nssdir",
            nss.to_str().expect("path"),
            "--rundir",
            run_dir.to_str().expect("path"),
            "--secretsfile",
            secrets.to_str().expect("path"),
            "--stderrlog",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start pluto");
    let guard = ServerGuard(server_process);
    thread::sleep(Duration::from_secs(2));

    let target = "127.0.0.1:500";
    let output = Command::new(binary())
        .args([
            target,
            "--protocol",
            "ike",
            "--allow-private",
            "--ike-eap-tls",
            "--client-cert",
            client.to_str().expect("path"),
            "--client-key",
            client_key.to_str().expect("path"),
            "--ca-bundle",
            ca.to_str().expect("path"),
            "--timeout",
            "30",
        ])
        .output()
        .expect("client execution");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(0),
        "client failed\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        stdout.contains("auth=verified"),
        "missing verified auth marker: {stdout}"
    );
    assert!(
        stdout.contains("method=EAP-TLS"),
        "missing EAP-TLS marker: {stdout}"
    );
    assert!(!stderr.contains("IKE authentication failed"), "{stderr}");

    drop(guard);
    let _ = fs::remove_dir_all(&root);
}
