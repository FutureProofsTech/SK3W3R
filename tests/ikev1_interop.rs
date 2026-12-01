//! Real `IKEv1` PSK interoperability tests.
//!
//! These tests are ignored by default because they need root, a locally
//! installed Libreswan (`ipsec pluto`), and a free UDP port 500. They configure
//! a temporary responder and exercise Main Mode, Quick Mode, and Aggressive
//! Mode with the release binary.
//!
//! Run explicitly with:
//!
//! ```text
//! sudo cargo test --offline --test ikev1_interop -- --ignored --nocapture
//! ```

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

use std::fs::{self, File};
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
    let path = std::env::temp_dir().join(format!("sk3w3r-ikev1-interop-{stamp}"));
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

fn is_root() -> bool {
    Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .is_some_and(|uid| uid.trim() == "0")
}

fn port_is_free() -> bool {
    UdpSocket::bind("127.0.0.1:500").is_ok()
}

fn wait_for_port() {
    for _ in 0..40 {
        if !port_is_free() {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("pluto did not bind udp/500");
}

fn wait_for_free_port() {
    for _ in 0..40 {
        if port_is_free() {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("udp/500 did not become free");
}

struct ServerGuard {
    child: Child,
    log: PathBuf,
}

impl Drop for ServerGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start_pluto(config: &Path, secrets: &Path, run_dir: &Path, log: &Path) -> ServerGuard {
    fs::create_dir_all(run_dir).expect("run dir");
    let stderr = File::create(log).expect("log file");
    let child = Command::new("ipsec")
        .args([
            "pluto",
            "--nofork",
            "--config",
            config.to_str().expect("config path"),
            "--secretsfile",
            secrets.to_str().expect("secrets path"),
            "--rundir",
            run_dir.to_str().expect("run dir"),
            "--stderrlog",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::from(stderr))
        .spawn()
        .expect("start pluto");
    wait_for_port();
    ServerGuard {
        child,
        log: log.to_path_buf(),
    }
}

fn write(path: &Path, contents: &str) {
    fs::write(path, contents).expect("write file");
}

fn run_client(psk_file: &Path, aggressive: bool) -> Output {
    let mut command = Command::new(binary());
    command.args([
        "127.0.0.1:500",
        "--protocol",
        "ikev1",
        "--allow-private",
        "--ike-psk-file",
        psk_file.to_str().expect("psk path"),
        "--ike-id",
        "127.0.0.1",
        "--timeout",
        "15",
    ]);
    if aggressive {
        command.arg("--ikev1-aggressive");
    }
    command.output().expect("client execution")
}

fn check_case(root: &Path, aggressive: bool) {
    let name = if aggressive { "aggressive" } else { "main" };
    let config = root.join(format!("ipsec-{name}.conf"));
    let secrets = root.join(format!("ipsec-{name}.secrets"));
    let run_dir = root.join(format!("run-{name}"));
    let log = root.join(format!("pluto-{name}.log"));
    let psk = root.join("psk.txt");
    write(&psk, "secret");
    write(&secrets, "%any %any : PSK \"secret\"\n");
    write(
        &config,
        &format!(
            "config setup\n    protostack=netkey\n    ikev1-policy=accept\n    uniqueids=no\n\nconn ikev1psk\n    left=127.0.0.1\n    leftid=127.0.0.1\n    leftsubnet=0.0.0.0/0\n    right=%any\n    rightid=127.0.0.1\n    rightsubnet=0.0.0.0/0\n    keyexchange=ikev1\n    authby=secret\n    aggressive={}\n    ike=aes128-sha1;modp2048\n    phase2alg=aes128-sha1\n    pfs=no\n    auto=add\n    ikelifetime=1h\n    salifetime=1h\n",
            if aggressive { "yes" } else { "no" }
        ),
    );
    let guard = start_pluto(&config, &secrets, &run_dir, &log);
    let output = run_client(&psk, aggressive);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let expected_exchange = if aggressive {
        "exchange=4"
    } else {
        "exchange=2"
    };
    assert_eq!(
        output.status.code(),
        Some(0),
        "{name} client failed\nstdout: {stdout}\nstderr: {stderr}\nlog: {}",
        fs::read_to_string(&guard.log).unwrap_or_default()
    );
    for marker in [
        expected_exchange,
        "auth=verified",
        "method=PSK",
        "phase2=verified",
    ] {
        assert!(
            stdout.contains(marker),
            "{name} missing {marker}\nstdout: {stdout}\nlog: {}",
            fs::read_to_string(&guard.log).unwrap_or_default()
        );
    }
    drop(guard);
    wait_for_free_port();
}

#[test]
#[ignore = "requires root, Libreswan (ipsec pluto), and a free udp/500"]
fn ikev1_psk_main_aggressive_and_quick_mode_interop_with_libreswan() {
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
    if !port_is_free() {
        eprintln!("skip: udp/500 is already in use (an IPsec daemon is running)");
        return;
    }

    let root = temp_dir();
    check_case(&root, false);
    check_case(&root, true);
}
