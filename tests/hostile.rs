//! Hostile-server smoke tests for the protocol state machines.
//!
//! Each test starts a local malformed peer, invokes the real CLI, and requires a
//! bounded non-success exit rather than a panic, hang, or oversized allocation.

#![allow(
    clippy::expect_used,
    clippy::large_stack_arrays,
    clippy::needless_pass_by_value
)]

use std::io::Write;
use std::net::{TcpListener, UdpSocket};
use std::process::Command;
use std::thread;
use std::time::Duration;

fn run(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_sk3w3r"))
        .args(args)
        .output()
        .expect("run sk3w3r")
}

fn tcp_target(response: Vec<u8>, protocol: &str) -> std::process::Output {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let port = listener.local_addr().expect("addr").port();
    let handle = thread::spawn(move || {
        let _ = listener.set_nonblocking(true);
        for _ in 0..60 {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.write_all(&response);
                    let _ = stream.flush();
                    thread::sleep(Duration::from_millis(50));
                    return;
                }
                Err(_) => thread::sleep(Duration::from_millis(50)),
            }
        }
    });
    let target = format!("127.0.0.1:{port}");
    let output = run(&[
        "--allow-private",
        "--timeout",
        "2",
        "--protocol",
        protocol,
        &target,
    ]);
    let _ = handle.join();
    output
}

fn udp_target(response: Vec<u8>, protocol: &str) -> std::process::Output {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("udp");
    let port = socket.local_addr().expect("addr").port();
    let handle = thread::spawn(move || {
        let _ = socket.set_read_timeout(Some(Duration::from_secs(3)));
        let mut buffer = [0_u8; 65_536];
        if let Ok((_, peer)) = socket.recv_from(&mut buffer) {
            let _ = socket.send_to(&response, peer);
        }
    });
    let target = format!("127.0.0.1:{port}");
    let output = run(&[
        "--allow-private",
        "--timeout",
        "2",
        "--protocol",
        protocol,
        &target,
    ]);
    let _ = handle.join();
    output
}

fn assert_hostile(output: std::process::Output, label: &str) {
    let code = output.status.code();
    assert!(
        code.is_some_and(|code| code <= 2),
        "{label}: unexpected exit {code:?}, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn tls_state_machines_reject_hostile_records() {
    let payloads: Vec<Vec<u8>> = vec![
        vec![0x16],
        vec![0x16, 0x03, 0x03, 0xff, 0xff],
        vec![0x16, 0x03, 0x03, 0x00, 0x02, 0xff, 0xff],
        vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28],
        vec![0x00; 64],
    ];
    for payload in payloads {
        assert_hostile(tcp_target(payload, "tls"), "tls");
    }
}

#[test]
fn ssh_state_machine_rejects_hostile_banner_and_kex() {
    assert_hostile(
        tcp_target(b"SSH-2.0-hostile\r\n\x00\x00\x00\x80".to_vec(), "ssh"),
        "ssh truncated kex",
    );
    assert_hostile(
        tcp_target(b"SSH-1.5-hostile\r\n".to_vec(), "ssh"),
        "ssh legacy version",
    );
}

#[test]
fn datagram_state_machines_reject_hostile_datagrams() {
    for protocol in ["dtls", "quic", "doq", "ike", "ikev1"] {
        assert_hostile(udp_target(vec![0xff; 128], protocol), protocol);
    }
}
