//! End-to-end binary tests against local servers and real fixtures.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

use std::fs;
use std::io::{BufRead, Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_sk3w3r")
}

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

fn base64_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::with_capacity(data.len().saturating_mul(4).div_ceil(3));
    for chunk in data.chunks(3) {
        let first = u32::from(chunk[0]);
        let second = u32::from(*chunk.get(1).unwrap_or(&0));
        let third = u32::from(*chunk.get(2).unwrap_or(&0));
        let combined = first
            .wrapping_shl(16)
            .wrapping_add(second.wrapping_shl(8))
            .wrapping_add(third);
        output.push(char::from(
            ALPHABET[usize::try_from((combined >> 18) & 0x3f).unwrap_or(0)],
        ));
        output.push(char::from(
            ALPHABET[usize::try_from((combined >> 12) & 0x3f).unwrap_or(0)],
        ));
        if chunk.len() > 1 {
            output.push(char::from(
                ALPHABET[usize::try_from((combined >> 6) & 0x3f).unwrap_or(0)],
            ));
        } else {
            output.push('=');
        }
        if chunk.len() > 2 {
            output.push(char::from(
                ALPHABET[usize::try_from(combined & 0x3f).unwrap_or(0)],
            ));
        } else {
            output.push('=');
        }
    }
    output
}

fn temp_dir() -> PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let path = std::env::temp_dir().join(format!("sk3w3r-e2e-{stamp}"));
    fs::create_dir(&path).expect("temp dir");
    path
}

fn run(args: &[&str]) -> Output {
    Command::new(binary())
        .args(args)
        .output()
        .expect("binary execution")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn b64url(input: &[u8]) -> String {
    let mut output = vec![0_u8; input.len().saturating_mul(2).saturating_add(8)];
    let length = sk3w3r_core::encoding::base64::encode_into(input, &mut output).expect("base64");
    output.truncate(length);
    String::from_utf8(output)
        .expect("utf8")
        .replace('+', "-")
        .replace('/', "_")
        .trim_end_matches('=')
        .to_owned()
}

#[test]
fn pdl_probe_against_real_local_tcp_server() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let port = listener.local_addr().expect("address").port();
    let server = thread::spawn(move || {
        let (mut stream, _peer) = listener.accept().expect("accept");
        let mut request = [0_u8; 7];
        stream.read_exact(&mut request).expect("request");
        assert_eq!(&request, b"HELLO\r\n");
        stream.write_all(b"OK WEAK banner").expect("response");
    });
    let root = temp_dir();
    let descriptor = root.join("demo.pdl.json");
    fs::write(
        &descriptor,
        r#"{
          "id": "demo",
          "name": "Demo banner",
          "transport": "tcp",
          "steps": [
            {"send": {"text": "HELLO\r\n"},
             "expect": {"prefix": "OK", "max_bytes": 128}}
          ],
          "extract": [{"name": "banner", "kind": "text", "max_bytes": 64}],
          "findings": [{"code": "demo_weak", "severity": "medium",
                        "when": {"contains": "WEAK"}, "detail": "weak demo banner"}]
        }"#,
    )
    .expect("descriptor");
    let output = run(&[
        "--pdl-file",
        descriptor.to_str().expect("path"),
        "--pdl-port",
        &port.to_string(),
        "--allow-private",
        "127.0.0.1",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let output = stdout(&output);
    assert!(output.contains("pdl id=demo"), "{output}");
    assert!(output.contains("banner=OK WEAK banner (text)"), "{output}");
    assert!(output.contains("demo_weak"), "{output}");
    server.join().expect("server");
    fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn pdl_udp_probe_against_real_local_server() {
    let server = UdpSocket::bind("127.0.0.1:0").expect("udp server");
    let port = server.local_addr().expect("address").port();
    let server_thread = thread::spawn(move || {
        let mut request = [0_u8; 64];
        let (count, peer) = server.recv_from(&mut request).expect("request");
        assert_eq!(&request[..count], b"PING\r\n");
        server.send_to(b"PONG WEAK udp", peer).expect("response");
    });
    let root = temp_dir();
    let descriptor = root.join("udp.pdl.json");
    fs::write(
        &descriptor,
        r#"{
          "id": "udp-demo",
          "name": "UDP demo",
          "transport": "udp",
          "steps": [
            {"send": {"text": "PING\r\n"},
             "expect": {"prefix": "PONG", "max_bytes": 64}}
          ],
          "extract": [{"name": "banner", "kind": "text", "max_bytes": 32}],
          "findings": [{"code": "udp_weak", "severity": "medium",
                        "when": {"contains": "WEAK"}, "detail": "weak UDP banner"}]
        }"#,
    )
    .expect("descriptor");
    let output = run(&[
        "--pdl-file",
        descriptor.to_str().expect("path"),
        "--pdl-port",
        &port.to_string(),
        "--allow-private",
        "127.0.0.1",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let output = stdout(&output);
    assert!(output.contains("transport=udp"), "{output}");
    assert!(output.contains("banner=PONG WEAK udp (text)"), "{output}");
    assert!(output.contains("udp_weak"), "{output}");
    server_thread.join().expect("server");
    fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn encrypted_zip_is_explicitly_rejected_with_evidence() {
    let output = run(&[
        "--archive-file",
        fixture("encrypted.zip").to_str().expect("path"),
        "--format",
        "json",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let json = stdout(&output);
    assert!(json.contains("\"encrypted_entries\":1"), "{json}");
    assert!(
        json.contains("encrypted entry rejected: secret.txt"),
        "{json}"
    );
}

#[test]
fn archive_scan_reports_real_fixture_evidence() {
    let path = fixture("evidence.tar.gz");
    let output = run(&[
        "--archive-file",
        path.to_str().expect("path"),
        "--no-system-roots",
        "--format",
        "json",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let json = stdout(&output);
    assert!(json.contains("\"format\":\"tar.gz\""), "{json}");
    assert!(
        json.contains("\"subject_cn\":\"fixture.example\""),
        "{json}"
    );
    assert!(json.contains("host_weak_ssh_cipher"), "{json}");
}

#[test]
fn host_audit_reports_nginx_apache_haproxy_tls_policy() {
    let root = temp_dir();
    fs::write(
        root.join("gateway.conf"),
        "\
ssl_protocols TLSv1 TLSv1.2;
ssl_ciphers HIGH:RC4:!aNULL;
ssl_prefer_server_ciphers off;
SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1
SSLCipherSuite 3DES
ssl-min-ver TLSv1.1
TLSVerify=no
ssl-default-bind-options force-tlsv10
",
    )
    .expect("config");
    let output = run(&[
        "--host-audit",
        root.to_str().expect("path"),
        "--no-system-roots",
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("configs=1"), "{text}");
    assert!(text.contains("host_weak_tls_min"), "{text}");
    assert!(text.contains("host_weak_openssl_cipher"), "{text}");
    assert!(text.contains("host_no_server_cipher_preference"), "{text}");
    assert!(text.contains("host_tls_verify_disabled"), "{text}");
    assert!(text.contains("host_forced_legacy_tls"), "{text}");
    fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn bom_merge_deduplicates_and_reports_conflicts() {
    let root = temp_dir();
    let first = root.join("first.json");
    let second = root.join("second.json");
    fs::write(
        &first,
        r#"{"bomFormat":"CycloneDX","specVersion":"1.6","components":[
          {"type":"library","bom-ref":"x","name":"one"}]}"#,
    )
    .expect("first");
    fs::write(
        &second,
        r#"{"bomFormat":"CycloneDX","specVersion":"1.7","components":[
          {"type":"library","bom-ref":"x","name":"one"},
          {"type":"library","bom-ref":"y","name":"two"}]}"#,
    )
    .expect("second");
    let output = run(&[
        "--merge-file",
        first.to_str().expect("path"),
        "--merge-file",
        second.to_str().expect("path"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("merged inputs=2 components=2"), "{text}");
    assert!(text.contains("duplicates=1"), "{text}");
    assert!(text.contains("conflicts=0"), "{text}");
    assert!(text.contains("first.json"), "{text}");
    assert!(text.contains("second.json"), "{text}");

    fs::write(
        &second,
        r#"{"bomFormat":"CycloneDX","specVersion":"1.6","components":[
          {"type":"library","bom-ref":"x","name":"different"}]}"#,
    )
    .expect("conflict");
    let output = run(&[
        "--merge-file",
        first.to_str().expect("path"),
        "--merge-file",
        second.to_str().expect("path"),
        "--fail-on",
        "medium",
    ]);
    assert_eq!(output.status.code(), Some(1), "stderr: {}", stderr(&output));
    fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn cms_detached_verification_reports_valid_and_tampered_content() {
    let output = run(&[
        "--cms-signature-file",
        fixture("cms_rsa_sig.der").to_str().expect("signature"),
        "--cms-data-file",
        fixture("cms_data.txt").to_str().expect("data"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("verify=verified"), "{text}");
    assert!(text.contains("signers=1"), "{text}");

    let root = temp_dir();
    let tampered = root.join("tampered.txt");
    fs::write(&tampered, b"tampered cms data").expect("tampered");
    let output = run(&[
        "--cms-signature-file",
        fixture("cms_rsa_sig.der").to_str().expect("signature"),
        "--cms-data-file",
        tampered.to_str().expect("data"),
        "--fail-on",
        "high",
    ]);
    assert_eq!(output.status.code(), Some(1), "stderr: {}", stderr(&output));
    assert!(stdout(&output).contains("verify=failed"));
    fs::remove_dir_all(root).expect("cleanup");
}

#[test]
#[allow(clippy::too_many_lines)]
fn sigstore_bundle_verification_binds_artifact_and_signature() {
    if Command::new("openssl").arg("version").output().is_err() {
        return;
    }
    let root = temp_dir();
    let key = root.join("key.pem");
    let cert = root.join("cert.der");
    let artifact = root.join("artifact.txt");
    let digest = root.join("digest.bin");
    let signature = root.join("signature.der");
    fs::write(&artifact, b"sigstore test artifact\n").expect("artifact");
    let generated = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            key.to_str().expect("key"),
            "-out",
            cert.to_str().expect("cert"),
            "-outform",
            "DER",
            "-days",
            "1",
            "-subj",
            "/CN=sigstore-test",
        ])
        .output()
        .expect("openssl req");
    assert!(
        generated.status.success(),
        "openssl stderr: {}",
        String::from_utf8_lossy(&generated.stderr)
    );
    let digest_output = Command::new("openssl")
        .args([
            "dgst",
            "-sha256",
            "-binary",
            "-out",
            digest.to_str().expect("digest"),
            artifact.to_str().expect("artifact"),
        ])
        .output()
        .expect("openssl dgst");
    assert!(digest_output.status.success());
    let signature_output = Command::new("openssl")
        .args([
            "pkeyutl",
            "-sign",
            "-inkey",
            key.to_str().expect("key"),
            "-rawin",
            "-digest",
            "sha256",
            "-in",
            artifact.to_str().expect("artifact"),
            "-out",
            signature.to_str().expect("signature"),
        ])
        .output()
        .expect("openssl pkeyutl");
    assert!(
        signature_output.status.success(),
        "openssl stderr: {}",
        String::from_utf8_lossy(&signature_output.stderr)
    );
    let cert_bytes = fs::read(&cert).expect("cert");
    let digest_bytes = fs::read(&digest).expect("digest");
    let signature_bytes = fs::read(&signature).expect("signature");
    let bundle = format!(
        "{{\"mediaType\":\"application/vnd.dev.sigstore.bundle+json;version=0.1\",\"verificationMaterial\":{{\"certificate\":{{\"rawBytes\":\"{}\"}}}},\"messageSignature\":{{\"messageDigest\":{{\"algorithm\":\"SHA2_256\",\"digest\":\"{}\"}},\"signature\":\"{}\"}}}}",
        base64_encode(&cert_bytes),
        base64_encode(&digest_bytes),
        base64_encode(&signature_bytes)
    );
    let bundle_path = root.join("bundle.json");
    fs::write(&bundle_path, bundle.as_bytes()).expect("bundle");
    let output = run(&[
        "--sigstore-bundle",
        bundle_path.to_str().expect("bundle"),
        "--sigstore-artifact",
        artifact.to_str().expect("artifact"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("signature=verified"), "{text}");
    assert!(text.contains("artifact_match=yes"), "{text}");
    assert!(text.contains("cn=sigstore-test"), "{text}");

    let tampered = root.join("tampered.txt");
    fs::write(&tampered, b"tampered artifact\n").expect("tampered");
    let output = run(&[
        "--sigstore-bundle",
        bundle_path.to_str().expect("bundle"),
        "--sigstore-artifact",
        tampered.to_str().expect("artifact"),
        "--fail-on",
        "high",
    ]);
    assert_eq!(output.status.code(), Some(1), "stderr: {}", stderr(&output));
    assert!(stdout(&output).contains("sigstore_digest_mismatch"));

    let mut broken_signature = signature_bytes;
    if let Some(byte) = broken_signature.last_mut() {
        *byte ^= 1;
    }
    let broken_bundle = format!(
        "{{\"verificationMaterial\":{{\"certificate\":{{\"rawBytes\":\"{}\"}}}},\"messageSignature\":{{\"messageDigest\":{{\"algorithm\":\"SHA2_256\",\"digest\":\"{}\"}},\"signature\":\"{}\"}}}}",
        base64_encode(&cert_bytes),
        base64_encode(&digest_bytes),
        base64_encode(&broken_signature)
    );
    let broken_path = root.join("broken.json");
    fs::write(&broken_path, broken_bundle.as_bytes()).expect("broken bundle");
    let output = run(&[
        "--sigstore-bundle",
        broken_path.to_str().expect("bundle"),
        "--sigstore-artifact",
        artifact.to_str().expect("artifact"),
        "--fail-on",
        "high",
    ]);
    assert_eq!(output.status.code(), Some(1), "stderr: {}", stderr(&output));
    assert!(stdout(&output).contains("signature=failed"));
    assert!(stdout(&output).contains("sigstore_signature_invalid"));
    fs::remove_dir_all(root).expect("cleanup");
}

#[test]
#[allow(clippy::too_many_lines)]
fn oci_attestation_binds_manifest_digest() {
    if Command::new("openssl").arg("version").output().is_err() {
        return;
    }
    let root = temp_dir();
    let index = fs::read_to_string(fixture("oci-layout").join("index.json")).expect("index");
    let digest = index
        .split("sha256:")
        .nth(1)
        .and_then(|tail| tail.split('"').next())
        .expect("digest")
        .to_owned();
    let key = root.join("key.pem");
    let cert = root.join("cert.der");
    let generated = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            key.to_str().expect("key"),
            "-out",
            cert.to_str().expect("cert"),
            "-outform",
            "DER",
            "-days",
            "1",
            "-subj",
            "/CN=oci-attestation",
        ])
        .output()
        .expect("openssl req");
    assert!(generated.status.success());
    let payload_type = "application/vnd.in-toto+json";
    let statement = format!(
        "{{\"_type\":\"https://in-toto.io/Statement/v0.1\",\"subject\":[{{\"name\":\"image\",\"digest\":{{\"sha256\":\"{digest}\"}}}}],\"predicateType\":\"https://slsa.dev/provenance/v0.2\",\"predicate\":{{}}}}"
    );
    let mut pae = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        statement.len()
    )
    .into_bytes();
    pae.extend_from_slice(statement.as_bytes());
    let pae_path = root.join("pae.bin");
    fs::write(&pae_path, &pae).expect("pae");
    let signature_path = root.join("sig.der");
    let signed = Command::new("openssl")
        .args([
            "pkeyutl",
            "-sign",
            "-inkey",
            key.to_str().expect("key"),
            "-rawin",
            "-digest",
            "sha256",
            "-in",
            pae_path.to_str().expect("pae"),
            "-out",
            signature_path.to_str().expect("signature"),
        ])
        .output()
        .expect("openssl pkeyutl");
    assert!(signed.status.success());
    let cert_bytes = fs::read(&cert).expect("cert");
    let signature_bytes = fs::read(&signature_path).expect("signature");
    let bundle = format!(
        "{{\"verificationMaterial\":{{\"certificate\":{{\"rawBytes\":\"{}\"}}}},\"dsseEnvelope\":{{\"payloadType\":\"{payload_type}\",\"payload\":\"{}\",\"signatures\":[{{\"sig\":\"{}\"}}]}}}}",
        base64_encode(&cert_bytes),
        base64_encode(statement.as_bytes()),
        base64_encode(&signature_bytes)
    );
    let bundle_path = root.join("bundle.json");
    fs::write(&bundle_path, bundle.as_bytes()).expect("bundle");
    let output = run(&[
        "--oci-attestation",
        fixture("oci-layout").to_str().expect("layout"),
        "--sigstore-bundle",
        bundle_path.to_str().expect("bundle"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("signature=verified"), "{text}");
    assert!(text.contains("manifests=1"), "{text}");
    assert!(text.contains("matched=1"), "{text}");
    assert!(text.contains(&digest), "{text}");

    let bad_statement = statement.replace(&digest, &"0".repeat(64));
    let mut bad_pae = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        bad_statement.len()
    )
    .into_bytes();
    bad_pae.extend_from_slice(bad_statement.as_bytes());
    fs::write(&pae_path, &bad_pae).expect("pae");
    let signed = Command::new("openssl")
        .args([
            "pkeyutl",
            "-sign",
            "-inkey",
            key.to_str().expect("key"),
            "-rawin",
            "-digest",
            "sha256",
            "-in",
            pae_path.to_str().expect("pae"),
            "-out",
            signature_path.to_str().expect("signature"),
        ])
        .output()
        .expect("openssl pkeyutl");
    assert!(signed.status.success());
    let signature_bytes = fs::read(&signature_path).expect("signature");
    let bad_bundle = format!(
        "{{\"verificationMaterial\":{{\"certificate\":{{\"rawBytes\":\"{}\"}}}},\"dsseEnvelope\":{{\"payloadType\":\"{payload_type}\",\"payload\":\"{}\",\"signatures\":[{{\"sig\":\"{}\"}}]}}}}",
        base64_encode(&cert_bytes),
        base64_encode(bad_statement.as_bytes()),
        base64_encode(&signature_bytes)
    );
    let bad_path = root.join("bad.json");
    fs::write(&bad_path, bad_bundle.as_bytes()).expect("bad bundle");
    let output = run(&[
        "--oci-attestation",
        fixture("oci-layout").to_str().expect("layout"),
        "--sigstore-bundle",
        bad_path.to_str().expect("bundle"),
        "--fail-on",
        "high",
    ]);
    assert_eq!(output.status.code(), Some(1), "stderr: {}", stderr(&output));
    assert!(stdout(&output).contains("matched=0"));
    fs::remove_dir_all(root).expect("cleanup");
}

#[test]
#[allow(clippy::too_many_lines)]
fn sigstore_dsse_attestation_binds_subject_digest() {
    if Command::new("openssl").arg("version").output().is_err() {
        return;
    }
    let root = temp_dir();
    let key = root.join("key.pem");
    let cert = root.join("cert.der");
    let artifact = root.join("artifact.bin");
    fs::write(&artifact, b"attestation artifact\n").expect("artifact");
    let generated = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            key.to_str().expect("key"),
            "-out",
            cert.to_str().expect("cert"),
            "-outform",
            "DER",
            "-days",
            "1",
            "-subj",
            "/CN=dsse-test",
        ])
        .output()
        .expect("openssl req");
    assert!(generated.status.success());
    let hash_output = Command::new("openssl")
        .args(["dgst", "-sha256", artifact.to_str().expect("artifact")])
        .output()
        .expect("openssl dgst");
    let hash_text = String::from_utf8_lossy(&hash_output.stdout);
    let hash = hash_text
        .split("= ")
        .nth(1)
        .expect("hash")
        .trim()
        .to_owned();
    let payload_type = "application/vnd.in-toto+json";
    let statement = format!(
        "{{\"_type\":\"https://in-toto.io/Statement/v0.1\",\"subject\":[{{\"name\":\"artifact.bin\",\"digest\":{{\"sha256\":\"{hash}\"}}}}],\"predicateType\":\"https://slsa.dev/provenance/v0.2\",\"predicate\":{{}}}}"
    );
    let mut pae = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        statement.len()
    )
    .into_bytes();
    pae.extend_from_slice(statement.as_bytes());
    let pae_path = root.join("pae.bin");
    fs::write(&pae_path, &pae).expect("pae");
    let signature_path = root.join("sig.der");
    let signed = Command::new("openssl")
        .args([
            "pkeyutl",
            "-sign",
            "-inkey",
            key.to_str().expect("key"),
            "-rawin",
            "-digest",
            "sha256",
            "-in",
            pae_path.to_str().expect("pae"),
            "-out",
            signature_path.to_str().expect("signature"),
        ])
        .output()
        .expect("openssl pkeyutl");
    assert!(signed.status.success());
    let cert_bytes = fs::read(&cert).expect("cert");
    let signature_bytes = fs::read(&signature_path).expect("signature");
    let bundle = format!(
        "{{\"verificationMaterial\":{{\"certificate\":{{\"rawBytes\":\"{}\"}}}},\"dsseEnvelope\":{{\"payloadType\":\"{payload_type}\",\"payload\":\"{}\",\"signatures\":[{{\"sig\":\"{}\"}}]}}}}",
        base64_encode(&cert_bytes),
        base64_encode(statement.as_bytes()),
        base64_encode(&signature_bytes)
    );
    let bundle_path = root.join("dsse.json");
    fs::write(&bundle_path, bundle.as_bytes()).expect("bundle");
    let output = run(&[
        "--sigstore-bundle",
        bundle_path.to_str().expect("bundle"),
        "--sigstore-artifact",
        artifact.to_str().expect("artifact"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(
        text.contains("payload=application/vnd.in-toto+json"),
        "{text}"
    );
    assert!(text.contains("digest=DSSE"), "{text}");
    assert!(text.contains("artifact_match=yes"), "{text}");
    assert!(text.contains("signature=verified"), "{text}");

    let tampered = root.join("tampered.bin");
    fs::write(&tampered, b"tampered\n").expect("tampered");
    let output = run(&[
        "--sigstore-bundle",
        bundle_path.to_str().expect("bundle"),
        "--sigstore-artifact",
        tampered.to_str().expect("artifact"),
        "--fail-on",
        "high",
    ]);
    assert_eq!(output.status.code(), Some(1), "stderr: {}", stderr(&output));
    assert!(stdout(&output).contains("sigstore_digest_mismatch"));
    fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn bom_merge_export_round_trips() {
    let root = temp_dir();
    let merged = root.join("merged.json");
    let spdx = root.join("merged.spdx");
    let output = run(&[
        "--merge-file",
        fixture("bom_merge_one.json").to_str().expect("path"),
        "--merge-file",
        fixture("bom_merge_two.json").to_str().expect("path"),
        "--merge-output",
        merged.to_str().expect("merged path"),
        "--merge-spdx",
        spdx.to_str().expect("spdx path"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let exported = fs::read_to_string(&merged).expect("merged output");
    assert!(
        exported.contains("\"bomFormat\":\"CycloneDX\""),
        "{exported}"
    );
    assert!(exported.contains("sk3w3r:confidence"), "{exported}");
    let output = run(&[
        "--cbom-file",
        merged.to_str().expect("merged path"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("components=3"), "{text}");
    assert!(text.contains("one"), "{text}");
    assert!(text.contains("three"), "{text}");
    let output = run(&[
        "--spdx-file",
        spdx.to_str().expect("spdx path"),
        "--format",
        "json",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let json = stdout(&output);
    assert!(json.contains("\"spdx_version\":\"SPDX-2.3\""), "{json}");
    assert!(json.contains("\"name\":\"three\""), "{json}");
    fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn bom_merge_records_provenance_and_confidence() {
    let output = run(&[
        "--merge-file",
        fixture("bom_merge_one.json").to_str().expect("path"),
        "--merge-file",
        fixture("bom_merge_two.json").to_str().expect("path"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("components=3"), "{text}");
    assert!(text.contains("duplicates=1"), "{text}");
    assert!(text.contains("confidence_high=1"), "{text}");
    assert!(text.contains("confidence_medium=2"), "{text}");
    assert!(text.contains("inputs=2"), "{text}");
    assert!(text.contains("bom_merge_one.json"), "{text}");
    assert!(text.contains("bom_merge_two.json"), "{text}");
}

#[test]
fn qualys_import_normalizes_json_findings() {
    let output = run(&[
        "--qualys-file",
        fixture("qualys.json").to_str().expect("path"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("findings=3"), "{text}");
    assert!(text.contains("[high] qid=38601 SSL weak cipher"), "{text}");
    assert!(text.contains("addr=192.0.2.20"), "{text}");
    assert!(
        text.contains("[critical] qid=38739 Certificate expired"),
        "{text}"
    );

    let output = run(&[
        "--qualys-file",
        fixture("qualys.json").to_str().expect("path"),
        "--format",
        "json",
        "--fail-on",
        "high",
    ]);
    assert_eq!(output.status.code(), Some(1), "stderr: {}", stderr(&output));
    assert!(stdout(&output).contains("\"qid\":\"38601\""));
}

#[test]
fn nessus_import_normalizes_xml_findings() {
    let output = run(&[
        "--nessus-file",
        fixture("nessus.xml").to_str().expect("path"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("report=demo-scan"), "{text}");
    assert!(text.contains("findings=3"), "{text}");
    assert!(text.contains("[high] nessus-12345 TLS 1.0"), "{text}");
    assert!(text.contains("addr=192.0.2.10"), "{text}");
    assert!(
        text.contains("[critical] nessus-12347 Weak SSH MAC"),
        "{text}"
    );

    let output = run(&[
        "--nessus-file",
        fixture("nessus.xml").to_str().expect("path"),
        "--format",
        "json",
        "--fail-on",
        "high",
    ]);
    assert_eq!(output.status.code(), Some(1), "stderr: {}", stderr(&output));
    assert!(stdout(&output).contains("\"plugin_id\":\"12345\""));
}

#[test]
fn trivy_import_normalizes_third_party_findings() {
    let output = run(&[
        "--trivy-file",
        fixture("trivy.json").to_str().expect("path"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("findings=4"), "{text}");
    assert!(
        text.contains("[critical] vulnerability CVE-2024-0001"),
        "{text}"
    );
    assert!(
        text.contains("[high] vulnerability CVE-2024-0002"),
        "{text}"
    );
    assert!(
        text.contains("[medium] misconfiguration AVD-DS-0001"),
        "{text}"
    );
    assert!(text.contains("[high] secret aws-access-key-id"), "{text}");
    assert!(text.contains("package=openssl"), "{text}");

    let output = run(&[
        "--trivy-file",
        fixture("trivy.json").to_str().expect("path"),
        "--format",
        "json",
        "--fail-on",
        "high",
    ]);
    assert_eq!(output.status.code(), Some(1), "stderr: {}", stderr(&output));
    assert!(stdout(&output).contains("\"kind\":\"vulnerability\""));
}

#[test]
fn pdl_resolves_algorithm_registry_references() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let port = listener.local_addr().expect("address").port();
    let server = thread::spawn(move || {
        let (mut stream, _peer) = listener.accept().expect("accept");
        stream.write_all(b"OK").expect("response");
    });
    let output = run(&[
        "--pdl-file",
        fixture("pdl_algorithms.json").to_str().expect("path"),
        "127.0.0.1",
        "--pdl-port",
        &port.to_string(),
        "--allow-private",
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("algorithms=3"), "{text}");
    assert!(
        text.contains("algorithm id=sha1 family=Hash status=deprecated"),
        "{text}"
    );
    assert!(
        text.contains("algorithm id=tls1.3 family=Protocol status=modern"),
        "{text}"
    );
    server.join().expect("server");
}

#[test]
fn pdl_extracts_certificates_from_response_bytes() {
    let cert = fs::read(fixture("leaf.der")).expect("leaf");
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let port = listener.local_addr().expect("address").port();
    let server = thread::spawn(move || {
        let (mut stream, _peer) = listener.accept().expect("accept");
        stream.write_all(b"CERT").expect("banner");
        stream.write_all(&cert).expect("cert");
    });
    let output = run(&[
        "--pdl-file",
        fixture("pdl_cert.json").to_str().expect("path"),
        "127.0.0.1",
        "--pdl-port",
        &port.to_string(),
        "--allow-private",
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("certs=1"), "{text}");
    assert!(text.contains("cn=fixture.example"), "{text}");
    assert!(text.contains("der_len="), "{text}");
    server.join().expect("server");
}

#[test]
fn pdl_state_machine_follows_match_transitions() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let port = listener.local_addr().expect("address").port();
    let server = thread::spawn(move || {
        let (mut stream, _peer) = listener.accept().expect("accept");
        let mut byte = [0_u8; 1];
        stream.read_exact(&mut byte).expect("first");
        assert_eq!(&byte, b"A");
        stream.write_all(b"OK").expect("ok");
        stream.read_exact(&mut byte).expect("second");
        assert_eq!(&byte, b"B");
        stream.write_all(b"DONE").expect("done");
    });
    let output = run(&[
        "--pdl-file",
        fixture("pdl_state.json").to_str().expect("path"),
        "127.0.0.1",
        "--pdl-port",
        &port.to_string(),
        "--allow-private",
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("steps=2"), "{text}");
    assert!(text.contains("reply=OKDONE"), "{text}");
    server.join().expect("server");
}

#[test]
fn pdl_hostile_descriptor_is_rejected() {
    let output = run(&[
        "--pdl-file",
        fixture("pdl_hostile.json").to_str().expect("path"),
        "127.0.0.1",
        "--allow-private",
    ]);
    assert_eq!(output.status.code(), Some(2), "stdout: {}", stdout(&output));
    assert!(
        stderr(&output).contains("invalid PDL descriptor"),
        "stderr: {}",
        stderr(&output)
    );
}

#[test]
fn pdl_registry_listing_and_named_probe() {
    let output = run(&["--pdl-list", "--format", "text"]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("pdl-registry entries=5"), "{text}");
    assert!(text.contains("smtp-banner"), "{text}");

    let output = run(&["--pdl-list", "--format", "json"]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    assert!(stdout(&output).contains("\"descriptors\""));

    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let port = listener.local_addr().expect("address").port();
    let server = std::thread::spawn(move || {
        let (mut stream, _peer) = listener.accept().expect("accept");
        let mut request = [0_u8; 6];
        stream.read_exact(&mut request).expect("request");
        assert_eq!(&request, b"PING\r\n");
        stream.write_all(b"+PONG\r\n").expect("response");
    });
    let output = run(&[
        "--pdl-name",
        "redis-ping",
        "--pdl-port",
        &port.to_string(),
        "127.0.0.1",
        "--allow-private",
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("pdl id=redis-ping"), "{text}");
    assert!(text.contains("reply=+PONG"), "{text}");
    assert!(text.contains("redis_pong"), "{text}");
    server.join().expect("server");
}

#[test]
#[allow(clippy::too_many_lines)]
fn serve_api_authenticates_limits_and_analyzes() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let port = listener.local_addr().expect("address").port();
    drop(listener);
    let mut server = Command::new(binary())
        .args([
            "--serve",
            "--listen",
            &format!("127.0.0.1:{port}"),
            "--api-token",
            "test-token",
            "--max-request-bytes",
            "1024",
            "--rate-limit",
            "20",
        ])
        .spawn()
        .expect("serve");
    let mut ready = false;
    for _ in 0..50 {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(ready, "API server did not start");
    let health = http_request(
        port,
        b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(health.starts_with("HTTP/1.1 200"), "{health}");
    assert!(health.contains("\"status\":\"ok\""), "{health}");

    let unauthorized = http_request(
        port,
        b"GET /v1/version HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(unauthorized.starts_with("HTTP/1.1 401"), "{unauthorized}");

    let authorized = http_request(
        port,
        b"GET /v1/version HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer test-token\r\nConnection: close\r\n\r\n",
    );
    assert!(authorized.starts_with("HTTP/1.1 200"), "{authorized}");
    assert!(authorized.contains("\"version\""), "{authorized}");

    let body = fs::read(fixture("trivy.json")).expect("trivy");
    let mut request = format!(
        "POST /v1/analyze/trivy HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer test-token\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    request.extend_from_slice(&body);
    let analyzed = http_request(port, &request);
    assert!(analyzed.starts_with("HTTP/1.1 200"), "{analyzed}");
    assert!(analyzed.contains("CVE-2024-0001"), "{analyzed}");

    let mut job_request = format!(
        "POST /v1/jobs/trivy HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer test-token\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    job_request.extend_from_slice(&body);
    let queued = http_request(port, &job_request);
    assert!(queued.starts_with("HTTP/1.1 202"), "{queued}");
    let id = queued
        .split("\"id\":")
        .nth(1)
        .and_then(|tail| tail.split([',', '}']).next())
        .expect("job id");
    let mut job_result = String::new();
    for _ in 0..50 {
        let request = format!(
            "GET /v1/jobs/{id} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer test-token\r\nConnection: close\r\n\r\n"
        );
        job_result = http_request(port, request.as_bytes());
        if job_result.contains("\"state\":\"done\"") {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(job_result.contains("\"state\":\"done\""), "{job_result}");
    assert!(job_result.contains("CVE-2024-0001"), "{job_result}");

    let oversized = format!(
        "POST /v1/analyze/trivy HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer test-token\r\nContent-Length: 2000\r\nConnection: close\r\n\r\n{}",
        "x".repeat(2000)
    );
    let rejected = http_request(port, oversized.as_bytes());
    assert!(rejected.starts_with("HTTP/1.1 413"), "{rejected}");
    let _ = server.kill();
    let _ = server.wait();

    let token_file = temp_dir().join("token");
    fs::write(&token_file, "file-token\n").expect("token");
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let port = listener.local_addr().expect("address").port();
    drop(listener);
    let mut server = Command::new(binary())
        .args([
            "--serve",
            "--listen",
            &format!("127.0.0.1:{port}"),
            "--api-token-file",
            token_file.to_str().expect("token"),
            "--rate-limit",
            "1",
        ])
        .spawn()
        .expect("serve");
    let mut ready = false;
    for _ in 0..50 {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(ready, "API server did not start");
    let first = http_request(
        port,
        b"GET /v1/version HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer file-token\r\nConnection: close\r\n\r\n",
    );
    assert!(first.starts_with("HTTP/1.1 200"), "{first}");
    let second = http_request(
        port,
        b"GET /v1/version HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer file-token\r\nConnection: close\r\n\r\n",
    );
    assert!(second.starts_with("HTTP/1.1 429"), "{second}");
    let _ = server.kill();
    let _ = server.wait();
    fs::remove_dir_all(token_file.parent().expect("parent")).expect("cleanup");
}

fn http_request(port: u16, request: &[u8]) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    stream.write_all(request).expect("write");
    let mut response = String::new();
    stream.read_to_string(&mut response).expect("read");
    response
}

#[test]
fn csv_and_sarif_export_reimport_round_trip() {
    if Command::new("openssl").arg("version").output().is_err() {
        return;
    }
    let root = temp_dir();
    let cert = root.join("cert.pem");
    let key = root.join("key.pem");
    let generated = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            key.to_str().expect("key"),
            "-out",
            cert.to_str().expect("cert"),
            "-days",
            "1",
            "-subj",
            "/CN=roundtrip-test",
            "-addext",
            "subjectAltName=IP:127.0.0.1",
        ])
        .output()
        .expect("openssl req");
    assert!(generated.status.success());
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let port = listener.local_addr().expect("address").port();
    drop(listener);
    let mut server = Command::new("openssl")
        .args([
            "s_server",
            "-accept",
            &format!("127.0.0.1:{port}"),
            "-cert",
            cert.to_str().expect("cert"),
            "-key",
            key.to_str().expect("key"),
            "-www",
            "-quiet",
            "-naccept",
            "4",
        ])
        .spawn()
        .expect("openssl s_server");
    let mut ready = false;
    for _ in 0..50 {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(ready, "local TLS server did not start");
    let target = format!("127.0.0.1:{port}");
    let csv_path = root.join("scan.csv");
    let sarif_path = root.join("scan.sarif");
    for (format, output_path) in [("csv", &csv_path), ("sarif", &sarif_path)] {
        let output = run(&[
            &target,
            "--allow-private",
            "--ca-bundle",
            cert.to_str().expect("cert"),
            "--format",
            format,
            "--output",
            output_path.to_str().expect("output"),
        ]);
        assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    }
    let _ = server.kill();
    let _ = server.wait();
    let output = run(&[
        "--csv-file",
        csv_path.to_str().expect("csv"),
        "--format",
        "json",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let json = stdout(&output);
    assert!(json.contains(&format!("\"target\":\"{target}\"")), "{json}");
    assert!(json.contains("\"protocol\":\"tls\""), "{json}");
    let output = run(&[
        "--sarif-file",
        sarif_path.to_str().expect("sarif"),
        "--format",
        "json",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let json = stdout(&output);
    assert!(json.contains("\"version\":\"2.1.0\""), "{json}");
    assert!(json.contains("\"results\":"), "{json}");
    fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn siem_format_exports_normalized_scan_events() {
    if Command::new("openssl").arg("version").output().is_err() {
        return;
    }
    let root = temp_dir();
    let cert = root.join("cert.pem");
    let key = root.join("key.pem");
    let generated = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            key.to_str().expect("key"),
            "-out",
            cert.to_str().expect("cert"),
            "-days",
            "1",
            "-subj",
            "/CN=siem-test",
            "-addext",
            "subjectAltName=IP:127.0.0.1",
        ])
        .output()
        .expect("openssl req");
    assert!(generated.status.success());
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let port = listener.local_addr().expect("address").port();
    drop(listener);
    let mut server = Command::new("openssl")
        .args([
            "s_server",
            "-accept",
            &format!("127.0.0.1:{port}"),
            "-cert",
            cert.to_str().expect("cert"),
            "-key",
            key.to_str().expect("key"),
            "-www",
            "-quiet",
            "-naccept",
            "2",
        ])
        .spawn()
        .expect("openssl s_server");
    let mut ready = false;
    for _ in 0..50 {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(ready, "local TLS server did not start");
    let target = format!("127.0.0.1:{port}");
    let graph = root.join("siem-graph.json");
    let output = run(&[
        &target,
        "--allow-private",
        "--format",
        "siem",
        "--asset-graph",
        graph.to_str().expect("graph"),
    ]);
    let _ = server.kill();
    let _ = server.wait();
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let json = stdout(&output);
    assert!(json.contains("\"event_type\":\"scan.summary\""), "{json}");
    assert!(json.contains("\"protocol\":\"tls\""), "{json}");
    assert!(json.contains(&format!("\"target\":\"{target}\"")), "{json}");
    assert!(json.contains("\"schema\":\"sk3w3r.siem.v1\""), "{json}");
    let graph_text = fs::read_to_string(&graph).expect("asset graph");
    assert!(graph_text.contains("\"kind\":\"finding\""), "{graph_text}");
    assert!(graph_text.contains("untrusted_chain"), "{graph_text}");
    fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn pdl_tls_and_starttls_probes_against_local_openssl() {
    if Command::new("openssl").arg("version").output().is_err() {
        return;
    }
    let root = temp_dir();
    let cert = root.join("cert.pem");
    let key = root.join("key.pem");
    let generated = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            key.to_str().expect("key"),
            "-out",
            cert.to_str().expect("cert"),
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost,IP:127.0.0.1",
        ])
        .output()
        .expect("openssl req");
    assert!(
        generated.status.success(),
        "openssl stderr: {}",
        String::from_utf8_lossy(&generated.stderr)
    );
    for (descriptor, security, starttls) in [
        ("pdl_tls.json", "security=tls", false),
        ("pdl_starttls.json", "security=starttls:smtp", true),
    ] {
        let backend_listener = TcpListener::bind("127.0.0.1:0").expect("backend listener");
        let backend_port = backend_listener.local_addr().expect("address").port();
        drop(backend_listener);
        let mut server = Command::new("openssl")
            .args([
                "s_server",
                "-accept",
                &format!("127.0.0.1:{backend_port}"),
                "-cert",
                cert.to_str().expect("cert"),
                "-key",
                key.to_str().expect("key"),
                "-www",
                "-quiet",
                "-naccept",
                "4",
            ])
            .spawn()
            .expect("openssl s_server");
        let mut ready = false;
        for _ in 0..50 {
            if TcpStream::connect(("127.0.0.1", backend_port)).is_ok() {
                ready = true;
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        assert!(ready, "local TLS server did not start");
        let (scan_port, proxy) = if starttls {
            let proxy_listener = TcpListener::bind("127.0.0.1:0").expect("proxy listener");
            let proxy_port = proxy_listener.local_addr().expect("address").port();
            let proxy = thread::spawn(move || smtp_starttls_proxy(&proxy_listener, backend_port));
            (proxy_port, Some(proxy))
        } else {
            (backend_port, None)
        };
        let output = run(&[
            "--pdl-file",
            fixture(descriptor).to_str().expect("path"),
            "127.0.0.1",
            "--pdl-port",
            &scan_port.to_string(),
            "--allow-private",
            "--ca-bundle",
            cert.to_str().expect("cert"),
            "--timeout",
            "15",
            "--format",
            "text",
        ]);
        let _ = server.kill();
        let _ = server.wait();
        if let Some(proxy) = proxy {
            let _ = proxy.join();
        }
        assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
        let text = stdout(&output);
        assert!(text.contains(security), "{text}");
        assert!(text.contains("HTTP/1.0"), "{text}");
    }
    fs::remove_dir_all(root).expect("cleanup");
}

fn smtp_starttls_proxy(listener: &TcpListener, backend_port: u16) {
    let (mut client, _peer) = listener.accept().expect("proxy accept");
    client
        .write_all(b"220 local ESMTP\r\n")
        .expect("smtp greeting");
    let mut reader = std::io::BufReader::new(client.try_clone().expect("clone"));
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            return;
        }
        let upper = line.to_ascii_uppercase();
        if upper.starts_with("EHLO") {
            client
                .write_all(b"250-local\r\n250 STARTTLS\r\n")
                .expect("ehlo");
        } else if upper.starts_with("STARTTLS") {
            client.write_all(b"220 Ready\r\n").expect("starttls");
            break;
        } else {
            client.write_all(b"250 OK\r\n").expect("smtp reply");
        }
    }
    let mut backend = TcpStream::connect(("127.0.0.1", backend_port)).expect("backend");
    let mut client_read = client.try_clone().expect("client clone");
    let mut backend_write = backend.try_clone().expect("backend clone");
    let upstream = thread::spawn(move || {
        let _ = std::io::copy(&mut client_read, &mut backend_write);
    });
    let _ = std::io::copy(&mut backend, &mut client);
    let _ = upstream.join();
}

#[test]
fn pdl_tlv_and_fixed_field_maps_report_values() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let port = listener.local_addr().expect("address").port();
    let server = std::thread::spawn(move || {
        let (mut stream, _peer) = listener.accept().expect("accept");
        let mut request = [0_u8; 2];
        stream.read_exact(&mut request).expect("request");
        let response = [
            0x01, 0x00, 0x03, b'D', b'N', b'S', 0x02, 0x00, 0x02, b'4', b'2',
        ];
        stream.write_all(&response).expect("response");
    });
    let output = run(&[
        "--pdl-file",
        fixture("pdl_tlv.json").to_str().expect("path"),
        "127.0.0.1",
        "--pdl-port",
        &port.to_string(),
        "--allow-private",
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("tlv=1:2:big"), "{text}");
    assert!(text.contains("mapped=1 tlv=2"), "{text}");
    assert!(text.contains("mapped tag=01 (hex)"), "{text}");
    assert!(text.contains("tlv tag=0x1 length=3 value=444e53"), "{text}");
    assert!(text.contains("tlv tag=0x2 length=2 value=3432"), "{text}");
    server.join().expect("server");
}

#[test]
fn deb_signature_verifies_gpgorigin_members() {
    let output = run(&[
        "--deb-signature-file",
        fixture("package_test_signed.deb").to_str().expect("deb"),
        "--deb-key-file",
        fixture("deb_signer.pub.pgp").to_str().expect("key"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("signature=verified"), "{text}");
    assert!(text.contains("members=4"), "{text}");
    assert!(text.contains("signed_members=3"), "{text}");
    assert!(text.contains("findings=0"), "{text}");

    let root = temp_dir();
    let mut tampered = fs::read(fixture("package_test_signed.deb")).expect("deb");
    if let Some(byte) = tampered.get_mut(68) {
        *byte ^= 1;
    }
    let tampered_path = root.join("tampered.deb");
    fs::write(&tampered_path, tampered).expect("tampered");
    let output = run(&[
        "--deb-signature-file",
        tampered_path.to_str().expect("path"),
        "--deb-key-file",
        fixture("deb_signer.pub.pgp").to_str().expect("key"),
        "--fail-on",
        "high",
    ]);
    assert_eq!(output.status.code(), Some(1), "stderr: {}", stderr(&output));
    assert!(stdout(&output).contains("deb_signature_invalid"));

    let output = run(&[
        "--deb-signature-file",
        fixture("package_test.deb").to_str().expect("deb"),
        "--deb-key-file",
        fixture("deb_signer.pub.pgp").to_str().expect("key"),
        "--fail-on",
        "medium",
    ]);
    assert_eq!(output.status.code(), Some(1), "stderr: {}", stderr(&output));
    assert!(stdout(&output).contains("deb_signature_missing"));
    fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn apk_signature_verifies_signer_and_chunked_digest() {
    let output = run(&[
        "--apk-signature-file",
        fixture("apk_signed.apk").to_str().expect("apk"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("scheme=v2"), "{text}");
    assert!(text.contains("signature=verified"), "{text}");
    assert!(text.contains("digest=RSA-SHA256"), "{text}");
    assert!(text.contains("digest_match=yes"), "{text}");
    assert!(text.contains("findings=0"), "{text}");

    let root = temp_dir();
    let mut tampered = fs::read(fixture("apk_signed.apk")).expect("apk");
    if let Some(byte) = tampered.get_mut(10) {
        *byte ^= 1;
    }
    let tampered_path = root.join("tampered.apk");
    fs::write(&tampered_path, tampered).expect("tampered");
    let output = run(&[
        "--apk-signature-file",
        tampered_path.to_str().expect("path"),
        "--fail-on",
        "high",
    ]);
    assert_eq!(output.status.code(), Some(1), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("digest_match=no"), "{text}");
    assert!(text.contains("apk_digest_mismatch"), "{text}");

    let output = run(&[
        "--apk-signature-file",
        fixture("package_test.jar").to_str().expect("jar"),
        "--fail-on",
        "medium",
    ]);
    assert_eq!(output.status.code(), Some(1), "stderr: {}", stderr(&output));
    assert!(stdout(&output).contains("apk_signing_block_missing"));
    fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn rpm_signature_verifies_header_and_payload() {
    let output = run(&[
        "--rpm-signature-file",
        fixture("package_test_signed.rpm").to_str().expect("rpm"),
        "--rpm-key-file",
        fixture("rpm_signer.pub.pgp").to_str().expect("key"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("signature=verified"), "{text}");
    assert!(text.contains("header_digest=yes"), "{text}");
    assert!(text.contains("payload_digest=SHA-256:yes"), "{text}");
    assert!(text.contains("findings=0"), "{text}");

    let root = temp_dir();
    let mut tampered = fs::read(fixture("package_test_signed.rpm")).expect("rpm");
    if let Some(byte) = tampered.last_mut() {
        *byte ^= 1;
    }
    let tampered_path = root.join("tampered.rpm");
    fs::write(&tampered_path, tampered).expect("tampered");
    let output = run(&[
        "--rpm-signature-file",
        tampered_path.to_str().expect("path"),
        "--rpm-key-file",
        fixture("rpm_signer.pub.pgp").to_str().expect("key"),
        "--fail-on",
        "high",
    ]);
    assert_eq!(output.status.code(), Some(1), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("payload_digest=SHA-256:no"), "{text}");
    assert!(text.contains("rpm_payload_digest_mismatch"), "{text}");
    fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn apple_signed_macho_verifies_pages_and_cms() {
    let output = run(&[
        "--apple-signature-file",
        fixture("apple_signed.macho").to_str().expect("path"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("algorithm=SHA-256"), "{text}");
    assert!(text.contains("page_hashes=yes"), "{text}");
    assert!(text.contains("cms_content=yes"), "{text}");
    assert!(text.contains("signature=verified"), "{text}");

    let root = temp_dir();
    let mut tampered = fs::read(fixture("apple_signed.macho")).expect("macho");
    if let Some(byte) = tampered.get_mut(0x60) {
        *byte ^= 1;
    }
    let tampered_path = root.join("tampered.macho");
    fs::write(&tampered_path, tampered).expect("tampered");
    let output = run(&[
        "--apple-signature-file",
        tampered_path.to_str().expect("path"),
        "--fail-on",
        "high",
    ]);
    assert_eq!(output.status.code(), Some(1), "stderr: {}", stderr(&output));
    assert!(stdout(&output).contains("page_hashes=no"));
    assert!(stdout(&output).contains("apple_page_hash_mismatch"));
    fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn detached_cms_package_signature_verifies() {
    if Command::new("openssl").arg("version").output().is_err() {
        return;
    }
    let root = temp_dir();
    let key = root.join("key.pem");
    let cert = root.join("cert.pem");
    let signature = root.join("package.sig.der");
    let generated = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            key.to_str().expect("key"),
            "-out",
            cert.to_str().expect("cert"),
            "-days",
            "1",
            "-subj",
            "/CN=package-test",
        ])
        .output()
        .expect("openssl req");
    assert!(generated.status.success());
    let signed = Command::new("openssl")
        .args([
            "cms",
            "-sign",
            "-binary",
            "-in",
            fixture("package_test.rpm").to_str().expect("rpm"),
            "-signer",
            cert.to_str().expect("cert"),
            "-inkey",
            key.to_str().expect("key"),
            "-outform",
            "DER",
            "-out",
            signature.to_str().expect("signature"),
        ])
        .output()
        .expect("openssl cms");
    assert!(signed.status.success());
    let output = run(&[
        "--cms-signature-file",
        signature.to_str().expect("signature"),
        "--cms-data-file",
        fixture("package_test.rpm").to_str().expect("rpm"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    assert!(stdout(&output).contains("verify=verified"));
    fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn authenticode_signed_pe_verifies_digest_and_signature() {
    let output = run(&[
        "--authenticode-file",
        fixture("authenticode_signed.exe").to_str().expect("path"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("algorithm=SHA-256"), "{text}");
    assert!(text.contains("digest_match=yes"), "{text}");
    assert!(text.contains("signature=verified"), "{text}");

    let root = temp_dir();
    let mut tampered = fs::read(fixture("authenticode_signed.exe")).expect("pe");
    if let Some(byte) = tampered.get_mut(0x40) {
        *byte ^= 1;
    }
    let tampered_path = root.join("tampered.exe");
    fs::write(&tampered_path, tampered).expect("tampered");
    let output = run(&[
        "--authenticode-file",
        tampered_path.to_str().expect("path"),
        "--fail-on",
        "high",
    ]);
    assert_eq!(output.status.code(), Some(1), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("digest_match=no"), "{text}");
    assert!(text.contains("authenticode_digest_mismatch"), "{text}");
    fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn binary_artifacts_report_format_crypto_and_signing_presence() {
    let output = run(&[
        "--binary-file",
        fixture("binary_test.elf").to_str().expect("path"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("kind=elf"), "{text}");
    assert!(text.contains("arch=x86_64-64"), "{text}");
    assert!(text.contains("crypto_libs=libcrypto"), "{text}");
    assert!(text.contains("elf_executable_stack"), "{text}");

    let output = run(&[
        "--binary-file",
        fixture("binary_test.exe").to_str().expect("path"),
        "--binary-file",
        fixture("binary_test.macho").to_str().expect("path"),
        "--format",
        "json",
        "--fail-on",
        "medium",
    ]);
    assert_eq!(output.status.code(), Some(1), "stderr: {}", stderr(&output));
    let json = stdout(&output);
    assert!(json.contains("\"kind\":\"pe\""), "{json}");
    assert!(json.contains("\"kind\":\"mach-o\""), "{json}");
    assert!(json.contains("pe_unsigned"), "{json}");
    assert!(json.contains("\"signed\":true"), "{json}");
}

#[test]
fn package_archives_report_metadata_and_signing_evidence() {
    let output = run(&[
        "--package-file",
        fixture("package_test.jar").to_str().expect("path"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("kind=jar"), "{text}");
    assert!(
        text.contains("meta Implementation-Title: Crypto Demo"),
        "{text}"
    );
    assert!(text.contains("package_jar_unsigned"), "{text}");
    assert!(text.contains("package_private_key_material"), "{text}");

    let output = run(&[
        "--package-file",
        fixture("package_test.deb").to_str().expect("path"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    assert!(
        stdout(&output).contains("meta Package: demo-deb"),
        "{}",
        stdout(&output)
    );

    for (name, kind) in [
        ("package_test.whl", "wheel"),
        ("package_test.nupkg", "nupkg"),
        ("package_test.tgz", "npm"),
        ("package_test.crate", "crate"),
        ("package_test.gomod.zip", "go-module"),
        ("package_test.deb", "deb"),
        ("package_test.apk", "apk"),
        ("package_test.pom", "maven"),
        ("package_test.rpm", "rpm"),
    ] {
        let output = run(&[
            "--package-file",
            fixture(name).to_str().expect("path"),
            "--format",
            "json",
        ]);
        assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
        let json = stdout(&output);
        assert!(json.contains(&format!("\"kind\":\"{kind}\"")), "{json}");
    }

    let output = run(&[
        "--package-file",
        fixture("package_test.jar").to_str().expect("path"),
        "--format",
        "json",
        "--fail-on",
        "high",
    ]);
    assert_eq!(output.status.code(), Some(1), "stderr: {}", stderr(&output));
}

#[test]
fn generic_nonip_frame_inventory_reports_proprietary_bus() {
    let output = run(&[
        "--frame-file",
        fixture("nonip_frames.csv").to_str().expect("path"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("frames=3"), "{text}");
    assert!(text.contains("buses=vcan0,lin0"), "{text}");
    assert!(text.contains("max_payload=4"), "{text}");
    assert!(text.contains("empty=1"), "{text}");
    assert!(text.contains("nonip_empty_payload"), "{text}");

    let output = run(&[
        "--frame-file",
        fixture("nonip_frames.csv").to_str().expect("path"),
        "--format",
        "json",
        "--fail-on",
        "low",
    ]);
    assert_eq!(output.status.code(), Some(1), "stderr: {}", stderr(&output));
    assert!(stdout(&output).contains("\"frames\":3"));
}

#[test]
fn zigbee_capture_inventory_reports_frames() {
    let output = run(&[
        "--zigbee-file",
        fixture("zigbee_capture.log").to_str().expect("path"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("frames=2"), "{text}");
    assert!(text.contains("pan_ids=0x1a2b"), "{text}");
    assert!(text.contains("broadcasts=1"), "{text}");
    assert!(text.contains("zigbee_broadcast_traffic"), "{text}");
}

#[test]
fn ble_and_nfc_capture_inventory_reports_traffic() {
    let output = run(&[
        "--ble-file",
        fixture("ble_capture.log").to_str().expect("path"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("commands=1"), "{text}");
    assert!(text.contains("opcodes=0x000b"), "{text}");
    assert!(text.contains("aa:bb:cc:dd:ee:ff"), "{text}");

    let output = run(&[
        "--nfc-file",
        fixture("nfc_capture.log").to_str().expect("path"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("apdus=2"), "{text}");
    assert!(text.contains("success=1"), "{text}");
    assert!(text.contains("failed=1"), "{text}");
    assert!(text.contains("nfc_status_failure"), "{text}");
}

#[test]
fn hardware_export_inventory_handles_hsm_and_smartcard() {
    let output = run(&[
        "--hardware-export",
        fixture("hsm_export.txt").to_str().expect("path"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("format=hsm"), "{text}");
    assert!(text.contains("objects=3"), "{text}");
    assert!(text.contains("private_keys=1"), "{text}");
    assert!(
        text.contains("object kind=private-key label=signing-key bits=2048"),
        "{text}"
    );
    assert!(text.contains("hardware_private_key_objects"), "{text}");

    let output = run(&[
        "--hardware-export",
        fixture("smartcard_export.txt").to_str().expect("path"),
        "--format",
        "json",
        "--fail-on",
        "high",
    ]);
    assert_eq!(output.status.code(), Some(1), "stderr: {}", stderr(&output));
    let json = stdout(&output);
    assert!(json.contains("\"format\":\"smartcard\""), "{json}");
    assert!(json.contains("hardware_small_rsa_key"), "{json}");
}

#[test]
fn store_export_inventory_handles_pem_and_pkcs12() {
    let root = temp_dir();
    fs::copy(fixture("leaf.pem"), root.join("leaf.pem")).expect("leaf");
    fs::copy(fixture("test_pbes2.p12"), root.join("store.p12")).expect("p12");
    fs::write(
        root.join("private.pem"),
        b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
    )
    .expect("private");
    let output = run(&[
        "--store-export",
        root.to_str().expect("path"),
        "--store-export-platform",
        "windows",
        "--store-export-password",
        "testpassword",
        "--no-system-roots",
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("platform=windows"), "{text}");
    assert!(text.contains("cert_files=2"), "{text}");
    assert!(text.contains("certificates=2"), "{text}");
    assert!(text.contains("private_keys=1"), "{text}");
    assert!(text.contains("key_bags=1"), "{text}");
    assert!(text.contains("store_export_private_key_file"), "{text}");

    let output = run(&[
        "--store-export",
        root.to_str().expect("path"),
        "--store-export-platform",
        "macos",
        "--store-export-password",
        "testpassword",
        "--no-system-roots",
        "--format",
        "json",
        "--fail-on",
        "high",
    ]);
    assert_eq!(output.status.code(), Some(1), "stderr: {}", stderr(&output));
    assert!(stdout(&output).contains("\"platform\":\"macos\""));
    fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn nss_cert9_and_key4_stores_are_inventoried() {
    let output = run(&[
        "--nss-store",
        fixture("nss_cert9.db").to_str().expect("path"),
        "--no-system-roots",
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("kind=cert9"), "{text}");
    assert!(text.contains("public=2"), "{text}");
    assert!(text.contains("cn=NSS Test"), "{text}");
    assert!(text.contains("self_signed_leaf"), "{text}");

    let output = run(&[
        "--nss-store",
        fixture("nss_key4.db").to_str().expect("path"),
        "--no-system-roots",
        "--format",
        "json",
        "--fail-on",
        "medium",
    ]);
    assert_eq!(output.status.code(), Some(1), "stderr: {}", stderr(&output));
    let json = stdout(&output);
    assert!(json.contains("\"kind\":\"key4\""), "{json}");
    assert!(json.contains("\"private_objects\":1"), "{json}");
    assert!(json.contains("nss_private_key_objects"), "{json}");
}

#[test]
fn tpm_quote_signature_verification_binds_attestation_key() {
    let output = run(&[
        "--tpm-quote",
        fixture("tpm_quote.bin").to_str().expect("attestation"),
        "--tpm-quote-signature",
        fixture("tpm_quote_sig.bin").to_str().expect("signature"),
        "--tpm-quote-public",
        fixture("tpm_quote_pub.bin").to_str().expect("public"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("verification=verified"), "{text}");
    assert!(text.contains("sig_alg=0x0014"), "{text}");
    assert!(text.contains("pcr_selections=1"), "{text}");

    let root = temp_dir();
    let mut tampered = fs::read(fixture("tpm_quote.bin")).expect("quote");
    if let Some(byte) = tampered.last_mut() {
        *byte ^= 1;
    }
    let tampered_path = root.join("tampered.bin");
    fs::write(&tampered_path, tampered).expect("tampered");
    let output = run(&[
        "--tpm-quote",
        tampered_path.to_str().expect("attestation"),
        "--tpm-quote-signature",
        fixture("tpm_quote_sig.bin").to_str().expect("signature"),
        "--tpm-quote-public",
        fixture("tpm_quote_pub.bin").to_str().expect("public"),
        "--fail-on",
        "high",
    ]);
    assert_eq!(output.status.code(), Some(1), "stderr: {}", stderr(&output));
    assert!(stdout(&output).contains("verification=failed"));
    fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn tpm_attestation_quote_reports_pcr_banks() {
    let output = run(&[
        "--tpm-attest-file",
        fixture("tpm_quote.bin").to_str().expect("path"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("kind=quote"), "{text}");
    assert!(text.contains("pcr hash=0x000b"), "{text}");
    assert!(text.contains("digest_len=32"), "{text}");
    assert!(text.contains("firmware=0x0001000200030004"), "{text}");
}

#[test]
fn host_key_audit_inventories_private_key_material() {
    let root = temp_dir();
    fs::write(
        root.join("id_ed25519"),
        b"-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n",
    )
    .expect("key");
    fs::write(
        root.join("wg0.conf"),
        b"[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n",
    )
    .expect("wg");
    let output = run(&[
        "--host-key-audit",
        root.to_str().expect("path"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("key_files=2"), "{text}");
    assert!(text.contains("kind=openssh-private-key"), "{text}");
    assert!(text.contains("kind=wireguard-private-key"), "{text}");
    assert!(text.contains("host_private_key_unencrypted"), "{text}");
    fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn evidence_bundle_create_and_verify_detects_tampering() {
    let root = temp_dir();
    let manifest = root.with_extension("manifest.json");
    fs::write(root.join("report.json"), b"{}").expect("report");
    fs::write(root.join("notes.txt"), b"hello").expect("notes");
    let output = run(&[
        "--bundle-create",
        root.to_str().expect("root"),
        "--bundle-manifest",
        manifest.to_str().expect("manifest"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("bundle-create"), "{text}");
    assert!(text.contains("files=2"), "{text}");

    let output = run(&[
        "--bundle-verify",
        manifest.to_str().expect("manifest"),
        "--bundle-root",
        root.to_str().expect("root"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    assert!(stdout(&output).contains("ok=true"));

    fs::write(root.join("report.json"), b"tampered").expect("tamper");
    let output = run(&[
        "--bundle-verify",
        manifest.to_str().expect("manifest"),
        "--bundle-root",
        root.to_str().expect("root"),
    ]);
    assert_eq!(output.status.code(), Some(1), "stderr: {}", stderr(&output));
    assert!(stdout(&output).contains("ok=false"));
    fs::remove_dir_all(root).expect("cleanup");
    let _ = fs::remove_file(manifest);
}

#[test]
fn evidence_bundle_retention_expires() {
    let root = temp_dir();
    let manifest = root.with_extension("retention.json");
    fs::write(root.join("report.json"), b"{}").expect("report");
    let output = run(&[
        "--bundle-create",
        root.to_str().expect("root"),
        "--bundle-manifest",
        manifest.to_str().expect("manifest"),
        "--retention-days",
        "30",
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("retention_days=30"), "{text}");
    let manifest_text = fs::read_to_string(&manifest).expect("manifest");
    assert!(
        manifest_text.contains("\"created_unix\":"),
        "{manifest_text}"
    );
    assert!(
        manifest_text.contains("\"retain_until_unix\":"),
        "{manifest_text}"
    );
    let output = run(&[
        "--bundle-verify",
        manifest.to_str().expect("manifest"),
        "--bundle-root",
        root.to_str().expect("root"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    assert!(stdout(&output).contains("ok=true"));

    let mut document = manifest_text;
    let created = document
        .split("\"created_unix\":")
        .nth(1)
        .and_then(|rest| rest.split(',').next())
        .and_then(|value| value.trim_end_matches('}').parse::<u64>().ok())
        .expect("created");
    let until = document
        .split("\"retain_until_unix\":")
        .nth(1)
        .and_then(|rest| rest.split(',').next())
        .and_then(|value| value.trim_end_matches('}').parse::<u64>().ok())
        .expect("until");
    document = document.replace(&format!("\"created_unix\":{created}"), "\"created_unix\":1");
    document = document.replace(
        &format!("\"retain_until_unix\":{until}"),
        &format!("\"retain_until_unix\":{}", 1 + 30 * 86_400),
    );
    fs::write(&manifest, document).expect("rewrite");
    let output = run(&[
        "--bundle-verify",
        manifest.to_str().expect("manifest"),
        "--bundle-root",
        root.to_str().expect("root"),
        "--fail-on",
        "high",
    ]);
    assert_eq!(output.status.code(), Some(1), "stderr: {}", stderr(&output));
    assert!(stdout(&output).contains("bundle_retention_expired"));
    fs::remove_dir_all(root).expect("cleanup");
    let _ = fs::remove_file(manifest);
}

#[test]
fn generic_json_import_reports_vendor_findings() {
    let output = run(&[
        "--json-file",
        fixture("vendor_findings.json").to_str().expect("path"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("findings=2"), "{text}");
    assert!(text.contains("[high] CVE-1"), "{text}");
    assert!(text.contains("target=example.com"), "{text}");
    assert!(text.contains("[medium] R2"), "{text}");

    let output = run(&[
        "--json-file",
        fixture("vendor_findings.json").to_str().expect("path"),
        "--fail-on",
        "high",
    ]);
    assert_eq!(output.status.code(), Some(1), "stderr: {}", stderr(&output));
}

#[test]
fn trust_store_audit_reports_explicit_bundle() {
    let output = run(&[
        "--trust-store-audit",
        "--trust-store-path",
        fixture("leaf.pem").to_str().expect("path"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("files=1"), "{text}");
    assert!(text.contains("certificates=1"), "{text}");
    assert!(text.contains("leaf.pem"), "{text}");
}

#[test]
fn iac_audit_reports_legacy_tls_and_disabled_verification() {
    let output = run(&[
        "--iac-file",
        fixture("iac_main.tf").to_str().expect("path"),
        "--iac-file",
        fixture("iac_config.yaml").to_str().expect("path"),
        "--iac-file",
        fixture("iac_template.json").to_str().expect("path"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("format=terraform"), "{text}");
    assert!(text.contains("format=kubernetes"), "{text}");
    assert!(text.contains("format=cloudformation"), "{text}");
    assert!(text.contains("iac_legacy_tls"), "{text}");
    assert!(text.contains("iac_legacy_tls_policy"), "{text}");
    assert!(text.contains("iac_tls_verify_disabled"), "{text}");
}

#[test]
fn iac_audit_reports_cloud_service_policy_exports() {
    let output = run(&[
        "--iac-file",
        fixture("cloud_aws.json").to_str().expect("path"),
        "--iac-file",
        fixture("cloud_gcp.json").to_str().expect("path"),
        "--iac-file",
        fixture("cloud_azure.json").to_str().expect("path"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("format=aws"), "{text}");
    assert!(text.contains("format=gcp"), "{text}");
    assert!(text.contains("format=azure"), "{text}");
    assert!(text.contains("iac_legacy_tls"), "{text}");
    assert!(text.contains("iac_legacy_tls_policy"), "{text}");
    assert!(text.contains("iac_encryption_disabled"), "{text}");
    let output = run(&[
        "--iac-file",
        fixture("cloud_aws.json").to_str().expect("path"),
        "--fail-on",
        "high",
    ]);
    assert_eq!(output.status.code(), Some(1), "stderr: {}", stderr(&output));
}

#[test]
fn serial_capture_inventory_reports_markers_and_bytes() {
    let output = run(&[
        "--serial-file",
        fixture("serial_capture.log").to_str().expect("path"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("lines=4"), "{text}");
    assert!(text.contains("hex=8"), "{text}");
    assert!(text.contains("cert_markers=1"), "{text}");
    assert!(text.contains("key_markers=1"), "{text}");
    assert!(text.contains("serial_private_key_material"), "{text}");
}

#[test]
fn oci_layout_scan_reports_manifest_config_and_layer_evidence() {
    let output = run(&[
        "--oci-layout",
        fixture("oci-layout").to_str().expect("path"),
        "--no-system-roots",
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("version=1.0.0"), "{text}");
    assert!(text.contains("manifests=1"), "{text}");
    assert!(text.contains("config_arch=amd64"), "{text}");
    assert!(text.contains("certs=1"), "{text}");
    assert!(text.contains("configs=1"), "{text}");
}

#[test]
fn can_capture_inventory_reports_frames_and_ids() {
    let output = run(&[
        "--can-file",
        fixture("can_dump.log").to_str().expect("path"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("frames=5"), "{text}");
    assert!(text.contains("interfaces=can0"), "{text}");
    assert!(text.contains("remote=1"), "{text}");
    assert!(text.contains("error=1"), "{text}");
    assert!(text.contains("id=0x00000123"), "{text}");
}

#[test]
fn report_validation_and_hostile_report_inputs() {
    let root = temp_dir();
    let cbom = root.join("cbom.json");
    fs::write(
        &cbom,
        r#"{"bomFormat":"CycloneDX","specVersion":"1.7","serialNumber":"urn:uuid:00000000-0000-4000-8000-000000000000","version":1,"metadata":{},"components":[{"type":"cryptographic-asset","name":"AES-256-GCM","bom-ref":"aes"}]}"#,
    )
    .expect("cbom");
    let output = run(&[
        "--validate-report",
        cbom.to_str().expect("cbom"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("profile=cyclonedx"), "{text}");
    assert!(text.contains("valid=yes"), "{text}");

    let sarif = root.join("report.sarif");
    fs::write(
        &sarif,
        r#"{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"sk3w3r"}},"results":[{"ruleId":"x","level":"error","message":{"text":"m"},"locations":[{"logicalLocations":[{"name":"t"}]}]}]}]}"#,
    )
    .expect("sarif");
    let output = run(&[
        "--validate-report",
        sarif.to_str().expect("sarif"),
        "--report-kind",
        "sarif",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    assert!(stdout(&output).contains("profile=sarif"));

    let invalid = root.join("invalid.sarif");
    fs::write(&invalid, r#"{"version":"2.0.0","runs":[]}"#).expect("invalid");
    let output = run(&[
        "--validate-report",
        invalid.to_str().expect("invalid"),
        "--report-kind",
        "sarif",
        "--format",
        "json",
    ]);
    assert_eq!(output.status.code(), Some(1), "stderr: {}", stderr(&output));
    assert!(stdout(&output).contains("\"valid\":false"));

    let hostile = root.join("hostile-bom.json");
    fs::write(
        &hostile,
        "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\",\"serialNumber\":\"urn:uuid:00000000-0000-4000-8000-000000000000\",\"version\":1,\"metadata\":{},\"components\":[{\"type\":\"cryptographic-asset\",\"name\":\"\\u001b[31mhostile\\u0007\",\"bom-ref\":\"hostile\"}]}",
    )
    .expect("hostile");
    let output = run(&[
        "--merge-file",
        hostile.to_str().expect("hostile"),
        "--merge-file",
        hostile.to_str().expect("hostile"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    assert!(!stdout(&output).contains('\u{1b}'), "{}", stdout(&output));
    let output = run(&[
        "--merge-file",
        hostile.to_str().expect("hostile"),
        "--merge-file",
        hostile.to_str().expect("hostile"),
        "--format",
        "json",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    assert!(!stdout(&output).contains('\u{1b}'), "{}", stdout(&output));
    fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn asset_graph_diff_merge_and_cbom_union() {
    let output = run(&[
        "--graph-diff",
        fixture("asset_graph_one.json").to_str().expect("old"),
        fixture("asset_graph_two.json").to_str().expect("new"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("nodes_added=1"), "{text}");
    assert!(text.contains("nodes_removed=1"), "{text}");
    assert!(text.contains("edges_added=1"), "{text}");
    assert!(text.contains("edges_removed=1"), "{text}");
    let output = run(&[
        "--graph-diff",
        fixture("asset_graph_one.json").to_str().expect("old"),
        fixture("asset_graph_two.json").to_str().expect("new"),
        "--redact",
        "paths",
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("[redacted-path:"), "{text}");
    assert!(!text.contains("asset_graph_one.json"), "{text}");

    let root = temp_dir();
    let merged = root.join("merged.json");
    let output = run(&[
        "--graph-merge",
        fixture("asset_graph_one.json").to_str().expect("one"),
        "--graph-merge",
        fixture("asset_graph_two.json").to_str().expect("two"),
        "--graph-output",
        merged.to_str().expect("merged"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("nodes=3"), "{text}");
    assert!(text.contains("edges=2"), "{text}");
    assert!(text.contains("conflicts=0"), "{text}");
    let merged_text = fs::read_to_string(&merged).expect("merged graph");
    assert!(
        merged_text.contains("sk3w3r.asset-graph.v1"),
        "{merged_text}"
    );
    assert!(merged_text.contains("endpoint:a"), "{merged_text}");
    assert!(merged_text.contains("endpoint:b"), "{merged_text}");

    let output = run(&[
        "--graph-merge",
        fixture("asset_graph_one.json").to_str().expect("graph"),
        "--graph-merge",
        fixture("bom_merge_one.json").to_str().expect("cbom"),
        "--format",
        "json",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    assert!(
        stdout(&output).contains("\"nodes\":4"),
        "{}",
        stdout(&output)
    );
    fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn standards_packs_list_and_map_certificate_findings() {
    let output = run(&["--standards-list", "--format", "text"]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    for id in [
        "nist-sp-800-52r2",
        "nist-sp-800-131a",
        "cnsa-2.0",
        "bsi-tr-02102",
        "anssi",
        "enisa",
        "pci-dss-4.0",
        "iso-sc27",
        "healthcare",
        "finance",
        "industrial",
    ] {
        assert!(text.contains(id), "missing {id}: {text}");
    }
    let output = run(&[
        "--cert-file",
        fixture("weak_rsa1024_cert.pem").to_str().expect("cert"),
        "--standards-pack",
        "nist-sp-800-131a",
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("standard_nist_sp_800_131a_rsa"), "{text}");
    assert!(text.contains("SP 800-131A"), "{text}");
    assert!(text.contains("small_rsa_key"), "{text}");
}

#[test]
fn code_audit_inventories_config_language_packs() {
    let root = temp_dir();
    fs::write(
        root.join("policy.yaml"),
        "tls:\n  minVersion: TLSv1.0\n  insecureSkipVerify: true\n",
    )
    .expect("yaml");
    fs::write(
        root.join("query.sql"),
        "SELECT pgcrypto, aes_encrypt(data);\n",
    )
    .expect("sql");
    fs::write(
        root.join("deploy.ps1"),
        "Invoke-WebRequest -SkipCertificateCheck\n",
    )
    .expect("ps1");
    fs::write(root.join("main.tf"), "min_version = \"TLSv1.0\"\n").expect("tf");
    let output = run(&[
        "--code-audit",
        root.to_str().expect("path"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("files=4"), "{text}");
    for language in ["yaml", "sql", "powershell", "hcl"] {
        assert!(text.contains(&format!("language={language}")), "{text}");
    }
    assert!(text.contains("source_insecure_verification"), "{text}");
    assert!(text.contains("source_legacy_tls"), "{text}");
    fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn code_audit_resolves_semantic_constant_dataflow() {
    let root = temp_dir();
    fs::write(
        root.join("flow.py"),
        "algorithm = \"MD5\"\ndigest = hashlib.new(algorithm)\n",
    )
    .expect("flow");
    fs::write(
        root.join("good.py"),
        "algorithm = \"SHA-256\"\ndigest = hashlib.new(algorithm)\n",
    )
    .expect("good");
    fs::write(
        root.join("chain.js"),
        "const inner = 'md5';\nconst outer = inner;\ncrypto.createHash(outer);\n",
    )
    .expect("chain");
    let output = run(&[
        "--code-audit",
        root.to_str().expect("path"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("semantic_matches=2"), "{text}");
    assert!(text.contains("source_md5"), "{text}");
    assert!(text.contains("via algorithm"), "{text}");
    assert!(text.contains("via outer"), "{text}");
    fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn code_audit_inventories_extended_language_packs() {
    let root = temp_dir();
    for (name, content) in [
        ("a.zig", "const c = std.crypto.hash;\n"),
        ("b.pl", "use IO::Socket::SSL;\n"),
        ("c.lua", "local openssl = require(\"resty.openssl\")\n"),
        ("d.hs", "import Crypto.Hash\n"),
        ("e.ml", "Mirage_crypto.random\n"),
        ("f.ex", ":crypto.hash(:sha256, data)\n"),
        ("g.erl", "crypto:hash(sha256, Data).\n"),
        ("h.dart", "import 'package:crypto/crypto.dart';\n"),
        (
            "i.m",
            "CCCrypt(kCCEncrypt, kCCAlgorithmAES, 0, key, 32, iv, data, len, out, &outLen);\n",
        ),
        ("j.adb", "GNATCrypto.Hash;\n"),
        ("k.f90", "use openssl\n"),
        ("l.cob", "CALL \"MD5\" USING DATA.\n"),
        ("m.scm", "(use-modules (gnutls))\n"),
    ] {
        fs::write(root.join(name), content).expect("source");
    }
    let output = run(&[
        "--code-audit",
        root.to_str().expect("path"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("files=13"), "{text}");
    for language in [
        "zig",
        "perl",
        "lua",
        "haskell",
        "ocaml",
        "elixir",
        "erlang",
        "dart",
        "objective-c",
        "ada",
        "fortran",
        "cobol",
        "scheme",
    ] {
        assert!(text.contains(&format!("language={language}")), "{text}");
    }
    assert!(text.contains("source_md5"), "{text}");
    fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn package_manifest_inventory_reports_crypto_dependencies() {
    let output = run(&[
        "--manifest-file",
        fixture("manifest_cargo.lock").to_str().expect("path"),
        "--manifest-file",
        fixture("manifest_requirements.txt").to_str().expect("path"),
        "--manifest-file",
        fixture("manifest_package-lock.json")
            .to_str()
            .expect("path"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("format=cargo-lock"), "{text}");
    assert!(text.contains("format=requirements"), "{text}");
    assert!(text.contains("format=package-lock"), "{text}");
    assert!(text.contains("name=ring"), "{text}");
    assert!(text.contains("name=cryptography"), "{text}");
    assert!(text.contains("name=openssl"), "{text}");
    assert!(text.contains("crypto=yes"), "{text}");
}

#[test]
fn tpm_public_area_reports_rsa_key_facts() {
    let output = run(&[
        "--tpm-public-file",
        fixture("tpm_rsa_public.bin").to_str().expect("path"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("type=rsa"), "{text}");
    assert!(text.contains("name_alg=SHA-256"), "{text}");
    assert!(text.contains("bits=2048"), "{text}");
    assert!(text.contains("sign=yes"), "{text}");
    assert!(text.contains("findings=0"), "{text}");
}

#[test]
fn openpgp_detached_signature_verification_reports_rsa_and_eddsa() {
    let data = fixture("openpgp_data.txt");
    for (key, signature) in [
        ("openpgp_rsa.pub.asc", "openpgp_rsa.sig.asc"),
        ("openpgp_ed25519.pub.asc", "openpgp_ed25519.sig.asc"),
    ] {
        let output = run(&[
            "--openpgp-file",
            fixture(key).to_str().expect("key"),
            "--openpgp-signature-file",
            fixture(signature).to_str().expect("signature"),
            "--openpgp-data-file",
            data.to_str().expect("data"),
            "--format",
            "text",
        ]);
        assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
        assert!(stdout(&output).contains("verify=verified"));
    }

    let root = temp_dir();
    let tampered = root.join("tampered.txt");
    fs::write(&tampered, b"tampered data\n").expect("tampered");
    let output = run(&[
        "--openpgp-file",
        fixture("openpgp_rsa.pub.asc").to_str().expect("key"),
        "--openpgp-signature-file",
        fixture("openpgp_rsa.sig.asc").to_str().expect("signature"),
        "--openpgp-data-file",
        tampered.to_str().expect("data"),
        "--fail-on",
        "high",
    ]);
    assert_eq!(output.status.code(), Some(1), "stderr: {}", stderr(&output));
    assert!(stdout(&output).contains("verify=failed"));
    fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn openpgp_trusted_introducer_certification_is_verified() {
    let output = run(&[
        "--openpgp-file",
        fixture("openpgp_introduced.asc").to_str().expect("path"),
        "--openpgp-trusted-key-file",
        fixture("openpgp_introducer.pub.asc")
            .to_str()
            .expect("trusted"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("introductions=1"), "{text}");
    assert!(
        text.contains("introduced uid=WoT A <a@example.test>"),
        "{text}"
    );
    assert!(text.contains("by="), "{text}");

    let output = run(&[
        "--openpgp-file",
        fixture("openpgp_introduced.asc").to_str().expect("path"),
        "--format",
        "json",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    assert!(stdout(&output).contains("\"introductions\":[]"));
}

#[test]
fn openpgp_transitive_introducer_path_is_verified() {
    let output = run(&[
        "--openpgp-file",
        fixture("openpgp_transitive_target.asc")
            .to_str()
            .expect("target"),
        "--openpgp-trusted-key-file",
        fixture("openpgp_transitive_root.asc")
            .to_str()
            .expect("root"),
        "--openpgp-intermediate-key-file",
        fixture("openpgp_transitive_intermediate.asc")
            .to_str()
            .expect("intermediate"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("introductions=1"), "{text}");
    assert!(
        text.contains("introduced uid=WoT A <a@example.test>"),
        "{text}"
    );
    assert!(text.contains("depth=2"), "{text}");

    let output = run(&[
        "--openpgp-file",
        fixture("openpgp_transitive_target.asc")
            .to_str()
            .expect("target"),
        "--openpgp-trusted-key-file",
        fixture("openpgp_transitive_root.asc")
            .to_str()
            .expect("root"),
        "--format",
        "json",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    assert!(stdout(&output).contains("\"introductions\":[]"));
}

#[test]
fn openpgp_revoked_key_reports_verified_revocation() {
    let key = fixture("openpgp_revoked.pub.asc");
    let output = run(&[
        "--openpgp-file",
        key.to_str().expect("key"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("revoked=yes"), "{text}");
    assert!(text.contains("revocation type=0x20"), "{text}");
    assert!(text.contains("status=verified"), "{text}");
    assert!(text.contains("openpgp_key_revoked"), "{text}");

    let output = run(&[
        "--openpgp-file",
        key.to_str().expect("key"),
        "--format",
        "json",
        "--fail-on",
        "high",
    ]);
    assert_eq!(output.status.code(), Some(1), "stderr: {}", stderr(&output));
    let json = stdout(&output);
    assert!(json.contains("\"revoked\":true"), "{json}");
    assert!(json.contains("\"status\":\"verified\""), "{json}");
}

#[test]
fn dnssec_key_file_reports_dnskey_and_weak_ds() {
    let root = temp_dir();
    let path = root.join("keys.zone");
    fs::write(
        &path,
        "\
. 3600 IN DNSKEY 257 3 15 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
. 3600 IN DS 12345 15 1 0000000000000000000000000000000000000000
",
    )
    .expect("zone");
    let output = run(&[
        "--dnssec-key-file",
        path.to_str().expect("path"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("dnskeys=1 ds=1"), "{text}");
    assert!(text.contains("alg=15"), "{text}");
    assert!(text.contains("digest_type=1"), "{text}");
    assert!(text.contains("dnssec_weak_digest"), "{text}");

    let output = run(&[
        "--dnssec-key-file",
        path.to_str().expect("path"),
        "--fail-on",
        "high",
    ]);
    assert_eq!(output.status.code(), Some(1), "stderr: {}", stderr(&output));
    fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn cose_verification_reports_sign1_and_mac0_outcomes() {
    let output = run(&[
        "--cose-file",
        fixture("cose_sign1_eddsa.cose").to_str().expect("path"),
        "--cose-key-file",
        fixture("cose_sign1_eddsa.spki.der").to_str().expect("path"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("kind=sign1"), "{text}");
    assert!(text.contains("verify=verified"), "{text}");

    let output = run(&[
        "--cose-file",
        fixture("cose_sign1_eddsa_bad.cose").to_str().expect("path"),
        "--cose-key-file",
        fixture("cose_sign1_eddsa.spki.der").to_str().expect("path"),
        "--fail-on",
        "high",
    ]);
    assert_eq!(output.status.code(), Some(1), "stderr: {}", stderr(&output));
    assert!(stdout(&output).contains("verify=failed"));

    let output = run(&[
        "--cose-file",
        fixture("cose_mac0_hs256.cose").to_str().expect("path"),
        "--cose-hmac-key-file",
        fixture("cose_mac0_hs256.key").to_str().expect("path"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("kind=mac0"), "{text}");
    assert!(text.contains("verify=verified"), "{text}");

    let output = run(&[
        "--cose-file",
        fixture("cose_mac0_hs256_bad.cose").to_str().expect("path"),
        "--cose-hmac-key-file",
        fixture("cose_mac0_hs256.key").to_str().expect("path"),
        "--fail-on",
        "high",
    ]);
    assert_eq!(output.status.code(), Some(1), "stderr: {}", stderr(&output));
    assert!(stdout(&output).contains("verify=failed"));
}

#[test]
fn pem_classifier_reports_real_bundle_blocks() {
    let root = temp_dir();
    let path = root.join("bundle.pem");
    let mut data = fs::read(fixture("leaf.pem")).expect("leaf fixture");
    data.extend_from_slice(b"\n-----BEGIN PRIVATE KEY-----\nBAUG\n-----END PRIVATE KEY-----\n");
    fs::write(&path, data).expect("pem bundle");
    let output = run(&[
        "--pem-file",
        path.to_str().expect("path"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("blocks=2"), "{text}");
    assert!(text.contains("kind=certificate"), "{text}");
    assert!(text.contains("kind=private-key"), "{text}");
    assert!(text.contains("pem_private_key"), "{text}");

    let output = run(&[
        "--pem-file",
        path.to_str().expect("path"),
        "--fail-on",
        "medium",
    ]);
    assert_eq!(output.status.code(), Some(1), "stderr: {}", stderr(&output));
    fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn nested_archive_reports_inner_evidence() {
    let output = run(&[
        "--archive-file",
        fixture("evidence_nested.tar.gz").to_str().expect("path"),
        "--no-system-roots",
        "--format",
        "json",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let json = stdout(&output);
    assert!(json.contains("inner.zip!etc/ssl/chain.pem"), "{json}");
    assert!(
        json.contains("\"subject_cn\":\"fixture.example\""),
        "{json}"
    );
}

#[test]
fn zip64_archive_reports_real_fixture_evidence() {
    let output = run(&[
        "--archive-file",
        fixture("evidence_zip64.zip").to_str().expect("path"),
        "--no-system-roots",
        "--format",
        "json",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let json = stdout(&output);
    assert!(json.contains("\"format\":\"zip\""), "{json}");
    assert!(
        json.contains("\"subject_cn\":\"fixture.example\""),
        "{json}"
    );
}

#[test]
fn multi_member_gzip_archive_is_accepted() {
    let member = fs::read(fixture("evidence.tar.gz")).expect("fixture");
    let root = temp_dir();
    let path = root.join("multi.tar.gz");
    let mut data = member.clone();
    data.extend_from_slice(&member);
    fs::write(&path, data).expect("multi-member gzip");
    let output = run(&[
        "--archive-file",
        path.to_str().expect("path"),
        "--no-system-roots",
        "--format",
        "json",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let json = stdout(&output);
    assert!(json.contains("\"format\":\"tar.gz\""), "{json}");
    assert!(
        json.contains("\"subject_cn\":\"fixture.example\""),
        "{json}"
    );
    fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn offline_certificate_audit_reports_real_fixture_chain() {
    let path = fixture("leaf.pem");
    let output = run(&[
        "--cert-file",
        path.to_str().expect("path"),
        "--no-system-roots",
        "--format",
        "json",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let json = stdout(&output);
    assert!(json.contains("fixture.example"), "{json}");
    assert!(json.contains("\"findings\":"), "{json}");
}

#[test]
fn jks_audit_reports_real_keytool_keystore() {
    if Command::new("keytool").arg("-help").output().is_err() {
        eprintln!("skipping JKS E2E test: keytool is unavailable");
        return;
    }
    let root = temp_dir();
    let store = root.join("store.jks");
    let generated = Command::new("keytool")
        .args([
            "-genkeypair",
            "-alias",
            "test",
            "-keyalg",
            "RSA",
            "-keysize",
            "2048",
            "-dname",
            "CN=test",
            "-validity",
            "1",
            "-storetype",
            "JKS",
            "-keystore",
            store.to_str().expect("path"),
            "-storepass",
            "changeit",
            "-keypass",
            "changeit",
        ])
        .output()
        .expect("keytool");
    assert!(
        generated.status.success(),
        "{}",
        String::from_utf8_lossy(&generated.stderr)
    );
    let output = run(&[
        "--jks-file",
        store.to_str().expect("path"),
        "--no-system-roots",
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("alias=test"), "{text}");
    assert!(text.contains("kind=private-key"), "{text}");
    assert!(text.contains("certs=1"), "{text}");
    fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn jwt_hmac_verification_reports_verified_and_failed_tokens() {
    let secret = b"test-secret";
    let header = b64url(br#"{"alg":"HS256","typ":"JWT"}"#);
    let payload = b64url(br#"{"sub":"alice"}"#);
    let signing_input = format!("{header}.{payload}");
    let signature = sk3w3r_core::crypto::hmac::hmac_sha256(secret, signing_input.as_bytes());
    let valid = format!("{signing_input}.{}", b64url(&signature));
    let mut tampered = signature;
    tampered[0] ^= 1;
    let invalid = format!("{signing_input}.{}", b64url(&tampered));

    let root = temp_dir();
    let tokens = root.join("tokens.txt");
    let key = root.join("secret.bin");
    fs::write(&tokens, format!("{valid}\n{invalid}\n")).expect("tokens");
    fs::write(&key, secret).expect("key");

    let output = run(&[
        "--jwt-file",
        tokens.to_str().expect("path"),
        "--jwt-hmac-key-file",
        key.to_str().expect("path"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert_eq!(text.matches("verify=verified").count(), 1, "{text}");
    assert_eq!(text.matches("verify=failed").count(), 1, "{text}");

    let output = run(&[
        "--jwt-file",
        tokens.to_str().expect("path"),
        "--jwt-hmac-key-file",
        key.to_str().expect("path"),
        "--fail-on",
        "high",
    ]);
    assert_eq!(output.status.code(), Some(1), "stderr: {}", stderr(&output));
    fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn csv_scan_summary_import_reports_rows_and_gates_findings() {
    let root = temp_dir();
    let path = root.join("scan.csv");
    fs::write(
        &path,
        "\
target,address,protocol,status,tls_version,cipher,trust,revocation,policy,findings,error
\"example.com:443\",\"203.0.113.10\",\"tls\",\"ok\",\"0x0304\",\"0x1301\",\"true\",\"good\",\"ok\",\"medium:weak_cipher;high:bad_trust\",\"\"
\"example.net:443\",\"203.0.113.11\",\"tls\",\"error\",\"\",\"\",\"\",\"\",\"\",\"\",\"connection refused\"
",
    )
    .expect("csv");
    let output = run(&[
        "--csv-file",
        path.to_str().expect("path"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("rows=2"), "{text}");
    assert!(text.contains("target=example.com:443"), "{text}");
    assert!(text.contains("[high] bad_trust"), "{text}");

    let output = run(&[
        "--csv-file",
        path.to_str().expect("path"),
        "--fail-on",
        "high",
    ]);
    assert_eq!(output.status.code(), Some(1), "stderr: {}", stderr(&output));
    fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn spdx_tag_value_import_reports_packages() {
    let root = temp_dir();
    let path = root.join("sample.spdx");
    fs::write(
        &path,
        "\
SPDXVersion: SPDX-2.3
DataLicense: CC0-1.0
DocumentName: example-sbom
DocumentNamespace: https://example.test/spdx

PackageName: openssl
SPDXID: SPDXRef-Package-openssl
PackageVersion: 3.5.0
PackageSupplier: Organization: OpenSSL
PackageChecksum: SHA256: abc
",
    )
    .expect("spdx tag-value");
    let output = run(&[
        "--spdx-file",
        path.to_str().expect("path"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("version=SPDX-2.3"), "{text}");
    assert!(text.contains("name=example-sbom"), "{text}");
    assert!(text.contains("packages=1"), "{text}");
    assert!(text.contains("name=openssl"), "{text}");
    assert!(text.contains("version=3.5.0"), "{text}");
    fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn pkcs8_audit_reports_real_openssl_private_keys() {
    if Command::new("openssl").arg("version").output().is_err() {
        eprintln!("skipping PKCS#8 E2E test: openssl is unavailable");
        return;
    }
    let root = temp_dir();
    let plain = root.join("rsa.pem");
    let encrypted = root.join("rsa-enc.pem");
    let generated = Command::new("openssl")
        .args([
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
            "-out",
            plain.to_str().expect("path"),
        ])
        .output()
        .expect("openssl genpkey");
    assert!(
        generated.status.success(),
        "{}",
        String::from_utf8_lossy(&generated.stderr)
    );
    let generated = Command::new("openssl")
        .args([
            "pkcs8",
            "-topk8",
            "-in",
            plain.to_str().expect("path"),
            "-out",
            encrypted.to_str().expect("path"),
            "-passout",
            "pass:test",
        ])
        .output()
        .expect("openssl pkcs8");
    assert!(
        generated.status.success(),
        "{}",
        String::from_utf8_lossy(&generated.stderr)
    );

    let output = run(&[
        "--pkcs8-file",
        plain.to_str().expect("path"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("kind=private-key"), "{text}");
    assert!(text.contains("alg=rsaEncryption"), "{text}");
    assert!(text.contains("bits=2048"), "{text}");

    let output = run(&[
        "--pkcs8-file",
        encrypted.to_str().expect("path"),
        "--format",
        "text",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("kind=encrypted-private-key"), "{text}");
    assert!(text.contains("cipher=AES-256-CBC"), "{text}");

    fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn live_ssh_transport_session_against_local_sshd() {
    if Command::new("/usr/sbin/sshd").arg("-h").output().is_err()
        || Command::new("ssh-keygen").arg("-V").output().is_err()
    {
        return;
    }
    let root = temp_dir();
    let host_key = root.join("host_ed25519");
    let generated = Command::new("ssh-keygen")
        .args([
            "-q",
            "-t",
            "ed25519",
            "-N",
            "",
            "-f",
            host_key.to_str().expect("host key"),
        ])
        .output()
        .expect("ssh-keygen");
    if !generated.status.success() {
        return;
    }
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let port = listener.local_addr().expect("address").port();
    drop(listener);
    let config = root.join("sshd_config");
    fs::write(
        &config,
        format!(
            "Port {port}\nListenAddress 127.0.0.1\nHostKey {}\nPidFile {}\nUsePAM no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin prohibit-password\n",
            host_key.display(),
            root.join("sshd.pid").display()
        ),
    )
    .expect("config");
    let Ok(mut server) = Command::new("/usr/sbin/sshd")
        .args(["-D", "-e", "-f", config.to_str().expect("config")])
        .spawn()
    else {
        return;
    };
    let mut ready = false;
    for _ in 0..50 {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    if !ready {
        let _ = server.kill();
        let _ = server.wait();
        return;
    }
    let output = run(&[
        "--allow-private",
        "--protocol",
        "ssh",
        "--timeout",
        "5",
        &format!("127.0.0.1:{port}"),
    ]);
    let _ = server.kill();
    let _ = server.wait();
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(
        text.contains("ssh_transport=true service=ssh-userauth"),
        "{text}"
    );
    fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn live_tls10_and_tls11_full_handshakes() {
    if Command::new("openssl").arg("version").output().is_err() {
        return;
    }
    for (version, probe) in [("-tls1", "legacy"), ("-tls1_1", "tls11")] {
        let root = temp_dir();
        let cert = root.join("cert.pem");
        let key = root.join("key.pem");
        let generated = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                key.to_str().expect("key"),
                "-out",
                cert.to_str().expect("cert"),
                "-days",
                "1",
                "-subj",
                "/CN=localhost",
            ])
            .output()
            .expect("openssl req");
        assert!(
            generated.status.success(),
            "openssl stderr: {}",
            String::from_utf8_lossy(&generated.stderr)
        );
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let port = listener.local_addr().expect("address").port();
        drop(listener);
        let mut server = Command::new("openssl")
            .args([
                "s_server",
                "-accept",
                &format!("127.0.0.1:{port}"),
                "-cert",
                cert.to_str().expect("cert"),
                "-key",
                key.to_str().expect("key"),
                version,
                "-cipher",
                "AES128-SHA:@SECLEVEL=0",
                "-quiet",
            ])
            .spawn()
            .expect("openssl s_server");
        let mut ready = false;
        for _ in 0..50 {
            if TcpStream::connect(("127.0.0.1", port)).is_ok() {
                ready = true;
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        assert!(ready, "local legacy TLS server did not start");
        let output = run(&[
            "--allow-private",
            "--probe",
            probe,
            "--timeout",
            "5",
            &format!("localhost:{port}"),
        ]);
        let _ = server.kill();
        let _ = server.wait();
        assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
        let text = stdout(&output);
        assert!(text.contains("legacy_finished_verified=true"), "{text}");
        fs::remove_dir_all(root).expect("cleanup");
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn live_tls_scan_against_local_openssl_server() {
    if Command::new("openssl").arg("version").output().is_err() {
        return;
    }
    let root = temp_dir();
    let cert = root.join("cert.pem");
    let key = root.join("key.pem");
    let generated = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            key.to_str().expect("key"),
            "-out",
            cert.to_str().expect("cert"),
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost",
        ])
        .output()
        .expect("openssl req");
    assert!(
        generated.status.success(),
        "openssl stderr: {}",
        String::from_utf8_lossy(&generated.stderr)
    );
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let port = listener.local_addr().expect("address").port();
    drop(listener);
    let mut server = Command::new("openssl")
        .args([
            "s_server",
            "-accept",
            &format!("127.0.0.1:{port}"),
            "-cert",
            cert.to_str().expect("cert"),
            "-key",
            key.to_str().expect("key"),
            "-www",
            "-quiet",
        ])
        .spawn()
        .expect("openssl s_server");
    let mut ready = false;
    for _ in 0..50 {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(ready, "local TLS server did not start");
    let graph = root.join("scan-graph.json");
    let output = run(&[
        "--allow-private",
        "--ca-bundle",
        cert.to_str().expect("cert"),
        "--timeout",
        "10",
        "--redact",
        "hosts",
        "--asset-graph",
        graph.to_str().expect("graph"),
        &format!("localhost:{port}"),
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("tls=0x0304"), "{text}");
    assert!(text.contains("trust=yes"), "{text}");
    assert!(text.contains("[redacted-host:"), "{text}");
    assert!(text.contains("cn=[redacted-"), "{text}");
    assert!(!text.contains("cn=localhost"), "{text}");
    let graph_text = fs::read_to_string(&graph).expect("asset graph");
    assert!(graph_text.contains("sk3w3r.asset-graph.v1"), "{graph_text}");
    assert!(graph_text.contains("[redacted-host:"), "{graph_text}");
    assert!(!graph_text.contains("\"localhost\""), "{graph_text}");
    for kind in ["endpoint", "session", "algorithm", "certificate", "key"] {
        assert!(
            graph_text.contains(&format!("\"kind\":\"{kind}\"")),
            "missing {kind}: {graph_text}"
        );
    }

    let webhook_listener = TcpListener::bind("127.0.0.1:0").expect("webhook listener");
    let webhook_port = webhook_listener
        .local_addr()
        .expect("webhook address")
        .port();
    let webhook = thread::spawn(move || {
        let (mut failed, _peer) = webhook_listener.accept().expect("webhook accept");
        let mut failed_request = vec![0_u8; 32_768];
        let _ = failed.read(&mut failed_request).expect("failed request");
        drop(failed);
        let (mut stream, _peer) = webhook_listener.accept().expect("webhook retry");
        let mut request = vec![0_u8; 32_768];
        let count = stream.read(&mut request).expect("webhook request");
        let request = &request[..count];
        assert!(
            request.starts_with(b"POST /hook HTTP/1.1"),
            "{}",
            String::from_utf8_lossy(request)
        );
        assert!(
            String::from_utf8_lossy(request).contains("\"specVersion\":\"1.7\""),
            "{}",
            String::from_utf8_lossy(request)
        );
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .expect("webhook response");
    });

    let syslog_socket = UdpSocket::bind("127.0.0.1:0").expect("syslog listener");
    let syslog_port = syslog_socket.local_addr().expect("syslog address").port();
    let syslog = thread::spawn(move || {
        let mut message = [0_u8; 8192];
        let (count, _peer) = syslog_socket
            .recv_from(&mut message)
            .expect("syslog message");
        let message = String::from_utf8_lossy(&message[..count]);
        assert!(message.starts_with('<'), "{message}");
        assert!(message.contains("target=localhost:"), "{message}");
        assert!(message.contains("status=ok"), "{message}");
        assert!(message.contains("findings="), "{message}");
    });

    let output = run(&[
        "--allow-private",
        "--ca-bundle",
        cert.to_str().expect("cert"),
        "--timeout",
        "10",
        "--format",
        "json",
        "--cbom-version",
        "1.7",
        "--webhook",
        &format!("http://127.0.0.1:{webhook_port}/hook"),
        "--webhook-retries",
        "1",
        "--webhook-backoff-ms",
        "10",
        "--syslog",
        &format!("127.0.0.1:{syslog_port}"),
        &format!("localhost:{port}"),
    ]);
    let _ = server.kill();
    let _ = server.wait();
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let json = stdout(&output);
    assert!(json.contains("\"specVersion\":\"1.7\""), "{json}");
    webhook.join().expect("webhook server");
    syslog.join().expect("syslog server");
    fs::remove_dir_all(root).expect("cleanup");
}
