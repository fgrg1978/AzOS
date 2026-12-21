// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![expect(dead_code, reason = "The shared fixture module supplies different helpers to different TLS integration targets")]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use azos_tls::pin::{self, Pin};
use azos_tls::server;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime};
use rustls::time_provider::TimeProvider;

pub const GOOD: &[u8] = include_bytes!("../../pki/good.der");
pub const GOOD_KEY: &[u8] = include_bytes!("../../pki/good_key.der");
pub const OTHER: &[u8] = include_bytes!("../../pki/other.der");
pub const OTHER_KEY: &[u8] = include_bytes!("../../pki/other_key.der");
pub const EXPIRED: &[u8] = include_bytes!("../../pki/expired.der");
pub const EXPIRED_KEY: &[u8] = include_bytes!("../../pki/expired_key.der");
pub const ECDSA: &[u8] = include_bytes!("../../pki/ecdsa.der");
pub const ECDSA_KEY: &[u8] = include_bytes!("../../pki/ecdsa_key.der");

/// Pins as `pki/gen.sh` prints them (`x509 -pubkey | pkey -pubin -outform DER | dgst -sha256`): an oracle that is not this code.
pub const GOOD_PIN: &str = "555292cd6bae67f2d5517b8d6707d2450f7e6df6d6e3ce824fe339d088f3afc7";
pub const OTHER_PIN: &str = "656d2afab5b5594c423a151b15da2e9bcc4f091e83701b9a10f363b40a3761fd";
pub const EXPIRED_PIN: &str = "14b4231cc34b977a814453c8e727529e3e5f9b17efa487289e839025e0448789";
pub const ECDSA_PIN: &str = "6b506c83411a4bd3b6f2e8499b674fd72182d1a9088fc2e3398cf8f8ca10c659";

pub const NAME: &str = "probe.azos";
/// 2026-10-17 00:00:00 UTC: inside `good` and `other`, long after `expired`.
pub const NOW: u64 = 1_792_195_200;
/// 2020-01-01 12:00:00 UTC: inside `expired`'s one day.
pub const WHEN_EXPIRED_WAS_VALID: u64 = 1_577_880_000;

pub fn pin_of(hex: &str) -> Pin {
    pin::from_hex(hex).expect("a pin")
}

#[derive(Debug)]
pub struct At(pub u64);

impl TimeProvider for At {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(Duration::from_secs(self.0)))
    }
}

pub fn at(secs: u64) -> Arc<dyn TimeProvider> {
    Arc::new(At(secs))
}

pub enum Reply {
    Ok(Vec<u8>),
    Status(u16),
    /// Promise `claimed` bytes, send `sent` of them, and drop the TCP connection with no close_notify.
    Cut { claimed: usize, sent: usize },
}

/// A TLS server presenting `cert` with `key` on a loopback port, serving one connection with `reply`.
/// The thread returns the request it read, or the error the handshake ended in.
pub fn serve(cert: &[u8], key: &[u8], time: Arc<dyn TimeProvider>, reply: Reply) -> (SocketAddr, JoinHandle<std::io::Result<String>>) {
    let config = server::config(
        vec![CertificateDer::from(cert.to_vec())],
        PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key.to_vec())),
        time,
    )
    .expect("server config");
    serve_config(config, reply)
}

/// [`serve`] for a server that speaks TLS 1.2 and nothing newer: a source whose server has no 1.3.
pub fn serve_tls12_only(cert: &[u8], key: &[u8], time: Arc<dyn TimeProvider>, reply: Reply) -> (SocketAddr, JoinHandle<std::io::Result<String>>) {
    let config = Arc::new(
        rustls::ServerConfig::builder_with_details(azos_tls::provider(), time)
            .with_protocol_versions(&[&rustls::version::TLS12])
            .expect("a TLS 1.2 server")
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert.to_vec())],
                PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key.to_vec())),
            )
            .expect("server config"),
    );
    serve_config(config, reply)
}

pub fn serve_config(config: Arc<rustls::ServerConfig>, reply: Reply) -> (SocketAddr, JoinHandle<std::io::Result<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (tcp, _) = listener.accept()?;
        tcp.set_read_timeout(Some(Duration::from_secs(20)))?;
        let mut tls = server::accept(config, tcp)?;
        let mut request = Vec::new();
        let mut byte = [0u8; 1];
        while !request.ends_with(b"\r\n\r\n") {
            if tls.read(&mut byte)? == 0 {
                break;
            }
            request.push(byte[0]);
        }
        match reply {
            Reply::Ok(body) => {
                tls.write_all(format!("HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).as_bytes())?;
                tls.write_all(&body)?;
                tls.conn.send_close_notify();
                tls.flush()?;
            }
            Reply::Status(code) => {
                tls.write_all(format!("HTTP/1.0 {code} Nope\r\nContent-Length: 0\r\n\r\n").as_bytes())?;
                tls.conn.send_close_notify();
                tls.flush()?;
            }
            Reply::Cut { claimed, sent } => {
                tls.write_all(format!("HTTP/1.0 200 OK\r\nContent-Length: {claimed}\r\n\r\n").as_bytes())?;
                tls.write_all(&vec![0xAB; sent])?;
                tls.flush()?;
                // The connection ends here, with no close_notify: an attacker's truncation.
            }
        }
        Ok(String::from_utf8_lossy(&request).into_owned())
    });
    (addr, handle)
}

pub fn rows(addr: SocketAddr, host: &str, pins: &[&str]) -> String {
    let mut text = format!("host={host}\naddr={addr}\npath=/azos/acme.pkg\n");
    for (i, p) in pins.iter().enumerate() {
        text.push_str(&format!("pin_{}={p}\n", i + 1));
    }
    text
}

/// A body of `n` bytes that cannot be mistaken for another of the same length.
pub fn body(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 31 + i / 251) as u8).collect()
}
