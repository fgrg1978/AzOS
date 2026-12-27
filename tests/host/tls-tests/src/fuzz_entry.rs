// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Hostile bytes at the three TLS entry points: the first byte picks the server handshake (0),
//! the client handshake against a pinned key (1) or the HTTP response reader (2). Neither
//! handshake completes on bytes that hold no key, and a body is the bytes after the head.

use std::io::{self, Read, Write};
use std::sync::Arc;
use std::time::Duration;

use azos_tls::{client, http, pin, server};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::time_provider::TimeProvider;
use rustls::{ClientConnection, ServerConnection};

const GOOD: &[u8] = include_bytes!("../pki/good.der");
const GOOD_KEY: &[u8] = include_bytes!("../pki/good_key.der");
const GOOD_PIN: &str = "555292cd6bae67f2d5517b8d6707d2450f7e6df6d6e3ce824fe339d088f3afc7";
const NOW: u64 = 1_792_195_200;
const BODY_MAX: usize = 4096;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    pub replied: bool,
    pub failed: bool,
    pub body: Option<usize>,
}

#[derive(Debug)]
struct At(u64);

impl TimeProvider for At {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(Duration::from_secs(self.0)))
    }
}

fn time() -> Arc<dyn TimeProvider> {
    Arc::new(At(NOW))
}

fn drive(conn: &mut rustls::Connection, mut input: &[u8], out: &mut Outcome) {
    let mut sink = Vec::new();
    while conn.wants_write() {
        if conn.write_tls(&mut sink).is_err() {
            break;
        }
    }
    sink.clear();
    while !input.is_empty() {
        match conn.read_tls(&mut input) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        if conn.process_new_packets().is_err() {
            out.failed = true;
            while conn.wants_write() && conn.write_tls(&mut sink).is_ok_and(|n| n > 0) {}
            break;
        }
        while conn.wants_write() && conn.write_tls(&mut sink).is_ok_and(|n| n > 0) {}
        out.replied |= !sink.is_empty();
    }
    assert!(conn.is_handshaking(), "a handshake completed on bytes that hold no key");
}

struct Wire<'a>(&'a [u8]);

impl Read for Wire<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = buf.len().min(self.0.len()).min(97);
        buf[..n].copy_from_slice(&self.0[..n]);
        self.0 = &self.0[n..];
        Ok(n)
    }
}

impl Write for Wire<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn response(data: &[u8], out: &mut Outcome) {
    let mut buf = [0u8; BODY_MAX];
    let Ok(n) = http::get(&mut Wire(data), "probe.azos", "/", &mut buf) else { return };
    let at = data.windows(4).position(|w| w == b"\r\n\r\n").expect("a body without a head") + 4;
    assert!(data.starts_with(b"HTTP/1.0 ") || data.starts_with(b"HTTP/1.1 "), "a body from a response that is not HTTP/1");
    assert!(n <= BODY_MAX && at + n <= data.len(), "a body longer than what came");
    assert_eq!(&buf[..n], &data[at..at + n], "the body is not the bytes after the head");
    out.body = Some(n);
}

pub fn tls_bytes(data: &[u8]) -> Outcome {
    let mut out = Outcome::default();
    let Some((&mode, rest)) = data.split_first() else { return out };
    match mode % 3 {
        0 => {
            let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(GOOD_KEY.to_vec()));
            let cfg = server::config(vec![CertificateDer::from(GOOD.to_vec())], key, time()).expect("server config");
            let mut conn = rustls::Connection::Server(ServerConnection::new(cfg).expect("server connection"));
            drive(&mut conn, rest, &mut out);
        }
        1 => {
            let pins = [pin::from_hex(GOOD_PIN).expect("pin")];
            let cfg = client::config(&pins, time(), false).expect("client config");
            let name = ServerName::try_from("probe.azos").expect("name");
            let mut conn = rustls::Connection::Client(ClientConnection::new(cfg, name).expect("client connection"));
            drive(&mut conn, rest, &mut out);
        }
        _ => response(rest, &mut out),
    }
    out
}

#[cfg(test)]
mod replay {
    use super::*;

    const DIR: &str = env!("CARGO_MANIFEST_DIR");

    fn seed(n: &str) -> Vec<u8> {
        let all = azos_fuzz_replay::inputs(DIR, "tls", "tls_bytes");
        all.into_iter().find(|(p, _)| p.ends_with(n)).unwrap_or_else(|| panic!("no seed {n}")).1
    }

    #[test]
    fn tls_corpus_replays_clean() {
        let n = azos_fuzz_replay::replay(DIR, "tls", "tls_bytes", |b| {
            tls_bytes(b);
        });
        assert!(n >= 6, "{n} inputs");
    }

    #[test]
    fn tls_seeds_reach_their_names() {
        let o = |n| tls_bytes(&seed(n));
        assert!(o("server_client_hello").replied, "the server answers a ClientHello");
        assert!(o("client_garbage").failed);
        assert_eq!(o("http_ok").body, Some(5));
        assert_eq!(o("http_lying_length").body, None);
        assert_eq!(o("http_chunked").body, None);
        assert_eq!(o("http_split_head").body, Some(2));
    }

    #[test]
    fn tls_mutations_keep_invariants() {
        assert_eq!(azos_fuzz_replay::bounded(DIR, "tls", "tls_bytes", 3_000, |b| { tls_bytes(b); }), 3_000);
    }
}
