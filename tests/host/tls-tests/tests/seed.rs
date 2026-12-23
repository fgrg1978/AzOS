// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A handshake, and the installer's fetch, start only on a seeded pool, and the stream is not touched before. The `canary-tls-unseeded` feature starts it anyway.

mod common;

use std::io::{self, Read, Write};
use std::time::Duration;

use azos_tls::{client, seed, server};
use common::*;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

struct Untouched;

impl Read for Untouched {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        panic!("a byte was read before the pool had its seed")
    }
}

impl Write for Untouched {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        panic!("a byte was written before the pool had its seed")
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn unseeded() -> bool {
    false
}

fn seeded() -> bool {
    true
}

fn refused<T>(r: io::Result<T>) -> io::Error {
    match r {
        Err(e) => e,
        Ok(_) => panic!("the handshake started"),
    }
}

/// **Canary.** `canary-tls-unseeded`: both handshakes start on the unseeded pool and touch the stream.
#[test]
fn a_handshake_waits_for_seed() {
    let config = client::config(&[pin_of(GOOD_PIN)], at(NOW), false).unwrap();
    let e = seed::with_probe(unseeded, || refused(client::connect(config, NAME, Untouched)));
    assert!(seed::is_not_yet(&e), "{e}");
    assert_eq!(e.kind(), io::ErrorKind::WouldBlock);

    let config = server::config(
        vec![CertificateDer::from(GOOD.to_vec())],
        PrivateKeyDer::from(PrivatePkcs8KeyDer::from(GOOD_KEY.to_vec())),
        at(NOW),
    )
    .unwrap();
    let e = seed::with_probe(unseeded, || refused(server::accept(config, Untouched)));
    assert!(seed::is_not_yet(&e), "{e}");
}

#[test]
fn wait_ends_with_the_seed() {
    let short = Duration::from_millis(30);
    let e = seed::with_probe(unseeded, || seed::wait(short).unwrap_err());
    assert!(seed::is_not_yet(&e));
    seed::with_probe(seeded, || seed::wait(short)).unwrap();
}

/// The installer's source gives up on an unseeded pool before it opens a connection: the unreachable address would say `Connect`.
#[test]
fn fetch_waits_for_seed() {
    use azos_packages::{FetchErr, Remote};
    let rows = rows("127.0.0.1:9".parse().unwrap(), NAME, &[GOOD_PIN]);
    let mut remote = azos_tls::remote::HttpsRemote::new(at(NOW)).with_deadline(Duration::from_millis(30));
    let got = seed::with_probe(unseeded, || remote.get(rows.as_bytes(), &mut [0u8; 8]));
    assert_eq!(got, Err(FetchErr::Tls));
}
