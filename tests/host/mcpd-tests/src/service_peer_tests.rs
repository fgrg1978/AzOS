// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The gate's host peer against the stream the services dial with.

use crate::service_peer::{Session, NOT_FOR_US};
use azos_crypto::{noise::StaticSecret, x25519::x25519_pubkey};
use azos_rpc::stream::{Io, Stream, BLOCK, MCP, ZENOH};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;

struct Dialled(UnixStream);

impl Io for Dialled {
    fn write_all(&mut self, data: &[u8]) -> Option<()> {
        self.0.write_all(data).ok()
    }
    fn read_exact(&mut self, data: &mut [u8]) -> Option<()> {
        self.0.read_exact(data).ok()
    }
    fn read(&mut self, data: &mut [u8]) -> Option<usize> {
        self.0.read(data).ok()
    }
}

/// A service that pins the key of secret 2 dials a peer of `secret` that serves `service`, says `opens` and answers one record with `answers`.
fn met(secret: u8, dials: &'static [u8], service: &[u8], opens: &'static [u8], answers: &'static [u8]) -> Result<[u8; 32], &'static str> {
    let (near, far) = UnixStream::pair().unwrap();
    let robot = std::thread::spawn(move || {
        let pin = x25519_pubkey(&[2; 32]);
        let mut link = Stream::connect(Dialled(near), StaticSecret::new(&[1; 32]), &pin, dials, &mut [3; 32])?;
        link.send(opens)?;
        link.recv(&mut [0; BLOCK])?;
        link.send(answers)
    });
    let met = Session::accept(far, &[secret; 32], service, &[4; 32]).and_then(|mut s| s.speaks(service).map(|()| s.service_key));
    let _ = robot.join();
    met
}

#[test]
fn pinned_peer_meets_both() {
    let robot = Ok(x25519_pubkey(&[1; 32]));
    assert_eq!(met(2, MCP, MCP, b"", b"{\"id\":7,\"result\":{}}\n"), robot);
    assert_eq!(met(2, ZENOH, ZENOH, &[3, 0, 0x41, 9, 9], b""), robot);
}

#[test]
fn stranger_opens_no_hello() {
    assert_eq!(met(5, MCP, MCP, b"", b""), Err(NOT_FOR_US));
    assert_eq!(met(5, ZENOH, ZENOH, b"", b""), Err(NOT_FOR_US));
}

#[test]
fn services_do_not_mix() {
    assert_eq!(met(2, ZENOH, MCP, b"", b""), Err(NOT_FOR_US));
}

#[test]
fn wrong_first_words_told() {
    assert!(met(2, MCP, MCP, b"", b"{\"id\":7,\"error\":{}}\n").is_err());
    assert!(met(2, ZENOH, ZENOH, &[3, 0, 0x02, 9, 9], b"").is_err());
}
