// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::SERVICE;
use azos_crypto::noise::{HandshakeState, Pattern, StaticSecret, Transport};
use azos_crypto::x25519::x25519_pubkey;
use azos_rpc::stream::{Io, Stream, BLOCK};
use std::collections::VecDeque;
use std::io::Read;

#[derive(Default)]
struct Wire {
    input: VecDeque<u8>,
    keys: Option<Transport>,
    received: Vec<u8>,
    plaintext: bool,
    corrupt: bool,
}

impl Io for &mut Wire {
    fn write_all(&mut self, data: &[u8]) -> Option<()> {
        if self.plaintext {
            self.input.extend([b' '; 48]);
        } else if let Some(keys) = &mut self.keys {
            let (header, sealed) = data.split_at(2);
            assert_eq!(usize::from(u16::from_be_bytes(header.try_into().unwrap())), sealed.len());
            let (ciphertext, tag) = sealed.split_at(sealed.len() - 16);
            let mut chunk = ciphertext.to_vec();
            keys.recv.decrypt(header, &mut chunk, tag.try_into().unwrap()).ok()?;
            assert_ne!(ciphertext, chunk);
            self.received.extend(&chunk);
            let mut tag = keys.send.encrypt(header, &mut chunk).ok()?;
            if self.corrupt {
                tag[0] ^= 1
            }
            self.input.extend(header.iter().chain(&chunk).chain(&tag));
        } else {
            let mut hs = HandshakeState::responder(Pattern::Ik, &[2; 32], SERVICE).ok()?;
            hs.read_message(data, &mut []).ok()?;
            assert_eq!(hs.remote_static(), Some(&x25519_pubkey(&[1; 32])));
            let mut answer = [0; 48];
            let n = hs.write_message(&[4; 32], &[], &mut answer).ok()?;
            self.input.extend(&answer[..n]);
            self.keys = hs.finish().ok();
        }
        Some(())
    }

    fn read_exact(&mut self, buf: &mut [u8]) -> Option<()> {
        self.input.read_exact(buf).ok()
    }

    fn read(&mut self, buf: &mut [u8]) -> Option<usize> {
        self.input.read(&mut buf[..1]).ok()
    }
}

fn connect(wire: &mut Wire, pin: u8) -> Option<Stream<&mut Wire>> {
    Stream::connect(wire, StaticSecret::new(&[1; 32]), &x25519_pubkey(&[pin; 32]), SERVICE, &mut [3; 32])
}

#[test]
fn plaintext_peer_refused() {
    let mut plain = Wire { plaintext: true, ..Wire::default() };
    assert!(connect(&mut plain, 2).is_none());
}

#[test]
fn wrong_peer_key_refused() {
    assert!(connect(&mut Wire::default(), 5).is_none());
}

#[test]
fn pinned_peer_round_trip() {
    let mut wire = Wire::default();
    let mut stream = connect(&mut wire, 2).unwrap();
    let payload = vec![0x57; BLOCK + 1];
    stream.send(&payload).unwrap();
    let mut buf = [0; BLOCK];
    for n in [BLOCK, 1, 0] {
        assert_eq!(stream.recv(&mut buf), Some(n));
        assert_eq!(&buf[..n], &payload[..n]);
    }
    drop(stream);
    assert_eq!(wire.received, payload);
}

#[test]
fn bad_record_closes_stream() {
    let mut wire = Wire { corrupt: true, ..Wire::default() };
    let mut stream = connect(&mut wire, 2).unwrap();
    stream.send(b"reply").unwrap();
    assert_eq!(stream.recv(&mut [0; BLOCK]), None);
    assert_eq!(stream.send(b"next"), None);
}
