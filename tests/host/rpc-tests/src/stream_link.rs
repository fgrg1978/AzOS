// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_crypto::chachapoly::TAG_LEN;
use azos_crypto::noise::{HandshakeState, Pattern, StaticSecret, Transport};
use azos_crypto::x25519::x25519_pubkey;
use azos_rpc::stream::{Io, Link, Stream, BLOCK, IDLE_MS, MCP};
use std::collections::VecDeque;

enum Read {
    Data(&'static [u8]),
    Idle,
    Fail,
}

#[derive(Default)]
struct Wire {
    answer: Vec<u8>,
    keys: Option<Transport>,
    received: Vec<u8>,
    refuse_after: Option<usize>,
    script: VecDeque<Read>,
}

impl Io for &mut Wire {
    fn write_all(&mut self, data: &[u8]) -> Option<()> {
        let Some(keys) = &mut self.keys else {
            let mut hs = HandshakeState::responder(Pattern::Ik, &[2; 32], MCP).ok()?;
            hs.read_message(data, &mut []).ok()?;
            let mut answer = [0; 48];
            let n = hs.write_message(&[4; 32], &[], &mut answer).ok()?;
            self.answer.extend(&answer[..n]);
            self.keys = Some(hs.finish().ok()?);
            return Some(());
        };
        if self.refuse_after.is_some_and(|limit| self.received.len() >= limit) {
            return None;
        }
        let (header, sealed) = data.split_at(2);
        assert_eq!(usize::from(u16::from_be_bytes(header.try_into().unwrap())), sealed.len());
        let (ciphertext, tag) = sealed.split_at(sealed.len() - TAG_LEN);
        let mut chunk = ciphertext.to_vec();
        keys.recv.decrypt(header, &mut chunk, tag.try_into().unwrap()).ok()?;
        self.received.extend(&chunk);
        Some(())
    }

    fn read_exact(&mut self, buf: &mut [u8]) -> Option<()> {
        let rest = self.answer.get(..buf.len())?;
        buf.copy_from_slice(rest);
        self.answer.drain(..buf.len());
        Some(())
    }

    fn read(&mut self, buf: &mut [u8]) -> Option<usize> {
        let keys = self.keys.as_mut()?;
        match self.script.pop_front().expect("unexpected read after script ended") {
            Read::Idle => Some(0),
            Read::Fail => None,
            Read::Data(plain) => {
                let header = ((plain.len() + TAG_LEN) as u16).to_be_bytes();
                let mut body = plain.to_vec();
                let tag = keys.send.encrypt(&header, &mut body).ok()?;
                self.answer.extend(header.iter().chain(&body).chain(&tag));
                buf[..2].copy_from_slice(&header);
                self.answer.drain(..2);
                Some(2)
            }
        }
    }
}

fn stream(wire: &mut Wire) -> Stream<&mut Wire> {
    Stream::connect(wire, StaticSecret::new(&[1; 32]), &x25519_pubkey(&[2; 32]), MCP, &mut [3; 32]).unwrap()
}

fn link(wire: &mut Wire) -> impl Link + '_ {
    stream(wire)
}

/// Pumps `script`, echoing every record; stops when the callback sees `stop_at`.
/// Returns what the callback saw, the pauses, what the peer got, and the script steps left.
fn pumped(script: Vec<Read>, stop_at: Option<&[u8]>) -> (Vec<Vec<u8>>, Vec<u64>, Vec<u8>, usize) {
    let mut wire = Wire { script: script.into(), ..Wire::default() };
    let (mut seen, mut slept) = (Vec::new(), Vec::new());
    let mut link = stream(&mut wire);
    link.pump(
        |ms| slept.push(ms),
        |link, bytes| {
            seen.push(bytes.to_vec());
            assert!(Link::send(link, bytes));
            stop_at != Some(bytes)
        },
    );
    drop(link);
    (seen, slept, wire.received, wire.script.len())
}

#[test]
fn link_send_reports_delivery() {
    let mut wire = Wire::default();
    assert!(Link::send(&mut link(&mut wire), b"reply"));
    assert_eq!(wire.received, b"reply");
}

#[test]
fn link_send_reports_loss() {
    let payload = [0x57; BLOCK + 1];
    for accepted in [0, BLOCK] {
        let mut wire = Wire { refuse_after: Some(accepted), ..Wire::default() };
        assert!(!Link::send(&mut link(&mut wire), &payload));
        assert_eq!(wire.received, payload[..accepted]);
    }
}

#[test]
fn pump_reports_idle_then_sleeps() {
    let script = vec![Read::Data(b"ab"), Read::Idle, Read::Idle, Read::Data(b"c"), Read::Fail];
    let (seen, slept, echoed, left) = pumped(script, None);
    assert_eq!(seen, [&b"ab"[..], b"", b"", b"c"]);
    assert_eq!(slept, [IDLE_MS, IDLE_MS]);
    assert_eq!(echoed, b"abc");
    assert_eq!(left, 0);
}

#[test]
fn pump_stops_on_declined_data() {
    let script = vec![Read::Data(b"x"), Read::Data(b"y"), Read::Data(b"z")];
    let (seen, slept, echoed, left) = pumped(script, Some(b"y"));
    assert_eq!(seen, [&b"x"[..], b"y"]);
    assert!(slept.is_empty());
    assert_eq!(echoed, b"xy");
    assert_eq!(left, 1);
}

#[test]
fn declined_idle_skips_sleep() {
    let (seen, slept, _, left) = pumped(vec![Read::Idle, Read::Idle], Some(b""));
    assert_eq!(seen, [b""]);
    assert!(slept.is_empty());
    assert_eq!(left, 1);
}

#[test]
fn failed_read_stops_pump() {
    let (seen, slept, _, left) = pumped(vec![Read::Fail, Read::Data(b"late")], None);
    assert!(seen.is_empty());
    assert!(slept.is_empty());
    assert_eq!(left, 1);
}
