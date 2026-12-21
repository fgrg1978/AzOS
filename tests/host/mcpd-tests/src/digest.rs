// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The digest a human confirms is the whole SHA-256 and binds principal, proposal id and deadline.
use crate::bridge::DIGEST_BYTES;
use crate::world::*;
use azos_mcp::json::Value;

const AGENT: u32 = 101;
const HUMAN: u32 = 900;
const T10: u64 = 1_000_000_000 + 10_000_000_000;

fn propose_as(s: &mut Session, principal: u32, level: u32, expiry: u64) -> (u32, String) {
    let w = agent(principal, LAMP.id, &[SET, GET], expiry);
    let a = s.call("lamp.set", &format!(r#"{{"args":[{level}]}}"#), Some(&w));
    assert_eq!(status(&a), "proposed", "{a:?}");
    (field_i64(&a, "proposal") as u32, structured(&a).get("digest").and_then(Value::as_str).unwrap().to_string())
}

fn confirm(s: &mut Session, id: u32, digest: &str) -> Value {
    s.call("azos.confirm", &format!(r#"{{"proposal":{id},"digest":"{digest}"}}"#), Some(&human(HUMAN, id, T10)))
}

#[test]
fn digest_is_full_width() {
    assert_eq!(DIGEST_BYTES, 32);
    let (_, d) = propose_as(&mut session(), AGENT, 5, T10);
    assert_eq!(d.len(), 64);
    assert!(d.bytes().all(|b| b.is_ascii_hexdigit()));
    assert!(d[16..].bytes().any(|b| b != b'0'), "the digest is not an 8-byte one padded with zeros");
}

#[test]
fn prefix_confirms_nothing() {
    let mut s = session();
    let (id, d) = propose_as(&mut s, AGENT, 5, T10);
    for cut in [16, 32, 63] {
        assert_eq!(reason(&confirm(&mut s, id, &d[..cut])), "digest-mismatch", "prefix of {cut} digits");
    }
    assert_eq!(status(&confirm(&mut s, id, &d)), "confirmed");
}

fn first(principal: u32, expiry: u64) -> String {
    propose_as(&mut session(), principal, 5, expiry).1
}

#[test]
fn digest_binds_its_inputs() {
    let base = first(AGENT, T10);
    assert_eq!(base, first(AGENT, T10), "the same inputs digest the same");
    assert_ne!(base, first(AGENT + 1, T10), "the principal is in the digest");
    assert_ne!(base, first(AGENT, T10 - 1_000_000_000), "the deadline is in the digest");
    let mut s = session();
    let (_, a) = propose_as(&mut s, AGENT, 5, T10);
    let (_, b) = propose_as(&mut s, AGENT, 5, T10);
    assert_ne!(a, b, "the proposal id is in the digest");
}
