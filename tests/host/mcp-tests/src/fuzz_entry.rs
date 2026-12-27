// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What an MCP peer sends, as bytes: the JSON reader, the JSON-RPC decoder and the MCP request decoder.

use azos_mcp::json::{ParseError, Value, MAX_DEPTH, MAX_LEN, MAX_MEMBERS};
use azos_mcp::jsonrpc::{self, Incoming, Item, Message};
use azos_mcp::mcp::McpRequest;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    pub parsed: bool,
    pub too_deep: bool,
    pub items: usize,
    pub calls: usize,
    pub decoded: usize,
}

fn shape(v: &Value, depth: usize) {
    match v {
        Value::Array(a) => {
            assert!(depth < MAX_DEPTH, "a value nested past MAX_DEPTH was taken");
            a.iter().for_each(|x| shape(x, depth + 1));
        }
        Value::Object(m) => {
            assert!(depth < MAX_DEPTH, "a value nested past MAX_DEPTH was taken");
            assert!(m.len() <= MAX_MEMBERS, "an object of {} members was taken", m.len());
            for (i, (k, x)) in m.iter().enumerate() {
                assert!(m[..i].iter().all(|(e, _)| e != k), "a duplicate key was taken");
                shape(x, depth + 1);
            }
        }
        Value::Float(f) => assert!(f.is_finite(), "a non-finite number was taken"),
        _ => {}
    }
}

fn kind(m: &Message) -> u8 {
    match m {
        Message::Request(_) => 0,
        Message::Notification(_) => 1,
        Message::Response(_) => 2,
        Message::Error(_) => 3,
    }
}

fn item(it: &Item, out: &mut Outcome) {
    out.items += 1;
    let Ok(m) = it else { return };
    let j = m.to_json();
    if j.len() > MAX_LEN {
        return;
    }
    let again = jsonrpc::decode(&j).expect("what the encoder emits decodes");
    let Incoming::Single(Ok(back)) = again else { panic!("a message did not come back as one message") };
    assert_eq!(kind(&back), kind(m), "a message changed kind on the way back");
    if let (Message::Request(a), Message::Request(b)) = (m, &back) {
        assert_eq!((&a.id, &a.method), (&b.id, &b.method));
    }
    if let Message::Request(r) = m {
        out.calls += 1;
        if McpRequest::from_rpc(r).is_ok() {
            out.decoded += 1;
        }
    }
}

pub fn mcp_message(data: &[u8]) -> Outcome {
    let mut out = Outcome::default();
    let Ok(text) = core::str::from_utf8(data) else { return out };
    match Value::parse(text) {
        Ok(v) => {
            out.parsed = true;
            shape(&v, 0);
            let j = v.to_json();
            if j.len() <= MAX_LEN {
                assert_eq!(Value::parse(&j).as_ref(), Ok(&v), "a value changed on the way back: {j}");
            }
        }
        Err(ParseError::TooDeep) => out.too_deep = true,
        Err(_) => {}
    }
    match jsonrpc::decode(text) {
        Ok(Incoming::Single(it)) => item(&it, &mut out),
        Ok(Incoming::Batch(items)) => {
            assert!(!items.is_empty(), "an empty batch was taken");
            items.iter().for_each(|it| item(it, &mut out));
        }
        Err(e) => assert!(e.id.is_none(), "a refusal of the whole text named a request"),
    }
    assert!(out.parsed || out.items == 0, "a message came out of text the reader refused");
    out
}

#[cfg(test)]
mod replay {
    use super::*;

    const DIR: &str = env!("CARGO_MANIFEST_DIR");

    fn seed(n: &str) -> Vec<u8> {
        let all = azos_fuzz_replay::inputs(DIR, "mcp", "mcp_message");
        all.into_iter().find(|(p, _)| p.ends_with(n)).unwrap_or_else(|| panic!("no seed {n}")).1
    }

    #[test]
    fn mcp_corpus_replays_clean() {
        let n = azos_fuzz_replay::replay(DIR, "mcp", "mcp_message", |b| {
            mcp_message(b);
        });
        assert!(n >= 6, "{n} inputs");
    }

    #[test]
    fn mcp_seeds_reach_their_names() {
        let o = |n| mcp_message(&seed(n));
        assert_eq!(o("initialize"), Outcome { parsed: true, items: 1, calls: 1, decoded: 1, ..Outcome::default() });
        assert_eq!(o("tools_call"), Outcome { parsed: true, items: 1, calls: 1, decoded: 1, ..Outcome::default() });
        assert_eq!(o("batch"), Outcome { parsed: true, items: 2, calls: 1, decoded: 1, ..Outcome::default() });
        assert_eq!(o("unknown_method"), Outcome { parsed: true, items: 1, calls: 1, decoded: 0, ..Outcome::default() });
        assert_eq!(o("too_deep"), Outcome { too_deep: true, ..Outcome::default() });
        assert_eq!(o("duplicate_key"), Outcome::default());
    }

    #[test]
    fn mcp_mutations_keep_invariants() {
        assert_eq!(azos_fuzz_replay::bounded(DIR, "mcp", "mcp_message", 20_000, |b| { mcp_message(b); }), 20_000);
    }
}
