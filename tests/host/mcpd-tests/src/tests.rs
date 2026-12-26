// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use crate::bridge::LINE_MAX;
use crate::catalog::{self, view_of, CONFIRM_OP, CONTROL_ID};
use crate::turns::Rates;
use crate::warrant::{self, Bearer, Ledger, Refusal, Room, Scope};
use crate::world::*;
use azos_mcp::json::Value;
use azos_rpc::wire::{cav, Caveat, Token};

const T0: u64 = 1_000_000_000;
const T10: u64 = T0 + 10_000_000_000;
const AGENT: u32 = 101;
const OTHER: u32 = 102;
const HUMAN: u32 = 900;

fn names(list: &Value) -> Vec<String> {
    result(list)
        .get("tools")
        .and_then(Value::as_array)
        .unwrap()
        .iter()
        .map(|t| t.get("name").and_then(Value::as_str).unwrap().to_string())
        .collect()
}

fn tool<'a>(list: &'a Value, name: &str) -> &'a Value {
    result(list).get("tools").and_then(Value::as_array).unwrap().iter().find(|t| t.get("name").and_then(Value::as_str) == Some(name)).unwrap()
}

fn propose(s: &mut Session, level: u32) -> (u32, String) {
    let w = agent(AGENT, LAMP.id, &[SET, GET], T10);
    let a = s.call("lamp.set", &format!(r#"{{"args":[{level}]}}"#), Some(&w));
    assert_eq!(status(&a), "proposed", "{a:?}");
    (field_i64(&a, "proposal") as u32, structured(&a).get("digest").and_then(Value::as_str).unwrap().to_string())
}

fn confirm(s: &mut Session, id: u32, digest: &str, w: &Token) -> Value {
    s.call("azos.confirm", &format!(r#"{{"proposal":{id},"digest":"{digest}"}}"#), Some(w))
}

fn commit(s: &mut Session, id: u32, w: &Token) -> Value {
    s.call("azos.commit", &format!(r#"{{"proposal":{id}}}"#), Some(w))
}

#[test]
fn initialize_reports_the_epoch_and_the_clock() {
    let mut s = bare(config(), keys(), exports());
    let init = s.request(
        "initialize",
        r#"{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"scripted","version":"1"}}"#,
    );
    let r = result(&init);
    assert_eq!(r.get("protocolVersion").and_then(Value::as_str), Some("2025-06-18"));
    assert!(r.get("capabilities").and_then(|c| c.get("tools")).is_some());
    let meta = r.get("_meta").unwrap();
    assert_eq!(meta.get("azos/epoch").and_then(Value::as_i64), Some(EPOCH as i64));
    assert_eq!(meta.get("azos/mono_ns").and_then(Value::as_i64), Some(T0 as i64));
}

#[test]
fn nothing_but_ping_before_the_handshake_is_over() {
    let mut s = bare(config(), keys(), exports());
    let a = s.request("tools/list", "{}");
    assert_eq!(a.get("error").and_then(|e| e.get("code")).and_then(Value::as_i64), Some(-32600), "{a:?}");
    assert!(s.request("ping", "{}").get("result").is_some());
    let init = r#"{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"x","version":"1"}}"#;
    assert!(s.request("initialize", init).get("result").is_some());
    let a = s.request("tools/list", "{}");
    assert!(a.get("error").is_some(), "initialize alone is not the handshake: {a:?}");
    s.notify("notifications/initialized");
    assert!(s.request("tools/list", "{}").get("result").is_some());
    let again = s.request("initialize", init);
    assert!(again.get("error").is_some(), "{again:?}");
}

#[test]
fn tools_list_comes_from_the_op_tables() {
    let mut s = session();
    let list = s.request("tools/list", "{}");
    let mut got = names(&list);
    got.sort();
    let mut want: Vec<String> = [
        "azos.commit", "azos.confirm", "azos.grant_agent", "azos.grant_confirm", "decisions.get", "decisions.query", "decisions.resolve",
        "decisions.sealed", "lamp.get", "lamp.set", "lamp.wide", "odd.ok",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    want.sort();
    assert_eq!(got, want);
    assert!(!got.contains(&"odd.plain".to_string()), "an op that declares no delivery is not carried");

    let set = tool(&list, "lamp.set");
    let args = set.get("inputSchema").and_then(|i| i.get("properties")).and_then(|p| p.get("args")).unwrap();
    assert_eq!(args.get("minItems").and_then(Value::as_i64), Some(1));
    assert_eq!(args.get("maxItems").and_then(Value::as_i64), Some(1));
    let ann = set.get("annotations").unwrap();
    assert_eq!(ann.get("destructiveHint").and_then(Value::as_bool), Some(true));
    assert_eq!(ann.get("idempotentHint").and_then(Value::as_bool), Some(false));
    let d = set.get("description").and_then(Value::as_str).unwrap();
    assert!(d.contains("once_only") && d.contains("IRREVERSIBLE") && d.contains("50000000 ns") && d.contains("safe_state"), "{d}");

    let get = tool(&list, "lamp.get");
    assert!(get.get("inputSchema").and_then(|i| i.get("properties")).and_then(|p| p.get("args")).is_none());
    assert_eq!(get.get("annotations").and_then(|a| a.get("idempotentHint")).and_then(Value::as_bool), Some(true));
    let q = tool(&list, "decisions.query");
    let n = q.get("inputSchema").and_then(|i| i.get("properties")).and_then(|p| p.get("args")).and_then(|a| a.get("minItems"));
    assert_eq!(n.and_then(Value::as_i64), Some(2));
}

#[test]
fn the_control_tools_exist_only_with_an_irreversible_op() {
    let ex = vec![crate::catalog::Export { iface: &DECISIONS, endpoint: EP_DECISIONS }];
    let mut s = session_with(config(), keys(), ex);
    let list = s.request("tools/list", "{}");
    let mut got = names(&list);
    got.sort();
    assert_eq!(got, ["azos.grant_agent", "decisions.get", "decisions.query", "decisions.resolve", "decisions.sealed"]);
    for tool in ["azos.commit", "azos.confirm", "azos.grant_confirm"] {
        let a = s.call(tool, r#"{"proposal":1}"#, None);
        assert_eq!(a.get("error").and_then(|e| e.get("code")).and_then(Value::as_i64), Some(-32602), "{tool}: {a:?}");
    }
}

#[test]
fn the_view_lists_only_what_the_catalog_knows() {
    static CAT: [catalog::Iface; 2] = [
        catalog::Iface { name: "lamp", id: 1, level: 1, ops: &[] },
        catalog::Iface { name: "decisions", id: 2, level: 1, ops: &[] },
    ];
    let v = view_of([("lamp", 3), ("toaster", 4), ("decisions", 1)], &CAT);
    assert_eq!(v.decisions, Some(1));
    let got: Vec<(&str, u32)> = v.exports.iter().map(|e| (e.iface.name, e.endpoint)).collect();
    assert_eq!(got, vec![("lamp", 3), ("decisions", 1)]);
    assert_eq!(v.skipped, 1, "toaster");
    let full = view_of((0..catalog::EXPORTS_MAX as u32 + 1).map(|i| ("lamp", i)), &CAT);
    assert_eq!((full.exports.len(), full.skipped), (catalog::EXPORTS_MAX, 1));
    assert!(view_of([], &CAT).exports.is_empty());
}

#[test]
fn a_call_without_a_warrant_is_refused_before_the_kernel() {
    let mut s = session();
    let a = s.call("lamp.get", "{}", None);
    assert!(is_error(&a), "{a:?}");
    assert_eq!(status(&a), "refused");
    assert_eq!(reason(&a), "no-warrant");
    assert_eq!(receipt(&a), 0);
    assert_eq!(s.k.invokes, 0);
    assert!(s.k.log.iter().any(|l| l.contains("lamp.get") && l.contains("no-warrant")), "{:?}", s.k.log);
}

#[test]
fn a_warrant_that_does_not_verify_is_refused() {
    let mut s = session();
    let good = agent(AGENT, LAMP.id, &[GET], T10);
    let one = |s: &mut Session, hexed: &str| {
        let a = s.request(
            "tools/call",
            &format!(r#"{{"name":"lamp.get","arguments":{{}},"_meta":{{"azos/warrant":"{hexed}"}}}}"#),
        );
        reason(&a).to_string()
    };
    assert_eq!(one(&mut s, "zz"), "malformed-warrant");
    assert_eq!(one(&mut s, "abc"), "malformed-warrant");
    assert_eq!(one(&mut s, ""), "malformed-warrant");
    let h = hex(&good);
    assert_eq!(one(&mut s, &format!("{h}00")), "malformed-warrant", "bytes after the token");
    let mut b = warrant::from_hex(&h).unwrap();
    let last = b.len() - 1;
    b[last] ^= 1;
    assert_eq!(one(&mut s, &warrant::to_hex(&b)), "bad-chain");
    // A caveat edited: the mask widened to every op.
    let mut b = warrant::from_hex(&h).unwrap();
    let at = 10 + 9 + 1;
    b[at..at + 8].copy_from_slice(&u64::MAX.to_le_bytes());
    assert_eq!(one(&mut s, &warrant::to_hex(&b)), "bad-chain");
    assert_eq!(one(&mut s, &hex(&agent(AGENT, ODD.id, &[GET], T10))), "wrong-interface");
    let old = agent_token(AGENT, EPOCH ^ 1, LAMP.id, &[(cav::EXPIRY, T10), (cav::OP_MASK, mask(&[GET]))]);
    assert_eq!(one(&mut s, &hex(&old)), "bad-chain");
    let mut forged = Token::mint(&keys().human(AGENT), EPOCH, AGENT, LAMP.id);
    forged.attenuate(Caveat::new(cav::EXPIRY, T10)).unwrap();
    forged.attenuate(Caveat::new(cav::OP_MASK, mask(&[GET]))).unwrap();
    assert_eq!(one(&mut s, &hex(&forged)), "bad-chain");
    // Principal 0 is nobody.
    assert_eq!(one(&mut s, &hex(&agent(0, LAMP.id, &[GET], T10))), "no-principal");
    assert_eq!(s.k.invokes, 0, "none of them reached the kernel");
}

#[test]
fn a_warrant_must_expire_and_name_its_ops() {
    let mut s = session();
    let mut reasons = Vec::new();
    for caveats in [
        vec![(cav::OP_MASK, mask(&[GET]))],
        vec![(cav::EXPIRY, T10)],
        vec![(cav::EXPIRY, T0), (cav::OP_MASK, mask(&[GET]))],
        vec![(cav::EXPIRY, T10), (cav::OP_MASK, mask(&[GET])), (cav::NODE, 1)],
        vec![(cav::EXPIRY, T10), (cav::OP_MASK, mask(&[GET])), (cav::RECEIPT, 1)],
        vec![(cav::EXPIRY, T10), (cav::OP_MASK, mask(&[GET])), (cav::QUOTA, 3), (cav::QUOTA, 3)],
        vec![(cav::EXPIRY, T10), (cav::OP_MASK, mask(&[GET])), (cav::QUOTA, 0)],
    ] {
        let t = agent_token(AGENT, EPOCH, LAMP.id, &caveats);
        let a = s.call("lamp.get", "{}", Some(&t));
        assert_eq!(status(&a), "refused", "{caveats:?}");
        reasons.push(reason(&a).to_string());
    }
    assert_eq!(reasons, ["no-expiry", "no-op-mask", "lapsed", "unsupported-caveat", "unsupported-caveat", "unsupported-caveat", "spent"]);
    assert_eq!(s.k.invokes, 0);
}

#[test]
fn an_op_mask_that_does_not_name_the_op_refuses_it() {
    let mut s = session();
    let w = agent(AGENT, LAMP.id, &[GET], T10);
    let a = s.call("lamp.set", r#"{"args":[5]}"#, Some(&w));
    assert_eq!((status(&a), reason(&a)), ("refused", "op-denied"));
    assert_eq!(s.k.invokes, 0);
    assert_eq!(s.k.lamp.sets, 0);
    let a = s.call("lamp.get", "{}", Some(&w));
    assert_eq!(status(&a), "served", "{a:?}");
    // Mask {get, wide}; the holder appends {wide}: get is gone, wide stays.
    let mut w = agent(AGENT, LAMP.id, &[GET, 3], T10);
    w.attenuate(Caveat::new(cav::OP_MASK, mask(&[3]))).unwrap();
    assert_eq!(reason(&s.call("lamp.get", "{}", Some(&w))), "op-denied");
    assert_eq!(status(&s.call("lamp.wide", "{}", Some(&w))), "served");
    let none = agent_token(AGENT, EPOCH, LAMP.id, &[(cav::EXPIRY, T10), (cav::OP_MASK, 0)]);
    assert_eq!(reason(&s.call("lamp.get", "{}", Some(&none))), "op-denied");
}

#[test]
fn a_warrant_lapses_with_the_clock() {
    let mut s = session();
    let w = agent(AGENT, LAMP.id, &[GET], T0 + 5_000);
    assert_eq!(status(&s.call("lamp.get", "{}", Some(&w))), "served");
    s.k.now = T0 + 5_000;
    let a = s.call("lamp.get", "{}", Some(&w));
    assert_eq!((status(&a), reason(&a)), ("refused", "lapsed"));
}

#[test]
fn a_quota_counts_uses_not_tokens() {
    let mut s = session();
    let w = agent_token(AGENT, EPOCH, LAMP.id, &[(cav::EXPIRY, T10), (cav::OP_MASK, mask(&[GET])), (cav::QUOTA, 2)]);
    assert_eq!(reason(&s.call("lamp.set", r#"{"args":[1]}"#, Some(&w))), "op-denied");
    assert_eq!(status(&s.call("lamp.get", "{}", Some(&w))), "served");
    // The holder narrows the token and presents the result: the same count.
    let mut narrowed = w;
    narrowed.attenuate(Caveat::new(cav::EXPIRY, T10 - 1)).unwrap();
    assert_eq!(status(&s.call("lamp.get", "{}", Some(&narrowed))), "served");
    assert_eq!(reason(&s.call("lamp.get", "{}", Some(&w))), "spent");
    assert_eq!(reason(&s.call("lamp.get", "{}", Some(&narrowed))), "spent");
    assert_eq!(s.k.invokes, 2);
}

#[test]
fn a_narrowed_expiry_does_not_reset_a_quota() {
    let mut s = session();
    let w = agent_token(AGENT, EPOCH, LAMP.id, &[(cav::EXPIRY, T10), (cav::OP_MASK, mask(&[GET])), (cav::QUOTA, 1)]);
    let mut narrowed = w;
    narrowed.attenuate(Caveat::new(cav::EXPIRY, T0 + 5_000)).unwrap();
    assert_eq!(status(&s.call("lamp.get", "{}", Some(&narrowed))), "served");
    s.k.now = T0 + 5_000;
    assert_eq!(reason(&s.call("lamp.get", "{}", Some(&narrowed))), "lapsed");
    assert_eq!(reason(&s.call("lamp.get", "{}", Some(&w))), "spent");
    assert_eq!(s.k.invokes, 1);
}

/// `principal`'s warrant, narrowed by its holder to one use until `expiry`: each expiry is another count.
fn narrowed(principal: u32, expiry: u64) -> Token {
    let mut w = agent(principal, LAMP.id, &[GET], T10 * 10);
    w.attenuate(Caveat::new(cav::EXPIRY, expiry)).unwrap();
    w.attenuate(Caveat::new(cav::QUOTA, 1)).unwrap();
    w
}

#[test]
fn ledger_shares_prune_by_expiry() {
    let k = keys();
    let mut l = Ledger::new(USES);
    let grant = |who: u32, i: u64| {
        Bearer::of(&k, Scope::Agent { epoch: EPOCH }, narrowed(who, T10 + i)).grant(LAMP.id, GET, T0).unwrap()
    };
    let each = USES.agents.each as u64;
    for i in 0..each {
        l.charge(&grant(AGENT, i), T0).unwrap();
    }
    let extra = grant(AGENT, 999);
    assert_eq!(l.charge(&extra, T0), Err(Refusal::LedgerFull), "one agent's share");
    let others = USES.agents.total as u64 - each;
    for i in 0..others {
        l.charge(&grant(OTHER, i), T0).unwrap();
    }
    assert_eq!(l.charge(&grant(OTHER, 999), T0), Err(Refusal::LedgerFull), "the agents' room");
    assert_eq!(l.len(), USES.agents.total);
    // The oldest lapse: their entries go and there is room again.
    l.charge(&extra, T10 + 1).unwrap();
    assert!(l.len() < USES.agents.total);
}

/// An agent spends its counts and its proposals. A human still confirms, the operator still grants, another agent still calls and proposes.
#[test]
fn agent_fills_only_its_share() {
    let mut s = session();
    let (id, digest) = propose(&mut s, 5);
    let w = agent(AGENT, LAMP.id, &[SET], T10);
    while status(&s.call("lamp.set", r#"{"args":[1]}"#, Some(&w))) == "proposed" {}
    // Every agent together fills the agents' room, the human's number among them.
    for who in [AGENT, HUMAN] {
        let mut i = 0;
        while status(&s.call("lamp.get", "{}", Some(&narrowed(who, T10 + i)))) == "served" {
            i += 1;
        }
        assert!(i > 0, "principal {who} had a share");
    }
    assert_eq!(reason(&s.call("lamp.get", "{}", Some(&narrowed(AGENT, T10 + 999)))), "ledger-full");
    let args = r#"{"principal":101,"interface":"lamp","ops":["get"],"ttl_ms":5000}"#;
    let mut granted = 0;
    loop {
        let mut op = admin(OPERATOR, T10 + granted);
        op.attenuate(Caveat::new(cav::QUOTA, 1)).unwrap();
        if status(&s.call("azos.grant_agent", args, Some(&op))) != "granted" {
            break;
        }
        granted += 1;
    }
    assert_eq!(granted, USES.persons.each as u64, "the operator has a whole share");
    assert_eq!(status(&confirm(&mut s, id, &digest, &human(HUMAN, id, T10))), "confirmed");
    let other = agent(OTHER, LAMP.id, &[SET], T10);
    assert_eq!(status(&s.call("lamp.set", r#"{"args":[2]}"#, Some(&other))), "proposed");
}

#[test]
fn agents_share_the_use_ledger() {
    let mut s = session();
    let mut served = 0;
    while status(&s.call("lamp.get", "{}", Some(&narrowed(AGENT, T10 + served)))) == "served" {
        served += 1;
    }
    assert_eq!(served, USES.agents.each as u64);
    assert_eq!(status(&s.call("lamp.get", "{}", Some(&narrowed(OTHER, T10)))), "served");
}

#[test]
fn a_call_is_one_warrant_and_returns_its_receipt() {
    let mut s = session();
    s.k.lamp.level = 9;
    s.k.record_n(azos_decision::Rule::CapDenial, azos_decision::Verdict::Deny, ME + 1, [0, 0, 0]);
    let w = agent(AGENT, LAMP.id, &[GET], T0 + 500_000_000);
    let a = s.call("lamp.get", "{}", Some(&w));
    assert!(!is_error(&a), "{a:?}");
    assert_eq!(status(&a), "served");
    assert_eq!(structured(&a).get("words").and_then(Value::as_array).unwrap(), &[Value::Int(9)]);
    assert_eq!(field_i64(&a, "principal"), AGENT as i64);
    let id = receipt(&a);
    let rec = s.k.journal.iter().find(|p| p.seq as i64 == id).unwrap();
    assert_eq!((rec.rule, rec.verdict), (azos_decision::Rule::CapDerive as u8, azos_decision::Verdict::Admit as u8));
    assert_eq!(rec.n[2], T0 + 500_000_000, "the expiry the bridge asked for tells the record");
    assert_eq!(structured(&a).get("rule").and_then(Value::as_str), Some("cap-derive"));
    assert_eq!(structured(&a).get("verdict").and_then(Value::as_str), Some("admit"));
    let text = result(&a).get("content").and_then(Value::as_array).unwrap()[0].get("text").and_then(Value::as_str).unwrap();
    assert!(text.contains(&format!("Receipt {id}")), "{text}");
    assert_eq!(s.k.warrants.len(), 1);
    let w = s.k.warrants[0];
    assert_eq!(w.badge, AGENT);
    assert_eq!(w.expiry_ns, T0 + 500_000_000, "the client's warrant bounds the kernel's");
    assert_eq!(w.deadline_ns, 500_000_000);
}

#[test]
fn the_receipt_is_this_calls_derive_not_a_neighbours() {
    let mut s = session();
    s.k.foreign_derive_first = true;
    let w = agent(AGENT, LAMP.id, &[GET], T0 + 500_000_000);
    let a = s.call("lamp.get", "{}", Some(&w));
    let rec = s.k.journal.iter().find(|p| p.seq as i64 == receipt(&a)).unwrap();
    assert_eq!((rec.subject, rec.n[2]), (DOMAIN, T0 + 500_000_000));
}

#[test]
fn another_domains_derive_with_our_expiry_is_not_our_receipt() {
    let mut s = session();
    s.k.foreign_same_expiry = Some(OTHER_SLOT);
    let w = agent(AGENT, LAMP.id, &[GET], T0 + 500_000_000);
    let a = s.call("lamp.get", "{}", Some(&w));
    let rec = s.k.journal.iter().find(|p| p.seq as i64 == receipt(&a)).unwrap();
    assert_eq!(rec.subject, DOMAIN, "the full warrant reference identifies our copy");
}

#[test]
fn receipt_distinguishes_identical_slots() {
    let mut s = session();
    let w = agent(AGENT, LAMP.id, &[GET], T0 + 500_000_000);
    s.k.foreign_same_expiry = Some(COPY_SLOT);
    let a = s.call("lamp.get", "{}", Some(&w));
    let rec = s.k.journal.iter().find(|p| p.seq as i64 == receipt(&a)).unwrap();
    assert_eq!(rec.subject, DOMAIN);
    assert!(s.k.journal.iter().any(|p| p.subject == DOMAIN + 2 && p.n[2] == rec.n[2] && p.warrant as u32 == rec.warrant as u32));
}

#[test]
fn a_call_that_lapses_during_the_receipt_query_keeps_its_quota() {
    let mut s = session();
    let w = agent_token(AGENT, EPOCH, LAMP.id, &[(cav::EXPIRY, T10), (cav::OP_MASK, mask(&[GET])), (cav::QUOTA, 1)]);
    s.k.query_ns = config().warrant_max_ns + 1;
    assert_eq!(reason(&s.call("lamp.get", "{}", Some(&w))), Refusal::Lapsed.name());
    assert_eq!(s.k.invokes, 0);
    s.k.query_ns = 0;
    let a = s.call("lamp.get", "{}", Some(&w));
    assert_eq!(status(&a), "served", "the one use is still there: {a:?}");
    assert_eq!(s.k.invokes, 1);
}

#[test]
fn a_commit_that_lapses_during_the_receipt_query_stays_committable() {
    let mut s = session();
    let (id, digest) = propose(&mut s, 5);
    assert_eq!(status(&confirm(&mut s, id, &digest, &human(HUMAN, id, T10))), "confirmed");
    let w = agent_token(AGENT, EPOCH, LAMP.id, &[(cav::EXPIRY, T10), (cav::OP_MASK, mask(&[SET])), (cav::QUOTA, 1)]);
    s.k.query_ns = config().warrant_max_ns + 1;
    let a = commit(&mut s, id, &w);
    assert_eq!(reason(&a), Refusal::Lapsed.name(), "{a:?}");
    assert_eq!((s.k.invokes, s.k.lamp.sets), (0, 0));
    s.k.query_ns = 0;
    let b = commit(&mut s, id, &w);
    assert_eq!(status(&b), "served", "neither the proposal nor the quota was spent: {b:?}");
    assert_eq!((s.k.invokes, s.k.lamp.sets, s.k.lamp.level), (1, 1, 5));
    assert_eq!(reason(&commit(&mut s, id, &w)), "already-committed");
}

#[test]
fn the_kernel_warrant_is_capped() {
    let mut s = session();
    let w = agent(AGENT, LAMP.id, &[GET], T0 + 3_600_000_000_000);
    assert_eq!(status(&s.call("lamp.get", "{}", Some(&w))), "served");
    assert_eq!(s.k.warrants[0].expiry_ns, T0 + config().warrant_max_ns);
}

#[test]
fn a_slow_receipt_query_does_not_stretch_the_warrant() {
    let mut s = session();
    s.k.query_ns = 100_000_000;
    let w = agent(AGENT, LAMP.id, &[GET], T0 + 500_000_000);
    assert_eq!(status(&s.call("lamp.get", "{}", Some(&w))), "served");
    let w = s.k.warrants[0];
    assert_eq!(w.expiry_ns, T0 + 500_000_000, "the client's expiry, whatever the query took");
    assert_eq!(w.deadline_ns, 400_000_000, "the time left after the query");
}

#[test]
fn a_warrant_that_lapses_during_the_receipt_query_calls_nothing() {
    let mut s = session();
    s.k.query_ns = 600_000_000;
    let w = agent(AGENT, LAMP.id, &[GET], T0 + 500_000_000);
    let a = s.call("lamp.get", "{}", Some(&w));
    assert_eq!(status(&a), "refused", "{a:?}");
    assert_eq!(structured(&a).get("reason").and_then(Value::as_str), Some(Refusal::Lapsed.name()));
    assert_eq!(s.k.invokes, 0, "the server is not reached through a lapsed warrant");
}

#[test]
fn a_refusal_by_the_kernel_returns_the_refusal_as_the_receipt() {
    let mut s = session();
    let w = agent(AGENT, LAMP.id, &[GET], T10);
    s.k.grant = false;
    s.k.record_n(azos_decision::Rule::CapDenial, azos_decision::Verdict::Deny, ME + 1, [0, 0, 0]);
    let a = s.call("lamp.get", "{}", Some(&w));
    assert!(is_error(&a));
    assert_eq!((status(&a), reason(&a)), ("refused", "kernel-refused"));
    let rec = s.k.journal.iter().find(|p| p.seq as i64 == receipt(&a)).unwrap();
    assert_eq!((rec.subject, rec.rule), (ME, azos_decision::Rule::CapDenial as u8));
    assert_eq!(structured(&a).get("rule").and_then(Value::as_str), Some("cap-denial"));
    // A refused call through an admitted warrant: the newer record is the receipt.
    s.k.grant = true;
    s.k.refuse_call = true;
    let a = s.call("lamp.get", "{}", Some(&w));
    assert_eq!(status(&a), "refused");
    let rec = s.k.journal.iter().find(|p| p.seq as i64 == receipt(&a)).unwrap();
    assert_eq!((rec.subject, rec.rule), (ME, azos_decision::Rule::CapDenial as u8));
    s.k.refuse_call = false;
    s.k.keep_admits = false;
    let a = s.call("lamp.get", "{}", Some(&w));
    assert_eq!((status(&a), receipt(&a)), ("served", 0));
    s.k.fail_next_query = true;
    let a = s.call("lamp.get", "{}", Some(&w));
    assert_eq!((status(&a), receipt(&a)), ("served", 0), "a lost mark cannot reuse the previous refusal");
}

#[test]
fn a_lost_answer_is_unknown_not_refused() {
    let mut s = session();
    s.k.peer_dies = true;
    let w = agent(AGENT, LAMP.id, &[GET], T10);
    let a = s.call("lamp.get", "{}", Some(&w));
    assert!(is_error(&a));
    assert_eq!(status(&a), "unknown");
}

#[test]
fn words_and_arguments_keep_their_shape() {
    let mut s = session();
    let w = agent(AGENT, LAMP.id, &[GET, 3], T10);
    let a = s.call("lamp.wide", "{}", Some(&w));
    assert_eq!(structured(&a).get("words").and_then(Value::as_array).unwrap(), &[Value::str("0xfffffffffffffffe")]);
    // The decisions interface takes two words: the wrong count is refused.
    let dw = agent(AGENT, DECISIONS.id, &[1, 2], T10);
    for args in [r#"{}"#, r#"{"args":[1]}"#, r#"{"args":[1,-2]}"#, r#"{"args":[1,"2"]}"#, r#"{"args":[1,2],"x":1}"#, r#"{"args":5}"#] {
        let a = s.call("decisions.query", args, Some(&dw));
        assert_eq!((status(&a), reason(&a)), ("invalid", "bad-arguments"), "{args}");
        assert!(is_error(&a));
    }
    assert_eq!(s.k.invokes, 1, "only the first call reached the kernel");
}

#[test]
fn an_unknown_tool_is_a_protocol_error() {
    let mut s = session();
    for name in ["lamp.nothing", "toaster.get", "lamp", "odd.plain", ""] {
        let a = s.call(name, "{}", None);
        assert_eq!(a.get("error").and_then(|e| e.get("code")).and_then(Value::as_i64), Some(-32602), "{name}: {a:?}");
    }
}

#[test]
fn an_irreversible_op_is_proposed_not_run() {
    let mut s = session();
    let w = agent(AGENT, LAMP.id, &[SET], T10);
    let a = s.call("lamp.set", r#"{"args":[5]}"#, Some(&w));
    assert!(!is_error(&a), "{a:?}");
    assert_eq!(status(&a), "proposed");
    assert_eq!(s.k.invokes, 0);
    assert_eq!((s.k.lamp.sets, s.k.lamp.level), (0, 0));
    assert!(field_i64(&a, "proposal") > 0);
    assert_eq!(structured(&a).get("digest").and_then(Value::as_str).unwrap().len(), 2 * crate::bridge::DIGEST_BYTES);
    assert_eq!(field_i64(&a, "now_ns"), T0 as i64);
    assert_eq!(field_i64(&a, "control_interface"), CONTROL_ID as i64);
    assert_eq!(receipt(&a), 0, "a proposal touches no kernel object");
    let text = result(&a).get("content").and_then(Value::as_array).unwrap()[0].get("text").and_then(Value::as_str).unwrap();
    assert!(text.contains("NOT run"), "{text}");
    // The proposal needs the warrant to name the op, as a call does.
    let w = agent(AGENT, LAMP.id, &[GET], T10);
    assert_eq!(reason(&s.call("lamp.set", r#"{"args":[5]}"#, Some(&w))), "op-denied");
}

#[test]
fn commit_without_confirmation_is_refused() {
    let mut s = session();
    let (id, _) = propose(&mut s, 5);
    let w = agent(AGENT, LAMP.id, &[SET], T10);
    let a = commit(&mut s, id, &w);
    assert_eq!((status(&a), reason(&a)), ("refused", "not-confirmed"));
    assert_eq!((s.k.invokes, s.k.lamp.sets), (0, 0));
    assert_eq!(reason(&commit(&mut s, id + 1, &w)), "unknown-proposal");
}

#[test]
fn propose_confirm_commit_runs_the_op_once() {
    let mut s = session();
    s.k.lamp.level = 3;
    let (id, digest) = propose(&mut s, 5);
    let h = human(HUMAN, id, T10);
    let c = confirm(&mut s, id, &digest, &h);
    assert_eq!(status(&c), "confirmed", "{c:?}");
    assert_eq!(field_i64(&c, "confirmed_by"), HUMAN as i64);
    assert_eq!(s.k.invokes, 0, "a confirmation runs nothing");

    let w = agent(AGENT, LAMP.id, &[SET], T10);
    let a = commit(&mut s, id, &w);
    assert!(!is_error(&a), "{a:?}");
    assert_eq!(status(&a), "served");
    assert_eq!(structured(&a).get("words").and_then(Value::as_array).unwrap(), &[Value::Int(3)], "the level before");
    assert_eq!((s.k.lamp.sets, s.k.lamp.level), (1, 5));
    assert!(receipt(&a) > 0);
    assert_eq!(field_i64(&a, "proposal"), id as i64);
    assert_eq!(s.k.warrants.len(), 1);
    assert_eq!(s.k.warrants[0].badge, AGENT);
    assert_eq!(s.k.warrants[0].deadline_ns, 50_000_000);
    assert!(s.k.warrants[0].expiry_ns <= T0 + config().warrant_max_ns);

    let again = commit(&mut s, id, &w);
    assert_eq!((status(&again), reason(&again)), ("refused", "already-committed"));
    let replay = confirm(&mut s, id, &digest, &h);
    assert_eq!(status(&replay), "refused");
    assert_eq!((s.k.invokes, s.k.lamp.sets), (1, 1));
}

#[test]
fn a_failed_commit_is_not_retried() {
    let mut s = session();
    let (id, digest) = propose(&mut s, 5);
    assert_eq!(status(&confirm(&mut s, id, &digest, &human(HUMAN, id, T10))), "confirmed");
    let w = agent(AGENT, LAMP.id, &[SET], T10);
    s.k.peer_dies = true;
    let a = commit(&mut s, id, &w);
    assert_eq!(status(&a), "unknown");
    s.k.peer_dies = false;
    let b = commit(&mut s, id, &w);
    assert_eq!(reason(&b), "already-committed");
    assert_eq!((s.k.invokes, s.k.lamp.sets), (1, 0));
}

#[test]
fn only_a_one_shot_human_warrant_bound_to_the_proposal_confirms() {
    let mut s = session();
    let (id, digest) = propose(&mut s, 5);
    let (other, other_digest) = propose(&mut s, 6);
    assert_ne!(id, other);
    let expect = |s: &mut Session, w: &Token, why: &str| {
        let a = confirm(s, id, &digest, w);
        assert!(is_error(&a), "{why}: {a:?}");
        assert_eq!(reason(&a), why, "{a:?}");
    };
    let as_agent = agent_token(
        AGENT, EPOCH, CONTROL_ID,
        &[(cav::EXPIRY, T10), (cav::OP_MASK, mask(&[CONFIRM_OP])), (cav::QUOTA, 1)],
    );
    expect(&mut s, &as_agent, "bad-chain");
    expect(&mut s, &human(HUMAN, other, T10), "bad-chain");
    let no_quota = human_token(HUMAN, id, &[(cav::EXPIRY, T10), (cav::OP_MASK, mask(&[CONFIRM_OP]))]);
    expect(&mut s, &no_quota, "not-one-shot");
    let two = human_token(HUMAN, id, &[(cav::EXPIRY, T10), (cav::OP_MASK, mask(&[CONFIRM_OP])), (cav::QUOTA, 2)]);
    expect(&mut s, &two, "not-one-shot");
    let wrong_op = human_token(HUMAN, id, &[(cav::EXPIRY, T10), (cav::OP_MASK, mask(&[5])), (cav::QUOTA, 1)]);
    expect(&mut s, &wrong_op, "op-denied");
    let no_expiry = human_token(HUMAN, id, &[(cav::OP_MASK, mask(&[CONFIRM_OP])), (cav::QUOTA, 1)]);
    expect(&mut s, &no_expiry, "no-expiry");
    expect(&mut s, &human(AGENT, id, T10), "same-principal");
    let a = confirm(&mut s, id, &other_digest, &human(HUMAN, id, T10));
    assert_eq!(reason(&a), "digest-mismatch");
    // None of the refusals above spent the proposal or the human's use.
    let good = human(HUMAN, id, T10);
    assert_eq!(status(&confirm(&mut s, id, &digest, &good)), "confirmed");
    assert_eq!(reason(&confirm(&mut s, id, &digest, &good)), "not-pending");
    assert_eq!(s.k.invokes, 0);
}

#[test]
fn only_the_proposer_with_the_op_in_its_mask_commits() {
    let mut s = session();
    let (id, digest) = propose(&mut s, 5);
    assert_eq!(status(&confirm(&mut s, id, &digest, &human(HUMAN, id, T10))), "confirmed");
    let other = agent(AGENT + 1, LAMP.id, &[SET], T10);
    assert_eq!(reason(&commit(&mut s, id, &other)), "other-principal");
    let narrowed = agent(AGENT, LAMP.id, &[GET], T10);
    assert_eq!(reason(&commit(&mut s, id, &narrowed)), "op-denied");
    assert_eq!(reason(&commit(&mut s, id, &agent(AGENT, ODD.id, &[SET], T10))), "wrong-interface");
    assert_eq!(s.k.invokes, 0);
    assert_eq!(status(&commit(&mut s, id, &agent(AGENT, LAMP.id, &[SET], T10))), "served");
}

#[test]
fn a_proposal_lapses() {
    let mut s = session();
    let (id, digest) = propose(&mut s, 5);
    let h = human(HUMAN, id, T10 * 100);
    assert_eq!(status(&confirm(&mut s, id, &digest, &h)), "confirmed");
    s.k.now = T0 + config().proposal_ttl_ns;
    let w = agent(AGENT, LAMP.id, &[SET], T0 + 3 * config().proposal_ttl_ns);
    let a = commit(&mut s, id, &w);
    assert_eq!((status(&a), reason(&a)), ("refused", "unknown-proposal"));
    assert_eq!(s.k.invokes, 0);
    // The agent's warrant ends first: the proposal ends with it.
    s.k.now = T0;
    let short = agent(AGENT, LAMP.id, &[SET], T0 + 1_000);
    let a = s.call("lamp.set", r#"{"args":[1]}"#, Some(&short));
    let id = field_i64(&a, "proposal") as u32;
    assert_eq!(field_i64(&a, "expires_ns"), (T0 + 1_000) as i64);
    s.k.now = T0 + 1_000;
    let h = human(HUMAN, id, T10 * 100);
    let dig = structured(&a).get("digest").and_then(Value::as_str).unwrap().to_string();
    assert_eq!(reason(&confirm(&mut s, id, &dig, &h)), "unknown-proposal");
}

#[test]
fn proposals_are_bounded() {
    let mut s = session();
    let w = agent(AGENT, LAMP.id, &[SET], T10);
    let other = agent(OTHER, LAMP.id, &[SET], T10);
    let mut held = |who: &Token| {
        let mut n = 0;
        loop {
            let a = s.call("lamp.set", r#"{"args":[1]}"#, Some(who));
            if status(&a) != "proposed" {
                assert_eq!((status(&a), reason(&a)), ("busy", "too-many-proposals"));
                return n;
            }
            n += 1;
        }
    };
    assert_eq!(held(&w), PROPOSALS.each);
    assert_eq!(held(&other), PROPOSALS.total - PROPOSALS.each);
    s.k.now = T0 + config().proposal_ttl_ns;
    let w = agent(AGENT, LAMP.id, &[SET], T10 * 100);
    assert_eq!(status(&s.call("lamp.set", r#"{"args":[99]}"#, Some(&w))), "proposed");
}

#[test]
fn the_commit_takes_the_agents_use() {
    let mut s = session();
    let w = agent_token(AGENT, EPOCH, LAMP.id, &[(cav::EXPIRY, T10), (cav::OP_MASK, mask(&[SET])), (cav::QUOTA, 1)]);
    let mut ids = Vec::new();
    for level in [5, 6] {
        let a = s.call("lamp.set", &format!(r#"{{"args":[{level}]}}"#), Some(&w));
        assert_eq!(status(&a), "proposed", "{a:?}");
        let id = field_i64(&a, "proposal") as u32;
        let digest = structured(&a).get("digest").and_then(Value::as_str).unwrap().to_string();
        assert_eq!(status(&confirm(&mut s, id, &digest, &human(HUMAN, id, T10))), "confirmed");
        ids.push(id);
    }
    assert_eq!(status(&commit(&mut s, ids[0], &w)), "served");
    let a = commit(&mut s, ids[1], &w);
    assert_eq!((status(&a), reason(&a)), ("refused", "spent"));
    assert_eq!((s.k.lamp.sets, s.k.lamp.level), (1, 5));
}

/// Agents and callers that prove nobody use up their turns. The operator still grants and the human still confirms in the same second.
#[test]
fn turns_are_counted_apart() {
    let mut cfg = config();
    cfg.rates = Rates { agents: Room { total: 3, each: 2 }, humans: 1, operator: 1, unproven: 1 };
    let mut s = session_with(cfg, keys(), exports());
    let (id, digest) = propose(&mut s, 5);
    let w = agent(AGENT, LAMP.id, &[GET], T10);
    let other = agent(OTHER, LAMP.id, &[GET], T10);
    let get = |s: &mut Session, w: &Token| status(&s.call("lamp.get", "{}", Some(w))).to_string();
    assert_eq!([get(&mut s, &w), get(&mut s, &w)], ["served", "busy"], "one agent's share");
    assert_eq!([get(&mut s, &other), get(&mut s, &other)], ["served", "busy"], "what the agents have in all");
    // An agent's warrant proves nobody to the tool of the humans.
    assert_eq!(reason(&confirm(&mut s, id, &digest, &w)), "wrong-interface");
    assert_eq!(status(&confirm(&mut s, id, &digest, &w)), "busy");
    let args = r#"{"principal":101,"interface":"lamp","ops":["get"],"ttl_ms":5000}"#;
    let op = admin(OPERATOR, T10);
    assert_eq!(status(&s.call("azos.grant_agent", args, Some(&op))), "granted");
    assert_eq!(status(&s.call("azos.grant_agent", args, Some(&op))), "busy");
    assert_eq!(status(&confirm(&mut s, id, &digest, &human(HUMAN, id, T10))), "confirmed");
    s.k.now += 1_000_000_000;
    assert_eq!(get(&mut s, &w), "served");
}

#[test]
fn over_rate_calls_are_busy() {
    let mut cfg = config();
    cfg.rates.agents = Room { total: 3, each: 2 };
    let mut s = session_with(cfg, keys(), exports());
    let w = agent(AGENT, LAMP.id, &[GET], T10);
    assert_eq!(status(&s.call("lamp.get", "{}", Some(&w))), "served");
    assert_eq!(status(&s.call("lamp.get", "{}", Some(&w))), "served");
    let a = s.call("lamp.get", "{}", Some(&w));
    assert_eq!((status(&a), reason(&a)), ("busy", "busy"));
    assert_eq!(s.k.invokes, 2);
    s.k.now += 1_000_000_000;
    assert_eq!(status(&s.call("lamp.get", "{}", Some(&w))), "served");
}

#[test]
fn messages_are_newline_delimited_lines() {
    let mut s = session();
    s.raw(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}\n");
    let out = s.take();
    assert_eq!(out.len(), 2);
    s.raw(b"{\"jsonrpc\":\"2.0\",\"id\":3,");
    assert!(s.take().is_empty(), "no answer to half a line");
    s.raw(b"\"method\":\"ping\"}\r\n");
    assert_eq!(s.take().len(), 1);
    s.line("{nope");
    let e = s.take();
    assert_eq!(e[0].get("error").and_then(|e| e.get("code")).and_then(Value::as_i64), Some(-32700));
    s.raw(&[0xff, 0xfe, b'\n']);
    assert_eq!(s.take().len(), 1);
    // A line over the limit arrives in pieces: one error, then the next line is read.
    s.raw(&vec![b'x'; LINE_MAX]);
    s.raw(&vec![b'x'; 10]);
    let e = s.take();
    assert_eq!(e.len(), 1, "{e:?}");
    assert_eq!(e[0].get("error").and_then(|e| e.get("code")).and_then(Value::as_i64), Some(-32700));
    s.raw(b"more of the same line\n{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"ping\"}\n");
    let after = s.take();
    assert_eq!(after.len(), 1, "{after:?}");
    assert_eq!(after[0].get("id").and_then(Value::as_i64), Some(9));
    let mut big = vec![b'y'; LINE_MAX + 5];
    big.push(b'\n');
    s.raw(&big);
    assert_eq!(s.take().len(), 1);
}

#[test]
fn batch_answered_as_batch() {
    let mut s = session();
    s.line(
        r#"[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/cancelled"},{"jsonrpc":"2.0","id":2,"method":"tools/list"}]"#,
    );
    let out = s.take();
    assert_eq!(out.len(), 1);
    let items = out[0].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert!(items[1].get("result").and_then(|r| r.get("tools")).is_some());
}

#[test]
fn new_link_keeps_proposals_quotas() {
    let mut s = session();
    let (id, digest) = propose(&mut s, 5);
    s.bridge.reset();
    let a = s.request("tools/list", "{}");
    assert!(a.get("error").is_some(), "the handshake is to be done again");
    s.request("initialize", r#"{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"s","version":"1"}}"#);
    s.notify("notifications/initialized");
    assert_eq!(status(&confirm(&mut s, id, &digest, &human(HUMAN, id, T10))), "confirmed");
}

const OPERATOR: u32 = 1;

fn warrant_of(a: &Value) -> String {
    structured(a).get("warrant").and_then(Value::as_str).unwrap_or_else(|| panic!("a warrant: {a:?}")).to_string()
}

#[test]
fn operator_issues_working_warrant() {
    let mut s = session();
    let op = admin(OPERATOR, T10);
    let a = s.call(
        "azos.grant_agent",
        r#"{"principal":101,"interface":"lamp","ops":["get"],"ttl_ms":5000,"uses":2}"#,
        Some(&op),
    );
    assert_eq!((status(&a), is_error(&a)), ("granted", false), "{a:?}");
    assert_eq!(field_i64(&a, "expires_ns"), (T0 + 5_000_000_000) as i64);
    let h = warrant_of(&a);
    let tok = warrant::parse(&h).unwrap();
    assert_eq!((tok.issuer, tok.iface), (AGENT, LAMP.id));
    let got: Vec<(u8, u64)> = tok.caveats().iter().map(|c| (c.kind, c.arg)).collect();
    assert_eq!(got, [(cav::EXPIRY, T0 + 5_000_000_000), (cav::OP_MASK, mask(&[GET])), (cav::QUOTA, 2)]);
    assert_eq!(status(&s.call_hex("lamp.get", "{}", Some(&h))), "served");
    assert_eq!(reason(&s.call_hex("lamp.set", r#"{"args":[1]}"#, Some(&h))), "op-denied");
    assert_eq!(status(&s.call_hex("lamp.get", "{}", Some(&h))), "served");
    assert_eq!(reason(&s.call_hex("lamp.get", "{}", Some(&h))), "spent");
    let b = s.call("azos.grant_agent", r#"{"principal":101,"interface":"lamp","ops":["get","wide"],"ttl_ms":5000}"#, Some(&op));
    let h = warrant_of(&b);
    assert_eq!(status(&s.call_hex("lamp.wide", "{}", Some(&h))), "served");
    s.k.now = T0 + 5_000_000_000;
    assert_eq!(reason(&s.call_hex("lamp.get", "{}", Some(&h))), "lapsed");
}

#[test]
fn only_the_operators_warrant_grants() {
    let mut s = session();
    let args = r#"{"principal":101,"interface":"lamp","ops":["get"],"ttl_ms":5000}"#;
    let try_with = |s: &mut Session, w: Option<&Token>| {
        let a = s.call("azos.grant_agent", args, w);
        assert!(is_error(&a), "{a:?}");
        reason(&a).to_string()
    };
    assert_eq!(try_with(&mut s, None), "no-warrant");
    let as_agent = agent_token(
        OPERATOR, EPOCH, CONTROL_ID,
        &[(cav::EXPIRY, T10), (cav::OP_MASK, mask(&[crate::catalog::GRANT_OP]))],
    );
    assert_eq!(try_with(&mut s, Some(&as_agent)), "bad-chain");
    assert_eq!(try_with(&mut s, Some(&agent(AGENT, LAMP.id, &[GET], T10))), "wrong-interface");
    assert_eq!(try_with(&mut s, Some(&human(HUMAN, 5, T10))), "bad-chain");
    let mut other_boot = Token::mint(&keys().admin(OPERATOR), EPOCH ^ 1, OPERATOR, CONTROL_ID);
    other_boot.attenuate(Caveat::new(cav::EXPIRY, T10)).unwrap();
    other_boot.attenuate(Caveat::new(cav::OP_MASK, mask(&[crate::catalog::GRANT_OP]))).unwrap();
    assert_eq!(try_with(&mut s, Some(&other_boot)), "bad-chain");
    let mut wrong_op = Token::mint(&keys().admin(OPERATOR), EPOCH, OPERATOR, CONTROL_ID);
    wrong_op.attenuate(Caveat::new(cav::EXPIRY, T10)).unwrap();
    wrong_op.attenuate(Caveat::new(cav::OP_MASK, mask(&[CONFIRM_OP]))).unwrap();
    assert_eq!(try_with(&mut s, Some(&wrong_op)), "op-denied");
    assert_eq!(try_with(&mut s, Some(&admin(OPERATOR, T0))), "lapsed");
    assert_eq!(status(&s.call("azos.grant_agent", args, Some(&admin(OPERATOR, T10)))), "granted");
}

/// A metered operator's warrant pays for the grant it makes and for no refused one.
#[test]
fn refused_grant_spends_no_use() {
    let mut s = session();
    let (id, _) = propose(&mut s, 5);
    let once = |until: u64| {
        let mut op = admin(OPERATOR, until);
        op.attenuate(Caveat::new(cav::QUOTA, 1)).unwrap();
        op
    };
    let agent_args = |iface: &str, op: &str| format!(r#"{{"principal":101,"interface":"{iface}","ops":["{op}"],"ttl_ms":5000}}"#);
    let op = once(T10);
    assert_eq!(reason(&s.call("azos.grant_agent", &agent_args("toaster", "get"), Some(&op))), "unknown-interface");
    assert_eq!(reason(&s.call("azos.grant_agent", &agent_args("lamp", "nothing"), Some(&op))), "unknown-op");
    assert_eq!(status(&s.call("azos.grant_agent", &agent_args("lamp", "get"), Some(&op))), "granted");
    assert_eq!(reason(&s.call("azos.grant_agent", &agent_args("lamp", "get"), Some(&op))), "spent");

    let confirm_args = |id: u32, who: u32| format!(r#"{{"proposal":{id},"principal":{who},"ttl_ms":5000}}"#);
    let op = once(T10 + 1);
    assert_eq!(reason(&s.call("azos.grant_confirm", &confirm_args(id + 1, HUMAN), Some(&op))), "unknown-proposal");
    assert_eq!(reason(&s.call("azos.grant_confirm", &confirm_args(id, AGENT), Some(&op))), "same-principal");
    assert_eq!(status(&s.call("azos.grant_confirm", &confirm_args(id, HUMAN), Some(&op))), "granted");
    assert_eq!(reason(&s.call("azos.grant_confirm", &confirm_args(id, HUMAN), Some(&op))), "spent");
}

#[test]
fn grant_names_ops_capped() {
    let mut s = session();
    let op = admin(OPERATOR, T10);
    let g = |s: &mut Session, args: &str| s.call("azos.grant_agent", args, Some(&op));
    let a = g(&mut s, r#"{"principal":101,"interface":"toaster","ops":["get"],"ttl_ms":5000}"#);
    assert_eq!(reason(&a), "unknown-interface");
    let a = g(&mut s, r#"{"principal":101,"interface":"odd","ops":["plain"],"ttl_ms":5000}"#);
    assert_eq!(reason(&a), "unknown-op", "an op that declares no delivery is not a tool, so it is not grantable");
    let a = g(&mut s, r#"{"principal":101,"interface":"lamp","ops":["get","nothing"],"ttl_ms":5000}"#);
    assert_eq!(reason(&a), "unknown-op");
    // A year is more than the operator's warrant has left: it ends with it.
    let a = g(&mut s, r#"{"principal":101,"interface":"lamp","ops":["get"],"ttl_ms":31536000000}"#);
    assert_eq!(field_i64(&a, "expires_ns"), T10 as i64);
    // And the cap holds for a longer-lived operator.
    let long = admin(OPERATOR, T0 * 100_000);
    let a = s.call("azos.grant_agent", r#"{"principal":101,"interface":"lamp","ops":["get"],"ttl_ms":31536000000}"#, Some(&long));
    assert_eq!(field_i64(&a, "expires_ns"), (T0 + config().grant_max_ns) as i64);
    for bad in [
        r#"{"principal":0,"interface":"lamp","ops":["get"],"ttl_ms":5000}"#,
        r#"{"principal":101,"interface":"lamp","ops":[],"ttl_ms":5000}"#,
        r#"{"principal":101,"interface":"lamp","ops":["get"],"ttl_ms":0}"#,
        r#"{"principal":101,"interface":"lamp","ops":["get"],"ttl_ms":5000,"uses":0}"#,
        r#"{"principal":101,"interface":"lamp","ops":[1],"ttl_ms":5000}"#,
        r#"{"principal":101,"interface":"lamp","ops":["get"],"ttl_ms":5000,"admin":true}"#,
        r#"{"principal":101,"interface":"lamp","ops":["get"]}"#,
    ] {
        let a = g(&mut s, bad);
        assert_eq!((status(&a), reason(&a)), ("invalid", "bad-arguments"), "{bad}");
    }
}

#[test]
fn bridge_issues_irreversible_warrants() {
    let mut s = session();
    s.k.lamp.level = 3;
    let op = admin(OPERATOR, T0 + 3_600_000_000_000);
    let a = s.call("azos.grant_agent", r#"{"principal":101,"interface":"lamp","ops":["set"],"ttl_ms":60000}"#, Some(&op));
    let agent_w = warrant_of(&a);
    let p = s.call_hex("lamp.set", r#"{"args":[8]}"#, Some(&agent_w));
    assert_eq!(status(&p), "proposed", "{p:?}");
    let id = field_i64(&p, "proposal");
    let digest = structured(&p).get("digest").and_then(Value::as_str).unwrap().to_string();
    let grant = |s: &mut Session, id: i64, who: u32| {
        s.call("azos.grant_confirm", &format!(r#"{{"proposal":{id},"principal":{who},"ttl_ms":600000}}"#), Some(&op))
    };
    assert_eq!(reason(&grant(&mut s, id, AGENT)), "same-principal");
    assert_eq!(reason(&grant(&mut s, id + 1, HUMAN)), "unknown-proposal");
    let g = grant(&mut s, id, HUMAN);
    assert_eq!(status(&g), "granted", "{g:?}");
    assert_eq!(structured(&g).get("digest").and_then(Value::as_str), Some(digest.as_str()));
    // It lapses with the proposal (60 s), not with its own ten minutes.
    assert_eq!(field_i64(&g, "expires_ns"), (T0 + 60_000_000_000) as i64);
    let human_w = warrant_of(&g);
    let tok = warrant::parse(&human_w).unwrap();
    assert_eq!((tok.issuer, tok.iface), (HUMAN, CONTROL_ID));
    let c = s.call_hex("azos.confirm", &format!(r#"{{"proposal":{id},"digest":"{digest}"}}"#), Some(&human_w));
    assert_eq!(status(&c), "confirmed", "{c:?}");
    assert_eq!(reason(&grant(&mut s, id, HUMAN + 1)), "not-pending");
    let again = s.call_hex("azos.confirm", &format!(r#"{{"proposal":{id},"digest":"{digest}"}}"#), Some(&human_w));
    assert_eq!(status(&again), "refused");
    let done = s.call_hex("azos.commit", &format!(r#"{{"proposal":{id}}}"#), Some(&agent_w));
    assert_eq!(status(&done), "served", "{done:?}");
    assert_eq!((s.k.lamp.sets, s.k.lamp.level), (1, 8));
    assert!(receipt(&done) > 0);
}

#[test]
fn effect_class_decides_proposal() {
    let [wipe, move_arm, stop, toggle, later] = EffectsIdl::OPS;
    assert!(catalog::proposed(&wipe) && catalog::proposed(&move_arm));
    assert!(!catalog::proposed(&stop) && !catalog::proposed(&toggle));
    let [set, get, _] = LampIdl::OPS;
    assert!(catalog::proposed(&set) && !catalog::proposed(&get), "undeclared: once_only");
    assert!(catalog::exposed(&wipe));
    assert!(!catalog::exposed(&later));
}

/// An op that declares no effect class is treated as irreversible whatever its delivery: it is proposed, never run by an agent warrant alone.
/// **Canary.** `proposed-once-only-canary`: the delivery decides again and `peek` and `nudge` are run.
#[test]
fn undeclared_effect_is_proposed() {
    let [peek, nudge, burn] = BareIdl::OPS;
    for op in [&peek, &nudge, &burn] {
        assert_eq!(op.effect_class(), azos_idl::EFFECT_UNDECLARED, "{}", op.name);
        assert!(catalog::exposed(op), "{}", op.name);
        assert!(catalog::proposed(op), "{} must be proposed", op.name);
    }
    assert!(catalog::has_irreversible(&[catalog::Export { iface: &BARE, endpoint: 0 }]));
    let tool = catalog::mcp_tool(&BARE, &peek);
    let d = tool.get("description").and_then(Value::as_str).unwrap();
    assert!(d.contains("IRREVERSIBLE"), "{d}");
    assert_eq!(tool.get("annotations").and_then(|a| a.get("destructiveHint")).and_then(Value::as_bool), Some(true));
}

/// **Canary.** `mcpd-console-canary`: it is printed whatever Kconfig says.
#[test]
fn warrant_stays_off_console() {
    let k = keys();
    assert_eq!(warrant::console_enrolment(false, &k, EPOCH, 1, T10), None, "printed with the console off");
    let hex = warrant::console_enrolment(true, &k, EPOCH, 1, T10).expect("the development profile prints it");
    assert_eq!(hex, warrant::token_hex(&warrant::mint_admin(&k, EPOCH, 1, T10)));
}
