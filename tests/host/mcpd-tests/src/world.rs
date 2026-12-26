// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Kernel, operator and client doubles around the bridge.

use crate::bridge::{Bridge, Config, Host, Invoked, Link, Minted, Warrant};
use crate::catalog::{Export, Iface};
use crate::turns::Rates;
use crate::warrant::{to_hex, Keys, Room, Uses};
use azos_abi::error::Status;
use azos_decision::{Rule, Verdict};
use azos_decisions::{DecisionsIdl, Filter, ProvenanceRecord, Service, Source};
use azos_idl::{azos_interface, MsgDesc};
use azos_mcp::json::Value;
use azos_rpc::wire::{cav, put_token, Caveat, Token, TOKEN_MAX};

/// A reader and an irreversible effect.
#[azos_interface(id = 0x4C41_4D50, level = 1, words = 4)]
pub trait Lamp {
    /// Reply is the level before the set.
    #[once_only]
    #[on_failure(safe_state)]
    #[deadline_ns = 50_000_000]
    fn set(&mut self, level: u32) -> u32;
    #[idempotent]
    #[effect(safe)]
    fn get(&self) -> u32;
    /// Wider than a JSON integer, so the reply form is tested.
    #[idempotent]
    #[effect(safe)]
    fn wide(&self) -> u64;
}

#[derive(Default)]
pub struct LampState {
    pub level: u32,
    pub sets: u32,
}

impl Lamp for LampState {
    fn set(&mut self, level: u32) -> u32 {
        self.sets += 1;
        core::mem::replace(&mut self.level, level)
    }
    fn get(&self) -> u32 {
        self.level
    }
    fn wide(&self) -> u64 {
        u64::MAX - 1
    }
}

#[azos_interface(id = 0x4F44_4421, level = 1, words = 4)]
pub trait Odd {
    fn plain(&mut self) -> u32;
    #[idempotent]
    #[effect(safe)]
    fn ok(&self) -> u32;
}

/// Ops that declare a delivery and no effect class, for the catalog alone.
#[azos_interface(id = 0x4241_5245, level = 1, words = 4)]
pub trait Bare {
    #[idempotent]
    fn peek(&self) -> u32;
    #[at_most_once]
    fn nudge(&mut self) -> u32;
    #[once_only]
    #[on_failure(degrade)]
    fn burn(&mut self) -> u32;
}

pub static BARE: Iface = Iface { name: "bare", id: BareIdl::ID, level: BareIdl::LEVEL, ops: &BareIdl::OPS };

pub struct OddState;

/// The effect class decides what the tool does, beside the delivery.
#[azos_interface(id = 0x4546_4643, level = 1, words = 4)]
pub trait Effects {
    #[idempotent]
    #[effect(irreversible)]
    fn wipe(&mut self) -> u32;
    #[at_most_once]
    #[effect(reversible, physical)]
    fn move_arm(&mut self, to: u32) -> u32;
    #[idempotent]
    #[effect(safe, physical)]
    fn stop(&mut self) -> u32;
    #[once_only]
    #[on_failure(degrade)]
    #[effect(reversible)]
    fn toggle(&mut self) -> u32;
    #[unstable]
    #[idempotent]
    fn later(&self) -> u32;
}

impl Odd for OddState {
    fn plain(&mut self) -> u32 {
        7
    }
    fn ok(&self) -> u32 {
        8
    }
}

pub static LAMP: Iface = Iface { name: "lamp", id: LampIdl::ID, level: LampIdl::LEVEL, ops: &LampIdl::OPS };
pub static ODD: Iface = Iface { name: "odd", id: OddIdl::ID, level: OddIdl::LEVEL, ops: &OddIdl::OPS };
pub static DECISIONS: Iface = Iface {
    name: "decisions",
    id: azos_decisions::DECISIONS_ID,
    level: DecisionsIdl::LEVEL,
    ops: &DecisionsIdl::OPS,
};

/// Op numbers, as the tables number them.
pub const SET: u16 = 1;
pub const GET: u16 = 2;

/// The decisions the model holds.
pub struct Held(pub Vec<ProvenanceRecord>);

impl Source for Held {
    fn total(&self) -> u64 {
        self.0.iter().map(|p| p.seq).max().unwrap_or(0)
    }
    fn query(&self, f: &Filter, out: &mut [u64]) -> usize {
        let mut n = 0;
        for p in self.0.iter().filter(|p| p.seq > f.after && f.matches(p)) {
            if n == out.len() {
                break;
            }
            out[n] = p.seq;
            n += 1;
        }
        n
    }
    fn lookup(&self, id: u64) -> Option<ProvenanceRecord> {
        self.0.iter().find(|p| p.seq == id).copied()
    }
}

/// The subject the model writes the bridge's refusals under (its task id).
pub const ME: u32 = 7;
/// The subject of a derive record: the bridge's Domain, not its task id.
pub const DOMAIN: u32 = 70;
/// The endpoint pool indexes of the exports.
pub const EP_LAMP: u32 = 3;
pub const EP_ODD: u32 = 4;
pub const EP_DECISIONS: u32 = 1;
/// The table slot every copy the bridge derives takes (its generation counts the derives), and another Domain's.
pub const COPY_SLOT: u16 = 40;
pub const OTHER_SLOT: u16 = 41;

pub struct Kernel {
    pub now: u64,
    pub journal: Vec<ProvenanceRecord>,
    pub next: u64,
    /// Does the kernel admit the bridge's warrant?
    pub grant: bool,
    /// Does it refuse the call through a warrant it did admit?
    pub refuse_call: bool,
    /// Does another task's derive land between the bridge's mark and its own?
    pub foreign_derive_first: bool,
    /// Another Domain's derive between the bridge's mark and its own, with the bridge's expiry, in this slot.
    pub foreign_same_expiry: Option<u16>,
    /// Does the server die while it holds the call?
    pub peer_dies: bool,
    /// Does it keep admissions (Kconfig `DECISION_RECORDS_DEV`), or only refusals?
    pub keep_admits: bool,
    /// How long each query to the decisions server takes, ns: the clock moves by it.
    pub query_ns: u64,
    pub fail_next_query: bool,
    pub lamp: LampState,
    pub warrants: Vec<Warrant>,
    pub invokes: u32,
    pub log: Vec<String>,
}

impl Kernel {
    pub fn new() -> Kernel {
        Kernel {
            now: 1_000_000_000,
            journal: Vec::new(),
            next: 1,
            grant: true,
            refuse_call: false,
            foreign_derive_first: false,
            foreign_same_expiry: None,
            peer_dies: false,
            keep_admits: true,
            query_ns: 0,
            fail_next_query: false,
            lamp: LampState::default(),
            warrants: Vec::new(),
            invokes: 0,
            log: Vec::new(),
        }
    }

    /// Written as the kernel writes one. Returns its id.
    pub fn record_n(&mut self, rule: Rule, verdict: Verdict, subject: u32, n: [u64; 3]) -> u64 {
        let mut p = ProvenanceRecord::new(rule as u8, verdict as u8, subject, n);
        p.seq = self.next;
        p.clock_ns = self.now;
        self.next += 1;
        self.journal.push(p);
        p.seq
    }

    /// A derive record as the kernel writes one: the copy's reference in `domain`'s table, its expiry third.
    pub fn derive(&mut self, domain: u32, slot: u16, generation: u16, expiry_ns: u64) -> u64 {
        let copy = azos_decision::warrant_ref(domain, slot, generation);
        self.record_n(Rule::CapDerive, Verdict::Admit, domain, [0, 0, expiry_ns]);
        self.journal.last_mut().unwrap().warrant = copy;
        copy
    }
}

impl Host for Kernel {
    fn now_ns(&mut self) -> u64 {
        self.now
    }

    fn log(&mut self, line: &str) {
        self.log.push(line.to_string());
    }

    fn invoke(&mut self, endpoint: u32, req: &mut MsgDesc, w: &Warrant) -> Invoked {
        self.invokes += 1;
        self.warrants.push(*w);
        if !self.grant {
            // Refused here: nothing is minted and the server is not called.
            self.record_n(Rule::CapDenial, Verdict::Deny, ME, [0, 0, 0]);
            return Invoked { result: Err(-1), minted: None };
        }
        // Minted: the derive record is the Domain's, and its third number is the expiry asked for.
        let expiry_ns = w.expiry_ns;
        let generation = self.invokes as u16;
        if self.foreign_derive_first {
            self.derive(DOMAIN + 2, OTHER_SLOT, 1, expiry_ns + 7);
        }
        if let Some(slot) = self.foreign_same_expiry {
            self.derive(DOMAIN + 2, slot, generation, expiry_ns);
        }
        let copy = if self.keep_admits {
            self.derive(DOMAIN, COPY_SLOT, generation, expiry_ns)
        } else {
            azos_decision::warrant_ref(DOMAIN, COPY_SLOT, generation)
        };
        let minted = Some(Minted { expiry_ns, copy });
        if self.refuse_call {
            self.record_n(Rule::CapDenial, Verdict::Deny, ME, [0, 0, 0]);
            return Invoked { result: Err(-1), minted };
        }
        if self.peer_dies {
            return Invoked { result: Err(Status::PeerDied.to_syscall_ret()), minted };
        }
        let mut rep = MsgDesc::default();
        let _ = match endpoint {
            EP_LAMP => LampIdl::dispatch(&mut self.lamp, req, &mut rep),
            EP_ODD => OddIdl::dispatch(&mut OddState, req, &mut rep),
            _ => {
                let mut svc = Service(Held(self.journal.clone()));
                DecisionsIdl::dispatch(&mut svc, req, &mut rep)
            }
        };
        *req = rep;
        Invoked { result: Ok(()), minted }
    }

    fn decisions(&mut self, req: &mut MsgDesc) -> Result<(), i64> {
        if core::mem::take(&mut self.fail_next_query) {
            return Err(Status::PeerDied.to_syscall_ret());
        }
        self.now += self.query_ns;
        let mut svc = Service(Held(self.journal.clone()));
        let mut rep = MsgDesc::default();
        let _ = DecisionsIdl::dispatch(&mut svc, req, &mut rep);
        *req = rep;
        Ok(())
    }
}

/// The board's epoch the bridge runs in.
pub const EPOCH: u32 = 0x5EED_0001;
/// The root key the operator provisioned.
pub const ROOT: [u8; 32] = [0x42; 32];

pub fn keys() -> Keys {
    Keys::new(ROOT).unwrap()
}

pub fn hex(t: &Token) -> String {
    let mut b = [0u8; TOKEN_MAX];
    let mut at = 0;
    put_token(t, &mut b, &mut at).unwrap();
    to_hex(&b[..at])
}

/// Bits set for these op numbers.
pub fn mask(ops: &[u16]) -> u64 {
    ops.iter().fold(0, |m, &o| m | 1 << o)
}

/// An agent's warrant for `iface` in `epoch`, caveats in this order.
pub fn agent_token(principal: u32, epoch: u32, iface: u32, caveats: &[(u8, u64)]) -> Token {
    let mut t = Token::mint(&keys().agent(principal), epoch, principal, iface);
    for &(k, a) in caveats {
        t.attenuate(Caveat::new(k, a)).unwrap();
    }
    t
}

/// The usual warrant: `ops` allowed, lapsing at `expiry`.
pub fn agent(principal: u32, iface: u32, ops: &[u16], expiry: u64) -> Token {
    agent_token(principal, EPOCH, iface, &[(cav::EXPIRY, expiry), (cav::OP_MASK, mask(ops))])
}

/// A human's one-shot warrant to confirm `proposal`.
pub fn human(principal: u32, proposal: u32, expiry: u64) -> Token {
    human_token(
        principal,
        proposal,
        &[(cav::EXPIRY, expiry), (cav::OP_MASK, mask(&[crate::catalog::CONFIRM_OP])), (cav::QUOTA, 1)],
    )
}

pub fn human_token(principal: u32, proposal: u32, caveats: &[(u8, u64)]) -> Token {
    let mut t = Token::mint(&keys().human(principal), proposal, principal, crate::catalog::CONTROL_ID);
    for &(k, a) in caveats {
        t.attenuate(Caveat::new(k, a)).unwrap();
    }
    t
}

/// The operator's boot warrant: `principal`, until `expiry`.
pub fn admin(principal: u32, expiry: u64) -> Token {
    let mut t = Token::mint(&keys().admin(principal), EPOCH, principal, crate::catalog::CONTROL_ID);
    t.attenuate(Caveat::new(cav::EXPIRY, expiry)).unwrap();
    t.attenuate(Caveat::new(cav::OP_MASK, mask(&[crate::catalog::GRANT_OP]))).unwrap();
    t
}

/// What the bridge wrote, one line per link write.
#[derive(Default)]
pub struct Wire {
    pub lines: Vec<String>,
    pub broken: bool,
}

impl Link for Wire {
    fn send(&mut self, bytes: &[u8]) -> bool {
        if self.broken {
            return false;
        }
        let s = std::str::from_utf8(bytes).expect("the bridge writes UTF-8");
        assert!(s.ends_with('\n') && s.matches('\n').count() == 1, "one line per write: {s:?}");
        self.lines.push(s.trim_end().to_string());
        true
    }
}

pub const USES: Uses = Uses { agents: Room { total: 12, each: 8 }, persons: Room { total: 10, each: 8 } };
pub const PROPOSALS: Room = Room { total: 6, each: 4 };

pub const RATES: Rates = Rates { agents: Room { total: 100, each: 100 }, humans: 100, operator: 100, unproven: 100 };

pub fn config() -> Config {
    Config { epoch: EPOCH, rates: RATES, warrant_max_ns: 2_000_000_000, proposal_ttl_ns: 60_000_000_000, grant_max_ns: 3_600_000_000_000, uses: USES, proposals: PROPOSALS, me: ME }
}

pub fn exports() -> Vec<Export> {
    vec![
        Export { iface: &LAMP, endpoint: EP_LAMP },
        Export { iface: &ODD, endpoint: EP_ODD },
        Export { iface: &DECISIONS, endpoint: EP_DECISIONS },
    ]
}

pub struct Session {
    pub bridge: Bridge,
    pub k: Kernel,
    pub wire: Wire,
    next_id: i64,
}

impl Session {
    pub fn raw(&mut self, bytes: &[u8]) {
        self.bridge.on_bytes(&mut self.k, &mut self.wire, bytes);
    }

    pub fn line(&mut self, json: &str) {
        let mut b = json.as_bytes().to_vec();
        b.push(b'\n');
        self.raw(&b);
    }

    /// What the bridge wrote since the last take, as JSON.
    pub fn take(&mut self) -> Vec<Value> {
        std::mem::take(&mut self.wire.lines).iter().map(|l| Value::parse(l).expect("the bridge writes JSON")).collect()
    }

    /// One request and its one answer.
    pub fn request(&mut self, method: &str, params: &str) -> Value {
        self.next_id += 1;
        let id = self.next_id;
        self.line(&format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"{method}","params":{params}}}"#));
        let mut out = self.take();
        assert_eq!(out.len(), 1, "one answer to {method}: {out:?}");
        let a = out.remove(0);
        assert_eq!(a.get("id").and_then(Value::as_i64), Some(id));
        a
    }

    pub fn notify(&mut self, method: &str) {
        self.line(&format!(r#"{{"jsonrpc":"2.0","method":"{method}"}}"#));
        assert!(self.take().is_empty(), "a notification is not answered");
    }

    /// `tools/call` with these arguments (JSON text) and this warrant.
    pub fn call(&mut self, name: &str, arguments: &str, warrant: Option<&Token>) -> Value {
        let h = warrant.map(hex);
        self.call_hex(name, arguments, h.as_deref())
    }

    /// `tools/call` with the warrant as the hex the client holds.
    pub fn call_hex(&mut self, name: &str, arguments: &str, warrant: Option<&str>) -> Value {
        let meta = match warrant {
            Some(h) => format!(r#","_meta":{{"azos/warrant":"{h}"}}"#),
            None => String::new(),
        };
        self.request("tools/call", &format!(r#"{{"name":"{name}","arguments":{arguments}{meta}}}"#))
    }
}

/// A session before the handshake.
pub fn bare(cfg: Config, keys: Keys, exports: Vec<Export>) -> Session {
    Session { bridge: Bridge::new(cfg, keys, exports), k: Kernel::new(), wire: Wire::default(), next_id: 0 }
}

/// A session after the handshake.
pub fn session_with(cfg: Config, keys: Keys, exports: Vec<Export>) -> Session {
    let mut s = bare(cfg, keys, exports);
    let init = s.request(
        "initialize",
        r#"{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"scripted","version":"1"}}"#,
    );
    assert!(init.get("result").is_some(), "{init:?}");
    s.notify("notifications/initialized");
    s
}

pub fn session() -> Session {
    session_with(config(), keys(), exports())
}

pub fn result(a: &Value) -> &Value {
    a.get("result").unwrap_or_else(|| panic!("a result: {a:?}"))
}

/// The `structuredContent` of a `tools/call` answer.
pub fn structured(a: &Value) -> &Value {
    result(a).get("structuredContent").unwrap_or_else(|| panic!("structuredContent: {a:?}"))
}

pub fn is_error(a: &Value) -> bool {
    result(a).get("isError").and_then(Value::as_bool).unwrap()
}

pub fn status(a: &Value) -> &str {
    structured(a).get("status").and_then(Value::as_str).unwrap()
}

pub fn reason(a: &Value) -> &str {
    structured(a).get("reason").and_then(Value::as_str).unwrap_or("")
}

pub fn receipt(a: &Value) -> i64 {
    structured(a).get("receipt").and_then(Value::as_i64).unwrap()
}

pub fn field_i64(a: &Value, key: &str) -> i64 {
    structured(a).get(key).and_then(Value::as_i64).unwrap_or_else(|| panic!("{key}: {a:?}"))
}
