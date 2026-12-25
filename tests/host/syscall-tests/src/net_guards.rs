// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Authority and the answers that need no packet. `net_poll` is a stand-in here.

use super::harness::serial;
use azos_abi::cap::CapPerms;
use azos_devif::net::{FAMILY_V4, FAMILY_V6, NAME_MAX};
use azos_devif::{key, outcome, Net, NetIdl, NtpStatus, Out, Query};
use azos_idl::{header, MsgDesc, Writer, MSG_VERSION};
use crate::khost::Caller;

const SLOT: usize = 49;

fn setup() -> u32 {
    let tid = 0x7e45_0002;
    ipc_task_pool::shim_bind(tid, SLOT);
    azos_caps::cap_store::reset(tid);
    azos_sched::set_current_user_pt(0);
    azos_sched::set_current_task_tid(tid);
    azos_net::ntp::reset_for_tests();
    tid
}

fn server(tid: u32, rights: CapPerms) -> crate::net_host::Server {
    crate::net_host::Server(Caller { tid, badge: 0, rights, ep: 0 })
}

/// Both ops need `READ`; the refusal comes before the name is looked at.
/// **Canary:** skip the gate in `resolve`: the `WRITE`-only caller reaches
/// the resolver (and this crate's `net_poll` stand-in panics).
#[test]
fn both_ops_need_read_and_refuse_before_looking_at_anything() {
    let _g = serial();
    let tid = setup();
    let q = Query::new(FAMILY_V4, b"host.example").unwrap();
    for rights in [CapPerms::NONE, CapPerms::WRITE, CapPerms::EXEC] {
        assert_eq!(server(tid, rights).resolve(q), Out::err(outcome::DENIED), "resolve {rights:?}");
        assert_eq!(server(tid, rights).ntp_status().code, outcome::DENIED, "ntp_status {rights:?}");
    }
}

/// A family the interface does not name, and a name that is not text, are
/// `BAD_ARGUMENT` and send nothing.
#[test]
fn a_bad_query_is_refused_before_the_resolver() {
    let _g = serial();
    let tid = setup();
    let s = server(tid, CapPerms::READ);
    for family in [0, 5, 7, u32::MAX] {
        let q = Query::new(family, b"host.example").unwrap();
        assert_eq!(s.resolve(q), Out::err(outcome::BAD_ARGUMENT), "family {family}");
    }
    let not_text = Query::new(FAMILY_V6, &[0xFF, 0xFE, b'a']).unwrap();
    assert_eq!(s.resolve(not_text), Out::err(outcome::BAD_ARGUMENT), "not UTF-8");
    let empty = Query { family: FAMILY_V4, n: 0, w: [0; azos_devif::net::NAME_WORDS] };
    assert_eq!(s.resolve(empty), Out::err(outcome::BAD_ARGUMENT), "empty name");
}

/// A name over what the message carries cannot be built at all.
#[test]
fn a_name_longer_than_the_message_has_room_for_is_not_a_query() {
    assert!(Query::new(FAMILY_V4, &[b'a'; NAME_MAX]).is_some());
    assert!(Query::new(FAMILY_V4, &[b'a'; NAME_MAX + 1]).is_none());
    assert!(Query::new(FAMILY_V4, b"").is_none());
}

/// `ntp_status` reports what `azos_net::ntp` holds: nothing before a server
/// is set, the server (as a number, network order) after.
#[test]
fn ntp_status_reports_the_clients_server() {
    let _g = serial();
    let tid = setup();
    let s = server(tid, CapPerms::READ);
    assert_eq!(s.ntp_status(), Out::ok(NtpStatus::default()));
    azos_net::ntp::set_ntp_server([10, 0, 0, 124]);
    let st = s.ntp_status().value;
    assert_eq!((st.server, st.synced, st.exchanges, st.failures), (0x0A00_007C, 0, 0, 0));
}

/// Through the dispatcher: a request of eight words (header, family and
/// length, six of name) is taken, and `ntp_status` comes back as six words.
#[test]
fn the_wire_form_round_trips() {
    let _g = serial();
    let tid = setup();
    azos_net::ntp::set_ntp_server([10, 0, 0, 124]);
    let who = Caller { tid, badge: 0, rights: CapPerms::READ, ep: 0 };

    // A refused family answers BAD_ARGUMENT through the whole request path:
    // eight words is the most a request holds, and `Query` fills them.
    let q = Query::new(5, b"a.example").unwrap();
    let mut req = MsgDesc { version: MSG_VERSION, ..MsgDesc::default() };
    {
        let mut w = Writer::new(&mut req);
        w.word(header(NetIdl::ID, NetIdl::LEVEL, NetIdl::OP_RESOLVE));
        w.word(q.n as u64 | (q.family as u64) << 32);
        for word in q.w {
            w.word(word);
        }
        w.finish();
    }
    assert_eq!(req.n_words, 8);
    let mut rep = MsgDesc::default();
    crate::khost::serve(key::NET, &who, &req, &mut rep);
    assert_eq!((rep.words[0], rep.words[1] as u32), (azos_idl::STATUS_OK, outcome::BAD_ARGUMENT));

    let mut req = MsgDesc { version: MSG_VERSION, ..MsgDesc::default() };
    {
        let mut w = Writer::new(&mut req);
        w.word(header(NetIdl::ID, NetIdl::LEVEL, NetIdl::OP_NTP_STATUS));
        w.finish();
    }
    let mut rep = MsgDesc::default();
    crate::khost::serve(key::NET, &who, &req, &mut rep);
    assert_eq!((rep.words[0], rep.words[1] as u32), (azos_idl::STATUS_OK, outcome::OK));
    assert_eq!(rep.words[2], 0x0A00_007C, "the server");
    assert_eq!(rep.n_words, 8, "status, outcome and six words of NtpStatus");
}

const NAME_SERVER: [u8; 4] = [10, 0, 2, 3];

/// Who the egress gate was asked about: the task, the class, the address and the port.
static ASKED: std::sync::Mutex<Vec<(u32, u8, u32, u16)>> = std::sync::Mutex::new(Vec::new());

fn note(tid: u32, class: azos_common::envelope::DestClass, dest: u32, port: u16) {
    ASKED.lock().unwrap_or_else(|e| e.into_inner()).push((tid, class as u8, dest, port));
}

/// The stack over a recorded wire, with a private name server that never answers.
struct Asking;

impl Asking {
    fn open(gate: azos_net::socket::EgressGate) -> Asking {
        ASKED.lock().unwrap_or_else(|e| e.into_inner()).clear();
        azos_net::shim_fwd::arm(azos_net::shim_fwd::Fwd { ip: [10, 0, 2, 15], mask: [255, 255, 255, 0], ..Default::default() });
        azos_net::shim_arm_net_poll(true);
        azos_net::dns::set_dns_server(NAME_SERVER);
        azos_net::socket::set_egress_gate(gate);
        azos_net::shim_pin_clock(Some(1_000));
        // The first sleep outlasts the query.
        azos_sched::shim_set_block_hook(Some(Box::new(|_| azos_net::shim_pin_clock(Some(u64::MAX / 2)))));
        Asking
    }

    fn frames(&self) -> usize {
        let f = azos_net::shim_fwd::disarm().expect("armed");
        f.log.iter().filter(|e| e.starts_with("net_raw_send")).count()
    }
}

impl Drop for Asking {
    fn drop(&mut self) {
        azos_caps::cap::degraded_set(false);
        azos_net::socket::clear_egress_gate_for_test();
        azos_net::dns::set_dns_server([8, 8, 8, 8]);
        azos_net::ip::arp_txq_reset_for_test();
        azos_net::shim_arm_net_poll(false);
        azos_net::shim_fwd::disarm();
        azos_net::shim_pin_clock(None);
        azos_sched::shim_set_block_hook(None);
    }
}

/// The caller's process and the calling thread are asked about, once each, whoever runs; then the question leaves.
#[test]
fn query_asks_callers_envelope() {
    fn admit(tid: u32, class: azos_common::envelope::DestClass, dest: u32, port: u16) -> bool {
        note(tid, class, dest, port);
        true
    }
    const PROCESS: u32 = 0x7e45_0007;
    let _g = serial();
    let tid = setup();
    let a = Asking::open(admit);
    azos_sched::group::shim_set_member(SLOT, PROCESS);
    azos_sched::group::shim_set_member_tid(tid);
    azos_sched::set_current_task_tid(tid + 1);
    let r = server(tid, CapPerms::READ).resolve(Query::new(FAMILY_V4, b"asked.example").unwrap());
    azos_sched::group::shim_set_member(SLOT, 0);
    assert_eq!(r, Out::err(outcome::NO_RESOURCE), "nobody answers");
    let private = azos_common::envelope::DestClass::Private as u8;
    let to = u32::from_be_bytes(NAME_SERVER);
    assert_eq!(*ASKED.lock().unwrap(), [(PROCESS, private, to, 53), (tid, private, to, 53)]);
    assert_ne!(a.frames(), 0, "the question left");
}

/// A refused question is `DENIED`, in both families, and nothing leaves.
#[test]
fn refused_query_sends_nothing() {
    fn refuse(tid: u32, class: azos_common::envelope::DestClass, dest: u32, port: u16) -> bool {
        note(tid, class, dest, port);
        false
    }
    let _g = serial();
    let tid = setup();
    let a = Asking::open(refuse);
    for family in [FAMILY_V4, FAMILY_V6] {
        let q = Query::new(family, b"refused.example").unwrap();
        assert_eq!(server(tid, CapPerms::READ).resolve(q), Out::err(outcome::DENIED), "family {family}");
    }
    assert_eq!(a.frames(), 0);
}

/// Containment refuses a question, also one that arrives after the gate admitted it.
#[test]
fn contained_query_sends_nothing() {
    fn contains(tid: u32, class: azos_common::envelope::DestClass, dest: u32, port: u16) -> bool {
        note(tid, class, dest, port);
        azos_caps::cap::degraded_set(true);
        true
    }
    let _g = serial();
    let tid = setup();
    let a = Asking::open(contains);
    let q = Query::new(FAMILY_V4, b"contained.example").unwrap();
    assert_eq!(server(tid, CapPerms::READ).resolve(q), Out::err(outcome::DENIED), "contained on the way");
    assert_eq!(server(tid, CapPerms::READ).resolve(q), Out::err(outcome::DENIED), "contained already");
    assert_eq!(ASKED.lock().unwrap().len(), 1, "the second was not put to the gate");
    assert_eq!(a.frames(), 0);
}
