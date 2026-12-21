// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// The hosted `Entropy` endpoint. Every test counts the fill hook, so a refusal before the pool is touched is asserted.

use super::harness::serial;
use azos_abi::cap::CapPerms;
use azos_devif::{key, outcome, Entropy, EntropyIdl, Out};
use azos_devif::entropy::{DRAW_WORDS, FEED_WORDS};
use azos_idl::{header, MsgDesc, Writer, MSG_VERSION};
use crate::khost::Caller;
use std::sync::atomic::{AtomicU32, Ordering};

#[test]
fn vdso_publishes_first_credited_reseed() {
    use azos_crypto::entropy::SEED_BYTES;
    use azos_crypto::rng::{Env, Rng, Slot};
    use azos_mm::vdso;
    use std::sync::atomic::AtomicU64;

    let _g = serial();
    static CLOCK: AtomicU64 = AtomicU64::new(0);
    static SLOTS: [Slot; 1] = [Slot::new()];
    let env = Env { cpu: || 0, tick_ms: &CLOCK, publish: vdso::vdso_set_rng, slots: &SLOTS };
    let rng = Rng::new();
    assert!(!rng.draw(Some(&env), &mut [0], false));
    assert_eq!(vdso::rng_state(), None);

    vdso::vdso_init();
    let initial = rng.generation();
    assert_ne!(initial, 0);
    vdso::vdso_set_rng(initial, rng.seeded());
    rng.mix(Some(&env), &[0; SEED_BYTES - 1], SEED_BYTES - 1);
    assert_eq!(vdso::rng_state(), Some((initial, false)));
    rng.mix(Some(&env), &[0], 1);
    assert_eq!(vdso::rng_state(), Some((initial + 1, true)));
}

/// Cap-store pool slot for this file; no other file in this crate binds 44.
const SLOT: usize = 44;

static NEXT_TID: AtomicU32 = AtomicU32::new(0x7e40_0001);
fn fresh_tid() -> u32 {
    NEXT_TID.fetch_add(1, Ordering::SeqCst)
}

static FILLS: AtomicU32 = AtomicU32::new(0);
static RECORDED: AtomicU32 = AtomicU32::new(0);
static RECORDED_TID: AtomicU32 = AtomicU32::new(0);

/// A seeded pool: byte `i` is `0xA0 ^ i`.
fn seeded_fill(out: &mut [u8]) -> bool {
    if out.is_empty() { return true; }
    FILLS.fetch_add(1, Ordering::SeqCst);
    for (i, b) in out.iter_mut().enumerate() {
        *b = 0xA0 ^ (i as u8);
    }
    true
}

/// The bytes the last feed mixed, and who fed them.
static MIXED: std::sync::Mutex<Vec<u8>> = std::sync::Mutex::new(Vec::new());
static MIXED_BY: AtomicU32 = AtomicU32::new(0);

fn mix(bytes: &[u8], tid: u32) {
    *MIXED.lock().unwrap() = bytes.to_vec();
    MIXED_BY.store(tid, Ordering::SeqCst);
}

/// An unseeded pool: writes nothing, refuses.
fn unseeded_fill(out: &mut [u8]) -> bool {
    assert!(out.is_empty(), "unseeded read generated output");
    FILLS.fetch_add(1, Ordering::SeqCst);
    false
}

/// A fill that wrote a prefix and then refused (`Pool::fill` across the
/// reseed interval). Nothing it wrote may reach the caller.
fn partial_fill(out: &mut [u8]) -> bool {
    if out.is_empty() { return true; }
    FILLS.fetch_add(1, Ordering::SeqCst);
    for b in out.iter_mut() {
        *b = 0x5A;
    }
    false
}

fn recorder(tid: u32) {
    RECORDED.fetch_add(1, Ordering::SeqCst);
    RECORDED_TID.store(tid, Ordering::SeqCst);
}

fn setup(fill: Option<fn(&mut [u8]) -> bool>) -> u32 {
    crate::entropy::__entropy_clear_for_tests();
    FILLS.store(0, Ordering::SeqCst);
    RECORDED.store(0, Ordering::SeqCst);
    RECORDED_TID.store(0, Ordering::SeqCst);
    if let Some(f) = fill {
        crate::entropy::set_entropy_hooks(f, recorder, mix);
    }
    let tid = fresh_tid();
    ipc_task_pool::shim_bind(tid, SLOT);
    azos_caps::cap_store::reset(tid);
    azos_sched::set_current_user_pt(0);
    azos_sched::set_current_task_tid(tid);
    tid
}

/// The server for a caller holding `rights` on the endpoint (badge 0).
fn server(tid: u32, rights: CapPerms) -> crate::entropy::Server {
    crate::entropy::Server(Caller { tid, badge: 0, rights, ep: 0 })
}

/// The bytes a draw's words are.
fn bytes(w: &[u64]) -> Vec<u8> {
    w.iter().flat_map(|x| x.to_le_bytes()).collect()
}

/// Little-endian words. The rest of the reply is zero.
/// **Canary.** Copy `buf[..len]` after the wipe instead of before it: the byte assertion reads zeros.
#[test]
fn seeded_pool_fills_the_words() {
    let _g = serial();
    let tid = setup(Some(seeded_fill));
    let out = server(tid, CapPerms::READ).draw(4);
    assert!(out.is_ok());
    for (i, b) in bytes(&out.value[..4]).iter().enumerate() {
        assert_eq!(*b, 0xA0 ^ (i as u8), "byte {i} is not the pool's");
    }
    assert_eq!(out.value[4..], [0, 0], "words past the request are zero");
    assert_eq!(FILLS.load(Ordering::SeqCst), 1);
    assert_eq!(RECORDED.load(Ordering::SeqCst), 0, "a successful read records nothing");
    crate::entropy::__entropy_clear_for_tests();
}

/// The bound is inclusive at `DRAW_WORDS` and refuses one past it and zero,
/// without touching the pool.
///
/// **Canary.** Change the bound to `>=`: the full draw answers `BAD_ARGUMENT`.
#[test]
fn length_bound_is_checked_before_the_pool() {
    let _g = serial();
    let tid = setup(Some(seeded_fill));
    let mut s = server(tid, CapPerms::READ);
    assert!(s.draw(DRAW_WORDS as u32).is_ok());
    assert_eq!(FILLS.load(Ordering::SeqCst), 1);
    assert_eq!(s.draw(DRAW_WORDS as u32 + 1).code, outcome::BAD_ARGUMENT);
    assert_eq!(s.draw(0).code, outcome::BAD_ARGUMENT);
    assert_eq!(FILLS.load(Ordering::SeqCst), 1, "no refused length may reach the pool");
    crate::entropy::__entropy_clear_for_tests();
}

/// A capability without `READ` (none, or `WRITE` alone: the other op
/// classes) is refused before the pool.
///
/// **Canary.** Skip the `allows` check: the `WRITE`-only caller reads words.
#[test]
fn the_right_is_checked_first() {
    let _g = serial();
    let tid = setup(Some(seeded_fill));
    for rights in [CapPerms::NONE, CapPerms::WRITE, CapPerms::EXEC] {
        let out = server(tid, rights).draw(2);
        assert_eq!(out, Out::err(outcome::DENIED), "{rights:?}");
    }
    assert_eq!(FILLS.load(Ordering::SeqCst), 0, "a refused capability must not reach the pool");
    crate::entropy::__entropy_clear_for_tests();
}

/// A feed mixes the first `n` words, little endian, in the feeder's name. The draw's `READ` does not feed.
/// **Canary.** Skip the `allows` check in `feed`: the `READ`-only caller's words reach the pool.
#[test]
fn a_feed_needs_write_and_mixes_exactly_its_words() {
    let _g = serial();
    let tid = setup(Some(seeded_fill));
    MIXED.lock().unwrap().clear();
    let words = [0x0807_0605_0403_0201, 0x1111, 0x2222, 0x3333, 0x4444, 0x5555];
    for rights in [CapPerms::NONE, CapPerms::READ] {
        assert_eq!(server(tid, rights).feed(words, 2), Out::err(outcome::DENIED), "{rights:?}");
    }
    let mut s = server(tid, CapPerms::WRITE);
    assert_eq!(s.feed(words, 0).code, outcome::BAD_ARGUMENT);
    assert_eq!(s.feed(words, FEED_WORDS as u32 + 1).code, outcome::BAD_ARGUMENT);
    assert!(MIXED.lock().unwrap().is_empty(), "a refused feed mixed bytes");
    assert!(s.feed(words, 2).is_ok());
    assert_eq!(*MIXED.lock().unwrap(), bytes(&words[..2]), "the first n words, little endian");
    assert_eq!(MIXED_BY.load(Ordering::SeqCst), tid);
    assert_eq!(FILLS.load(Ordering::SeqCst), 0, "a feed draws nothing");
    crate::entropy::__entropy_clear_for_tests();
    assert_eq!(server(tid, CapPerms::WRITE).feed(words, 1), Out::err(outcome::NOT_READY), "no mixer installed");
}

/// Only the first `NOT_READY` of the boot is recorded, with the caller's TID.
/// **Canary.** Drop the `REFUSAL_RECORDED` swap: `RECORDED` reads 3. Answer `BUSY` instead: the first assertion fails.
#[test]
fn unseeded_pool_refuses_and_records_once() {
    let _g = serial();
    let tid = setup(Some(unseeded_fill));
    let mut s = server(tid, CapPerms::READ);
    for _ in 0..3 {
        assert_eq!(s.draw(4), Out::err(outcome::NOT_READY));
    }
    assert_eq!(RECORDED.load(Ordering::SeqCst), 1, "one record per boot, not one per call");
    assert_eq!(RECORDED_TID.load(Ordering::SeqCst), tid, "the record names the caller");
    assert_eq!(FILLS.load(Ordering::SeqCst), 3, "one readiness probe per refused read");
    assert_eq!(crate::entropy::entropy_refusals(), 3, "every refusal is counted");
    crate::entropy::__entropy_clear_for_tests();
}

/// A fill that wrote a prefix and then refused leaks none of it.
///
/// **Canary.** Copy the words out before the `got` check: the caller sees 0x5A.
#[test]
fn a_partial_fill_leaks_nothing() {
    let _g = serial();
    let tid = setup(Some(partial_fill));
    let out = server(tid, CapPerms::READ).draw(6);
    assert_eq!(out, Out::err(outcome::NOT_READY));
    assert!(out.value.iter().all(|w| *w == 0));
    assert_eq!(FILLS.load(Ordering::SeqCst), 1, "the draw refused after a successful probe");
    crate::entropy::__entropy_clear_for_tests();
}

/// No fill hook installed fails CLOSED, as an unseeded pool.
///
/// **Canary.** Answer a draw when the hook is `None`: this reads OK.
#[test]
fn no_hook_fails_closed() {
    let _g = serial();
    let tid = setup(None);
    assert_eq!(server(tid, CapPerms::READ).draw(2), Out::err(outcome::NOT_READY));
    assert_eq!(crate::entropy::entropy_refusals(), 1);
    crate::entropy::__entropy_clear_for_tests();
}

/// An unknown key is the IDL's bad-interface status, not silence.
/// **Canary.** Route `key::ENTROPY` to the wrong arm: the status word is not 0.
#[test]
fn served_through_the_host_key_over_the_wire() {
    let _g = serial();
    let tid = setup(Some(seeded_fill));
    let who = Caller { tid, badge: 0, rights: CapPerms::READ, ep: 0 };
    let mut req = MsgDesc { version: MSG_VERSION, ..MsgDesc::default() };
    {
        let mut w = Writer::new(&mut req);
        w.word(header(EntropyIdl::ID, EntropyIdl::LEVEL, EntropyIdl::OP_DRAW));
        w.word(2);
        w.finish();
    }
    let mut rep = MsgDesc::default();
    crate::khost::serve(key::ENTROPY, &who, &req, &mut rep);
    assert_eq!(rep.words[0], azos_idl::STATUS_OK);
    assert_eq!(rep.words[1] as u32, outcome::OK);
    assert_eq!(bytes(&rep.words[2..4])[0], 0xA0);

    // The register form pads the request to four words; the decoder takes it.
    let regs = crate::khost::serve_regs(key::ENTROPY, &who, [req.words[0], 1, 0, 0]);
    assert_eq!((regs[0], regs[1] as u32), (azos_idl::STATUS_OK, outcome::OK));

    let mut rep = MsgDesc::default();
    crate::khost::serve(0x7000, &who, &req, &mut rep);
    assert_ne!(rep.words[0], azos_idl::STATUS_OK, "an unhosted key is refused with a status");
    crate::entropy::__entropy_clear_for_tests();
}
