// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_abi::ipc_msg::{CAP_MODE_DUP, MSG_BADGED};
use azos_decision::{Rule, Verdict as Decision};
use azos_decisions::{fetch, list, DecisionsClient, Filter};
use azos_devif::infer::{Arena, CmdQueue, DoneQueue, Done, Infer, InferCall, InferClient, Tensor};
use azos_devif::outcome::{self, Out};
use azos_idl::{Cap, IdlError, MsgDesc};
use azos_infsrv_tests::*;
use infsrv::broker::{reason, Limits};
use infsrv::config::CONTEXTS;
use infsrv::service::{InferLogCall, InferLogClient, LOG_ID};
use infsrv::verdict::{LogReader, Publisher, Verdict, ENDED};
use std::cell::RefCell;

const BADGE: u32 = 0x77;

struct Rig {
    host: Host,
    arena: Vec<u8>,
}

fn rig() -> Rig {
    Rig { host: Host::new(), arena: vec![0u8; 64 * 1024] }
}

fn call(c: &mut InferClient<Loopback<'_, '_>>, model_ref: u64, caps: (azos_abi::cap::HandleWord, azos_abi::cap::HandleWord), hint: u32) -> Out<Done> {
    c.infer(model_ref, Cap::<Tensor>::from_raw(caps.0), Cap::<Tensor>::from_raw(caps.1), hint).expect("the call reached the service")
}

fn model_ref() -> u64 {
    let (file, _) = three();
    let d = azos_crypto::sha256::sha256(&file[..azos_ml::bundle::manifest_len(3)]);
    azos_devif::infer::model_ref(&d)
}

/// **Canary.** Answer `energy_uj: 0`: the cost row is red.
#[test]
fn a_call_runs_the_model_and_answers_the_cost() {
    let mut r = rig();
    let b = three();
    let svc = RefCell::new(service(&mut r.arena, &r.host, limits(), &[b], None));
    let mut c = InferClient::new(Loopback { svc: &svc, badge: Some(BADGE), clock: 0 });
    r.host.run_ns.set(450_000);
    let x = [0.8f32, 0.3, 0.5, 0.9];
    let caps = r.host.tensors(10, &x);
    let out = call(&mut c, model_ref(), caps, 0);
    assert_eq!(
        out,
        Out::ok(Done { model_hash: model_ref(), variant_id: 1, backend: 1, latency_us: 450, energy_uj: 400 })
    );
    assert_eq!(r.host.output(caps.1, 2), model_answer(x));
    assert_eq!(*r.host.released.borrow(), [10, 11], "both tensors were given back");
}

/// **Canary.** Read the deadline as relative instead of absolute in `infer`: the 1 ms row takes id 1.
#[test]
fn the_deadline_in_the_message_picks_the_variant_and_a_miss_is_refused_now() {
    let mut r = rig();
    let b = three();
    let svc = RefCell::new(service(&mut r.arena, &r.host, limits(), &[b], None));
    let now = r.host.now.get();
    let rig_call = |rest_ns: u64, base: u32| {
        let mut c = InferClient::new(Loopback { svc: &svc, badge: Some(BADGE), clock: 0 }).with_deadline(now + rest_ns);
        let caps = r.host.tensors(base as azos_abi::cap::HandleWord, &[1.0, 1.0, 0.0, 0.0]);
        (call(&mut c, model_ref(), caps, 0), caps)
    };
    assert_eq!(rig_call(1_000_000, 10).0.value.variant_id, 2);
    assert_eq!(rig_call(400_000, 12).0.value.variant_id, 3);
    let (out, caps) = rig_call(200_000, 14);
    assert_eq!(out, Out::err(outcome::REFUSED));
    assert_eq!(r.host.output(caps.1, 1)[0].to_bits(), 0xEEEE_EEEE, "the output was not touched");
    assert!(r.host.released.borrow().ends_with(&[14, 15]));
    // A deadline that has already passed is the same.
    let (out, _) = rig_call(0, 16);
    assert_eq!(out.code, outcome::REFUSED);
    let mut c = InferClient::new(Loopback { svc: &svc, badge: Some(BADGE), clock: 0 }).with_deadline(now - 1);
    let caps = r.host.tensors(18, &[1.0; 4]);
    assert_eq!(call(&mut c, model_ref(), caps, 0).code, outcome::REFUSED);
}

#[test]
fn an_overrun_is_in_the_answer_and_the_verdict() {
    let mut r = rig();
    let b = three();
    let (publisher, regions) = shared_regions();
    let svc = RefCell::new(service(&mut r.arena, &r.host, limits(), &[b], Some(publisher)));
    // Id 3: wcet 300 us, 40 uJ. It takes 450 us.
    r.host.run_ns.set(450_000);
    let caps = r.host.tensors(10, &[1.0; 4]);
    let now = r.host.now.get();
    let mut c = InferClient::new(Loopback { svc: &svc, badge: Some(BADGE), clock: 0 }).with_deadline(now + 400_000);
    let out = call(&mut c, model_ref(), caps, 0);
    // 150 us over 300 at 40 uJ per 300 us = 20 uJ.
    assert_eq!((out.value.variant_id, out.value.latency_us, out.value.energy_uj), (3, 450, 60));
    // SAFETY: the region of the caller's context; the writer is the service.
    let ctx = svc.borrow_mut().broker.context(BADGE, r.host.now.get()).unwrap();
    let reader = unsafe { LogReader::open(regions[ctx].0, regions[ctx].1) }.unwrap();
    let (seq, v) = reader.latest();
    assert_eq!(seq, 1);
    assert_eq!((v.code, v.variant_id, v.latency_us, v.energy_uj, v.overrun_us), (outcome::OK, 3, 450, 60, 150));
}

/// A refusal's receipt is a record of Rule `accel-admission` and reads back through the `Decisions` object of the same endpoint.
/// **Canary.** Publish nothing on a refusal: the refusal row here is red.
#[test]
fn the_verdict_log_holds_the_latest_verdict_and_its_receipt_reads_back() {
    let mut r = rig();
    let b = three();
    let (publisher, regions) = shared_regions();
    let svc = RefCell::new(service(&mut r.arena, &r.host, limits(), &[b], Some(publisher)));
    let mut c = InferClient::new(Loopback { svc: &svc, badge: Some(BADGE), clock: 0 });
    let ctx = svc.borrow_mut().broker.context(BADGE, r.host.now.get()).unwrap();
    // SAFETY: a mapping of the same region, read only through `latest`.
    let reader = unsafe { LogReader::open(regions[ctx].0, regions[ctx].1) }.expect("the region is a verdict log");
    assert_eq!(reader.latest(), (0, Verdict::default()), "nothing yet");

    let caps = r.host.tensors(10, &[1.0; 4]);
    assert!(call(&mut c, model_ref(), caps, 0).is_ok());
    let (seq, v) = reader.latest();
    assert_eq!((seq, v.code, v.variant_id, v.backend, v.reason, v.model_ref), (1, outcome::OK, 1, 1, 0, model_ref()));
    assert!(v.receipt != 0, "the first call chose a variant: that is recorded");

    let now = r.host.now.get();
    let mut tight = InferClient::new(Loopback { svc: &svc, badge: Some(BADGE), clock: 0 }).with_deadline(now + 100_000);
    let caps = r.host.tensors(12, &[1.0; 4]);
    assert_eq!(call(&mut tight, model_ref(), caps, 0).code, outcome::REFUSED);
    let (seq, v) = reader.latest();
    assert_eq!((seq, v.code, v.reason, v.latency_us, v.energy_uj), (2, outcome::REFUSED, reason::DEADLINE as u32, 0, 0));
    assert!(v.receipt != 0);

    let d = DecisionsClient::new(Loopback { svc: &svc, badge: Some(BADGE), clock: 0 });
    let rec = fetch(&d, v.receipt).unwrap().expect("the record is held");
    assert_eq!((rec.rule, rec.verdict, rec.subject, rec.seq), (Rule::AccelAdmission as u8, Decision::Refuse as u8, BADGE, v.receipt));
    assert_eq!(rec.image_hash_prefix, model_ref());
    let mut ids = [0u64; 8];
    let (n, total) = list(&d, &Filter { verdict: Some(Decision::Refuse as u8), ..Filter::ANY }, &mut ids).unwrap();
    assert_eq!((n, total, ids[0]), (1, 2, v.receipt));
    assert!(fetch(&d, 99).unwrap().is_none());
}

/// **Canary.** Publish every verdict to slot 0: the second context's object shows the first's call.
#[test]
fn each_context_reads_its_own_object() {
    let mut r = rig();
    let b = three();
    let (publisher, regions) = shared_regions();
    let svc = RefCell::new(service(&mut r.arena, &r.host, limits(), &[b], Some(publisher)));
    let mut a = InferClient::new(Loopback { svc: &svc, badge: Some(1), clock: 0 });
    let mut b = InferClient::new(Loopback { svc: &svc, badge: Some(2), clock: 0 });
    let caps = r.host.tensors(10, &[1.0; 4]);
    assert!(call(&mut a, model_ref(), caps, 0).is_ok());
    let (sa, sb) = {
        let mut s = svc.borrow_mut();
        (s.broker.context(1, r.host.now.get()).unwrap(), s.broker.context(2, r.host.now.get()).unwrap())
    };
    assert!(sa != sb);
    // SAFETY: the regions are the service's objects, read only through `latest`.
    let (ra, rb) = unsafe {
        (LogReader::open(regions[sa].0, regions[sa].1).unwrap(), LogReader::open(regions[sb].0, regions[sb].1).unwrap())
    };
    assert_eq!(ra.latest().0, 1);
    assert_eq!(rb.latest().0, 0, "the other context has no verdict yet");
    let caps = r.host.tensors(12, &[1.0; 4]);
    assert!(call(&mut b, model_ref(), caps, 0).is_ok());
    assert_eq!((ra.latest().0, rb.latest().0), (1, 1));
}

/// **Canary.** Lend the object of slot 0 whoever asks: the two contexts get the same capability.
#[test]
fn the_log_lease_lends_the_contexts_own_object_read_only() {
    let mut r = rig();
    let b = three();
    r.host.log.set(Some(55));
    let svc = RefCell::new(service(&mut r.arena, &r.host, limits(), &[b], None));
    let mut log = InferLogClient::new(Loopback { svc: &svc, badge: Some(BADGE), clock: 0 });
    let out = log.log().unwrap();
    assert!(out.is_ok());
    let mine = svc.borrow_mut().broker.context(BADGE, r.host.now.get()).unwrap() as u32;
    assert_eq!((out.value.bytes, out.value.region.get().map(|c| c.raw())), (4096, Some(55 + mine as azos_abi::cap::HandleWord)));

    let mut other = InferLogClient::new(Loopback { svc: &svc, badge: Some(BADGE + 1), clock: 0 });
    let theirs = svc.borrow_mut().broker.context(BADGE + 1, r.host.now.get()).unwrap() as u32;
    assert!(theirs != mine);
    assert_eq!(other.log().unwrap().value.region.get().map(|c| c.raw()), Some(55 + theirs as azos_abi::cap::HandleWord));

    // Duplicate the entry with READ and MAP, nothing else.
    let mut rep = MsgDesc::default();
    svc.borrow_mut().handle(&raw_request(LOG_ID, 1, Some(BADGE)), &mut rep);
    assert_eq!(rep.n_caps, 1);
    assert_eq!((rep.caps[0].handle, rep.caps[0].mode, rep.caps[0].rights), (u64::from(55 + mine), CAP_MODE_DUP, 0b10_0001));

    let mut anon = InferLogClient::new(Loopback { svc: &svc, badge: None, clock: 0 });
    assert_eq!(anon.log().unwrap().code, outcome::NO_RESOURCE);
    r.host.log.set(None);
    assert_eq!(log.log().unwrap().code, outcome::NOT_READY);
    // A full table of other badges.
    r.host.log.set(Some(55));
    for badge in 0..CONTEXTS as u32 {
        let _ = InferLogClient::new(Loopback { svc: &svc, badge: Some(1000 + badge), clock: 0 }).log().unwrap();
    }
    let mut late = InferLogClient::new(Loopback { svc: &svc, badge: Some(9999), clock: 0 });
    assert_eq!(late.log().unwrap().code, outcome::BUSY);
}

/// Not made at start: eight objects filled the memory-object table and the shell's pipes were refused.
/// **Canary.** Do not give the fresh object to the publisher: the verdict after the lease is not in the log.
#[test]
fn a_contexts_log_is_made_on_its_first_ask() {
    let mut r = rig();
    let b = three();
    *r.host.lazy.borrow_mut() = lazy_regions();
    let regions = r.host.lazy.borrow().clone();
    let svc = RefCell::new(service(&mut r.arena, &r.host, limits(), &[b], Some(Publisher::new())));
    let mut c = InferClient::new(Loopback { svc: &svc, badge: Some(BADGE), clock: 0 });
    let caps = r.host.tensors(10, &[1.0; 4]);
    assert!(call(&mut c, model_ref(), caps, 0).is_ok());
    assert!(r.host.made.borrow().is_empty(), "a call makes no log object");

    let mut log = InferLogClient::new(Loopback { svc: &svc, badge: Some(BADGE), clock: 0 });
    let ctx = svc.borrow_mut().broker.context(BADGE, r.host.now.get()).unwrap();
    let out = log.log().unwrap();
    assert!(out.is_ok());
    assert_eq!(out.value.region.get().map(|c| c.raw()), Some(LAZY_CAP + ctx as azos_abi::cap::HandleWord));
    assert_eq!(*r.host.made.borrow(), vec![ctx]);
    // SAFETY: the region the service was handed, read only through `latest`.
    let reader = unsafe { LogReader::open(regions[ctx].0, regions[ctx].1) }.expect("the service made it a verdict log");
    assert_eq!(reader.latest().0, 0, "the call before the lease was published nowhere");

    let caps = r.host.tensors(12, &[1.0; 4]);
    assert!(call(&mut c, model_ref(), caps, 0).is_ok());
    assert_eq!(reader.latest().0, 1);
    assert_eq!(log.log().unwrap().value.region.get().map(|c| c.raw()), Some(LAZY_CAP + ctx as azos_abi::cap::HandleWord));
    assert_eq!(r.host.made.borrow().len(), 1);
}

/// The new client asks for its log or calls first: either way it gets an empty log of its own, and the reader of the old one is told it ended.
/// **Canary.** Take the slot and keep its log: the new client is lent the old one's verdicts.
#[test]
fn reused_context_log_empty() {
    let model = model_ref();
    for asks_first in [true, false] {
        let mut r = rig();
        *r.host.lazy.borrow_mut() = lazy_regions();
        let svc = RefCell::new(service(&mut r.arena, &r.host, limits(), &[three()], Some(Publisher::new())));
        let infer = |badge: u32| {
            let mut c = InferClient::new(Loopback { svc: &svc, badge: Some(badge), clock: 0 });
            let caps = r.host.tensors(10, &[1.0; 4]);
            call(&mut c, model, caps, 0).code
        };
        let lease = |badge: u32| InferLogClient::new(Loopback { svc: &svc, badge: Some(badge), clock: 0 }).log().unwrap().code;
        let reader = |slot: usize| {
            let (base, len) = r.host.lazy.borrow()[slot];
            // SAFETY: the region the host hands over for the slot, read only through `latest`; none is ever freed.
            unsafe { LogReader::open(base, len) }.expect("a verdict log")
        };
        let slot = svc.borrow_mut().broker.context(0, r.host.now.get()).unwrap();
        assert_eq!((lease(0), infer(0)), (outcome::OK, outcome::OK));
        let old = reader(slot);
        assert_eq!((old.latest().0, old.latest().1.code), (1, outcome::OK));

        r.host.now.set(r.host.now.get() + 1);
        for badge in 1..CONTEXTS as u32 {
            assert_eq!(infer(badge), outcome::OK);
        }
        assert_eq!(infer(900), outcome::BUSY);
        assert_eq!(old.latest().0, 1);

        r.host.now.set(r.host.now.get() - 1 + limits().idle_ns);
        if !asks_first {
            assert_eq!(infer(900), outcome::OK);
        }
        assert_eq!(lease(900), outcome::OK);
        assert_eq!((old.latest().0, old.latest().1.code), (2, ENDED));
        let new = reader(slot);
        assert_eq!(new.latest(), (0, Verdict::default()), "nothing of the client before it");
        assert_eq!(infer(900), outcome::OK);
        assert_eq!((new.latest().0, old.latest().0), (1, 2));
    }
}

/// **Canary.** Answer `detach` and keep the context: the new client is told BUSY.
#[test]
fn detach_gives_the_context_back() {
    let mut r = rig();
    *r.host.lazy.borrow_mut() = lazy_regions();
    let svc = RefCell::new(service(&mut r.arena, &r.host, limits(), &[three()], Some(Publisher::new())));
    let lease = |badge: u32| InferLogClient::new(Loopback { svc: &svc, badge: Some(badge), clock: 0 }).log().unwrap().code;
    for badge in 0..CONTEXTS as u32 {
        assert_eq!(lease(badge), outcome::OK);
    }
    assert_eq!(lease(900), outcome::BUSY);
    let slot = svc.borrow_mut().broker.context(0, r.host.now.get()).unwrap();
    let (base, len) = r.host.lazy.borrow()[slot];
    // SAFETY: the region of the slot, read only through `latest`; none is ever freed.
    let old = unsafe { LogReader::open(base, len) }.unwrap();
    // The op is unstable, so the dispatcher may not serve it: called as the dispatcher does, for the last caller.
    assert_eq!(lease(0), outcome::OK);
    assert!(Infer::detach(&mut *svc.borrow_mut()).is_ok());
    assert_eq!(old.latest().1.code, ENDED);
    assert_eq!(lease(900), outcome::OK);
}

/// Two rows call the same model at once: neither reads the other's tensors, spends its quota, or finds its calls in a log or a receipt.
/// **Mutant** `infsrv-context-shared`: the second badge gets the first one's context.
#[test]
fn two_clients_never_meet() {
    let mut r = rig();
    *r.host.lazy.borrow_mut() = lazy_regions();
    let lim = Limits { quota_uj: 400, ..limits() };
    let svc = RefCell::new(service(&mut r.arena, &r.host, lim, &[three()], Some(Publisher::new())));
    let model = model_ref();
    let infer = |badge: u32, base: usize, x: [f32; 4]| {
        let mut c = InferClient::new(Loopback { svc: &svc, badge: Some(badge), clock: 0 });
        let caps = r.host.tensors(base as azos_abi::cap::HandleWord, &x);
        (call(&mut c, model, caps, 0).code, r.host.output(caps.1, 2))
    };
    let log_of = |badge: u32| {
        let out = InferLogClient::new(Loopback { svc: &svc, badge: Some(badge), clock: 0 }).log().unwrap();
        let slot = svc.borrow_mut().broker.context(badge, r.host.now.get()).unwrap();
        let (base, len) = r.host.lazy.borrow()[slot];
        // SAFETY: the region the host hands over for the slot, read only through `latest`; none is ever freed.
        (out.value.region.get().map(|c| c.raw()), unsafe { LogReader::open(base, len) }.expect("a verdict log"))
    };
    let receipts = |badge: u32| {
        let mut ids = [0u64; 8];
        let d = DecisionsClient::new(Loopback { svc: &svc, badge: Some(badge), clock: 0 });
        let (n, _) = list(&d, &Filter::ANY, &mut ids).unwrap();
        ids[..n].to_vec()
    };
    let (a, b) = (3, 4);
    let ((cap_a, log_a), (cap_b, log_b)) = (log_of(a), log_of(b));
    assert_ne!(cap_a, cap_b, "each is lent an object of its own");

    let (xa, xb) = ([0.8, 0.3, 0.5, 0.9], [0.1, 0.7, 0.2, 0.4]);
    assert_eq!(infer(a, 10, xa), (outcome::OK, model_answer(xa).to_vec()));
    assert_eq!(infer(a, 12, xa).0, outcome::REFUSED, "its quota is spent");
    assert_eq!((log_b.latest().0, receipts(b)), (0, vec![]), "nothing of the other client");
    assert_eq!(infer(b, 20, xb), (outcome::OK, model_answer(xb).to_vec()), "from a quota of its own");
    assert_eq!((log_a.latest().0, log_a.latest().1.code), (2, outcome::REFUSED));
    assert_eq!((log_b.latest().0, log_b.latest().1.code), (1, outcome::OK));

    let mine = receipts(a);
    assert_eq!(mine.len(), 2, "the admission and the refusal");
    let d = DecisionsClient::new(Loopback { svc: &svc, badge: Some(b), clock: 0 });
    assert!(mine.iter().all(|&id| fetch(&d, id).unwrap().is_none()), "a receipt of another client is not there");
}

/// **Canary.** Serve the whole journal to every caller (the view ignores the badge): the second context lists the first's refusal.
#[test]
fn a_context_reads_only_its_own_receipts() {
    let mut r = rig();
    let b = three();
    let svc = RefCell::new(service(&mut r.arena, &r.host, limits(), &[b], None));
    let now = r.host.now.get();
    // Context 1 is refused twice (a deadline nothing makes), context 2 once.
    let mut ids = [Vec::new(), Vec::new()];
    for (who, badge) in [(0usize, 1u32), (0, 1), (1, 2)] {
        let mut c = InferClient::new(Loopback { svc: &svc, badge: Some(badge), clock: 0 }).with_deadline(now + 100_000);
        let caps = r.host.tensors(10 + 2 * ids[0].len() + 4 * ids[1].len(), &[1.0; 4]);
        assert_eq!(call(&mut c, model_ref(), caps, 0).code, outcome::REFUSED);
        let d = DecisionsClient::new(Loopback { svc: &svc, badge: Some(badge), clock: 0 });
        let mut got = [0u64; 8];
        let (n, _) = list(&d, &Filter::ANY, &mut got).unwrap();
        ids[who].push(got[n - 1]);
    }
    let d1 = DecisionsClient::new(Loopback { svc: &svc, badge: Some(1), clock: 0 });
    let d2 = DecisionsClient::new(Loopback { svc: &svc, badge: Some(2), clock: 0 });
    let mut got = [0u64; 8];
    let (n, total) = list(&d1, &Filter::ANY, &mut got).unwrap();
    assert_eq!((n, total, &got[..n]), (2, 2, &ids[0][..]));
    let (n, total) = list(&d2, &Filter::ANY, &mut got).unwrap();
    assert_eq!((n, total, &got[..n]), (1, 1, &ids[1][..]));
    // A filter naming another subject cannot widen the view.
    let (n, _) = list(&d2, &Filter { subject: Some(1), ..Filter::ANY }, &mut got).unwrap();
    assert_eq!(n, 0);
    assert!(fetch(&d2, ids[0][0]).unwrap().is_none());
    assert_eq!(fetch(&d2, ids[1][0]).unwrap().map(|p| p.subject), Some(2));
    let anon = DecisionsClient::new(Loopback { svc: &svc, badge: None, clock: 0 });
    assert_eq!(list(&anon, &Filter::ANY, &mut got).unwrap().0, 0);
    assert!(fetch(&anon, ids[0][0]).unwrap().is_none());
}

/// **Canary.** Settle every run as having happened, whatever the tensors did: the final call is refused.
#[test]
fn a_call_with_bad_tensors_costs_no_quota() {
    let mut r = rig();
    let b = three();
    let lim = Limits { quota_uj: 400, ..limits() };
    let svc = RefCell::new(service(&mut r.arena, &r.host, lim, &[b], None));
    let mut c = InferClient::new(Loopback { svc: &svc, badge: Some(BADGE), clock: 0 });

    // Too small: 8 bytes for a 16-byte input.
    {
        let mut m = r.host.mem.borrow_mut();
        m.insert(10, Region { bytes: vec![0; 8], writable: false });
        m.insert(11, Region { bytes: vec![0; PAGE], writable: true });
    }
    assert_eq!(call(&mut c, model_ref(), (10, 11), 0).code, outcome::BAD_ARGUMENT);
    // Output read-only.
    {
        let mut m = r.host.mem.borrow_mut();
        m.insert(12, Region { bytes: vec![0; PAGE], writable: false });
        m.insert(13, Region { bytes: vec![0; PAGE], writable: false });
    }
    assert_eq!(call(&mut c, model_ref(), (12, 13), 0).code, outcome::BAD_ARGUMENT);
    // Not memory at all.
    assert_eq!(call(&mut c, model_ref(), (14, 15), 0).code, outcome::BAD_ARGUMENT);
    let caps = r.host.tensors(20, &[1.0; 4]);
    let ok = call(&mut c, model_ref(), caps, 0);
    assert_eq!((ok.code, ok.value.variant_id), (outcome::OK, 1));
}

/// **Canary.** Skip `drop_cap` in `refused`: the released-list rows are red.
#[test]
fn what_cannot_be_served_is_refused_and_gives_its_capabilities_back() {
    let mut r = rig();
    let b = three();
    let svc = RefCell::new(service(&mut r.arena, &r.host, limits(), &[b], None));
    let at = |badge, clock| InferClient::new(Loopback { svc: &svc, badge, clock });

    let caps = r.host.tensors(10, &[1.0; 4]);
    assert_eq!(call(&mut at(None, 0), model_ref(), caps, 0).code, outcome::NO_RESOURCE);
    assert_eq!(*r.host.released.borrow(), [10, 11]);
    let caps = r.host.tensors(12, &[1.0; 4]);
    assert_eq!(call(&mut at(Some(1), 0), model_ref() ^ 1, caps, 0).code, outcome::NO_RESOURCE);
    assert_eq!(svc.borrow().broker.journal.total(), 0, "an unknown model is no decision");
    let caps = r.host.tensors(14, &[1.0; 4]);
    assert_eq!(call(&mut at(Some(1), 0), model_ref(), caps, 2).code, outcome::BAD_ARGUMENT);
    let caps = r.host.tensors(16, &[1.0; 4]);
    assert_eq!(call(&mut at(Some(1), 1), model_ref(), caps, 0).code, outcome::BAD_ARGUMENT);
    assert_eq!(*r.host.released.borrow(), [10, 11, 12, 13, 14, 15, 16, 17]);
    assert_eq!(svc.borrow().broker.journal.total(), 0, "nothing was admitted or refused");
}

/// Unserved, `attach` and `detach` answer `Unsupported` and the objects are given back. With unstable ops served, `attach` says `UNSUPPORTED` and `detach` has nothing to stop.
/// **Canary.** `refused-caps-kept-canary`: the refused objects are kept, red.
#[test]
fn the_queue_form_is_unsupported_and_gives_its_objects_back() {
    let mut r = rig();
    let b = three();
    let svc = RefCell::new(service(&mut r.arena, &r.host, limits(), &[b], None));
    let mut c = InferClient::new(Loopback { svc: &svc, badge: Some(BADGE), clock: 0 });
    let out = c.attach(Cap::<CmdQueue>::from_raw(30), Cap::<DoneQueue>::from_raw(31), Cap::<Arena>::from_raw(32));
    assert_eq!(*r.host.released.borrow(), [30, 31, 32]);
    if azos_idl::SERVE_UNSTABLE {
        assert_eq!(out.unwrap().code, outcome::UNSUPPORTED);
        assert!(c.detach().unwrap().is_ok());
    } else {
        assert_eq!(out, Err(IdlError::Unsupported));
        assert_eq!(c.detach(), Err(IdlError::Unsupported));
    }
}

#[test]
fn a_foreign_interface_or_op_is_answered_with_a_status() {
    let mut r = rig();
    let b = three();
    let svc = RefCell::new(service(&mut r.arena, &r.host, limits(), &[b], None));
    let mut rep = MsgDesc::default();
    svc.borrow_mut().handle(&raw_request(0xDEAD_0001, 1, Some(BADGE)), &mut rep);
    assert_eq!(rep.words[0], IdlError::BadInterface.status());
    svc.borrow_mut().handle(&raw_request(azos_devif::infer::INFER_ID, 99, Some(BADGE)), &mut rep);
    assert_eq!(rep.words[0], IdlError::BadOp.status());
    // A message with no words at all.
    svc.borrow_mut().handle(&MsgDesc { version: azos_abi::ipc_msg::MSG_VERSION, flags: MSG_BADGED, ..MsgDesc::default() }, &mut rep);
    assert!(rep.words[0] != 0);
}
