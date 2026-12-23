// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::broker::{Broker, Request};
use crate::exec::Exec;
use crate::load::Arena;
use crate::verdict::{Publisher, Verdict};
use azos_abi::cap::CapPerms;
use azos_decisions::{DecisionsIdl, Service as DecisionsService, DECISIONS_ID};
use azos_devif::infer::{Done, Infer, InferIdl, Tensor, HINT_LOW_ENERGY};
use azos_devif::outcome::{self, Out};
use azos_idl::{azos_interface, header_id, Cap, Lent, MsgDesc, Reader, Wire, Writer};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TensorError {
    Unmappable,
    ReadOnly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Blobs {
    Kept,
    Lost,
}

pub trait Platform {
    fn now_ns(&self) -> u64;

    fn with_tensors(
        &mut self,
        input: azos_abi::cap::HandleWord,
        output: azos_abi::cap::HandleWord,
        f: &mut dyn FnMut(&[u8], &mut [u8], &dyn Fn() -> u64),
    ) -> Result<(), TensorError>;

    fn drop_cap(&mut self, cap: azos_abi::cap::HandleWord);

    /// Created on the first ask. A context that never asks takes no object: the
    /// system-wide table is small, and eight made at startup filled it.
    fn log_region(&mut self, slot: usize) -> Option<LogObject>;

    /// Let go of the slot's object and its mapping; a client that maps it keeps its own. The
    /// slot's next `log_region` makes a new one.
    fn drop_log(&mut self, slot: usize);

    fn blobs_resume(&mut self) -> Blobs;

    fn pressure_rose(&mut self) -> bool;

    fn blobs_park(&mut self, give_back: bool);

    fn blobs_rebuild(&mut self, broker: &mut Broker, arena: &mut Arena<'_>);
}


pub struct LogRegion;

pub const LOG_ID: u32 = 0x4946_4C47;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogLease {
    pub bytes: u32,
    pub region: Lent<LogRegion>,
}

impl Default for LogLease {
    fn default() -> Self {
        LogLease { bytes: 0, region: Lent::none() }
    }
}

impl Wire for LogLease {
    const WORDS: usize = 1 + <Lent<LogRegion> as Wire>::WORDS;
    const CAPS: usize = <Lent<LogRegion> as Wire>::CAPS;
    fn put(&self, w: &mut Writer<'_>) {
        self.bytes.put(w);
        self.region.put(w);
    }
    fn get(r: &mut Reader<'_>) -> Self {
        LogLease { bytes: u32::get(r), region: <Lent<LogRegion> as Wire>::get(r) }
    }
}

#[azos_interface(id = 0x4946_4C47, level = 1)]
pub trait InferLog {
    #[idempotent]
    fn log(&mut self) -> Out<LogLease>;
}

#[derive(Clone, Copy)]
pub struct LogObject {
    pub cap: azos_abi::cap::HandleWord,
    pub bytes: u32,
    /// Mapping of an object this ask just made. `bytes` long, aligned to
    /// `verdict::region_align`, writable, mapped until `Platform::drop_log`,
    /// and nothing else refers to it yet. `None` on later asks.
    pub fresh: Option<*mut u8>,
}


#[derive(Clone, Copy, Default)]
struct Caller {
    badge: Option<u32>,
    deadline_ns: u64,
    clock: u32,
}

pub struct Service<'a, P: Platform> {
    pub broker: Broker,
    pub arena: Arena<'a>,
    pub exec: Exec,
    pub plat: P,
    pub publisher: Option<Publisher>,
    caller: Caller,
}

impl<'a, P: Platform> Service<'a, P> {
    pub fn new(broker: Broker, arena: Arena<'a>, exec: Exec, plat: P, publisher: Option<Publisher>) -> Self {
        Service { broker, arena, exec, plat, publisher, caller: Caller::default() }
    }

    pub fn handle(&mut self, req: &MsgDesc, rep: &mut MsgDesc) {
        self.caller = Caller {
            badge: (req.flags & azos_abi::ipc_msg::MSG_BADGED != 0).then_some(req.badge as u32),
            deadline_ns: req.deadline,
            clock: req.clock_id,
        };
        let id = if req.n_words > 0 { header_id(req.words[0]) } else { 0 };
        let served = match id {
            DECISIONS_ID => DecisionsIdl::dispatch(&mut DecisionsService(self.broker.journal.view(self.caller.badge)), req, rep),
            LOG_ID => InferLogIdl::dispatch(self, req, rep),
            _ => InferIdl::dispatch(self, req, rep),
        };
        // Dispatch refused before any method ran, so caps the request moved are still ours to give back.
        if served.is_err() && !cfg!(feature = "refused-caps-kept-canary") {
            for c in req.caps.iter().take(req.n_caps as usize) {
                self.plat.drop_cap(c.handle_word().unwrap_or(0));
            }
        }
    }

    fn publish(&mut self, ctx: Option<usize>, v: Verdict) {
        if let (Some(slot), Some(p)) = (ctx, self.publisher.as_mut()) {
            let _ = p.publish(slot, v);
        }
    }

    fn end_log(&mut self, slot: usize) {
        let now = self.plat.now_ns();
        if let Some(p) = self.publisher.as_mut() {
            p.end(slot, now);
        }
        self.plat.drop_log(slot);
    }

    /// After every admission or lookup that may give a slot to a new badge, before anything is published or lent.
    fn end_reused(&mut self) {
        if let Some(slot) = self.broker.take_reused() {
            self.end_log(slot);
        }
    }

    fn refused(&mut self, caps: [azos_abi::cap::HandleWord; 2], ctx: Option<usize>, v: Verdict) -> Out<Done> {
        for c in caps {
            self.plat.drop_cap(c);
        }
        self.publish(ctx, v);
        Out::err(v.code)
    }
}

enum Ran {
    TooSmall,
    Done(bool, u64),
}

impl<P: Platform> Service<'_, P> {
    fn resume_blobs(&mut self) {
        if self.plat.blobs_resume() == Blobs::Lost {
            self.arena.reset(&mut []);
            self.broker.forget_models();
            self.plat.blobs_rebuild(&mut self.broker, &mut self.arena);
        }
    }

    fn run_call(&mut self, model_ref: u64, input: Cap<Tensor>, output: Cap<Tensor>, energy_hint: u32) -> Out<Done> {
        let caps = [input.raw(), output.raw()];
        let now = self.plat.now_ns();
        let mut v = Verdict { model_ref, at_ns: now, ..Verdict::default() };
        let Some(badge) = self.caller.badge else {
            v.code = outcome::NO_RESOURCE;
            return self.refused(caps, None, v);
        };
        if energy_hint > HINT_LOW_ENERGY || self.caller.clock != 0 {
            v.code = outcome::BAD_ARGUMENT;
            return self.refused(caps, None, v);
        }
        // Bringing the blobs back spends the caller's deadline, so read the clock after that.
        self.resume_blobs();
        let now = self.plat.now_ns();
        let budget_us = match self.caller.deadline_ns {
            0 => None,
            d => Some((d.saturating_sub(now) / 1000).min(u32::MAX as u64) as u32),
        };
        let req = Request { badge, model_ref, low_energy: energy_hint == HINT_LOW_ENERGY, budget_us, now_ns: now };
        let admitted = self.broker.admit(&req);
        self.end_reused();
        let adm = match admitted {
            Ok(a) => a,
            Err(None) => {
                v.code = outcome::NO_RESOURCE;
                return self.refused(caps, None, v);
            }
            Err(Some(r)) => {
                v.code = r.code;
                v.reason = r.reason as u32;
                v.receipt = r.receipt;
                (v.backend, v.variant_id) = r.candidate.unwrap_or_default();
                return self.refused(caps, r.ctx, v);
            }
        };
        v.variant_id = adm.slot.v.id;
        v.backend = adm.slot.v.backend;
        v.receipt = adm.receipt;
        let Some(span) = adm.slot.span else {
            self.broker.settle(&adm, false, 0);
            v.code = outcome::FAULT;
            return self.refused(caps, Some(adm.ctx), v);
        };

        let (in_b, out_b) = match self.broker.find(model_ref) {
            Some((_, m)) => (m.in_bytes as usize, m.out_bytes as usize),
            None => (0, 0),
        };
        let blob = self.arena.bytes(span);
        let exec = self.exec;
        let mut ran = Ran::TooSmall;
        let mapped = self.plat.with_tensors(caps[0], caps[1], &mut |inp, outp, clock| {
            if inp.len() < in_b || outp.len() < out_b {
                return;
            }
            let t0 = clock();
            let ok = exec.run(blob, &inp[..in_b], &mut outp[..out_b]);
            ran = Ran::Done(ok, clock().saturating_sub(t0));
        });
        let (ok, elapsed) = match (&mapped, &ran) {
            (Ok(()), Ran::Done(ok, ns)) => (*ok, *ns),
            _ => (false, 0),
        };
        let s = self.broker.settle(&adm, ok, elapsed);
        v.latency_us = s.latency_us;
        v.energy_uj = s.energy_uj;
        v.overrun_us = s.overrun_us;
        v.at_ns = self.plat.now_ns();
        v.code = match (mapped, ran) {
            (Ok(()), Ran::Done(true, _)) => outcome::OK,
            (Ok(()), Ran::Done(false, _)) => outcome::FAULT,
            _ => outcome::BAD_ARGUMENT,
        };
        self.publish(Some(adm.ctx), v);
        if v.code != outcome::OK {
            return Out::err(v.code);
        }
        Out::ok(Done {
            model_hash: model_ref,
            variant_id: v.variant_id,
            backend: v.backend,
            latency_us: v.latency_us,
            energy_uj: v.energy_uj,
        })
    }
}

impl<P: Platform> Infer for Service<'_, P> {
    fn infer(&mut self, model_ref: u64, input: Cap<Tensor>, output: Cap<Tensor>, energy_hint: u32) -> Out<Done> {
        let out = self.run_call(model_ref, input, output, energy_hint);
        let give_back = self.plat.pressure_rose();
        if give_back {
            self.arena.reset(&mut []);
            self.broker.forget_models();
        }
        self.plat.blobs_park(give_back);
        out
    }

    fn attach(
        &mut self,
        cmds: Cap<azos_devif::infer::CmdQueue>,
        done: Cap<azos_devif::infer::DoneQueue>,
        arena: Cap<azos_devif::infer::Arena>,
    ) -> Out<()> {
        for c in [cmds.raw(), done.raw(), arena.raw()] {
            self.plat.drop_cap(c);
        }
        Out::err(outcome::UNSUPPORTED)
    }

    fn detach(&mut self) -> Out<()> {
        if let Some(slot) = self.caller.badge.and_then(|b| self.broker.release(b)) {
            self.end_log(slot);
        }
        Out::ok(())
    }
}

impl<P: Platform> InferLog for Service<'_, P> {
    fn log(&mut self) -> Out<LogLease> {
        let Some(badge) = self.caller.badge else { return Out::err(outcome::NO_RESOURCE) };
        let slot = self.broker.context(badge, self.plat.now_ns());
        self.end_reused();
        let Some(slot) = slot else { return Out::err(outcome::BUSY) };
        let Some(r) = self.plat.log_region(slot) else { return Out::err(outcome::NOT_READY) };
        if let (Some(base), Some(p)) = (r.fresh, self.publisher.as_mut()) {
            // SAFETY: `LogObject::fresh`'s contract is `Publisher::add`'s: a
            // writable mapping of `bytes`, aligned, that nothing else refers to and
            // that `end_log` unmaps only after `Publisher::end`.
            let _ = unsafe { p.add(slot, base, r.bytes as usize) };
        }
        let rights = CapPerms::READ.union(CapPerms::MAP).bits() as u16;
        Out::ok(LogLease { bytes: r.bytes, region: Lent::dup(r.cap, rights) })
    }
}
