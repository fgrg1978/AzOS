// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The driver's side of the contract: contexts, and the loop that serves their
//! rings.
//!
//! A context is one client Domain's attachment: its lease, its slice, a command
//! ring it produces, a completion ring the driver produces, and the arena it
//! reserved. The Domain is the badge the kernel stamped on its endpoint, never
//! a number the client names. The driver serves every context in one pass, a
//! batch per context, and the only system call it makes is the wake of a
//! client that said it was asleep.

use crate::backend::Backend;
use crate::exec::serve_one;
use crate::job::{code, Completion};
use crate::ledger::{reason, Ledger, Lease, Limits, Refusal, Request, Slice};
use crate::SLOT_WORDS;
use azos_decision::ProvenanceRecord;
use azos_rings::region::{RingStep, SpscSlots};

/// Jobs taken from one context per pass: a client that keeps its ring full
/// cannot hold the others off for longer than this.
pub const BATCH: usize = 8;

/// What a client hands over to attach.
#[derive(Clone, Copy)]
pub struct Attach {
    pub domain: u32,
    pub mem_bytes: u64,
    pub slice_us: u32,
    pub cmds: SpscSlots<SLOT_WORDS>,
    pub done: SpscSlots<SLOT_WORDS>,
    /// The arena as the driver has it mapped.
    pub arena_base: usize,
    pub arena_len: usize,
}

struct Context {
    lease: Lease,
    slice: Slice,
    at: Attach,
}

pub struct Server<B: Backend, const N: usize> {
    pub backend: B,
    ledger: Ledger<N>,
    period_us: u32,
    ctx: [Option<Context>; N],
}

impl<B: Backend, const N: usize> Server<B, N> {
    /// The device offers the lesser of its own memory and the configured room.
    pub fn new(backend: B, mut lim: Limits) -> Self {
        if !cfg!(feature = "device-mem-canary") {
            lim.device_mem_bytes = lim.device_mem_bytes.min(backend.memory_bytes());
        }
        Self { ledger: Ledger::new(B::ID, lim), period_us: lim.period_us, ctx: [const { None }; N], backend }
    }

    /// Admit a client. The arena must be exactly what it reserved: a client
    /// cannot reserve little and map much. Returns the context's index.
    pub fn attach(&mut self, at: Attach, sink: impl FnMut(ProvenanceRecord)) -> Result<usize, Refusal> {
        let req = Request { domain: at.domain, mem_bytes: at.mem_bytes, slice_us: at.slice_us };
        if !cfg!(feature = "arena-canary") && at.arena_len as u64 != at.mem_bytes {
            return Err(Refusal { domain: at.domain, reason: reason::DEVICE_MEMORY, need: at.arena_len as u64, free: at.mem_bytes });
        }
        let lease = self.ledger.admit_recorded(&req, sink)?;
        let Some(i) = self.ctx.iter().position(|c| c.is_none()) else {
            self.ledger.release(lease);
            return Err(Refusal { domain: at.domain, reason: reason::CONTEXTS, need: 1, free: 0 });
        };
        self.ctx[i] = Some(Context { slice: Slice::new(self.period_us, lease.slice_us()), lease, at });
        Ok(i)
    }

    /// End a context: what it queued completes `REFUSED`, then its
    /// reservation is returned.
    pub fn detach(&mut self, i: usize, wake: impl FnMut(usize)) {
        let Some(c) = self.ctx.get_mut(i).and_then(Option::take) else { return };
        let mut wake = wake;
        let mut slot = [0u64; SLOT_WORDS];
        while c.at.cmds.try_pop(&mut slot) != RingStep::Blocked {
            let done = Completion { tag: slot[0], code: code::REFUSED, latency_us: 0, charged_us: 0 };
            if let RingStep::DoneWake { addr } = c.at.done.try_push(&done.to_slot()) {
                wake(addr);
            }
        }
        self.ledger.release(c.lease);
    }

    /// One pass over every context; returns the jobs served. A context whose
    /// completion ring is full is not served until its client drains it, so no
    /// completion is ever dropped.
    pub fn poll(&mut self, mut now_ns: impl FnMut() -> u64, mut wake: impl FnMut(usize)) -> usize {
        let mut served = 0;
        let first = self.ctx.iter().flatten().next().map(|f| f.at.done);
        for i in 0..N {
            for _ in 0..BATCH {
                let Some(c) = self.ctx[i].as_mut() else { break };
                let mut slot = [0u64; SLOT_WORDS];
                if c.at.done.len() >= c.at.done.cap || c.at.cmds.try_pop(&mut slot) == RingStep::Blocked {
                    break;
                }
                // SAFETY: the driver mapped `arena_base..+arena_len` for this
                // context and attach checked the length equals what the context
                // reserved; no other reference to it lives across this call.
                let arena = unsafe { core::slice::from_raw_parts_mut(c.at.arena_base as *mut u8, c.at.arena_len) };
                let done = serve_one(&mut self.backend, &mut c.slice, arena, &slot, &mut now_ns);
                let ring = if cfg!(feature = "isolate-canary") { first.unwrap_or(c.at.done) } else { c.at.done };
                if let RingStep::DoneWake { addr } = ring.try_push(&done.to_slot()) {
                    wake(addr);
                }
                served += 1;
            }
        }
        served
    }
}
