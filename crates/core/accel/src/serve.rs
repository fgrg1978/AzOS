// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::backend::Backend;
use crate::exec::serve_one;
use crate::job::{code, Completion};
use crate::ledger::{reason, Ledger, Lease, Limits, Refusal, Request, Slice};
use crate::SLOT_WORDS;
use azos_decision::ProvenanceRecord;
use azos_rings::region::{RingStep, SpscSlots};
use core::sync::atomic::AtomicU8;

pub const BATCH: usize = 8;

#[derive(Clone, Copy)]
pub struct Attach {
    pub domain: u32,
    pub mem_bytes: u64,
    pub slice_us: u32,
    pub cmds: SpscSlots<'static, SLOT_WORDS>,
    pub done: SpscSlots<'static, SLOT_WORDS>,
    /// The memory jobs read and write: the client touches it only between a completion and its next submit.
    pub arena: &'static [AtomicU8],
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
    max_dim: u32,
    ctx: [Option<Context>; N],
}

impl<B: Backend, const N: usize> Server<B, N> {
    pub fn new(backend: B, mut lim: Limits) -> Self {
        if !cfg!(feature = "device-mem-canary") {
            lim.device_mem_bytes = lim.device_mem_bytes.min(backend.memory_bytes());
        }
        Self { ledger: Ledger::new(B::ID, lim), period_us: lim.period_us, max_dim: lim.max_dim, ctx: [const { None }; N], backend }
    }

    /// The arena must be exactly what the context reserved: a client cannot reserve
    /// little and map much.
    pub fn attach(&mut self, at: Attach, mut sink: impl FnMut(ProvenanceRecord)) -> Result<usize, Refusal> {
        let req = Request { domain: at.domain, mem_bytes: at.mem_bytes, slice_us: at.slice_us };
        if !cfg!(feature = "arena-canary") && at.arena.len() as u64 != at.mem_bytes {
            // A reservation over its cap is refused for that first.
            let r = match self.ledger.admit(&req) {
                Ok(lease) => {
                    self.ledger.release(lease);
                    Refusal { domain: at.domain, reason: reason::ARENA, need: at.arena.len() as u64, free: at.mem_bytes }
                }
                Err(r) => r,
            };
            sink(r.record(B::ID));
            return Err(r);
        }
        let lease = self.ledger.admit_recorded(&req, sink)?;
        let Some(i) = self.ctx.iter().position(|c| c.is_none()) else {
            self.ledger.release(lease);
            return Err(Refusal { domain: at.domain, reason: reason::CONTEXTS, need: 1, free: 0 });
        };
        self.ctx[i] = Some(Context { slice: Slice::new(self.period_us, lease.slice_us()), lease, at });
        Ok(i)
    }

    /// Releases the context and returns the number of refusals that could not be posted.
    #[must_use]
    pub fn detach(&mut self, i: usize, wake: impl FnMut(usize)) -> usize {
        let Some(c) = self.ctx.get_mut(i).and_then(Option::take) else { return 0 };
        let mut wake = wake;
        let mut lost = 0usize;
        let mut slot = [0u64; SLOT_WORDS];
        while c.at.cmds.try_pop(&mut slot) != RingStep::Blocked {
            let done = Completion { tag: slot[0], code: code::REFUSED, latency_us: 0, charged_us: 0 };
            match c.at.done.try_push(&done.to_slot()) {
                RingStep::DoneWake { addr } => wake(addr),
                RingStep::Done => {},
                RingStep::Blocked => lost = lost.saturating_add(1),
            }
        }
        self.ledger.release(c.lease);
        lost
    }

    /// A context whose completion ring is full is not served until its client drains
    /// it, so no completion is ever dropped.
    pub fn poll(&mut self, mut now_ns: impl FnMut() -> u64, mut wake: impl FnMut(usize)) -> usize {
        let mut served = 0;
        let first = self.ctx.iter().flatten().next().map(|f| f.at.done);
        for i in 0..N {
            for _ in 0..BATCH {
                let Some(c) = self.ctx[i].as_mut() else { break };
                let mut slot = [0u64; SLOT_WORDS];
                if c.at.done.len() >= c.at.done.cap() || c.at.cmds.try_pop(&mut slot) == RingStep::Blocked {
                    break;
                }
                // SAFETY: the bytes of the context's arena, writable through a shared reference. A job is on the ring, so the
                // client does not touch them until `try_push` below publishes the completion.
                let arena = unsafe { core::slice::from_raw_parts_mut(c.at.arena.as_ptr() as *mut u8, c.at.arena.len()) };
                let done = serve_one(&mut self.backend, &mut c.slice, self.max_dim, arena, &slot, &mut now_ns);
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
