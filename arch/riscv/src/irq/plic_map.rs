// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which PLIC context is each CPU's supervisor one: the device tree's map, or
//! QEMU `virt`'s layout without one, cached per logical CPU so the interrupt
//! path reads one word. Pure; `tests/host/arch-tests` pulls it in with
//! `#[path]`.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

/// A CPU whose context was not looked up yet.
pub const UNRESOLVED: u32 = 0;
/// A CPU whose hart has no S-mode context (the JH7110's S7 monitor core).
pub const NO_CONTEXT: u32 = u32::MAX;
/// An unused pair (0, so the table is zero-initialised); a used one carries
/// [`USED`].
const EMPTY: u64 = 0;
const USED: u64 = 1 << 16;

/// `H` harts of the device tree's map, `C` logical CPUs of the cache.
pub struct ContextMap<const H: usize, const C: usize> {
    /// `(hart id << 32) | USED | context`, [`EMPTY`] past the last pair.
    pairs: [AtomicU64; H],
    /// Whether [`Self::configure`] gave a map.
    configured: AtomicBool,
    /// Each CPU's context plus one, or [`UNRESOLVED`] / [`NO_CONTEXT`].
    cpu: [AtomicU32; C],
}

impl<const H: usize, const C: usize> ContextMap<H, C> {
    pub const fn new() -> Self {
        Self {
            pairs: [const { AtomicU64::new(EMPTY) }; H],
            configured: AtomicBool::new(false),
            cpu: [const { AtomicU32::new(UNRESOLVED) }; C],
        }
    }

    /// Take the `(hart id, S-mode context)` pairs of the PLIC's
    /// `interrupts-extended` (those past `H` are dropped) and forget every CPU's
    /// cached context.
    pub fn configure(&self, s_contexts: &[(u32, u16)]) {
        for (slot, &(hart, ctx)) in self.pairs.iter().zip(s_contexts) {
            let word = if cfg!(feature = "plic-context-map-canary") { EMPTY } else { (hart as u64) << 32 | USED | ctx as u64 };
            slot.store(word, Ordering::Relaxed);
        }
        for slot in self.pairs.iter().skip(s_contexts.len()) {
            slot.store(EMPTY, Ordering::Relaxed);
        }
        for c in &self.cpu {
            c.store(UNRESOLVED, Ordering::Relaxed);
        }
        self.configured.store(true, Ordering::Release);
    }

    /// `cpu`'s cached word: [`UNRESOLVED`], [`NO_CONTEXT`] (also for a CPU
    /// past the cache), or the context plus one.
    #[inline(always)]
    pub fn cached(&self, cpu: u32) -> u32 {
        self.cpu.get(cpu as usize).map_or(NO_CONTEXT, |c| c.load(Ordering::Relaxed))
    }

    /// Look up `cpu`'s context from its `hart` id (`None`: not known yet, and
    /// nothing is cached) and cache the answer. Without a map, QEMU `virt`'s:
    /// an M-mode then an S-mode context per hart, `2*hart + 1`.
    pub fn resolve(&self, cpu: u32, hart: Option<usize>) -> Option<usize> {
        let hart = hart?;
        let ctx = if self.configured.load(Ordering::Acquire) {
            self.pairs
                .iter()
                .map(|e| e.load(Ordering::Relaxed))
                .take_while(|&e| e != EMPTY)
                .find(|&e| (e >> 32) as usize == hart)
                .map(|e| (e & 0xFFFF) as usize)
        } else {
            Some(hart * 2 + 1)
        };
        if let Some(c) = self.cpu.get(cpu as usize) {
            c.store(ctx.map_or(NO_CONTEXT, |x| x as u32 + 1), Ordering::Relaxed);
        }
        ctx
    }
}
