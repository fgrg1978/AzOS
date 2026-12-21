// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Supervisor PLIC context for each CPU: the device tree's map, or QEMU
//! `virt` (`2 * hart + 1`) when there is no map. Cached so the interrupt
//! path reads one word.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

pub const UNRESOLVED: u32 = 0;
/// A CPU whose hart has no S-mode context (the JH7110's S7 monitor core).
pub const NO_CONTEXT: u32 = u32::MAX;
const EMPTY: u64 = 0;
const USED: u64 = 1 << 16;

pub struct ContextMap<const H: usize, const C: usize> {
    /// `(hart id << 32) | USED | context`, [`EMPTY`] past the last pair.
    pairs: [AtomicU64; H],
    configured: AtomicBool,
    /// Context plus one, or [`UNRESOLVED`] / [`NO_CONTEXT`].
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

    /// `(hart id, S-mode context)` pairs from `interrupts-extended`. Pairs
    /// past `H` are dropped. The per-CPU cache is cleared.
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

    /// [`UNRESOLVED`], [`NO_CONTEXT`] (also past the cache), or the context plus one.
    #[inline(always)]
    pub fn cached(&self, cpu: u32) -> u32 {
        self.cpu.get(cpu as usize).map_or(NO_CONTEXT, |c| c.load(Ordering::Relaxed))
    }

    /// `None` means the hart is not known yet, and nothing is cached. With no
    /// map, QEMU `virt` is an M-mode context then an S-mode one, `2 * hart + 1`.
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
