// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The two pure halves of `DOMAIN_MODULE_VERIFY` / `DOMAIN_MODULE_MAP_X`
//! (`module_ops.rs`): the verdict on a module against the build-time digest
//! table, and the live-token table (which task holds which one-shot token).
//! No lock and no kernel call, so `tests/host/syscall-tests` pulls this file
//! in with `#[path]`; `module_ops.rs` keeps the tokens under its own spin lock.
//!
//! The token table is sized by Kconfig `LX_MODULE_TOKENS`.

/// What the digest table (`MODULE_SHA256`, generated into the kernel image
/// by `tools/build/module_hashes.py`) says about a module the server hands in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The name has a row and the bytes hash to that row's digest.
    Listed,
    /// The name has a row, but the bytes are not the ones the build hashed.
    DigestNotInTable,
    /// No row has this name: a module outside the table. There is no second
    /// list, key or manifest that could admit it; the only way in is a kernel
    /// rebuilt with the module in the table.
    NoEntry,
}

/// The verdict on module `name` whose file bytes hash to `digest`. The name
/// must equal a row's name exactly (no prefix, no case folding), and the
/// digest is compared only with that row's: a module outside the table cannot
/// borrow the digest of a listed one.
pub fn verdict(table: &[(&str, [u8; 32])], name: &[u8], digest: &[u8; 32]) -> Verdict {
    match table.iter().find(|(n, _)| n.as_bytes() == name) {
        Some((_, d)) if d == digest => Verdict::Listed,
        Some(_) => Verdict::DigestNotInTable,
        // Host canary, never in a real build: a name with no row is admitted,
        // which is what a second root of trust would make true.
        None if cfg!(feature = "module-unlisted-canary") => Verdict::Listed,
        None => Verdict::NoEntry,
    }
}

/// Index of the row named `name` (the position `verdict` judged).
pub fn row_of(table: &[(&str, [u8; 32])], name: &[u8]) -> Option<usize> {
    table.iter().position(|(n, _)| n.as_bytes() == name)
}

/// One live token: the task it is bound to, its nonce, how many pages it
/// allows to become executable, and the digest-table row of the module it
/// verified (what `DOMAIN_MODULE_MAP_X` compares the relocated text with).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Slot {
    pub live: bool,
    pub tid: u32,
    pub nonce: u32,
    pub max_pages: usize,
    pub row: usize,
}

pub const EMPTY: Slot = Slot { live: false, tid: 0, nonce: 0, max_pages: 0, row: 0 };

/// `N` token slots.
pub struct Tokens<const N: usize> {
    slots: [Slot; N],
}

impl<const N: usize> Tokens<N> {
    pub const fn new() -> Self {
        Self { slots: [EMPTY; N] }
    }

    /// Grant `tid` a token. A task's previous unused token is replaced, not
    /// stacked; else the first free slot; else one is evicted, chosen by the
    /// nonce (its owner just gets `Refused` at MAP_X and verifies again).
    /// Returns the slot index (0-based).
    pub fn grant(&mut self, tid: u32, nonce: u32, max_pages: usize, row: usize) -> usize {
        let i = self.slots.iter().position(|s| s.live && s.tid == tid)
            .or_else(|| self.slots.iter().position(|s| !s.live))
            // Rotates through the slots as the nonce advances.
            .unwrap_or((nonce >> 1) as usize % N);
        self.slots[i] = Slot { live: true, tid, nonce, max_pages, row };
        i
    }

    /// Consume the token in 1-based `slot` if it is live and bound to `tid`
    /// with `nonce`: one attempt per verification, whatever the caller does
    /// next. Returns the pages it allows and the module's table row.
    pub fn take(&mut self, slot: usize, tid: u32, nonce: u32) -> Option<(usize, usize)> {
        if slot == 0 || slot > N {
            return None;
        }
        let s = &mut self.slots[slot - 1];
        if !s.live || s.tid != tid || s.nonce != nonce {
            return None;
        }
        s.live = false;
        Some((s.max_pages, s.row))
    }

    /// Task `tid` has exited: drop every token bound to it, so a dead task
    /// does not hold a slot until some later grant evicts it, and a reused
    /// TID never inherits a token. Returns how many were dropped.
    pub fn release_all(&mut self, tid: u32) -> usize {
        if cfg!(feature = "module-token-leak-canary") {
            return 0;
        }
        let mut n = 0;
        for s in self.slots.iter_mut() {
            if s.live && s.tid == tid {
                *s = EMPTY;
                n += 1;
            }
        }
        n
    }

    /// Live tokens bound to `tid`.
    pub fn live_of(&self, tid: u32) -> usize {
        self.slots.iter().filter(|s| s.live && s.tid == tid).count()
    }
}
