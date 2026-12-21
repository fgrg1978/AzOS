// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The key slot: a 256-bit key behind a busy flag that is tried, never waited for, and a generation stamp.
//!
//! A caller that finds the slot busy (an interrupt on the same CPU, a migrated task) takes its own slow
//! path instead of spinning on a holder it may have interrupted.
//!
//! A draw wipes the key it came from, the block's state and the subkey, and scrubs the stack once
//! ([`scrub_stack`]). A moved `Subkey` can leave a copy in an earlier frame, which nothing here reaches.

use core::sync::atomic::{AtomicBool, Ordering};

use crate::atomic64::Atomic64;
use crate::chacha::block_raw;
use crate::{scrub_stack, wipe, KEY_BYTES};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Miss {
    Busy,
    Stale,
}

/// Keeps neighboring CPUs' slots on separate 64-byte cache lines.
#[repr(align(64))]
pub struct Slot {
    busy: AtomicBool,
    live: AtomicBool,
    gen: Atomic64,
    key: [Atomic64; KEY_BYTES / 8],
}

pub struct Subkey([u8; KEY_BYTES]);

impl Slot {
    pub const fn new() -> Self {
        Self {
            busy: AtomicBool::new(false),
            live: AtomicBool::new(false),
            gen: Atomic64::new(0),
            key: [const { Atomic64::new(0) }; KEY_BYTES / 8],
        }
    }

    fn try_hold(&self) -> bool {
        !self.busy.swap(true, Ordering::Acquire)
    }

    fn release(&self) {
        self.busy.store(false, Ordering::Release);
    }

    fn load_gen(&self) -> u64 {
        self.gen.load(Ordering::Relaxed)
    }

    fn store_gen(&self, gen: u64) {
        self.gen.store(gen, Ordering::Relaxed);
    }

    fn load_key(&self) -> [u8; KEY_BYTES] {
        let mut k = [0u8; KEY_BYTES];
        for (c, w) in k.chunks_exact_mut(8).zip(&self.key) {
            c.copy_from_slice(&w.load(Ordering::Relaxed).to_le_bytes());
        }
        k
    }

    fn store_key(&self, k: &[u8]) {
        for (w, c) in self.key.iter().zip(k.chunks_exact(8)) {
            w.store(u64::from_le_bytes(c.try_into().unwrap()), Ordering::Relaxed);
        }
    }

    /// Keys the slot for `gen`; `false` (nothing changed) when it is busy.
    pub fn install(&self, key: &[u8; KEY_BYTES], gen: u64) -> bool {
        let Some(mut slot) = self.try_lock() else { return false };
        slot.install(key, gen);
        true
    }

    /// Moves a live key to `gen` without changing it; `false` when busy.
    pub fn restamp(&self, gen: u64) -> bool {
        if !self.try_hold() {
            return false;
        }
        self.store_gen(gen);
        self.release();
        true
    }

    /// Whether the slot holds a key (a hint: `subkey` checks again under the busy flag).
    pub fn is_live(&self) -> bool {
        self.live.load(Ordering::Relaxed)
    }

    /// The generation the key is for; `None` when the slot holds no key or is busy.
    pub fn generation(&self) -> Option<u64> {
        if !self.try_hold() {
            return None;
        }
        let g = self.is_live().then(|| self.load_gen());
        self.release();
        g
    }

    /// Erases the key.
    pub fn wipe(&self) -> bool {
        if !self.try_hold() {
            return false;
        }
        self.store_key(&[0; KEY_BYTES]);
        self.live.store(false, Ordering::Relaxed);
        self.release();
        true
    }

    /// One draw: a block on the key of generation `gen`; the first half is the new key, the second is handed out.
    pub fn subkey(&self, gen: u64) -> Result<Subkey, Miss> {
        let mut slot = self.try_lock().ok_or(Miss::Busy)?;
        let r = if slot.generation() == Some(gen) { Ok(slot.subkey()) } else { Err(Miss::Stale) };
        drop(slot);
        scrub_stack();
        r
    }

    pub(super) fn try_lock(&self) -> Option<Held<'_>> {
        self.try_hold().then(|| Held(self))
    }
}

pub(super) struct Held<'a>(&'a Slot);

impl Drop for Held<'_> {
    fn drop(&mut self) {
        self.0.release();
    }
}

impl Held<'_> {
    pub(super) fn install(&mut self, key: &[u8; KEY_BYTES], gen: u64) {
        self.0.store_key(key);
        self.0.store_gen(gen);
        self.0.live.store(true, Ordering::Relaxed);
    }

    pub(super) fn generation(&self) -> Option<u64> {
        self.0.is_live().then(|| self.0.load_gen())
    }

    pub(super) fn subkey(&mut self) -> Subkey {
        let mut key = self.0.load_key();
        let mut out = block_raw(&key, 0, &[0; 12]);
        if !cfg!(feature = "canary-key-kept") {
            self.0.store_key(&out[..KEY_BYTES]);
        }
        let mut sub = [0u8; KEY_BYTES];
        sub.copy_from_slice(&out[KEY_BYTES..]);
        wipe(&mut key);
        wipe(&mut out);
        Subkey(sub)
    }
}

impl Default for Slot {
    fn default() -> Self {
        Self::new()
    }
}

impl Subkey {
    /// Wraps a key drawn some other way (the kernel's slow path hands one out of the base key).
    pub fn from_bytes(key: [u8; KEY_BYTES]) -> Self {
        Subkey(key)
    }

    /// Short draws use the subkey directly. Longer draws keep it private as the stream key.
    pub fn expand(self, out: &mut [u8]) {
        if out.len() <= KEY_BYTES {
            out.copy_from_slice(&self.0[..out.len()]);
        } else {
            self.stream(out);
        }
        scrub_stack();
    }

    fn stream(&self, out: &mut [u8]) {
        for (idx, chunk) in out.chunks_mut(64).enumerate() {
            let idx = idx as u64;
            let mut nonce = [0u8; 12];
            nonce[..4].copy_from_slice(&((idx >> 32) as u32).to_le_bytes());
            let mut b = block_raw(&self.0, idx as u32, &nonce);
            chunk.copy_from_slice(&b[..chunk.len()]);
            wipe(&mut b);
        }
    }
}

impl Drop for Subkey {
    fn drop(&mut self) {
        if !cfg!(feature = "canary-subkey-kept") {
            wipe(&mut self.0);
        }
    }
}
