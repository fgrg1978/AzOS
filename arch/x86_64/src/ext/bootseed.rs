// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Seed bytes the loader handed over, held from `limine_prepare` until the entropy pool takes them once.

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

pub const MAX: usize = 64;
const WORDS: usize = MAX.div_ceil(8);

static BYTES: [AtomicU64; WORDS] = [const { AtomicU64::new(0) }; WORDS];
static LEN: AtomicUsize = AtomicUsize::new(0);

/// Boot CPU, before any other reader. Bytes past [`MAX`] are dropped.
pub fn store(seed: &[u8]) {
    let n = seed.len().min(MAX);
    for (i, w) in BYTES.iter().enumerate() {
        let mut word = [0u8; 8];
        let lo = i * 8;
        if lo < n {
            let hi = (lo + 8).min(n);
            word[..hi - lo].copy_from_slice(&seed[lo..hi]);
        }
        w.store(u64::from_le_bytes(word), Ordering::Relaxed);
    }
    LEN.store(n, Ordering::Release);
}

/// Copies the stored bytes to `out` and zeroes them here. A second call returns 0.
pub fn take(out: &mut [u8]) -> usize {
    let stored = LEN.swap(0, Ordering::Acquire);
    if stored == 0 {
        return 0;
    }
    let n = stored.min(out.len());
    for (i, w) in BYTES.iter().enumerate() {
        let word = w.swap(0, Ordering::Relaxed).to_le_bytes();
        let lo = i * 8;
        if lo < n {
            let hi = (lo + 8).min(n);
            out[lo..hi].copy_from_slice(&word[..hi - lo]);
        }
    }
    n
}

/// The stored words, for the host test that nothing stays behind after [`take`].
#[cfg(test)]
pub fn residue() -> [u64; WORDS] {
    core::array::from_fn(|i| BYTES[i].load(Ordering::Relaxed))
}
