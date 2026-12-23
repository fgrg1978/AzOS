// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A per-thread cache in front of the shared heap, so the common malloc and free of a small chunk take no lock. Two magazines per small class: `loaded` holds chunks the heap handed over and `freed` holds chunks the thread gave back. A freed chunk never feeds `loaded`: it goes to the heap, and so through its quarantine, in a batch, which keeps the delay before reuse.
//! The hardening stays whole. A chunk changes header state on entering either magazine, so a second free of it, from any thread, is a double free. The header checksum, the state, the class and the geometry are checked when a chunk leaves a magazine, and poison is checked when a chunk is allocated. A free whose pointer is not inside a block this thread knows takes the locked path, where the mapping table decides.

use crate::chunk::poison;
use crate::engine::{class_for, hdr_read, hdr_write, CacheParams, Heap, Sys, HDR, POISON_SPAN, SLOT, ST_ALLOC, ST_CACHED};
#[cfg(not(feature = "tcache-exit-canary"))]
use crate::{chunk::poison_gap, engine::{poison_len, Fault}};

/// Chunks one magazine holds.
pub const MAG: usize = 16;
/// Largest slot a magazine serves; bigger chunks always take the lock.
pub const CACHE_SLOT_MAX: usize = 1024;
/// Classes below this index have a magazine.
pub const CACHED_CLASSES: usize = 19;
const KNOWN: usize = 64;
const GRAIN: u32 = 14;

const _: () = assert!(SLOT[CACHED_CLASSES - 1] == CACHE_SLOT_MAX && SLOT[CACHED_CLASSES] > CACHE_SLOT_MAX);

/// Lock-guarded access to the one heap of the process.
pub trait Shared<S: Sys, const MAPS: usize, const QN: usize> {
    fn locked<R>(&self, f: impl FnOnce(&mut Heap<S, MAPS, QN>) -> R) -> R;
}

#[derive(Clone, Copy)]
struct Mag {
    n: usize,
    p: [usize; MAG],
}

const NO_MAG: Mag = Mag { n: 0, p: [0; MAG] };

#[derive(Clone, Copy)]
struct Known {
    base: usize,
    len: usize,
    class: u8,
}

const NO_BLOCK: Known = Known { base: 0, len: 0, class: 0 };

fn find(known: &[Known; KNOWN], a: usize) -> Option<Known> {
    let k = known[(a >> GRAIN) % KNOWN];
    (k.len != 0 && a >= k.base && a - k.base < k.len).then_some(k)
}

fn learn(known: &mut [Known; KNOWN], (base, len, class): (usize, usize, u8)) {
    let k = Known { base, len, class };
    let (first, last) = (base >> GRAIN, (base + len - 1) >> GRAIN);
    for g in first..=last.min(first + KNOWN - 1) {
        known[g % KNOWN] = k;
    }
}

/// One thread's cache. Only its thread touches it.
pub struct TCache {
    params: Option<CacheParams>,
    ceiling: usize,
    held: usize,
    loaded: [Mag; CACHED_CLASSES],
    freed: [Mag; CACHED_CLASSES],
    known: [Known; KNOWN],
}

impl TCache {
    /// `ceiling` is the most slot bytes the cache retains; 0 turns it off.
    pub const fn new(ceiling: usize) -> TCache {
        TCache {
            params: None,
            ceiling,
            held: 0,
            loaded: [NO_MAG; CACHED_CLASSES],
            freed: [NO_MAG; CACHED_CLASSES],
            known: [NO_BLOCK; KNOWN],
        }
    }

    /// Slot bytes retained now.
    pub fn held(&self) -> usize {
        self.held
    }

    pub fn alloc<S: Sys, const M: usize, const Q: usize>(
        &mut self,
        w: &impl Shared<S, M, Q>,
        size: usize,
        align: usize,
    ) -> *mut u8 {
        if align != 0 && align <= HDR && align.is_power_of_two() && size <= CACHE_SLOT_MAX - HDR {
            if let Some(c) = class_for(HDR + size).filter(|&c| c < CACHED_CLASSES && SLOT[c] <= self.ceiling) {
                if let Some(p) = self.take(w, c, size) {
                    return p as *mut u8;
                }
            }
        }
        w.locked(|h| h.alloc(size, align))
    }

    fn take<S: Sys, const M: usize, const Q: usize>(
        &mut self,
        w: &impl Shared<S, M, Q>,
        c: usize,
        size: usize,
    ) -> Option<usize> {
        if self.loaded[c].n == 0 && !self.refill(w, c) {
            return None;
        }
        let par = self.params?;
        let m = &mut self.loaded[c];
        let p = m.p[m.n - 1];
        #[cfg(not(feature = "tcache-exit-canary"))]
        {
            if let Some((kind, at)) = exit_fault(par, c, p) {
                w.locked(|h| -> () { h.cache_fault(kind, at) });
            }
        }
        m.n -= 1;
        self.held -= SLOT[c];
        hdr_write(par.key, p, size, c as u8, ST_ALLOC, 0);
        Some(p)
    }

    fn refill<S: Sys, const M: usize, const Q: usize>(&mut self, w: &impl Shared<S, M, Q>, c: usize) -> bool {
        let want = (MAG / 2).min(self.ceiling.saturating_sub(self.held) / SLOT[c]);
        if want == 0 {
            return false;
        }
        let mut buf = [0usize; MAG];
        let (params, known) = (&mut self.params, &mut self.known);
        let got = w.locked(|h| {
            let Some(par) = h.cache_params() else { return 0 };
            *params = Some(par);
            let got = h.cache_refill(c, &mut buf[..want]);
            for &p in &buf[..got] {
                if find(known, p).is_none() {
                    if let Some(b) = h.block_of(p) {
                        learn(known, b);
                    }
                }
            }
            got
        });
        self.loaded[c].p[..got].copy_from_slice(&buf[..got]);
        self.loaded[c].n = got;
        self.held += got * SLOT[c];
        got != 0
    }

    /// `size` is checked against the chunk's header when the caller knows it.
    pub fn free<S: Sys, const M: usize, const Q: usize>(
        &mut self,
        w: &impl Shared<S, M, Q>,
        p: *mut u8,
        size: Option<usize>,
    ) {
        let a = p as usize;
        if a == 0 {
            return;
        }
        if let Some((c, h_size)) = self.cacheable(a, size) {
            let s = SLOT[c];
            if self.freed[c].n == MAG || self.held + s > self.ceiling {
                self.drain(w, c);
            }
            if self.held + s <= self.ceiling {
                self.push(c, a, h_size);
                return;
            }
        }
        let block = w.locked(|h| {
            let block = h.block_of(a);
            h.free(p, size);
            block
        });
        if let Some(b) = block {
            learn(&mut self.known, b);
        }
    }

    fn cacheable(&self, a: usize, size: Option<usize>) -> Option<(usize, usize)> {
        let par = self.params?;
        if a % HDR != 0 {
            return None;
        }
        let k = find(&self.known, a)?;
        let c = k.class as usize;
        if c >= CACHED_CLASSES || a - k.base < HDR {
            return None;
        }
        // `a` lies in a small block, and a small block stays mapped.
        let h = hdr_read(par.key, a)?;
        #[cfg(not(feature = "tcache-no-check-canary"))]
        {
            if h.state != ST_ALLOC {
                return None;
            }
        }
        let (s, b) = (SLOT[c], a - HDR);
        let sound = h.class == k.class
            && h.front == 0
            && size.map_or(true, |n| n == h.size)
            && (b - k.base) % s == 0
            && b + s <= k.base + k.len / s * s
            && h.size + HDR <= s;
        sound.then_some((c, h.size))
    }

    fn push(&mut self, c: usize, a: usize, size: usize) {
        let Some(par) = self.params else { return };
        let s = SLOT[c];
        if par.poison {
            let n = ((s - HDR).min(POISON_SPAN)) & !7;
            poison(a, n);
        }
        hdr_write(par.key, a, size, c as u8, ST_CACHED, 0);
        let m = &mut self.freed[c];
        m.p[m.n] = a;
        m.n += 1;
        self.held += s;
    }

    fn drain<S: Sys, const M: usize, const Q: usize>(&mut self, w: &impl Shared<S, M, Q>, c: usize) {
        let m = &mut self.freed[c];
        let n = m.n;
        if n == 0 {
            return;
        }
        let chunks = &m.p[..n];
        w.locked(|h| {
            for &p in chunks {
                h.cache_free(p);
            }
        });
        m.n = 0;
        self.held -= n * SLOT[c];
    }

    /// At thread exit: give every chunk back to the heap.
    pub fn flush<S: Sys, const M: usize, const Q: usize>(&mut self, w: &impl Shared<S, M, Q>) {
        for c in 0..CACHED_CLASSES {
            self.drain(w, c);
            let m = &mut self.loaded[c];
            let n = m.n;
            if n != 0 {
                let chunks = &m.p[..n];
                w.locked(|h| {
                    for &p in chunks {
                        h.cache_return(p);
                    }
                });
                m.n = 0;
                self.held -= n * SLOT[c];
            }
        }
    }
}

#[cfg(not(feature = "tcache-exit-canary"))]
fn exit_fault(par: CacheParams, c: usize, p: usize) -> Option<(Fault, usize)> {
    // `p` came from the heap's refill: a chunk of a block that stays mapped.
    let Some(h) = hdr_read(par.key, p) else { return Some((Fault::HeaderCorrupt, p)) };
    if h.class != c as u8 {
        return Some((Fault::HeaderCorrupt, p));
    }
    if h.state != ST_CACHED {
        return Some((Fault::FreelistCorrupt, p));
    }
    if par.poison {
        if let Some(at) = poison_gap(p + 8, poison_len(c)) {
            return Some((Fault::UseAfterFree, at));
        }
    }
    None
}
