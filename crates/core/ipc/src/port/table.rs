// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A port's source table: the entries every port carries, then chunks of [`CHUNK`] entries it draws from a machine pool as it binds more. Binding takes a chunk, so growth never happens in a post. The port's lock guards the table; a chunk's own lock is a leaf under it.

use super::{PortSource, PortSourceKind, EMPTY_SRC, PORT_MAX_SOURCES, PORT_SOURCES_CAP};
use azos_sync::SpinLock;
#[cfg(test)]
use core::sync::atomic::{AtomicUsize, Ordering};

/// Entries in one pool chunk.
pub const CHUNK: usize = 16;
/// Chunks one port may hold on top of its own entries.
pub const PORT_CHUNKS: usize = (PORT_SOURCES_CAP - PORT_MAX_SOURCES).div_ceil(CHUNK);
/// Chunks in the machine's pool (Kconfig `PORT_SOURCE_CHUNKS`).
pub const POOL_CHUNKS: usize = azos_limits::PORT_SOURCE_CHUNKS;
/// Chunks one Domain may hold at once, never more than the pool (Kconfig `PORT_DOMAIN_CHUNKS`): one Domain cannot empty the pool.
pub const DOMAIN_CHUNKS: usize = if azos_limits::PORT_DOMAIN_CHUNKS < POOL_CHUNKS { azos_limits::PORT_DOMAIN_CHUNKS } else { POOL_CHUNKS };
const _: () = assert!(POOL_CHUNKS < u16::MAX as usize);
const _: () = assert!(PORT_SOURCES_CAP < u16::MAX as usize);

/// What a chunk charged to no Domain (the kernel's own binds, bill 0) is recorded under: a share of the pool like a Domain's.
const KERNEL: u32 = u32::MAX;

/// The ids of the chunks nobody holds (every chunk in it is empty), and the Domain each chunk in use is charged to ([`KERNEL`] for none), 0 for a free one.
struct Free {
    ids: [u16; POOL_CHUNKS],
    owner: [u32; POOL_CHUNKS],
    top: usize,
}

impl Free {
    const fn full() -> Self {
        let mut ids = [0u16; POOL_CHUNKS];
        let mut i = 0;
        while i < POOL_CHUNKS {
            ids[i] = i as u16;
            i += 1;
        }
        Self { ids, owner: [0; POOL_CHUNKS], top: POOL_CHUNKS }
    }

    fn give(&mut self, id: u16) {
        self.owner[id as usize] = 0;
        let t = self.top;
        self.ids[t] = id;
        self.top = t + 1;
    }
}

static FREE: SpinLock<Free> = SpinLock::new(Free::full());
static MEM: [SpinLock<[PortSource; CHUNK]>; POOL_CHUNKS] = [const { SpinLock::new([EMPTY_SRC; CHUNK]) }; POOL_CHUNKS];

/// Entries read since the last reset: the cost a take or a wait must not grow with the table (host tests).
#[cfg(test)]
static VISITS: AtomicUsize = AtomicUsize::new(0);

#[cfg(test)]
pub fn visits() -> usize {
    VISITS.load(Ordering::Relaxed)
}

#[inline(always)]
fn visit() {
    #[cfg(test)]
    VISITS.fetch_add(1, Ordering::Relaxed);
}

/// The entries of one port, in the index space its links name: `0..PORT_MAX_SOURCES` inline, then each held chunk in turn.
pub struct SourceTable {
    inline: [PortSource; PORT_MAX_SOURCES],
    chunks: [u16; PORT_CHUNKS],
    held: u16,
}

impl SourceTable {
    pub const fn empty() -> Self {
        Self { inline: [EMPTY_SRC; PORT_MAX_SOURCES], chunks: [0; PORT_CHUNKS], held: 0 }
    }

    /// One past the last index a scan visits: the inline entries and those of the chunks held, never past the port's ceiling.
    pub fn limit(&self) -> usize {
        let n = PORT_MAX_SOURCES + self.held as usize * CHUNK;
        if n > PORT_SOURCES_CAP {
            PORT_SOURCES_CAP
        } else {
            n
        }
    }

    /// Copy of entry `i`; an empty one past the chunks held.
    pub fn get(&self, i: usize) -> PortSource {
        visit();
        if i < PORT_MAX_SOURCES {
            return self.inline[i];
        }
        let k = i - PORT_MAX_SOURCES;
        let c = k / CHUNK;
        if c >= self.held as usize {
            return EMPTY_SRC;
        }
        let g = MEM[self.chunks[c] as usize].lock_irqsave();
        g[k % CHUNK]
    }

    /// Store entry `i`; nothing past the chunks held.
    pub fn put(&mut self, i: usize, s: PortSource) {
        if i < PORT_MAX_SOURCES {
            self.inline[i] = s;
            return;
        }
        let k = i - PORT_MAX_SOURCES;
        let c = k / CHUNK;
        if c < self.held as usize {
            let mut g = MEM[self.chunks[c] as usize].lock_irqsave();
            g[k % CHUNK] = s;
        }
    }

    /// Change entry `i` in place.
    pub fn edit(&mut self, i: usize, f: impl FnOnce(&mut PortSource)) {
        let mut s = self.get(i);
        f(&mut s);
        self.put(i, s);
    }

    /// The first index at or after `from` whose entry satisfies `pred`.
    pub fn next_match(&self, from: usize, mut pred: impl FnMut(&PortSource) -> bool) -> Option<usize> {
        let end = self.limit();
        let mut i = from;
        while i < end {
            if i < PORT_MAX_SOURCES {
                visit();
                if pred(&self.inline[i]) {
                    return Some(i);
                }
                i += 1;
                continue;
            }
            let c = (i - PORT_MAX_SOURCES) / CHUNK;
            let first = PORT_MAX_SOURCES + c * CHUNK;
            let last = if first + CHUNK < end { first + CHUNK } else { end };
            let g = MEM[self.chunks[c] as usize].lock_irqsave();
            for j in i..last {
                visit();
                if pred(&g[j - first]) {
                    return Some(j);
                }
            }
            i = last;
        }
        None
    }

    /// The first index whose entry satisfies `pred`.
    pub fn position(&self, pred: impl FnMut(&PortSource) -> bool) -> Option<usize> {
        self.next_match(0, pred)
    }

    /// How many entries satisfy `pred`.
    pub fn count(&self, mut pred: impl FnMut(&PortSource) -> bool) -> usize {
        let mut n = 0;
        let mut from = 0;
        while let Some(i) = self.next_match(from, &mut pred) {
            n += 1;
            from = i + 1;
        }
        n
    }

    /// Take one chunk from the pool for this port, charged to Domain `bill` (0: the kernel's own share, which is bounded like a Domain's). `false` when the port is at its ceiling, the charged side already holds [`DOMAIN_CHUNKS`] or the pool is empty; the pool is not touched then.
    pub fn grow(&mut self, bill: u32) -> bool {
        let n = self.held as usize;
        if n >= PORT_CHUNKS || PORT_MAX_SOURCES + n * CHUNK >= PORT_SOURCES_CAP {
            return false;
        }
        let side = if bill == 0 { KERNEL } else { bill };
        let id = {
            let mut f = FREE.lock_irqsave();
            if f.top == 0 || f.owner.iter().filter(|&&o| o == side).count() >= DOMAIN_CHUNKS {
                return false;
            }
            let t = f.top - 1;
            f.top = t;
            let id = f.ids[t];
            f.owner[id as usize] = side;
            id
        };
        self.chunks[n] = id;
        self.held += 1;
        true
    }

    /// Give back the last chunks while they hold no entry.
    pub fn trim(&mut self) {
        while self.held > 0 {
            let c = self.held as usize - 1;
            let id = self.chunks[c];
            let empty = {
                let g = MEM[id as usize].lock_irqsave();
                g.iter().all(|s| s.kind == PortSourceKind::None)
            };
            if !empty {
                return;
            }
            self.held -= 1;
            FREE.lock_irqsave().give(id);
        }
    }

    /// Give back every chunk, emptied.
    pub fn release_all(&mut self) {
        while self.held > 0 {
            let c = self.held as usize - 1;
            let id = self.chunks[c];
            *MEM[id as usize].lock_irqsave() = [EMPTY_SRC; CHUNK];
            self.held -= 1;
            FREE.lock_irqsave().give(id);
        }
    }

    /// Chunks this port holds.
    pub fn chunks_held(&self) -> usize {
        self.held as usize
    }
}

/// Chunks nobody holds.
pub fn pool_free() -> usize {
    FREE.lock_irqsave().top
}

/// Every chunk back in the pool, emptied (host tests).
#[cfg(test)]
pub fn reset_pool() {
    *FREE.lock_irqsave() = Free::full();
    for m in MEM.iter() {
        *m.lock_irqsave() = [EMPTY_SRC; CHUNK];
    }
}
