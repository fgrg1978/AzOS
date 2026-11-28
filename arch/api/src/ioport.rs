// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! [`PORTS`] is 0 off x86_64, so the same code answers "no port space" without a `cfg`.
//! [`reserve`] runs before the first ring-3 row. A revoked range takes a new key, and the next switch loads it.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};

pub const PORTS: u32 = azos_limits::X86_IOPORT_BITMAP_PORTS as u32;

pub const RANGES: usize = azos_limits::X86_IOPORT_RANGES as usize;

/// Never 0, never reused.
static NEXT_KEY: AtomicU64 = AtomicU64::new(1);

/// Writers take `busy` with interrupts off. A switch reads with no lock.
/// The key is stored last. A switch that saw the old key loaded part of the old set, and key 0 is empty.
pub struct PortGrant {
    key: AtomicU64,
    n: AtomicU8,
    busy: AtomicBool,
    /// `first | last << 16`, the first `n` in use.
    ranges: [AtomicU32; RANGES],
    /// The table each range was granted from, so a revocation closes only its own.
    tables: [AtomicU32; RANGES],
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GrantFull {
    Full,
}

impl PortGrant {
    pub const fn new() -> Self {
        PortGrant {
            key: AtomicU64::new(0),
            n: AtomicU8::new(0),
            busy: AtomicBool::new(false),
            ranges: [const { AtomicU32::new(0) }; RANGES],
            tables: [const { AtomicU32::new(0) }; RANGES],
        }
    }

    fn write<R>(&self, f: impl FnOnce() -> R) -> R {
        while self.busy.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
            core::hint::spin_loop();
        }
        let r = f();
        self.busy.store(false, Ordering::Release);
        r
    }

    #[inline(always)]
    pub fn key(&self) -> u64 {
        self.key.load(Ordering::Acquire)
    }

    pub fn ranges(&self, out: &mut [(u16, u16); RANGES]) -> usize {
        let n = (self.n.load(Ordering::Relaxed) as usize).min(RANGES);
        for (o, r) in out.iter_mut().zip(&self.ranges[..n]) {
            let w = r.load(Ordering::Relaxed);
            *o = (w as u16, (w >> 16) as u16);
        }
        n
    }

    pub fn add(&self, first: u16, last: u16, table: u32) -> Result<bool, GrantFull> {
        self.write(|| {
            let n = (self.n.load(Ordering::Relaxed) as usize).min(RANGES);
            let covered = self.ranges[..n].iter().any(|r| {
                let w = r.load(Ordering::Relaxed);
                w as u16 <= first && last <= (w >> 16) as u16
            });
            if covered {
                return Ok(false);
            }
            if n == RANGES {
                return Err(GrantFull::Full);
            }
            self.tables[n].store(table, Ordering::Relaxed);
            self.ranges[n].store(first as u32 | (last as u32) << 16, Ordering::Relaxed);
            self.n.store(n as u8 + 1, Ordering::Relaxed);
            self.key.store(NEXT_KEY.fetch_add(1, Ordering::Relaxed), Ordering::Release);
            Ok(true)
        })
    }

    /// Kept ranges move down in place, so a switch mid-update never sees a port outside the old set.
    pub fn remove_within(&self, table: u32, first: u16, last: u16) -> bool {
        self.write(|| {
            let n = (self.n.load(Ordering::Relaxed) as usize).min(RANGES);
            let mut kept = 0;
            for i in 0..n {
                let w = self.ranges[i].load(Ordering::Relaxed);
                let t = self.tables[i].load(Ordering::Relaxed);
                if t == table && first <= w as u16 && (w >> 16) as u16 <= last {
                    continue;
                }
                self.ranges[kept].store(w, Ordering::Relaxed);
                self.tables[kept].store(t, Ordering::Relaxed);
                kept += 1;
            }
            if kept == n {
                return false;
            }
            self.n.store(kept as u8, Ordering::Relaxed);
            let key = if kept == 0 { 0 } else { NEXT_KEY.fetch_add(1, Ordering::Relaxed) };
            self.key.store(key, Ordering::Release);
            true
        })
    }

    pub fn clear(&self) {
        self.write(|| {
            self.key.store(0, Ordering::Release);
            self.n.store(0, Ordering::Relaxed);
        })
    }
}

impl Default for PortGrant {
    fn default() -> Self {
        Self::new()
    }
}

pub struct PortSet<const W: usize> {
    bits: [AtomicU32; W],
}

impl<const W: usize> PortSet<W> {
    pub const fn new() -> Self {
        PortSet { bits: [const { AtomicU32::new(0) }; W] }
    }

    pub fn insert(&self, first: u16, last: u16) {
        for port in first as usize..=last as usize {
            let Some(w) = self.bits.get(port / 32) else { break };
            w.fetch_or(1 << (port % 32), Ordering::Release);
        }
    }

    pub fn first_in(&self, first: u16, last: u16) -> Option<u16> {
        (first..=last).find(|&p| {
            let p = p as usize;
            self.bits.get(p / 32).is_some_and(|w| w.load(Ordering::Acquire) & 1 << (p % 32) != 0)
        })
    }
}

impl<const W: usize> Default for PortSet<W> {
    fn default() -> Self {
        Self::new()
    }
}

static KERNEL_PORTS: PortSet<{ (PORTS as usize).div_ceil(32) }> = PortSet::new();

/// Before the first ring-3 row. Never undone.
pub fn reserve(first: u16, last: u16) {
    KERNEL_PORTS.insert(first, last)
}

/// The 8237 pair and page registers. They aim a requester at memory below 16 MiB, and no IOMMU confines that.
pub const ISA_DMA_PORTS: [(u16, u16); 3] = [(0x00, 0x1f), (0x80, 0x9f), (0xc0, 0xdf)];

pub fn isa_dma_over(first: u16, last: u16) -> bool {
    ISA_DMA_PORTS.iter().any(|&(f, l)| f <= last && first <= l)
}

pub fn reserved(first: u16, last: u16) -> Option<u16> {
    KERNEL_PORTS.first_in(first, last)
}

/// Default is a no-op: riscv64 and aarch64 have no port space to load.
pub trait IoPorts: Send + Sync {
    /// `cpu` is the calling CPU, with interrupts off: the x86_64 body may run `ltr` on it.
    #[inline(always)]
    fn io_ports_load(&self, cpu: usize, grant: &PortGrant) {
        let _ = (cpu, grant);
    }
}
