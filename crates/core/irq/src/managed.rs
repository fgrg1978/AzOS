// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Managed affinity: a device with one queue per CPU has one message vector per queue, and each vector belongs on its queue's CPU. While
//! that CPU is offline, or the signed topology isolates it for real-time work (`[sched] isolcpus`), the vector lands on another CPU of the
//! same device's set, and it goes home when the CPU is back. When the device has no CPU left that may take one, the vector is held masked
//! at the device and the queue is polled: an isolated CPU never takes an interrupt because nothing else was left.
//!
//! The driver's side is one function per vector, [`Vector::point`]. It masks the vector at the device while it changes the message.

use azos_decision::numbers::{record_msi_vector, MsiWhy};
use azos_decision::Verdict;
use azos_percpu::{AtomicCpuMask, CpuMask};
use azos_sync::SpinLock;

/// Vectors managed at once (Kconfig `IRQ_MANAGED_VECTORS`).
pub const MAX_VECTORS: usize = azos_limits::IRQ_MANAGED_VECTORS;

/// One queue's vector.
#[derive(Clone, Copy)]
pub struct Vector {
    /// The descriptor its handler is registered under ([`crate::desc::index`]).
    pub desc: u32,
    /// The device: its vectors fill in for each other's CPUs, which are the ones its DMA domain lets it signal.
    pub device: u32,
    /// The CPU of the queue.
    pub home: u32,
    pub arg: u32,
    /// `point(arg, cpu)`: land on `cpu` from now on, or on none. `false` leaves the vector where it was. Called with interrupts off and
    /// the table held.
    pub point: fn(u32, Option<u32>) -> bool,
}

#[derive(Clone, Copy)]
struct Entry {
    vector: Vector,
    at: Option<u32>,
}

/// What one pass over the table did.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Settled {
    pub moved: usize,
    /// Held masked: no CPU of their device may take them.
    pub shut: usize,
    /// The device or the controller would not change them.
    pub refused: usize,
}

pub struct Table<const N: usize> {
    entries: [Option<Entry>; N],
}

impl<const N: usize> Table<N> {
    pub const fn new() -> Self {
        Table { entries: [None; N] }
    }

    /// Manage `vector`, which lands on `at` now. `false` when the table is full.
    pub fn add(&mut self, vector: Vector, at: u32) -> bool {
        let Some(slot) = self.entries.iter_mut().find(|e| e.is_none()) else { return false };
        *slot = Some(Entry { vector, at: Some(at) });
        true
    }

    /// Forget the vectors of `device`: its driver has given them back.
    pub fn remove(&mut self, device: u32) {
        self.entries.iter_mut().filter(|e| e.is_some_and(|e| e.vector.device == device)).for_each(|e| *e = None);
    }

    /// Where the vector of descriptor `desc` lands, `Some(None)` when it is shut.
    pub fn at(&self, desc: u32) -> Option<Option<u32>> {
        self.entries.iter().flatten().find(|e| e.vector.desc == desc).map(|e| e.at)
    }

    /// Put every vector where it belongs with the CPUs of `allowed`: home, or spread over its device's other CPUs. `each` is told of every
    /// vector that changed, with the CPU it left and the one it went to.
    pub fn settle(&mut self, allowed: &CpuMask, mut each: impl FnMut(&Vector, Option<u32>, Option<u32>)) -> Settled {
        let mut out = Settled::default();
        for i in 0..N {
            let Some(e) = self.entries[i] else { continue };
            let to = self.place(i, &e.vector, allowed);
            if to == e.at {
                continue;
            }
            if !(e.vector.point)(e.vector.arg, to) {
                out.refused += 1;
                continue;
            }
            if let Some(slot) = &mut self.entries[i] {
                slot.at = to;
            }
            match to {
                Some(_) => out.moved += 1,
                None => out.shut += 1,
            }
            each(&e.vector, e.at, to);
        }
        out
    }

    /// The CPU of entry `i`: its home, else the device's allowed CPUs in turn, so its displaced vectors do not pile up on one.
    fn place(&self, i: usize, v: &Vector, allowed: &CpuMask) -> Option<u32> {
        if allowed.test(v.home as usize) {
            return Some(v.home);
        }
        let mut pool = CpuMask::EMPTY;
        let mut turn = 0;
        for (k, e) in self.entries.iter().enumerate() {
            let Some(e) = e.as_ref().filter(|e| e.vector.device == v.device) else { continue };
            if allowed.test(e.vector.home as usize) {
                pool.set(e.vector.home as usize);
            } else if k < i {
                turn += 1;
            }
        }
        let n = pool.weight();
        if n == 0 { None } else { pool.iter().nth(turn % n).map(|c| c as u32) }
    }
}

impl<const N: usize> Default for Table<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// The CPUs that may take a device's interrupt: online, not isolated, and not the one `leaving`.
pub fn housekeeping(online: &CpuMask, isolated: &CpuMask, leaving: Option<usize>) -> CpuMask {
    let mut set = if cfg!(feature = "managed-irq-isolated-canary") { *online } else { online.and_not(isolated) };
    if let Some(cpu) = leaving {
        set.clear(cpu);
    }
    set
}

static TABLE: SpinLock<Table<MAX_VECTORS>> = SpinLock::new(Table::new());
static ISOLATED: AtomicCpuMask = AtomicCpuMask::new();
/// CPUs with a vector the table had no room for.
static FIXED: AtomicCpuMask = AtomicCpuMask::new();

/// Manage `vector`, which lands on `at` now. `false`: the table is full, the vector stays on `at`, and `at` stays online for it.
pub fn manage(vector: Vector, at: u32) -> bool {
    let managed = TABLE.lock_irqsave().add(vector, at);
    if !managed {
        FIXED.set(at as usize);
    }
    managed
}

/// Forget the vectors of `device`.
pub fn unmanage(device: u32) {
    TABLE.lock_irqsave().remove(device);
}

/// The topology's isolated CPUs. It takes effect at the next [`settle_online`], the first of which is when every CPU has started: before
/// that an isolated boot CPU is the only one there is.
pub fn isolate(cpus: &CpuMask) {
    ISOLATED.store(cpus);
}

/// The online CPUs changed: every vector whose CPU may take it goes home, every other one finds another CPU.
pub fn settle_online() -> Settled {
    settle(None)
}

/// `cpu` is about to stop, and this runs on it: its vectors leave. A message it was sent before that and never took would be lost with
/// it, so each of their handlers runs once here.
pub fn cpu_down(cpu: usize) -> Settled {
    let mut out = settle(Some(cpu));
    out.refused += usize::from(FIXED.test(cpu));
    out
}

fn settle(leaving: Option<usize>) -> Settled {
    let mut left = [0u32; MAX_VECTORS];
    let mut shut = [0u32; MAX_VECTORS];
    let (mut n, mut s) = (0, 0);
    let out = {
        // The online mask is read under the hold: a CPU that starts sets its own controller up and settles, the CPU that starts it sets
        // the mask and settles, and the later of the two sees both.
        let mut table = TABLE.lock_irqsave();
        let allowed = housekeeping(&azos_percpu::online(), &ISOLATED.load(), leaving);
        table.settle(&allowed, |v, from, to| {
            if from.is_some() && from == leaving.map(|c| c as u32) {
                left[n] = v.desc;
                n += 1;
            }
            if to.is_none() {
                shut[s] = v.desc;
                s += 1;
            }
        })
    };
    for &desc in &left[..n] {
        let _ = crate::desc::DESCS.dispatch(desc);
    }
    for &desc in &shut[..s] {
        record_msi_vector(Verdict::Refuse, 0, desc, 0, MsiWhy::NoHousekeeping);
    }
    out
}

/// Forget every vector and the isolated CPUs. Host suites only.
#[cfg(not(target_os = "none"))]
pub fn reset_for_host_tests() {
    *TABLE.lock_irqsave() = Table::new();
    ISOLATED.store(&CpuMask::EMPTY);
    FIXED.store(&CpuMask::EMPTY);
}
