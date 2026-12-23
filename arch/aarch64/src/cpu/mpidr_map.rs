// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Logical CPU index to `MPIDR_EL1`, for CPUs below `N`.

use core::sync::atomic::{AtomicU64, Ordering};

use azos_percpu::AtomicCpuSet;

pub struct MpidrMap<const W: usize, const N: usize> {
    raw: [AtomicU64; N],
    known: AtomicCpuSet<W, N>,
}

impl<const W: usize, const N: usize> MpidrMap<W, N> {
    pub const fn new() -> Self {
        Self { raw: [const { AtomicU64::new(0) }; N], known: AtomicCpuSet::new() }
    }

    /// A CPU at or past `N` is ignored. The value is stored before the known bit is published.
    pub fn note(&self, cpu: usize, raw: u64) {
        if let Some(slot) = self.raw.get(cpu) {
            slot.store(raw, Ordering::Relaxed);
            self.known.set(cpu);
        }
    }

    pub fn get(&self, cpu: usize) -> Option<u64> {
        self.known.test(cpu).then(|| self.raw[cpu].load(Ordering::Relaxed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpus_past_64_read_back() {
        let m = MpidrMap::<3, 192>::new();
        m.note(64, 0x100);
        m.note(130, 0x8_0002);
        m.note(191, 0x3f);
        assert_eq!(m.get(64), Some(0x100));
        assert_eq!(m.get(130), Some(0x8_0002));
        assert_eq!(m.get(191), Some(0x3f));
        assert_eq!(m.get(0), None);
        assert_eq!(m.get(2), None);
        m.note(0, 0x8000_0000);
        assert_eq!(m.get(0), Some(0x8000_0000));
        assert_eq!(m.get(64), Some(0x100));
    }

    #[test]
    fn cpu_at_n_is_ignored() {
        let m = MpidrMap::<3, 192>::new();
        m.note(192, 7);
        assert_eq!(m.get(192), None);
        assert_eq!(m.get(0), None);
        assert_eq!(m.get(191), None);
    }

    #[test]
    fn unnoted_cpu_reads_none() {
        let m = MpidrMap::<3, 192>::new();
        m.note(1, 0);
        assert_eq!(m.get(1), Some(0));
        assert_eq!(m.get(65), None);
    }
}
