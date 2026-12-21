// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which CPUs hold an overflow stack: every possible CPU, or the boot stops.

use core::sync::atomic::{AtomicUsize, Ordering};

use azos_percpu::CpuMask;

/// Hands every CPU of `cpus` a stack top from `next_top`; `Err(cpu)` names the first one left without
/// (no stack to give, or no slot for its id). A CPU stored here but not in `cpus` stays 0.
pub fn provision(
    cpus: &CpuMask, tops: &[AtomicUsize], mut next_top: impl FnMut() -> Option<usize>,
) -> Result<(), usize> {
    for cpu in cpus.iter() {
        let given = tops.get(cpu).and_then(|slot| next_top().map(|top| (slot, top)));
        match given {
            Some((slot, top)) => slot.store(top, Ordering::Release),
            None if cfg!(all(test, feature = "kstack-ovf-open-canary")) => {}
            None => return Err(cpu),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cpus(ids: &[usize]) -> CpuMask {
        let mut m = CpuMask::EMPTY;
        for &c in ids {
            assert!(m.set(c));
        }
        m
    }

    fn table<const N: usize>() -> [AtomicUsize; N] {
        [const { AtomicUsize::new(0) }; N]
    }

    fn seen<const N: usize>(t: &[AtomicUsize; N]) -> [usize; N] {
        core::array::from_fn(|i| t[i].load(Ordering::Relaxed))
    }

    const _: () = assert!(azos_percpu::NR_CPUS >= 2);

    #[test]
    fn each_cpu_has_own_stack() {
        let t = table::<3>();
        let mut next = 0x1000;
        let r = provision(&cpus(&[0, 1]), &t, || { next += 0x1000; Some(next) });
        assert_eq!(r, Ok(()));
        assert_eq!(seen(&t), [0x2000, 0x3000, 0]);
    }

    #[test]
    fn cpu_without_stack_is_refused() {
        let t = table::<2>();
        let mut calls = 0;
        let r = provision(&cpus(&[0, 1]), &t, || { calls += 1; (calls != 2).then_some(0x8000) });
        assert_eq!(r, Err(1));
        assert_eq!(seen(&t), [0x8000, 0]);
    }

    #[test]
    fn cpu_past_table_is_refused() {
        let t = table::<1>();
        let mut calls = 0;
        let r = provision(&cpus(&[0, 1]), &t, || { calls += 1; Some(0x8000) });
        assert_eq!(r, Err(1));
        assert_eq!((seen(&t), calls), ([0x8000], 1));
    }

    #[test]
    fn boot_cpu_failure_is_refused() {
        let t = table::<2>();
        assert_eq!(provision(&cpus(&[0, 1]), &t, || None), Err(0));
        assert_eq!(seen(&t), [0, 0]);
    }
}
