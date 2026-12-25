// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One interrupt route made of several: vector `v` is delivered to CPU `v`, where the consumer of receive queue `v` runs, and the last
//! one, the transmit ring's, to CPU 0.

use azos_drv_base::kit_irq::MsiRoute;

/// Up to `N` vectors, each on the route `make` gives for its CPU.
pub struct PerCpu<R, F, const N: usize> {
    make: F,
    routes: [Option<R>; N],
}

impl<R: MsiRoute, F: FnMut(usize) -> R, const N: usize> PerCpu<R, F, N> {
    pub fn new(make: F) -> Self {
        PerCpu { make, routes: [const { None }; N] }
    }

    fn of(&self, vec: u16) -> Option<&R> {
        self.routes.get(vec as usize)?.as_ref()
    }
}

impl<R: MsiRoute, F: FnMut(usize) -> R, const N: usize> MsiRoute for PerCpu<R, F, N> {
    /// All of them or none: a CPU no message reaches gives back what the others took.
    fn prepare(&mut self, n: u16) -> bool {
        if n as usize > N {
            return false;
        }
        for v in 0..n as usize {
            let mut r = (self.make)(if v + 1 == n as usize { 0 } else { v });
            if !r.prepare(1) {
                self.release_quiesced(&|_| ());
                return false;
            }
            self.routes[v] = Some(r);
        }
        true
    }

    fn release_quiesced(&mut self, disarm: &dyn Fn(u32)) {
        for mut r in self.routes.iter_mut().filter_map(Option::take) {
            r.release_quiesced(disarm);
        }
    }

    fn target(&self, vec: u16) -> (u64, u32) {
        self.of(vec).map_or((0, 0), |r| r.target(0))
    }

    fn delivered(&self, vec: u16) -> u64 {
        self.of(vec).map_or(0, |r| r.delivered(0))
    }

    fn isr_token(&self, vec: u16) -> u32 {
        self.of(vec).map_or(u32::MAX, |r| r.isr_token(0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct One<'a> {
        cpu: usize,
        out: &'a RefCell<Vec<usize>>,
        dead: usize,
    }

    impl MsiRoute for One<'_> {
        fn prepare(&mut self, n: u16) -> bool {
            assert_eq!(n, 1);
            if self.cpu == self.dead {
                return false;
            }
            self.out.borrow_mut().push(self.cpu);
            true
        }
        fn release_quiesced(&mut self, disarm: &dyn Fn(u32)) {
            disarm(self.isr_token(0));
            self.out.borrow_mut().retain(|&c| c != self.cpu);
        }
        fn target(&self, _vec: u16) -> (u64, u32) {
            (0x1000 * (self.cpu as u64 + 1), 40 + self.cpu as u32)
        }
        fn delivered(&self, _vec: u16) -> u64 {
            0
        }
    }

    #[test]
    fn vectors_follow_their_cpus() {
        let out = RefCell::new(Vec::new());
        let mut r = PerCpu::<_, _, 4>::new(|cpu| One { cpu, out: &out, dead: 9 });
        assert!(!r.prepare(5), "more than it holds");
        assert!(r.prepare(4));
        assert_eq!(*out.borrow(), [0, 1, 2, 0], "the last one is CPU 0's");
        assert_eq!((r.target(2), r.isr_token(1)), ((0x3000, 42), 41));
        let told = RefCell::new(Vec::new());
        r.release_quiesced(&|t| told.borrow_mut().push(t));
        assert!(out.borrow().is_empty());
        assert_eq!(*told.borrow(), [40, 41, 42, 40], "each vector is told as it goes back");
        assert_eq!((r.target(3), r.isr_token(3)), ((0, 0), u32::MAX), "given back");
    }

    /// Drop the release in `prepare` and CPU 0 and CPU 1 keep a vector nobody uses.
    #[test]
    fn unreachable_cpu_gives_all_back() {
        let out = RefCell::new(Vec::new());
        let mut r = PerCpu::<_, _, 4>::new(|cpu| One { cpu, out: &out, dead: 2 });
        assert!(!r.prepare(4));
        assert!(out.borrow().is_empty());
        assert!(r.prepare(3), "fewer still go");
        assert_eq!(*out.borrow(), [0, 1, 0]);
    }
}
