// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! No interrupt handler runs on the waiter, so only its lock wait can ack. Canary: `--features spin-service-canary` (the wait loop skips the service): CPU 1 never acks and `a_masked_lock_waiter_acks_the_holders_shootdown` fails on its first assertion.

#[cfg(test)]
mod tests {
    use crate::x86_paging::tlb::{self, LocalFlush};
    use azos_arch_api::spin::tas_slow32;
    use azos_arch_api::SpinWait;
    use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    static SERIAL: Mutex<()> = Mutex::new(());

    const ROOT: usize = 0x1234_5000;
    const VA: usize = 0x7f00_0000_3000;

    fn cpus(ids: &[usize]) -> azos_percpu::CpuMask {
        let mut m = azos_percpu::CpuMask::EMPTY;
        for &c in ids {
            assert!(m.set(c), "CPU {c} is past NR_CPUS");
        }
        m
    }

    struct MaskedCpu {
        cpu: usize,
        flushes: Arc<Mutex<Vec<LocalFlush>>>,
    }

    impl SpinWait for MaskedCpu {
        fn wait_service(&self) {
            let flushes = &self.flushes;
            tlb::serve_with(self.cpu, |f| flushes.lock().unwrap().push(f));
        }
    }

    fn acked_within(d: Duration) -> bool {
        let t = Instant::now();
        while !tlb::pending().is_empty() {
            if t.elapsed() > d {
                return false;
            }
            std::hint::spin_loop();
        }
        true
    }

    #[test]
    fn a_masked_lock_waiter_acks_the_holders_shootdown() {
        let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let word = Arc::new(AtomicU32::new(1)); // held by CPU 0
        let in_wait = Arc::new(AtomicUsize::new(0));
        let flushes = Arc::new(Mutex::new(Vec::new()));
        let waiter = {
            let (word, in_wait, flushes) = (word.clone(), in_wait.clone(), flushes.clone());
            std::thread::spawn(move || {
                in_wait.store(1, Ordering::Release);
                tas_slow32(&MaskedCpu { cpu: 1, flushes }, &word);
                in_wait.store(2, Ordering::Release);
            })
        };
        while in_wait.load(Ordering::Acquire) == 0 {
            std::hint::spin_loop();
        }
        // Past the relaxed polls, into the waits that serve.
        std::thread::sleep(Duration::from_millis(20));
        tlb::post(&cpus(&[1]), ROOT, VA, 4096);
        let acked = acked_within(Duration::from_secs(5));
        // The lock goes back either way, so a red run does not leave a
        // spinning thread behind; the verdict is taken after.
        word.store(0, Ordering::Release);
        waiter.join().unwrap();
        if !acked {
            // Clear the request the waiter never served, for the next test.
            tlb::serve_with(1, |_| ());
        }
        assert!(acked, "the masked lock waiter never acked the holder's shootdown: deadlock");
        assert_eq!(in_wait.load(Ordering::Acquire), 2, "the waiter took the lock once it was released");
        assert_eq!(word.load(Ordering::Acquire), 1, "the waiter holds the word");
        assert_eq!(*flushes.lock().unwrap(), vec![LocalFlush::Pages { start: VA, pages: 1 }],
            "one flush, of the page the request named");
    }

    #[test]
    fn a_waiter_acks_only_its_own_bit_once() {
        let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let mut seen = Vec::new();
        tlb::post(&cpus(&[1, 2]), ROOT, VA, 2 * 4096);
        assert_eq!(tlb::serve_with(3, |f| seen.push(f)), None, "CPU 3 was not asked");
        assert_eq!(tlb::serve_with(1, |f| seen.push(f)), Some(LocalFlush::Pages { start: VA, pages: 2 }));
        assert_eq!(tlb::pending(), cpus(&[2]), "CPU 2 has not flushed yet");
        assert_eq!(tlb::serve_with(1, |f| seen.push(f)), None, "served once");
        assert_eq!(tlb::serve_with(2, |f| seen.push(f)), Some(LocalFlush::Pages { start: VA, pages: 2 }));
        assert!(tlb::pending().is_empty());
        assert_eq!(seen.len(), 2);
    }

    // The IPI path's serialization is its `iretq`, so an empty request asks for no flush.
    #[test]
    fn the_empty_request_is_an_empty_page_run() {
        let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        tlb::post(&cpus(&[1]), usize::MAX, 0, 0);
        assert_eq!(tlb::serve_with(1, |_| ()), Some(LocalFlush::Pages { start: 0, pages: 0 }));
        assert!(tlb::pending().is_empty());
    }

    /// CPUs past the first word of the request find and clear their own bit only.
    #[test]
    fn wide_cpus_ack_own_bit() {
        type Wide = azos_percpu::CpuSet<3, 192>;
        let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let pending = azos_percpu::AtomicCpuSet::<3, 192>::new();
        let mut asked = Wide::EMPTY;
        for c in [64, 130] {
            asked.set(c);
        }
        tlb::post_in(&pending, &asked, ROOT, VA, 4096);
        for idle in [0, 2, 63, 66, 191] {
            assert_eq!(tlb::serve_in(&pending, idle, |_| ()), None, "CPU {idle} was not asked");
        }
        assert_eq!(tlb::serve_in(&pending, 64, |_| ()), Some(LocalFlush::Pages { start: VA, pages: 1 }));
        assert_eq!(pending.load().iter().collect::<Vec<_>>(), [130], "CPU 130 has not flushed yet");
        assert!(tlb::serve_in(&pending, 130, |_| ()).is_some());
        assert!(pending.load().is_empty());
    }
}
