// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host tests for `azos_drv_api`. The crate is `no_std`, so they run here.

/// **Canary.** Map `(true, Err(Unsupported))` to `Durable` in `Durability::of` (`!matches!(flush, Err(e) if e != Unsupported)`): `an_unsupported_flush_is_not_durable` goes red.
#[cfg(test)]
mod durability_tests {
    use azos_drv_api::block::{Durability, FlushError};

    #[test]
    fn a_confirmed_flush_is_durable() {
        assert_eq!(Durability::of(true, Ok(())), Durability::Durable);
    }

    #[test]
    fn an_unsupported_flush_is_not_durable() {
        assert_eq!(Durability::of(true, Err(FlushError::Unsupported)), Durability::Unconfirmed);
        assert_ne!(Durability::of(true, Err(FlushError::Unsupported)), Durability::Durable);
    }

    #[test]
    fn a_failed_write_or_flush_is_a_failure() {
        assert_eq!(Durability::of(true, Err(FlushError::Io)), Durability::Failed);
        assert_eq!(Durability::of(false, Ok(())), Durability::Failed);
        assert_eq!(Durability::of(false, Err(FlushError::Unsupported)), Durability::Failed);
    }
}

#[cfg(test)]
mod block_badge_tests {
    use azos_devif::block::PARTS;
    use azos_drv_api::block::partition_of_badge;

    #[test]
    fn badge_n_plus_one_is_partition_n() {
        assert_eq!(partition_of_badge(1), Some(0));
        assert_eq!(partition_of_badge(PARTS), Some(PARTS - 1));
    }

    #[test]
    fn the_whole_medium_and_a_badge_past_the_table_name_no_partition() {
        assert_eq!(partition_of_badge(0), None);
        assert_eq!(partition_of_badge(PARTS + 1), None);
        assert_eq!(partition_of_badge(u32::MAX), None);
    }
}

/// One timeout resets the device. The next latches it dead.
#[cfg(test)]
mod recovery_tests {
    use azos_drv_api::block::StallClock;
    use azos_drv_api::recovery::{set_sink, Action, Class, Recovery, TxWatch, Verdict};
    use std::cell::RefCell;

    thread_local! {
        static RECORDS: RefCell<Vec<(Class, Action, u64, u64)>> = const { RefCell::new(Vec::new()) };
    }

    fn sink(c: Class, device: &'static str, a: Action, detail: u64, waited_ms: u64) {
        assert_eq!(device, "fake", "the record names another device");
        RECORDS.with(|r| r.borrow_mut().push((c, a, detail, waited_ms)));
    }

    fn records() -> Vec<(Class, Action, u64, u64)> {
        RECORDS.with(|r| r.borrow().clone())
    }

    struct FakeDev {
        policy: Recovery,
        wedged: bool,
        stays_wedged: bool,
        resets: u32,
    }

    impl FakeDev {
        fn new(budget: u8) -> Self {
            FakeDev { policy: Recovery::new(Class::Block, "fake", budget), wedged: false, stays_wedged: false, resets: 0 }
        }
        fn command(&mut self, sector: u64) -> Result<(), &'static str> {
            if self.policy.dead() {
                return Err("dead");
            }
            if !self.wedged {
                return Ok(());
            }
            match self.policy.timed_out(sector, 500) {
                Verdict::Reset => {
                    self.resets += 1;
                    self.wedged = self.stays_wedged;
                    self.policy.reset_done(!self.wedged, sector, 500);
                }
                Verdict::Latch => {}
                Verdict::Handled => {}
            }
            Err("timeout")
        }
    }

    /// Canary: build the policy with no reset (`Recovery::new(_, 0)`) or make `timed_out` latch at once: the second command finds the device dead.
    #[test]
    fn a_device_that_times_out_once_is_reset_and_carries_on() {
        set_sink(sink);
        let mut d = FakeDev::new(1);
        d.wedged = true;
        assert_eq!(d.command(40), Err("timeout"));
        assert_eq!(d.resets, 1);
        assert!(d.policy.live());
        assert_eq!(d.command(41), Ok(()));
        assert_eq!(records(), vec![(Class::Block, Action::Reset, 40, 500)]);
    }

    /// Canary: drop the `spent` test in `timed_out` (it resets again).
    #[test]
    fn a_device_that_times_out_twice_is_latched_dead_and_recorded() {
        set_sink(sink);
        let mut d = FakeDev::new(1);
        d.wedged = true;
        assert_eq!(d.command(1), Err("timeout"));
        d.wedged = true;
        assert_eq!(d.command(2), Err("timeout"));
        assert_eq!(d.resets, 1, "reset twice");
        assert!(d.policy.dead());
        assert_eq!(d.command(3), Err("dead"));
        assert_eq!(records(), vec![(Class::Block, Action::Reset, 1, 500), (Class::Block, Action::Latched, 2, 500)]);
    }

    #[test]
    fn the_budget_counts_resets_per_boot() {
        set_sink(sink);
        let mut d = FakeDev::new(0);
        d.wedged = true;
        assert_eq!(d.command(9), Err("timeout"));
        assert!(d.policy.dead());
        assert_eq!(d.resets, 0);
        let mut d = FakeDev::new(2);
        for s in 0..3 {
            d.wedged = true;
            assert_eq!(d.command(s), Err("timeout"));
        }
        assert_eq!((d.resets, d.policy.resets()), (2, 2));
        assert!(d.policy.dead());
        let r = records();
        assert_eq!(r.iter().filter(|e| e.1 == Action::Reset).count(), 2, "{r:?}");
        assert_eq!(r.iter().filter(|e| e.1 == Action::Latched).count(), 2, "{r:?}");
    }

    #[test]
    fn a_reset_that_does_not_bring_the_device_back_latches_dead() {
        set_sink(sink);
        let mut d = FakeDev::new(1);
        d.wedged = true;
        d.stays_wedged = true;
        assert_eq!(d.command(5), Err("timeout"));
        assert!(d.policy.dead());
        assert_eq!(records(), vec![(Class::Block, Action::ResetFailed, 5, 500)]);
    }

    /// Canary: let `timed_out` act in `RESETTING` (CAS from any state).
    #[test]
    fn a_reset_in_progress_is_handled_once_and_a_latch_is_final() {
        set_sink(sink);
        let p = Recovery::new(Class::Net, "fake", 1);
        assert_eq!(p.timed_out(3, 10), Verdict::Reset);
        assert!(p.resetting() && !p.live() && !p.dead());
        assert_eq!(p.timed_out(3, 10), Verdict::Handled);
        p.reset_done(true, 3, 10);
        assert!(p.live());
        assert!(p.latch());
        assert!(!p.latch(), "only the first latch is the one that latched");
        assert_eq!(p.timed_out(4, 10), Verdict::Handled);
        assert_eq!(records(), vec![(Class::Net, Action::Reset, 3, 10)]);
    }

    #[test]
    fn one_of_many_racing_callers_gets_the_reset() {
        let p = std::sync::Arc::new(Recovery::new(Class::Block, "fake", 1));
        let hs: Vec<_> = (0..8)
            .map(|_| {
                let p = p.clone();
                std::thread::spawn(move || p.timed_out(0, 0))
            })
            .collect();
        let v: Vec<Verdict> = hs.into_iter().map(|h| h.join().unwrap()).collect();
        assert_eq!(v.iter().filter(|&&x| x == Verdict::Reset).count(), 1, "{v:?}");
        assert_eq!(v.iter().filter(|&&x| x == Verdict::Handled).count(), 7, "{v:?}");
    }

    /// Canary: restart the clock in `reclaimed` only when the ring empties (a busy, moving ring then expires).
    #[test]
    fn the_tx_watch_expires_only_on_a_ring_that_does_not_move() {
        let stall = StallClock::new();
        let gap = 50;
        let mut w = TxWatch::new();
        stall.observe(1000, gap);
        assert!(!w.expired(&stall, 1000, 100), "an idle ring");
        w.published(1000, stall.credit());
        w.published(1020, stall.credit());
        stall.observe(1040, gap);
        assert!(!w.expired(&stall, 1040, 100));
        // A reclaim at 1080 restarts the clock.
        stall.observe(1080, gap);
        w.reclaimed(1080, stall.credit(), 1, 1);
        stall.observe(1120, gap);
        assert!(!w.expired(&stall, 1150, 100), "a ring that moved was declared wedged");
        stall.observe(1170, gap);
        assert!(w.expired(&stall, 1180, 100), "a ring that stopped moving was not");
        assert_eq!(w.waited(1180), 100);
        // An empty ring stops the clock.
        w.reclaimed(1180, stall.credit(), 1, 0);
        assert!(!w.expired(&stall, 9000, 100));
        // A 400-tick guest stall is credited.
        stall.observe(2000, gap);
        w.published(2000, stall.credit());
        stall.observe(2400, gap);
        assert!(!w.expired(&stall, 2400, 100), "the guest's stop was counted against the ring");
        stall.observe(2450, gap);
        assert!(!w.expired(&stall, 2450, 100));
        stall.observe(2490, gap);
        stall.observe(2510, gap);
        assert!(w.expired(&stall, 2510, 100), "the ring's own 100 ticks after the stop were not counted");
    }
}
