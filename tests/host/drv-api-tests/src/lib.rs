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

/// What a disk says it is goes before a person: nothing that is not plain text passes, and two disks never share a digest for a field that differs.
#[cfg(test)]
mod disk_name_tests {
    use azos_drv_api::block::{DiskId, DiskName, DiskPath, DiskTag, IdKind};

    /// Mutation: drop the printable test in `DiskId::serial` (an escape sequence reaches the trusted screen).
    #[test]
    fn serial_is_plain_text() {
        let id = DiskId::serial(b"  WD-12 34\0\0\0\0\0\0\0\0\0\0").unwrap();
        assert_eq!((id.kind(), id.as_bytes(), id.to_string().as_str()), (IdKind::Serial, &b"WD-12 34"[..], "serial WD-12 34"));
        assert_eq!(DiskId::serial(&[b' '; 20]), None);
        assert_eq!(DiskId::serial(&[0; 20]), None);
        assert_eq!(DiskId::serial(b"WD\x1b[2J              "), None);
        assert_eq!(DiskId::serial(b"WD\0hidden           "), None);
        assert_eq!(DiskId::serial(b"01234567890123456789").unwrap().as_bytes().len(), 20);
    }

    #[test]
    fn zero_wwn_is_none() {
        assert_eq!(DiskId::wwn(&[0x50, 0, 0xc5, 0, 1, 2, 3, 0xff]).unwrap().to_string(), "wwn 5000c500010203ff");
        assert_eq!(DiskId::wwn(&[0; 16]), None);
        assert_eq!(DiskId::wwn(&[1; 21]), None);
    }

    /// Mutation: leave the path out of `DiskName::digest`. Mutant `disk-digest-without-key`.
    #[test]
    fn every_field_moves_digest() {
        let (a, b) = (DiskId::serial(b"A                   ").unwrap(), DiskId::serial(b"B                   ").unwrap());
        let pci = |function, port| DiskPath::Pci { function, port };
        let usb = |controller, port, route| DiskPath::Usb { controller, port, route, unit: 0 };
        let second = DiskPath::Usb { controller: 0, port: 1, route: 0x18, unit: 1 };
        let names = [(pci(0x18, None), a), (pci(0x18, None), b), (pci(0x18, Some(0)), a), (pci(0x18, Some(1)), a), (pci(0x19, None), a), (DiskPath::Mmio(0x18), a),
            (usb(0, 1, 0x18), a), (second, a), (usb(1, 1, 0x18), a), (usb(0, 2, 0x18), a), (usb(0, 1, 0x19), a),
            (pci(0x18, None), DiskId::wwn(b"A").unwrap())];
        let mut digests: Vec<u64> = names.iter().map(|&(path, id)| DiskName { path, id }.digest(&[1, 2])).collect();
        digests.sort();
        digests.dedup();
        assert_eq!(digests.len(), names.len());
        // Two that share one under a key do not share one under the next.
        assert!(names.iter().all(|&(path, id)| !digests.contains(&DiskName { path, id }.digest(&[1, 3]))));
        // A person tells two disks with one serial number apart by it.
        let mut tags: Vec<String> = names.iter().map(|&(path, id)| DiskTag(DiskName { path, id }.digest(&[1, 2])).to_string()).collect();
        tags.sort();
        tags.dedup();
        assert_eq!((tags.len(), tags.iter().all(|t| t.len() == 8)), (names.len(), true));
        assert_eq!(pci(0x0118, Some(2)).to_string(), "pci 01:03.0 port 2");
        assert_eq!((usb(0, 3, 0).to_string(), usb(1, 2, 0x41).to_string()), ("usb 0 port 3".into(), "usb 1 port 2.1.4".into()));
        assert_eq!(second.to_string(), "usb 0 port 1.8.1 unit 1");
    }

    /// One number for a disk at every boot and in every build, and the one its records hold.
    #[test]
    fn records_name_disk_for_good() {
        let name = |serial: &[u8; 20]| DiskName { path: DiskPath::Pci { function: 0x18, port: None }, id: DiskId::serial(serial).unwrap() };
        let (a, b) = (name(b"A                   "), name(b"B                   "));
        assert_eq!(a.record_id(), 0x4384_6593_e041_1205);
        assert_ne!(a.record_id(), b.record_id());
        let kernel = include_str!("../../../../kernel/src/boot/install_target.rs");
        let record = &kernel[kernel.find("fn record(").expect("record")..];
        assert!(record.contains("let id = name.record_id();"));
    }
}

/// One timeout resets the device. The next latches it dead.
#[cfg(test)]
mod recovery_tests {
    use azos_drv_api::block::StallClock;
    use azos_drv_api::recovery::{set_sink, Action, Class, Latch, Recovery, TxWatch, Verdict};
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
        /// It comes back from a reset and still answers nothing.
        mute: bool,
        now_s: u32,
    }

    impl FakeDev {
        fn new(budget: u8) -> Self {
            Self::with(Recovery::new(Class::Block, "fake", budget, 0))
        }
        fn with(policy: Recovery) -> Self {
            FakeDev { policy, wedged: false, stays_wedged: false, resets: 0, mute: false, now_s: 0 }
        }
        fn command(&mut self, sector: u64) -> Result<(), &'static str> {
            if self.policy.dead() {
                return Err("dead");
            }
            if !self.wedged {
                self.policy.answered();
                return Ok(());
            }
            match self.policy.timed_out(sector, 500, self.now_s) {
                Verdict::Reset => {
                    self.resets += 1;
                    self.wedged = self.stays_wedged;
                    self.policy.reset_done(!self.wedged, sector, 500);
                    self.wedged |= self.mute;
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

    /// `Latch::ResetsInRow`, the rule of block devices. Canary `latch-after-one-canary`: the rule is the counted one.
    /// Mutation: let the count wrap in `timed_out` (it is 44 after 300 resets).
    #[test]
    fn a_disk_that_every_reset_cures_is_never_given_up() {
        set_sink(sink);
        let mut d = FakeDev::with(Recovery::with_latch(Class::Block, "fake", Latch::ResetsInRow(1)));
        for s in 0..300 {
            d.wedged = true;
            assert_eq!(d.command(s), Err("timeout"));
            assert!(d.policy.live(), "given up after {s} resets");
            assert_eq!(d.command(s), Ok(()));
        }
        assert_eq!((d.resets, d.policy.resets()), (300, 255));
        // One that does not come back is.
        (d.wedged, d.stays_wedged) = (true, true);
        assert_eq!(d.command(7), Err("timeout"));
        assert!(d.policy.dead());
        assert_eq!(records().last(), Some(&(Class::Block, Action::ResetFailed, 7, 500)));
    }

    /// A disk every reset cures is given up at the second timeout of a window where the build counts them, and never where it does
    /// not. **Mutant** `block-latch-spent-ignored`: red.
    // covers: CONFIG_BLK_LATCH_RESETS_SPENT test
    #[test]
    fn spent_resets_end_a_disk() {
        set_sink(sink);
        for (spent, dead) in [(true, true), (false, false)] {
            let mut d = FakeDev::with(Recovery::with_latch(Class::Block, "fake", Latch::of_blocks(spent, 1, 0, 1)));
            d.wedged = true;
            assert_eq!(d.command(1), Err("timeout"));
            assert_eq!(d.command(1), Ok(()));
            d.wedged = true;
            assert_eq!(d.command(2), Err("timeout"));
            assert_eq!(d.policy.dead(), dead, "spent: {spent}");
        }
    }

    /// Canary `latch-row-kept-canary`: a completed command does not set the count back (the third round latches early).
    /// Mutation: never latch on the count (a mute disk is reset for ever).
    #[test]
    fn a_disk_that_answers_only_its_resets_is_given_up() {
        set_sink(sink);
        let mut d = FakeDev::with(Recovery::with_latch(Class::Block, "fake", Latch::ResetsInRow(3)));
        for round in 0..3 {
            (d.wedged, d.mute) = (true, true);
            for _ in 0..3 {
                assert_eq!(d.command(1), Err("timeout"));
                assert!(d.policy.live(), "round {round}");
            }
            // One command completes: the count starts again.
            (d.wedged, d.mute) = (false, false);
            assert_eq!(d.command(1), Ok(()));
        }
        assert_eq!(d.resets, 9);
        (d.wedged, d.mute) = (true, true);
        for s in 0..4 {
            assert_eq!(d.command(s), Err("timeout"));
        }
        assert_eq!(d.resets, 12, "the fourth timeout in a row does not reset");
        assert!(d.policy.dead());
        assert_eq!(d.command(9), Err("dead"), "nobody waits for it any more");
        assert_eq!(records().last(), Some(&(Class::Block, Action::Latched, 3, 500)));
    }

    #[test]
    fn window_zero_counts_the_boot() {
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

    /// **Mutation.** Compare with `<=`, keep the newest instead of the oldest out, or ignore `interval`.
    #[test]
    fn window_moves_with_the_clock() {
        let (mut at, mut n) = ([0u64; 3], 0u8);
        let mut ask = |most, interval, now| azos_common::window::charge(&mut at, &mut n, most, interval, now);
        assert_eq!(ask(0, 10, 0), None);
        assert_eq!((ask(2, 10, 0), ask(2, 10, 4), ask(2, 10, 9)), (Some(1), Some(2), None));
        assert_eq!(ask(2, 10, 10), Some(2), "the one at 0 is out");
        assert_eq!(ask(2, 10, 13), None);
        assert_eq!(ask(2, 10, 100), Some(1));
        assert_eq!((ask(9, u64::MAX, 1 << 40), ask(9, u64::MAX, 1 << 41), ask(9, u64::MAX, 1 << 42)), (Some(2), Some(3), None));
    }

    /// A NIC that a reset cures once a month is not given up in its second year; one that needs two within the hour is.
    /// Canary `recovery-per-boot-canary`: the count is the boot's, whatever the window.
    #[test]
    fn far_faults_never_add_up() {
        set_sink(sink);
        let mut d = FakeDev::with(Recovery::new(Class::Net, "fake", 1, 3600));
        for month in 0..24 {
            d.now_s = month * 2_592_000;
            d.wedged = true;
            assert_eq!(d.command(1), Err("timeout"));
            assert!(d.policy.live(), "given up in month {month}");
        }
        d.now_s += 3599;
        d.wedged = true;
        assert_eq!(d.command(2), Err("timeout"));
        assert!(d.policy.dead(), "the second within the hour");
        assert_eq!(d.resets, 24);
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
        let p = Recovery::new(Class::Net, "fake", 1, 0);
        assert_eq!(p.timed_out(3, 10, 0), Verdict::Reset);
        assert!(p.resetting() && !p.live() && !p.dead());
        assert_eq!(p.timed_out(3, 10, 0), Verdict::Handled);
        p.reset_done(true, 3, 10);
        assert!(p.live());
        assert!(p.latch());
        assert!(!p.latch(), "only the first latch is the one that latched");
        assert_eq!(p.timed_out(4, 10, 0), Verdict::Handled);
        assert_eq!(records(), vec![(Class::Net, Action::Reset, 3, 10)]);
    }

    #[test]
    fn one_of_many_racing_callers_gets_the_reset() {
        let p = std::sync::Arc::new(Recovery::new(Class::Block, "fake", 1, 0));
        let hs: Vec<_> = (0..8)
            .map(|_| {
                let p = p.clone();
                std::thread::spawn(move || p.timed_out(0, 0, 0))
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
