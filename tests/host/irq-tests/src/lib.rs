// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host tests of the `IrqChip` contract and the ring-3 line table.

#[cfg(test)]
mod tests {
    use azos_irq::fake::{self, FakeChip, Op};
    use azos_irq::lines::{self, Ack, IrqBinding, StoreError};
    use azos_irq::IrqChip;

    const CHIP: FakeChip = FakeChip::NEW;
    use std::sync::{Mutex, MutexGuard};

    const OWNER: u32 = 41;
    const OTHER: u32 = 42;
    const LINE: u32 = 7;

    /// One table and one controller per process, so the tests take turns.
    fn setup() -> MutexGuard<'static, ()> {
        static SERIAL: Mutex<()> = Mutex::new(());
        let g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        lines::reset_for_host_tests();
        fake::reset();
        g
    }

    fn binding(irq: u32, owner: u32, cpu: u32, budgeted: bool) -> IrqBinding {
        IrqBinding { active: true, irq, owner_task: owner, cpu, home: cpu, budgeted, ..IrqBinding::empty() }
    }

    fn bind(irq: u32, owner: u32, cpu: u32, budgeted: bool) {
        lines::store(binding(irq, owner, cpu, budgeted)).expect("stored");
        assert_eq!(CHIP.route_user(irq, cpu), Some(cpu));
    }

    fn deliver(cpu: u32) -> Option<u32> {
        let line = CHIP.claim(cpu)?;
        CHIP.mask(line);
        CHIP.complete(cpu, line);
        for b in lines::IRQ_BINDINGS.lock_irqsave().iter_mut().filter(|b| b.active && b.irq == line) {
            b.in_service = true;
        }
        Some(line)
    }

    /// A routed line is ring 3's, a masked edge stays latched, and release masks before it forgets.
    /// A line the kernel drives is never ring 3's.
    #[test]
    fn the_fake_keeps_the_contract() {
        let _g = setup();
        assert!(CHIP.bindable(LINE));
        assert_eq!(CHIP.route_user(LINE, 2), Some(2));
        assert!(CHIP.owned(LINE));
        fake::raise(LINE);
        assert_eq!(deliver(2), Some(LINE));
        fake::raise(LINE);
        assert_eq!(CHIP.claim(2), None, "a masked line was claimed");
        CHIP.unmask(LINE);
        assert_eq!(CHIP.claim(2), Some(LINE), "the edge raised while masked was lost");
        CHIP.release_user(LINE);
        assert!(!CHIP.owned(LINE) && fake::is_masked(LINE));
        fake::kernel_line(LINE + 1);
        assert!(!CHIP.bindable(LINE + 1));
        assert_eq!(CHIP.route_user(LINE + 1, 0), None);
        assert!(!CHIP.owned(LINE + 1));
    }

    /// **Canary** `irq-store-takes-busy-canary`: the second task takes the line.
    #[test]
    fn a_line_another_task_binds_is_busy() {
        let _g = setup();
        bind(LINE, OWNER, 0, false);
        assert_eq!(lines::store(binding(LINE, OTHER, 1, false)).err(), Some(StoreError::Busy));
        assert_eq!(lines::irq_binding_cpu(LINE), Some(0), "the refused bind moved the line");
        let was = lines::store(binding(LINE, OWNER, 3, false)).expect("a rebind by its owner");
        assert_eq!(was.cpu, 0);
        assert_eq!(lines::irq_binding_cpu(LINE), Some(3));
    }

    #[test]
    fn a_full_table_refuses_the_next_line() {
        let _g = setup();
        for i in 0..lines::MAX_IRQ_BINDINGS as u32 {
            lines::store(binding(100 + i, OWNER, 0, false)).expect("room");
        }
        assert_eq!(lines::store(binding(99, OWNER, 0, false)).err(), Some(StoreError::Full));
    }

    /// A spent budget masks an idle line once. Replenishment unmasks only that held line.
    /// **Canary** `irq-throttle-no-mask-canary`: the idle line is held but left live at the chip.
    #[test]
    fn a_throttle_masks_an_idle_line_on_the_chip() {
        let _g = setup();
        bind(LINE, OWNER, 0, true);
        bind(LINE + 1, OWNER, 0, true);
        fake::raise(LINE);
        assert_eq!(deliver(0), Some(LINE));
        let _ = fake::take_log();
        lines::irq_sc_throttle(&CHIP, OWNER, true);
        assert_eq!(fake::take_log(), vec![Op::Mask(LINE + 1)], "only the idle line needs masking");
        assert!(fake::is_masked(LINE + 1));
        assert_eq!(lines::irq_overruns(), 1);
        lines::irq_sc_throttle(&CHIP, OWNER, false);
        assert_eq!(fake::take_log(), vec![Op::Unmask(LINE + 1)], "the delivered line waits for its ACK");
    }

    #[test]
    fn the_throttle_reaches_only_its_own_budgeted_lines() {
        let _g = setup();
        bind(LINE, OWNER, 0, true);
        bind(LINE + 1, OTHER, 0, true);
        bind(LINE + 2, OWNER, 0, false);
        let _ = fake::take_log();
        lines::irq_hold_lines(&CHIP, OWNER);
        assert_eq!(fake::take_log(), vec![Op::Mask(LINE)]);
        assert_eq!(lines::irq_overruns(), 0, "a hold is not an overrun");
    }

    #[test]
    fn stale_kernel_ack_preserves_the_new_owners_delivery() {
        let _g = setup();
        bind(LINE, OWNER, 0, false);
        fake::raise(LINE);
        assert_eq!(deliver(0), Some(LINE));
        {
            let mut bindings = lines::IRQ_BINDINGS.lock_irqsave();
            let old = bindings.iter_mut().find(|b| b.active && b.irq == LINE).unwrap();
            lines::line_released(&CHIP, LINE);
            *old = IrqBinding::empty();
        }
        bind(LINE, OTHER, 0, false);
        fake::raise(LINE);
        assert_eq!(deliver(0), Some(LINE));

        assert_eq!(lines::ack_unmask(&CHIP, LINE, OWNER), Ack::NotBound);
        assert!(fake::is_masked(LINE));
        assert!(lines::IRQ_BINDINGS.lock_irqsave().iter().any(|b| b.active && b.irq == LINE && b.in_service));
        assert_eq!(lines::ack_unmask(&CHIP, LINE, OTHER), Ack::Unmask);
        assert!(!fake::is_masked(LINE));
    }

    /// **Canary** `irq-ack-ignores-budget-canary`: the ACK unmasks a line whose owner is out of budget.
    #[test]
    fn a_held_line_stays_masked_at_its_ack() {
        let _g = setup();
        assert_eq!(lines::ack_unmask(&CHIP, LINE, OWNER), Ack::NotBound);
        bind(LINE, OWNER, 0, true);
        fake::raise(LINE);
        assert_eq!(deliver(0), Some(LINE));
        let _ = fake::take_log();
        assert_eq!(lines::ack_unmask(&CHIP, LINE, OWNER), Ack::Unmask);
        assert_eq!(fake::take_log(), vec![Op::Unmask(LINE)]);
        fake::raise(LINE);
        assert_eq!(deliver(0), Some(LINE));
        lines::irq_sc_throttle(&CHIP, OWNER, true);
        let _ = fake::take_log();
        assert_eq!(lines::ack_unmask(&CHIP, LINE, OWNER), Ack::Held);
        assert!(fake::is_masked(LINE), "a held line was unmasked by its ACK");
        lines::irq_sc_throttle(&CHIP, OWNER, false);
        assert_eq!(fake::take_log(), vec![Op::Unmask(LINE)], "the replenishment left it masked");
    }

    /// The kernel gives a line back after a dropped event `limit` times; then it stays masked until the owner's ACK.
    ///
    /// **Canary.** Drop the `drops >= limit` check in `lines::rearm_dropped`: the third re-arm unmasks.
    #[test]
    fn dropped_rearm_bounded_until_ack() {
        let _g = setup();
        bind(LINE, OWNER, 0, false);
        for _ in 0..2 {
            fake::raise(LINE);
            assert_eq!(deliver(0), Some(LINE));
            assert_eq!(lines::rearm_dropped(&CHIP, LINE, OWNER, 2), Ack::Unmask);
            assert!(!fake::is_masked(LINE));
        }
        fake::raise(LINE);
        assert_eq!(deliver(0), Some(LINE));
        assert_eq!(lines::rearm_dropped(&CHIP, LINE, OWNER, 2), Ack::Held);
        assert!(fake::is_masked(LINE), "past the bound the line was given back");
        assert_eq!(lines::rearm_dropped(&CHIP, LINE, OTHER, 2), Ack::NotBound);
        assert_eq!(lines::ack_unmask(&CHIP, LINE, OWNER), Ack::Unmask);
        assert!(!fake::is_masked(LINE));
        fake::raise(LINE);
        assert_eq!(deliver(0), Some(LINE));
        assert_eq!(lines::rearm_dropped(&CHIP, LINE, OWNER, 2), Ack::Unmask, "the owner's ACK did not reset the count");
    }

    #[test]
    fn the_test_line_never_reaches_the_chip() {
        let _g = setup();
        bind(LINE, OWNER, 0, false);
        bind(LINE + 1, OWNER, 0, false);
        lines::set_test_line(Some(LINE));
        lines::test_line_set_masked(true);
        let _ = fake::take_log();
        assert_eq!(lines::ack_unmask(&CHIP, LINE, OWNER), Ack::Unmask);
        assert!(fake::take_log().is_empty(), "the test line reached the chip");
        assert!(!lines::test_line_masked());
        assert_eq!(lines::ack_unmask(&CHIP, LINE + 1, OWNER), Ack::Unmask);
        assert_eq!(fake::take_log(), vec![Op::Unmask(LINE + 1)]);
    }

    /// Every line goes to CPU 5, the shape of riscv64's boot-hart fallback.
    struct Redirect;
    impl IrqChip for Redirect {
        fn claim(&self, cpu: u32) -> Option<u32> {
            CHIP.claim(cpu)
        }
        fn complete(&self, cpu: u32, line: u32) {
            CHIP.complete(cpu, line)
        }
        fn mask(&self, line: u32) {
            CHIP.mask(line)
        }
        fn unmask(&self, line: u32) {
            CHIP.unmask(line)
        }
        fn bindable(&self, line: u32) -> bool {
            CHIP.bindable(line)
        }
        fn owned(&self, line: u32) -> bool {
            CHIP.owned(line)
        }
        fn route_user(&self, line: u32, _cpu: u32) -> Option<u32> {
            CHIP.route_user(line, 5)
        }
        fn release_user(&self, line: u32) {
            CHIP.release_user(line)
        }
    }

    /// A refused line stays and is counted, a budgeted line never moves, and `back` returns a line home.
    /// **Canary** `irq-move-records-asked-canary`: the binding records the CPU asked for, not the one the chip chose.
    #[test]
    fn a_moved_line_records_the_cpu_the_chip_chose() {
        let _g = setup();
        bind(LINE, OWNER, 1, false);
        bind(LINE + 1, OWNER, 1, false);
        bind(LINE + 2, OWNER, 1, true);
        fake::refuse(LINE + 1);
        let m = lines::irq_move_cpu(&Redirect, 1, 2, false);
        assert_eq!((m.lines, m.msis, m.failed), (1, 0, 1));
        assert_eq!(lines::irq_binding_cpu(LINE), Some(5), "the binding does not say where the line went");
        assert_eq!(lines::irq_binding_cpu(LINE + 1), Some(1));
        assert_eq!(lines::irq_binding_cpu(LINE + 2), Some(1), "a budgeted line moved");
        let back = lines::irq_move_cpu(&CHIP, 1, 0, true);
        assert_eq!(back.lines, 1);
        assert_eq!(lines::irq_binding_cpu(LINE), Some(1), "the line did not return home");
    }

    struct Unbinds;
    impl IrqChip for Unbinds {
        fn claim(&self, cpu: u32) -> Option<u32> {
            CHIP.claim(cpu)
        }
        fn complete(&self, cpu: u32, line: u32) {
            CHIP.complete(cpu, line)
        }
        fn mask(&self, line: u32) {
            CHIP.mask(line)
        }
        fn unmask(&self, line: u32) {
            CHIP.unmask(line)
        }
        fn bindable(&self, line: u32) -> bool {
            CHIP.bindable(line)
        }
        fn owned(&self, line: u32) -> bool {
            CHIP.owned(line)
        }
        fn route_user(&self, line: u32, cpu: u32) -> Option<u32> {
            lines::IRQ_BINDINGS.lock_irqsave().iter_mut().for_each(|b| *b = IrqBinding::empty());
            CHIP.release_user(line);
            CHIP.route_user(line, cpu)
        }
        fn release_user(&self, line: u32) {
            CHIP.release_user(line)
        }
    }

    /// Hotplug must not leave the line enabled and ring 3's with no binding.
    #[test]
    fn move_racing_unbind_releases_line() {
        let _g = setup();
        bind(LINE, OWNER, 1, false);
        let m = lines::irq_move_cpu(&Unbinds, 1, 2, false);
        assert_eq!(m.lines, 0, "nothing moved: the binding is gone");
        assert!(!CHIP.owned(LINE), "the line stays ring 3's with no binding");
        assert!(fake::is_masked(LINE), "a released line is masked");
    }

    #[test]
    fn move_keeps_a_rebound_line() {
        let _g = setup();
        struct Rebinds;
        impl IrqChip for Rebinds {
            fn claim(&self, cpu: u32) -> Option<u32> { CHIP.claim(cpu) }
            fn complete(&self, cpu: u32, line: u32) { CHIP.complete(cpu, line) }
            fn mask(&self, line: u32) { CHIP.mask(line) }
            fn unmask(&self, line: u32) { CHIP.unmask(line) }
            fn bindable(&self, line: u32) -> bool { CHIP.bindable(line) }
            fn owned(&self, line: u32) -> bool { CHIP.owned(line) }
            fn route_user(&self, line: u32, cpu: u32) -> Option<u32> {
                lines::IRQ_BINDINGS.lock_irqsave().iter_mut().for_each(|b| *b = IrqBinding::empty());
                lines::store(binding(line, OTHER, cpu, false)).expect("stored");
                CHIP.route_user(line, cpu)
            }
            fn release_user(&self, line: u32) { CHIP.release_user(line) }
        }
        bind(LINE, OWNER, 1, false);
        lines::irq_move_cpu(&Rebinds, 1, 2, false);
        assert!(CHIP.owned(LINE), "the new owner's line was handed back");
    }

    /// An MSI has no controller line, so the move goes through the MSI ops.
    #[test]
    fn moved_msi_told_once() {
        let _g = setup();
        lines::set_msi_ops(lines::MsiOps {
            supported: || true,
            alloc: || Some(40),
            free: |_| {},
            enable: |_, cpu| cpu < 4,
            message: |id, cpu, _| Some((0xFEE0_0000 + u64::from(cpu) * 0x1000, id)),
        });
        let mut b = binding(0x8000_0003, OWNER, 1, false);
        (b.msi, b.hw, b.port, b.key) = (true, 40, 9, 0x77);
        lines::store(b).expect("stored");
        let m = lines::irq_move_cpu(&CHIP, 1, 2, false);
        assert_eq!((m.lines, m.msis, m.failed), (0, 1, 0));
        assert!(fake::take_log().is_empty(), "an MSI reached the controller");
        let mut out = [(0, 0, 0, 0, 0); lines::MAX_IRQ_BINDINGS];
        assert_eq!(lines::take_moved(&mut out), 1);
        assert_eq!(out[0], (9, 0, 0x77, 0x8000_0003, 2));
        assert_eq!(lines::take_moved(&mut out), 0, "told twice");
        assert_eq!(lines::irq_move_cpu(&CHIP, 2, 7, false).failed, 1, "a CPU the vector cannot reach");
    }

    fn msi_drop_records(tid: u32) -> Vec<[u64; 3]> {
        use azos_decision::{Rule, Verdict};
        let mut v = Vec::new();
        azos_decision::for_each(|r| {
            if r.rule == Rule::MsiDrop as u8 && r.verdict == Verdict::Deny as u8 && r.subject == tid {
                v.push(r.n);
            }
        });
        v
    }

    fn drop_msi(irq: u32) {
        let mut t = lines::IRQ_BINDINGS.lock_irqsave();
        let b = t.iter_mut().find(|b| b.active && b.irq == irq).expect("bound");
        assert!(b.throttled, "dropped while within budget");
        lines::msi_drop(b);
    }

    /// One `msi-drop` record per replenished episode: the slot, that episode's drops, the total since boot.
    /// **Canary.** `msi-drop-unrecorded-canary`: the binding keeps no count, so the drops leave no record.
    #[test]
    fn msi_drop_episodes_are_recorded() {
        let _g = setup();
        let slot = 0x8000_0003;
        let mut b = binding(slot, OWNER, 1, true);
        (b.msi, b.hw) = (true, 40);
        lines::store(b).expect("stored");
        let before = msi_drop_records(OWNER).len();
        lines::irq_sc_throttle(&CHIP, OWNER, true);
        drop_msi(slot);
        drop_msi(slot);
        drop_msi(slot);
        lines::irq_sc_throttle(&CHIP, OWNER, false);
        assert_eq!(msi_drop_records(OWNER)[before..], [[u64::from(slot), 3, 3]]);
        assert_eq!(lines::irq_msi_drops(), 3);
        lines::irq_sc_throttle(&CHIP, OWNER, true);
        lines::irq_sc_throttle(&CHIP, OWNER, false);
        assert_eq!(msi_drop_records(OWNER).len(), before + 1, "an episode with no drop was recorded");
    }

    #[test]
    fn unbudgeted_msi_is_never_throttled() {
        let _g = setup();
        let mut b = binding(0x8000_0004, OWNER, 1, false);
        (b.msi, b.hw) = (true, 41);
        lines::store(b).expect("stored");
        lines::irq_sc_throttle(&CHIP, OWNER, true);
        let t = lines::IRQ_BINDINGS.lock_irqsave();
        assert!(t.iter().any(|b| b.active && b.hw == 41 && !b.throttled));
    }
}
