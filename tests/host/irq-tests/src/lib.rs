// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host tests of the `IrqChip` contract and the ring-3 line table.

#[cfg(test)]
mod desc_tests;

#[cfg(test)]
mod handler_tests;

#[cfg(test)]
mod hotplug_tests;

#[cfg(test)]
mod irq_thread_source_tests;

#[cfg(test)]
mod managed_tests;

#[cfg(test)]
mod moderation_tests;
mod intx_tests;

#[cfg(test)]
mod msi_domain_tests;

#[cfg(test)]
mod vector_release_source_tests;

#[cfg(test)]
mod tests {
    use azos_irq::fake::{self, FakeChip, Op};
    use azos_irq::lines::{self, Ack, IrqBinding, StoreError};
    use azos_irq::msi_pending::{MsiPending, Point, Reach};
    use azos_irq::user_irq::{self, route_for, LineTable};
    use azos_irq::user_msi::{UserMsi, UserMsiOf};
    use azos_percpu::{CpuSet, NR_CPUS};
    use azos_irq::IrqChip;

    const CHIP: FakeChip = FakeChip::NEW;
    /// 256 identities per hart, as the default build holds.
    type Pending = MsiPending<4, 4>;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Mutex, MutexGuard};

    const OWNER: u32 = 41;
    const OTHER: u32 = 42;
    const LINE: u32 = 7;

    /// One table and one controller per process, so the tests take turns.
    pub(crate) fn setup() -> MutexGuard<'static, ()> {
        static SERIAL: Mutex<()> = Mutex::new(());
        let g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        lines::reset_for_host_tests();
        fake::reset();
        g
    }

    pub(crate) fn binding(irq: u32, owner: u32, cpu: u32, budgeted: bool) -> IrqBinding {
        IrqBinding { active: true, irq, owner_task: owner, cpu, home: cpu, budgeted, ..IrqBinding::empty() }
    }

    fn store(fresh: IrqBinding) -> Result<(IrqBinding, u32), StoreError> {
        lines::store_with_wrap(fresh, |_| panic!("unexpected wrap"), |_| true, |_| {}).map(|(was, gen, _)| (was, gen))
    }

    fn serial(irq: u32) -> u64 {
        lines::IRQ_BINDINGS.lock_irqsave().wired(irq).expect("bound").serial
    }

    pub(crate) fn bind(irq: u32, owner: u32, cpu: u32, budgeted: bool) -> u32 {
        let (_, gen) = store(binding(irq, owner, cpu, budgeted)).expect("stored");
        assert_eq!(CHIP.route_user(irq, cpu), Some(cpu));
        gen
    }

    fn deliver(cpu: u32) -> Option<u32> {
        let line = CHIP.claim(cpu)?;
        CHIP.mask(line);
        CHIP.complete(cpu, line);
        lines::deliver(&CHIP, line);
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
        assert_eq!(store(binding(LINE, OTHER, 1, false)).err(), Some(StoreError::Busy));
        assert_eq!(lines::irq_binding_cpu(LINE), Some(0), "the refused bind moved the line");
        let (was, _) = store(binding(LINE, OWNER, 3, false)).expect("a rebind by its owner");
        assert_eq!(was.cpu, 0);
        assert_eq!(lines::irq_binding_cpu(LINE), Some(3));
    }

    /// The table has an entry for every descriptor, so more bindings than any fixed count are held, each charged to its own Domain, and a
    /// line past the descriptors has none to give.
    /// **Canary** `irq-binding-global-cap-canary`: the table stops at 32 entries again.
    #[test]
    fn bindings_have_no_global_cap() {
        let _g = setup();
        const BOUND: u32 = 40;
        assert!(lines::WIRED_LINES as u32 >= 8 + BOUND, "the host build has too few descriptors");
        let used = std::cell::RefCell::new([0u32; 3]);
        for i in 0..BOUND {
            let mut b = binding(8 + i, OWNER + i % 2, 0, false);
            b.domain = 1 + i % 2;
            lines::store_with_wrap(b, |_| panic!("unexpected wrap"), |d| { used.borrow_mut()[d as usize] += 1; true }, |_| {})
                .unwrap_or_else(|e| panic!("binding {i}: {e:?}"));
        }
        assert_eq!(*used.borrow(), [0, BOUND / 2, BOUND / 2]);
        let past = lines::WIRED_LINES as u32;
        assert_eq!(store(binding(past, OWNER, 0, false)).err(), Some(StoreError::Range));
    }

    /// Wired line `n` has its entry at index `n`, so a bind of one line never moves another's capability generation.
    #[test]
    fn a_line_keeps_its_generation() {
        let _g = setup();
        let first = bind(LINE, OWNER, 0, false);
        let other = bind(LINE + 1, OTHER, 0, false);
        assert_eq!(bind(LINE, OWNER, 0, false), first + 2, "a rebind is two eras on");
        assert_eq!(bind(LINE + 1, OTHER, 0, false), other + 2);
        assert_eq!(first & 1, 1, "a bound era is odd, so a generation is never the seed's 0");
    }

    /// A new entry takes one charge under the table hold; a refused charge leaves the table as it was; a rebind keeps the entry's charge.
    /// **Mutation.** Charge in the `Some(old)` arm too: the rebind calls the closure and the count is 2. Skip the `None` arm's refusal: the
    /// refused store is `Ok`.
    #[test]
    fn new_entry_takes_a_charge() {
        use core::cell::Cell;
        let _g = setup();
        let charges = Cell::new(0u32);
        let domain = |d: u32| { charges.set(charges.get() + 1); d != 9 };
        let mut fresh = binding(LINE, OWNER, 0, false);
        fresh.domain = 5;
        lines::store_with_wrap(fresh, |_| panic!("unexpected wrap"), domain, |_| {}).expect("a new entry");
        assert_eq!(charges.get(), 1);
        fresh.cpu = 2;
        lines::store_with_wrap(fresh, |_| panic!("unexpected wrap"), domain, |_| {}).expect("a rebind");
        assert_eq!(charges.get(), 1, "a rebind charges nothing");
        let mut refused = binding(LINE + 1, OWNER, 0, false);
        refused.domain = 9;
        let r = lines::store_with_wrap(refused, |_| panic!("unexpected wrap"), domain, |_| {});
        assert_eq!(r.err(), Some(StoreError::Quota));
        assert_eq!(lines::irq_binding_cpu(LINE + 1), None, "a refused charge stores nothing");
        assert_eq!(lines::irq_binding_cpu(LINE), Some(2));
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

    /// A throttle runs from the tick with interrupts off. It looks at the bindings that run on a reservation, not at the table, and
    /// lets go of the table after so many of them. Mutants `irq-throttle-walks-table`, `irq-throttle-one-hold`, `irq-unbind-stays-budgeted`.
    #[test]
    fn throttle_looks_at_budgeted_bindings() {
        let _g = setup();
        let all = lines::WIRED_LINES as u32 - 1;
        let looks = |on: bool| {
            lines::THROTTLE_LOOKS.store(0, Ordering::Relaxed);
            lines::THROTTLE_LONGEST.store(0, Ordering::Relaxed);
            lines::irq_sc_throttle(&CHIP, OWNER, on);
            (lines::THROTTLE_LOOKS.load(Ordering::Relaxed), lines::THROTTLE_LONGEST.load(Ordering::Relaxed))
        };
        for irq in 0..all {
            store(binding(irq, OWNER, 0, irq == 3 || irq == all - 1)).expect("stored");
        }
        assert_eq!((looks(true), looks(false)), ((2, 2), (2, 2)), "the lines without a reservation cost the tick");
        let last = lines::IRQ_BINDINGS.lock_irqsave().clear(all as usize - 1);
        assert_eq!((last.irq, looks(true).0), (all - 1, 1), "a line that is gone is still looked at");
        looks(false);

        for irq in 0..all {
            store(binding(irq, OWNER, 0, true)).expect("stored");
        }
        assert_eq!(looks(true), (all, all.min(64)));
        assert!((0..all).all(|irq| lines::binding_of(irq).is_some_and(|b| b.throttled)), "a line was passed over between two holds");
        assert_eq!(looks(false), (all, all.min(64)));
        assert!((0..all).all(|irq| lines::binding_of(irq).is_some_and(|b| !b.throttled)));
    }

    #[test]
    fn stale_kernel_ack_preserves_the_new_owners_delivery() {
        let _g = setup();
        bind(LINE, OWNER, 0, false);
        fake::raise(LINE);
        assert_eq!(deliver(0), Some(LINE));
        {
            let mut bindings = lines::IRQ_BINDINGS.lock_irqsave();
            let i = bindings.position_of(LINE, |_| true).unwrap();
            lines::line_released(&CHIP, LINE);
            bindings.clear(i);
        }
        bind(LINE, OTHER, 0, false);
        fake::raise(LINE);
        assert_eq!(deliver(0), Some(LINE));

        assert_eq!(lines::ack_unmask(&CHIP, LINE, OWNER), Ack::NotBound);
        assert!(fake::is_masked(LINE));
        assert!(lines::binding_of(LINE).is_some_and(|b| b.in_service));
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

    fn cap_ack(gen: u32) -> Result<Ack, lines::StaleBinding> {
        lines::ack_unmask_cap(&CHIP, LINE, gen, true)
    }

    /// An ACK of a line nothing delivered gives nothing back to the controller, so a late ACK of a line a new owner has bound and not
    /// yet served leaves it as that owner left it; the ACK of a delivery does unmask, inside the hold.
    ///
    /// **Canary** `irq-ack-idle-line-canary`: the ACK of an idle line unmasks it.
    #[test]
    fn idle_line_ack_unmasks_nothing() {
        let _g = setup();
        let gen = bind(LINE, OWNER, 0, false);
        CHIP.mask(LINE);
        let _ = fake::take_log();
        assert_eq!(cap_ack(gen).unwrap(), Ack::Unmask, "the answer of an ACK is 0");
        assert!(fake::is_masked(LINE), "an ACK of a line nothing delivered unmasked it");
        assert!(fake::take_log().is_empty());

        fake::raise(LINE);
        CHIP.unmask(LINE);
        assert_eq!(deliver(0), Some(LINE));
        assert_eq!(cap_ack(gen).unwrap(), Ack::Unmask);
        assert!(!fake::is_masked(LINE), "the ACK of the delivery did not unmask");
        let _ = fake::take_log();
        assert_eq!(cap_ack(gen).unwrap(), Ack::Unmask);
        assert!(fake::take_log().is_empty(), "a second ACK wrote to the controller");
    }

    /// The kernel gives a line back after a dropped event `limit` times; then it stays masked until the owner's ACK.
    ///
    /// **Canary.** Drop the `drops >= limit` check in `lines::rearm_dropped`: the third re-arm unmasks.
    #[test]
    fn dropped_rearm_bounded_until_ack() {
        let _g = setup();
        let gen = bind(LINE, OWNER, 0, false);
        for _ in 0..2 {
            fake::raise(LINE);
            assert_eq!(deliver(0), Some(LINE));
            assert_eq!(lines::rearm_dropped(&CHIP, LINE, serial(LINE), 2), Ack::Unmask);
            assert!(!fake::is_masked(LINE));
        }
        fake::raise(LINE);
        assert_eq!(deliver(0), Some(LINE));
        assert_eq!(lines::rearm_dropped(&CHIP, LINE, serial(LINE), 2), Ack::Held);
        assert!(fake::is_masked(LINE), "past the bound the line was given back");
        assert_eq!(lines::rearm_dropped(&CHIP, LINE, 0, 2), Ack::NotBound);
        assert_eq!(lines::ack_unmask(&CHIP, LINE, OWNER), Ack::Unmask);
        assert!(!fake::is_masked(LINE));
        fake::raise(LINE);
        assert_eq!(deliver(0), Some(LINE));
        assert_eq!(lines::rearm_dropped(&CHIP, LINE, serial(LINE), 2), Ack::Unmask, "the owner's ACK did not reset the count");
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

    /// The kernel's own tests bind this line, so it has an entry, and it is the last one.
    #[test]
    fn spare_line_can_be_bound() {
        let _g = setup();
        assert!(store(binding(lines::SPARE_LINE, OWNER, 0, false)).is_ok());
        assert_eq!(lines::irq_binding_cpu(lines::SPARE_LINE), Some(0));
        assert_eq!(store(binding(lines::SPARE_LINE + 1, OWNER, 0, false)).err(), Some(StoreError::Range));
    }

    /// Every line goes to CPU 5, the shape of riscv64's boot-hart fallback.
    struct Redirect;
    impl IrqChip for Redirect {
        const LPI_DESCS: usize = 0;

        fn line_limit(&self) -> u32 { u32::MAX }

        fn open_cpu(&self, _cpu: u32, _lines: u32) -> bool { true }

        fn ipi_work(&self) {}
        fn loses_masked_edge(&self, line: u32) -> bool {
            CHIP.loses_masked_edge(line)
        }
        fn move_kernel(&self, line: u32, from: u32, to: u32) -> bool {
            CHIP.move_kernel(line, from, to)
        }
        fn retrigger(&self, line: u32, cpu: u32) {
            CHIP.retrigger(line, cpu)
        }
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
            assert!(lines::IRQ_BINDINGS.try_lock_irqsave().is_none(), "unmask outside binding hold");
            CHIP.unmask(line)
        }
        fn bindable(&self, line: u32) -> bool {
            CHIP.bindable(line)
        }
        fn owned(&self, line: u32) -> bool {
            CHIP.owned(line)
        }
        fn route_user(&self, line: u32, _cpu: u32) -> Option<u32> {
            assert!(lines::IRQ_BINDINGS.try_lock_irqsave().is_none(), "route outside binding hold");
            CHIP.route_user(line, 5)
        }
        fn release_user(&self, line: u32) {
            CHIP.release_user(line)
        }
    }

    /// A line whose edge is lost while it is masked, as an IOAPIC pin's is.
    fn bind_edge(irq: u32, budgeted: bool) {
        fake::lossy(irq);
        store(IrqBinding { edge: CHIP.loses_masked_edge(irq), ..binding(irq, OWNER, 1, budgeted) }).expect("stored");
        assert_eq!(CHIP.route_user(irq, 1), Some(1));
    }

    /// The entry of an ISA whose controller loses a masked edge: whether the owner is told.
    fn take_edge() -> Option<bool> {
        let line = CHIP.claim(1)?;
        if !lines::stays_open(line) {
            CHIP.mask(line);
        }
        CHIP.complete(1, line);
        Some(lines::deliver(&CHIP, line).is_some())
    }

    /// An edge that comes while the line is served is served after it, and a storm meanwhile costs one interrupt: the line is masked at the
    /// second edge, and the ACK opens it before it raises it again.
    ///
    /// **Canary** `x86-edge-mask-canary`: the first delivery masks the line, and the second edge is lost.
    /// **Canary** `irq-edge-repeat-lost-canary`: the ACK opens the line and raises nothing.
    #[test]
    fn edge_while_served_is_served() {
        let _g = setup();
        bind_edge(LINE, false);
        fake::raise(LINE);
        assert_eq!(take_edge(), Some(true));
        fake::raise(LINE);
        assert_eq!(take_edge(), Some(false), "the owner is told at its ACK");
        assert!(fake::is_masked(LINE), "a storm would take the CPU");
        fake::raise(LINE);
        assert_eq!(take_edge(), None);
        let _ = fake::take_log();
        assert_eq!(lines::ack_unmask(&CHIP, LINE, OWNER), Ack::Unmask);
        assert_eq!(fake::take_log(), vec![Op::Unmask(LINE), Op::Retrigger(LINE, 1)]);
        assert_eq!(take_edge(), Some(true));
        assert_eq!(lines::ack_unmask(&CHIP, LINE, OWNER), Ack::Unmask);
        assert_eq!(take_edge(), None, "one edge was served twice");
    }

    /// An edge line whose handler is out of budget stays open: its edge waits, masks the line, and comes at the replenishment. One that
    /// came while the line was served does too.
    ///
    /// Mutation: mask the line in `sc_throttle` whatever its trigger: the edge is lost. Drop `mark_pending` in `finish_ack`: the second half ends with no delivery.
    #[test]
    fn held_edge_waits_for_budget() {
        let _g = setup();
        bind_edge(LINE, true);
        lines::irq_sc_throttle(&CHIP, OWNER, true);
        assert!(!fake::is_masked(LINE));
        fake::raise(LINE);
        assert_eq!(take_edge(), Some(false));
        assert!(fake::is_masked(LINE));
        lines::irq_sc_throttle(&CHIP, OWNER, false);
        assert_eq!(take_edge(), Some(true));

        lines::irq_sc_throttle(&CHIP, OWNER, true);
        fake::raise(LINE);
        assert_eq!(take_edge(), Some(false));
        assert_eq!(lines::ack_unmask(&CHIP, LINE, OWNER), Ack::Held);
        assert_eq!(take_edge(), None);
        lines::irq_sc_throttle(&CHIP, OWNER, false);
        assert_eq!(take_edge(), Some(true));
    }

    /// A dropped event of an edge line is raised again by hand: no level brings it back. A line that moved is too: its controller entry was
    /// masked while it was rewritten.
    ///
    /// Mutation: raise again only a line marked pending in `finish_ack`, or drop `raise_again` in `route_binding`.
    #[test]
    fn dropped_edge_is_raised() {
        let _g = setup();
        bind_edge(LINE, false);
        fake::raise(LINE);
        assert_eq!(take_edge(), Some(true));
        let _ = fake::take_log();
        assert_eq!(lines::rearm_dropped(&CHIP, LINE, serial(LINE), 2), Ack::Unmask);
        assert_eq!(fake::take_log(), vec![Op::Unmask(LINE), Op::Retrigger(LINE, 1)]);
        assert_eq!(take_edge(), Some(true));
        assert_eq!(lines::ack_unmask(&CHIP, LINE, OWNER), Ack::Unmask);
        let _ = fake::take_log();
        assert_eq!(lines::irq_move_cpu(&CHIP, 1, 2, false).lines, 1);
        assert_eq!(fake::take_log(), vec![Op::Route(LINE, 2), Op::Retrigger(LINE, 2)]);
    }

    /// A refused line and a budgeted one stay and are counted, and `back` returns a line home.
    /// **Canary** `irq-move-records-asked-canary`: the binding records the CPU asked for, not the one the chip chose.
    #[test]
    fn a_moved_line_records_the_cpu_the_chip_chose() {
        let _g = setup();
        bind(LINE, OWNER, 1, false);
        bind(LINE + 1, OWNER, 1, false);
        bind(LINE + 2, OWNER, 1, true);
        fake::refuse(LINE + 1);
        let m = lines::irq_move_cpu(&Redirect, 1, 2, false);
        assert_eq!((m.lines, m.msis, m.failed, m.stuck), (1, 0, 2, Some(LINE + 1)));
        assert_eq!(lines::irq_binding_cpu(LINE), Some(5), "the binding does not say where the line went");
        assert_eq!(lines::irq_binding_cpu(LINE + 1), Some(1));
        assert_eq!(lines::irq_binding_cpu(LINE + 2), Some(1), "a budgeted line moved");
        let back = lines::irq_move_cpu(&CHIP, 1, 0, true);
        assert_eq!(back.lines, 1);
        assert_eq!(lines::irq_binding_cpu(LINE), Some(1), "the line did not return home");
    }

    fn release() {
        let mut table = lines::IRQ_BINDINGS.lock_irqsave();
        let i = table.position_of(LINE, |_| true).unwrap();
        let lines::Slot::Wired(e) = table.slot_mut(i) else { panic!("a wired line") };
        lines::release_binding(&CHIP, e);
        table.clear(i);
    }

    fn serve() {
        fake::raise(LINE);
        assert!(deliver(1).is_some());
        let _ = fake::take_log();
    }

    fn pending() -> u32 {
        let gen = bind(LINE, OWNER, 1, false);
        serve();
        lines::irq_move_cpu(&CHIP, 1, 2, false);
        assert!(fake::take_log().is_empty());
        assert!(fake::is_masked(LINE));
        gen
    }

    #[test]
    fn move_racing_unbind_releases_line() {
        let _g = setup();
        bind(LINE, OWNER, 1, false);
        lines::irq_move_cpu(&Redirect, 1, 2, false);
        release();
        assert!(!CHIP.owned(LINE));
        assert!(fake::is_masked(LINE));
    }

    #[test]
    fn ack_applies_move() {
        let _g = setup();
        let gen = pending();
        assert_eq!(cap_ack(gen), Ok(Ack::Unmask));
        assert_eq!(fake::take_log(), vec![Op::Route(LINE, 2)]);
        assert_eq!(lines::irq_binding_cpu(LINE), Some(2));
    }

    /// A CPU the controller refuses leaves the line on its old one, unmasked. Canary `irq-move-refused-masked-canary`.
    #[test]
    fn refused_move_unmasks_line() {
        let _g = setup();
        let gen = pending();
        fake::refuse(LINE);
        assert_eq!(cap_ack(gen), Ok(Ack::Unmask));
        assert_eq!(fake::take_log(), vec![Op::Route(LINE, 2), Op::Unmask(LINE)]);
        assert!(!fake::is_masked(LINE));
        assert_eq!(lines::irq_binding_cpu(LINE), Some(1));
        serve();
        assert_eq!(cap_ack(gen), Ok(Ack::Unmask));
        assert_eq!(fake::take_log(), vec![Op::Unmask(LINE)], "the refused CPU was asked again");
    }

    #[test]
    fn rearm_applies_move() {
        let _g = setup();
        let gen = pending();
        assert_eq!(lines::rearm_dropped(&CHIP, LINE, serial(LINE), 1), Ack::Unmask);
        assert_eq!(fake::take_log(), vec![Op::Route(LINE, 2)]);
    }

    #[test]
    fn replenish_applies_move() {
        let _g = setup();
        let gen = pending();
        // Hotplug skips reserved lines. Attach the reservation after the pending move.
        lines::attach_reservation_for_host_tests(LINE);
        lines::irq_sc_throttle(&CHIP, OWNER, true);
        assert_eq!(cap_ack(gen), Ok(Ack::Held));
        assert!(fake::take_log().is_empty());
        lines::irq_sc_throttle(&CHIP, OWNER, false);
        assert_eq!(fake::take_log(), vec![Op::Route(LINE, 2)]);
    }

    #[test]
    fn unbind_discards_move() {
        let _g = setup();
        let _old = pending();
        release();
        assert_eq!(fake::take_log(), vec![Op::Release(LINE)]);
        let new = bind(LINE, OTHER, 0, false);
        serve();
        assert_eq!(cap_ack(new), Ok(Ack::Unmask));
        assert_eq!(fake::take_log(), vec![Op::Unmask(LINE)]);
        assert_eq!(lines::irq_binding_cpu(LINE), Some(0));
    }

    #[test]
    fn stale_binding_preserves_service() {
        let _g = setup();
        let old = bind(LINE, OWNER, 1, false);
        release();
        let new = bind(LINE, OTHER, 1, false);
        serve();
        assert_ne!(old, new);
        assert_eq!(cap_ack(old), Err(lines::StaleBinding));
        assert!(fake::take_log().is_empty());
        assert!(fake::is_masked(LINE));
        assert_eq!(cap_ack(new), Ok(Ack::Unmask));
        assert_eq!(fake::take_log(), vec![Op::Unmask(LINE)]);
    }

    #[test]
    fn rebind_preserves_mask() {
        let _g = setup();
        let initial = bind(LINE, OWNER, 1, false);
        let (stale, replacements) = std::sync::mpsc::sync_channel(0);
        let (checked, acknowledgements) = std::sync::mpsc::sync_channel(0);
        std::thread::scope(move |scope| {
            scope.spawn(move || {
                let mut old = initial;
                for _ in 0..10_000 {
                    release();
                    let new = bind(LINE, OWNER, 1, false);
                    serve();
                    stale.send(old).unwrap();
                    acknowledgements.recv().unwrap();
                    assert!(fake::is_masked(LINE));
                    assert_eq!(cap_ack(new), Ok(Ack::Unmask));
                    old = new;
                }
            });
            for old in replacements {
                assert_eq!(cap_ack(old), Err(lines::StaleBinding));
                checked.send(()).unwrap();
            }
        });
    }

    /// When a line's era comes round to a generation an old capability may carry, the line is swept before the binding is stored: the
    /// old binding is not live while it runs, no second bind of the line gets in, and an unbind that wins leaves the line unbound.
    /// **Canary** `irq-era-wrap-unswept-canary`: the wrap is not seen and the sweep never runs.
    #[test]
    fn wrap_records_restart() {
        use azos_decision::{Rule, Verdict};
        let _g = setup();
        bind(LINE, OWNER, 0, false);
        bind(LINE + 1, OWNER, 0, false);
        bind(LINE + 2, OWNER, 0, false);
        let old_serial = serial(LINE);
        lines::set_era_for_host_tests(LINE, lines::IRQ_GEN_MAX);
        lines::set_era_for_host_tests(LINE + 2, lines::IRQ_GEN_MAX);
        let mut swept = false;
        let (_, new_gen, new_serial) = lines::store_with_wrap(binding(LINE, OWNER, 0, false), |line| {
            assert_eq!(line, LINE);
            assert!(!lines::generation_live(LINE, old_serial));
            assert_eq!(azos_irq::desc::DESCS.era(LINE), Some(lines::IRQ_GEN_MAX), "the new binding was live before its capabilities were swept");
            assert_eq!(lines::binding_of(LINE).map(|b| b.serial), Some(old_serial));
            assert!(lines::generation_live(LINE + 1, serial(LINE + 1)), "another line was swept");
            assert_eq!(store(binding(LINE, OWNER, 0, false)).err(), Some(StoreError::Sweeping));
            assert_eq!(store(binding(LINE + 2, OWNER, 0, false)).err(), Some(StoreError::Sweeping), "a second sweep at once");
            store(binding(LINE + 1, OWNER, 0, false)).expect("a bind that sweeps nothing");
            swept = true;
        }, |_| true, |_| {}).unwrap();
        assert!(swept);
        assert_eq!(new_gen, 1, "the generation starts again");
        assert_ne!(new_serial, old_serial);
        assert!(lines::generation_live(LINE, new_serial));
        serve();
        assert_eq!(lines::rearm_dropped(&CHIP, LINE, old_serial, 1), Ack::NotBound);
        assert!(fake::is_masked(LINE));
        let mut logged = false;
        azos_decision::for_each(|r| {
            logged |= r.rule == Rule::LineGrant as u8 && r.verdict == Verdict::Place as u8
                && r.subject == OWNER && r.n == [u64::from(LINE), 0, 11];
        });
        assert!(logged);

        lines::set_era_for_host_tests(LINE, lines::IRQ_GEN_MAX);
        let cancelled = lines::store_with_wrap(binding(LINE, OWNER, 0, false), |_| release(), |_| true, |_| {});
        assert_eq!(cancelled.err(), Some(StoreError::Busy));
        assert_eq!(lines::irq_binding_cpu(LINE), None);
        assert!(fake::is_masked(LINE));
        let mut purged = Vec::new();
        let (_, generation, _) = lines::store_with_wrap(binding(LINE, OWNER, 0, false), |line| purged.push(line), |_| true, |_| {}).unwrap();
        assert_eq!((purged, generation), (vec![LINE], 1));
        assert_eq!(CHIP.route_user(LINE, 0), Some(0));
    }

    /// A delivery reads the descriptor and marks it in service with one compare-and-swap: it completes while another core holds the table.
    /// **Canary** `irq-dispatch-locks-table-canary`: the delivery takes the table lock, and waits for the holder.
    #[test]
    fn delivery_takes_no_table_lock() {
        let _g = setup();
        bind(LINE, OWNER, 1, false);
        let held = lines::IRQ_BINDINGS.lock_irqsave();
        let (tx, rx) = std::sync::mpsc::channel();
        let delivery = std::thread::spawn(move || tx.send(lines::deliver(&CHIP, LINE).map(|s| s.owner)).expect("the test is waiting"));
        let seen = rx.recv_timeout(std::time::Duration::from_secs(2));
        drop(held);
        delivery.join().expect("delivery thread");
        assert_eq!(seen, Ok(Some(OWNER)), "the delivery waited for the table");
    }

    /// A wired line's route, owner and delivery state are read from its descriptor, whoever asks; the entry keeps none of them.
    #[test]
    fn descriptor_holds_the_facts() {
        use azos_irq::desc::DESCS;
        let _g = setup();
        bind(LINE, OWNER, 1, false);
        serve();
        let spec = DESCS.read(LINE).expect("bound");
        let view = lines::binding_of(LINE).expect("bound");
        assert_eq!((spec.owner, spec.cpu, spec.port, spec.key), (view.owner_task, view.cpu, view.port, view.key));
        assert!(view.in_service && DESCS.line_state(LINE).in_service);
        assert_eq!(view.gen, DESCS.era(LINE).expect("bound") & lines::IRQ_GEN_MAX);
        lines::irq_move_cpu(&CHIP, 1, 2, false);
        assert!(fake::take_log().is_empty(), "a line in service is moved at its ACK");
        let gen = view.gen;
        assert_eq!(cap_ack(gen), Ok(Ack::Unmask));
        assert!(!DESCS.line_state(LINE).in_service);
        assert_eq!(DESCS.read(LINE).map(|s| s.cpu), Some(2), "the ACK's route did not reach the descriptor");
        assert_eq!(lines::irq_binding_cpu(LINE), Some(2));
    }

    /// An ACK that finds the owner out of budget holds the line in its descriptor, and the replenishment frees it there.
    /// **Canary** `irq-ack-ignores-budget-canary`: the ACK unmasks the line.
    #[test]
    fn ack_marks_the_line_held() {
        use azos_irq::desc::DESCS;
        let _g = setup();
        let gen = bind(LINE, OWNER, 1, true);
        serve();
        lines::irq_sc_throttle(&CHIP, OWNER, true);
        assert!(!DESCS.line_state(LINE).held, "a line in service is held at its ACK");
        assert_eq!(cap_ack(gen), Ok(Ack::Held));
        let st = DESCS.line_state(LINE);
        assert!(st.held && !st.in_service);
        lines::irq_sc_throttle(&CHIP, OWNER, false);
        assert_eq!(DESCS.line_state(LINE), Default::default());
        assert!(!fake::is_masked(LINE));
    }

    /// A delivery, a capability and a wait booking of a binding that has gone refuse to act on the line's next binding.
    /// **Canary** `irq-ack-stale-binding-canary`: the old capability ACKs.
    #[test]
    fn stale_delivery_after_rebind() {
        let _g = setup();
        let mut first = binding(LINE, OWNER, 1, false);
        (first.port, first.key) = (3, 9);
        let (_, old) = store(first).expect("first");
        assert_eq!(CHIP.route_user(LINE, 1), Some(1));
        serve();
        release();
        let mut next = binding(LINE, OTHER, 1, false);
        (next.port, next.key) = (4, 10);
        let (_, new) = store(next).expect("next");
        assert_ne!(old, new);
        assert!(!lines::book_delivered(LINE, 3, 9, 77), "the old event was booked to the new binding");
        assert_eq!(cap_ack(old), Err(lines::StaleBinding), "the old capability ACKed the new binding");
        assert_eq!(lines::binding_of(LINE).map(|b| (b.owner_task, b.in_service)), Some((OTHER, false)));
    }

    fn nobody(_token: u32) -> Option<bool> {
        None
    }

    /// A bind the descriptor refuses (a kernel handler holds the line) gives the Domain's charge back and stores nothing.
    /// **Mutation.** Drop the `refund` call in `store_with_wrap`: the refund count stays 0.
    #[test]
    fn refused_bind_refunds_charge() {
        use azos_irq::desc::{Handler, DESCS};
        use core::cell::Cell;
        let _g = setup();
        DESCS.register(LINE, Handler { func: nobody, token: 1, flags: 0 }, |_| true).expect("a kernel handler");
        let (charged, refunded) = (Cell::new(0), Cell::new(0));
        let mut fresh = binding(LINE, OWNER, 0, false);
        fresh.domain = 5;
        let r = lines::store_with_wrap(
            fresh, |_| panic!("unexpected wrap"), |_| { charged.set(charged.get() + 1); true }, |d| { assert_eq!(d, 5); refunded.set(refunded.get() + 1) },
        );
        assert_eq!(r.err(), Some(StoreError::Busy));
        assert_eq!((charged.get(), refunded.get()), (1, 1));
        assert!(lines::binding_of(LINE).is_none(), "a refused bind left an entry");
    }

    #[test]
    fn seed_cannot_ack() {
        let _g = setup();
        bind(LINE, OWNER, 1, false);
        serve();
        assert_eq!(cap_ack(0), Err(lines::StaleBinding));
        assert!(fake::take_log().is_empty());
        assert!(fake::is_masked(LINE));
    }

    #[test]
    fn chip_write_holds_binding() {
        let _g = setup();
        let gen = bind(LINE, OWNER, 1, false);
        serve();
        assert_eq!(lines::ack_unmask_cap(&Redirect, LINE, gen, true), Ok(Ack::Unmask));
        assert_eq!(fake::take_log(), vec![Op::Unmask(LINE)]);
    }

    #[test]
    fn kernel_ack_routes_delivery() {
        let _g = setup();
        pending();
        assert_eq!(lines::ack_unmask(&CHIP, LINE, OWNER), Ack::Unmask);
        assert_eq!(fake::take_log(), vec![Op::Route(LINE, 2)]);
    }

    /// An MSI has no controller line, so the move goes through the MSI ops.
    #[test]
    fn moved_msi_told_once() {
        let _g = setup();
        lines::set_msi_ops(lines::MsiOps {
            supported: || true,
            alloc: || Some(40),
            free: |_| {},
            unroute: |_, _| true,
            enable: |_, cpu| cpu < 4,
            message: |id, cpu, _| Some((0xFEE0_0000 + u64::from(cpu) * 0x1000, id)),
        });
        let mut b = binding(0x8000_0003, OWNER, 1, false);
        (b.msi, b.hw, b.port, b.key) = (true, 40, 9, 0x77);
        store(b).expect("stored");
        let m = lines::irq_move_cpu(&CHIP, 1, 2, false);
        assert_eq!((m.lines, m.msis, m.failed), (0, 1, 0));
        assert!(fake::take_log().is_empty(), "an MSI reached the controller");
        let serial = lines::message_where(|entry| entry.irq == b.irq).unwrap().serial;
        let mut out = [(0, 0, 0, 0, 0, 0); 4];
        assert_eq!(lines::take_moved(&mut out, &mut 0), 1);
        assert_eq!(out[0], (9, 0, 0x77, 0x8000_0003, 2, serial));
        assert_eq!(lines::take_moved(&mut out, &mut 0), 0, "told twice");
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
        let Some(lines::Slot::Msi(m)) = t.find_mut(irq) else { panic!("a bound vector") };
        assert!(m.throttled, "dropped while within budget");
        lines::msi_drop(m);
    }

    /// One `msi-drop` record per replenished episode: the slot, that episode's drops, the total since boot.
    /// **Canary.** `msi-drop-unrecorded-canary`: the binding keeps no count, so the drops leave no record.
    #[test]
    fn msi_drop_episodes_are_recorded() {
        let _g = setup();
        let slot = 0x8000_0003;
        let mut b = binding(slot, OWNER, 1, true);
        (b.msi, b.hw) = (true, 40);
        store(b).expect("stored");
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

    fn throttle_again() {
        lines::irq_sc_throttle(&CHIP, OWNER, true);
    }

    /// An unthrottle that lets go of the table between two holds leaves what a throttle took in between.
    /// **Mutation.** Drop the `throttled_at` test in `sc_throttle`: the second vector comes back unthrottled.
    #[test]
    fn unthrottle_keeps_later_throttle() {
        let _g = setup();
        let slots = [0x8000_0010, 0x8000_0011];
        for (slot, hw) in slots.into_iter().zip([50, 51]) {
            let mut b = binding(slot, OWNER, 1, true);
            (b.msi, b.hw) = (true, hw);
            store(b).expect("stored");
        }
        lines::irq_sc_throttle(&CHIP, OWNER, true);
        slots.iter().for_each(|&s| drop_msi(s));
        lines::set_throttle_chunk_for_host_tests(1, Some(throttle_again));
        lines::irq_sc_throttle(&CHIP, OWNER, false);
        let throttled = slots.map(|s| lines::binding_of(s).is_some_and(|b| b.throttled));
        assert_eq!(throttled, [true, true], "an unthrottle undid a later throttle");
    }

    static EARLIER_THROTTLE: AtomicU64 = AtomicU64::new(0);

    fn earlier_throttle_scans() {
        lines::throttle_scan_for_host_tests(&CHIP, OWNER, true, EARLIER_THROTTLE.load(Ordering::Relaxed));
    }

    /// A throttle stamped before an unthrottle whose scan lands between the unthrottle's two holds leaves the owner's lines as the
    /// newer unthrottle wrote them, every one.
    /// **Mutation.** Let the unthrottle read the clock instead of taking a stamp: the second vector ends throttled.
    /// **Canary.** `irq-throttle-ignores-stamp-canary`: the throttle overwrites the first vector, which ends throttled.
    #[test]
    fn unthrottle_and_throttle_newest_wins() {
        let _g = setup();
        let slots = [0x8000_0012, 0x8000_0013];
        for (slot, hw) in slots.into_iter().zip([52, 53]) {
            let mut b = binding(slot, OWNER, 1, true);
            (b.msi, b.hw) = (true, hw);
            store(b).expect("stored");
        }
        lines::irq_sc_throttle(&CHIP, OWNER, true);
        slots.iter().for_each(|&s| drop_msi(s));
        EARLIER_THROTTLE.store(lines::throttle_stamp_for_host_tests(), Ordering::Relaxed);
        lines::set_throttle_chunk_for_host_tests(1, Some(earlier_throttle_scans));
        lines::irq_sc_throttle(&CHIP, OWNER, false);
        let throttled = slots.map(|s| lines::binding_of(s).is_some_and(|b| b.throttled));
        assert_eq!(throttled, [false, false], "an older throttle left the owner's vectors mixed");
    }

    #[test]
    fn unbudgeted_msi_is_never_throttled() {
        let _g = setup();
        let mut b = binding(0x8000_0004, OWNER, 1, false);
        (b.msi, b.hw) = (true, 41);
        store(b).expect("stored");
        lines::irq_sc_throttle(&CHIP, OWNER, true);
        let mut t = lines::IRQ_BINDINGS.lock_irqsave();
        assert!(t.msis_mut().any(|m| m.hw == 41 && !m.throttled));
    }

    /// What a hart's IMSIC file holds, as the mailbox's enable and disable calls leave it.
    struct File(std::cell::RefCell<std::collections::BTreeSet<u32>>);

    impl File {
        fn new() -> Self {
            File(Default::default())
        }
        fn drain<const W: usize>(&self, p: &MsiPending<4, W>, hart: u32) {
            p.drain(hart, |id, on| {
                let mut f = self.0.borrow_mut();
                if on { f.insert(id) } else { f.remove(&id) };
            });
        }
        fn ids(&self) -> Vec<u32> {
            self.0.borrow().iter().copied().collect()
        }
    }

    /// An enable asked of a hart that is already up reaches its file when its IPI handler drains.
    ///
    /// Mutation: drop the `work` bit in `MsiPending::set`, or the `drain` call in `irqchip::init`/`ipi_work`: the file stays empty.
    #[test]
    fn remote_enable_applied_by_drain() {
        let p = Pending::new();
        let file = File::new();
        p.hart_init(1, |id| { file.0.borrow_mut().insert(id); });
        file.drain(&p, 1);
        assert_eq!(p.request(1, 9), Reach::Ipi);
        assert_eq!(file.ids(), Vec::<u32>::new(), "applied before the hart ran the handler");
        file.drain(&p, 2);
        assert_eq!(file.ids(), Vec::<u32>::new(), "another hart's drain applied it");
        file.drain(&p, 1);
        assert_eq!(file.ids(), vec![9]);
        file.drain(&p, 1);
        assert_eq!(file.ids(), vec![9]);
    }

    /// A disable asked of a running hart clears the identity from its file: it no longer stays enabled for the next owner.
    ///
    /// Mutation: make `MsiPending::cancel` clear the `ids` bit only (the old no-op): the identity stays in the file.
    #[test]
    fn remote_disable_applied_by_drain() {
        let p = Pending::new();
        let file = File::new();
        assert_eq!(p.request(1, 9), Reach::AtInit);
        assert_eq!(p.request(1, 10), Reach::AtInit);
        p.hart_init(1, |id| { file.0.borrow_mut().insert(id); });
        file.drain(&p, 1);
        assert_eq!(file.ids(), vec![9, 10]);
        assert_eq!(p.cancel(1, 9), Reach::Ipi);
        file.drain(&p, 1);
        assert_eq!(file.ids(), vec![10]);
    }

    /// The request made last wins, whichever it was, and an enable asked again after a disable is not lost to it.
    ///
    /// Mutation: have `drain` apply `enable` for every `work` bit: the cancelled identity is enabled.
    #[test]
    fn last_request_wins() {
        let p = Pending::new();
        let file = File::new();
        p.hart_init(1, |_| {});
        assert_eq!(p.request(1, 9), Reach::Ipi);
        assert_eq!(p.cancel(1, 9), Reach::Ipi);
        assert_eq!(p.request(1, 10), Reach::Ipi);
        assert_eq!(p.cancel(1, 10), Reach::Ipi);
        assert_eq!(p.request(1, 10), Reach::Ipi);
        file.drain(&p, 1);
        assert_eq!(file.ids(), vec![10]);
    }

    /// A disable asked while the hart is down is applied when it comes back, as an enable asked while it was down is.
    ///
    /// Mutation: leave the `drain` out of `irqchip::init` after `hart_init`: the withdrawn identity stays enabled in a file that kept it.
    #[test]
    fn withdrawn_request_reaches_returning_hart() {
        let p = Pending::new();
        let file = File::new();
        assert_eq!(p.request(1, 9), Reach::AtInit);
        p.hart_init(1, |id| { file.0.borrow_mut().insert(id); });
        file.drain(&p, 1);
        assert_eq!(file.ids(), vec![9]);
        assert_eq!(p.cancel(1, 9), Reach::Ipi);
        // The hart went down before it ran the handler, and its file kept the bit.
        p.hart_init(1, |_| {});
        file.drain(&p, 1);
        assert_eq!(file.ids(), Vec::<u32>::new());
    }

    /// Requests made while another thread drains are never lost: after the writer stops, one more drain leaves the file as the last
    /// request of each identity asked.
    ///
    /// Mutation: set `dirty` before the `work` bit in `MsiPending::set`, or clear it after the words are read in `drain`: a request is
    /// left unapplied.
    #[test]
    fn racing_requests_are_not_lost() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        let p = Arc::new(Pending::new());
        p.hart_init(1, |_| {});
        let stop = Arc::new(AtomicBool::new(false));
        let drainer = {
            let (p, stop) = (p.clone(), stop.clone());
            std::thread::spawn(move || {
                let file = File::new();
                while !stop.load(Ordering::Acquire) {
                    file.drain(&p, 1);
                }
                file.drain(&p, 1);
                file.ids()
            })
        };
        let writers: Vec<_> = (0..4u32)
            .map(|k| {
                let p = p.clone();
                std::thread::spawn(move || {
                    let mut last = [false; 2];
                    let mut x = 0x2545_F491u32 ^ k.wrapping_mul(0x9E37_79B9);
                    for _ in 0..300_000 {
                        x ^= x << 13;
                        x ^= x >> 17;
                        x ^= x << 5;
                        let (i, on) = ((x % 2) as usize, (x >> 8) & 1 == 1);
                        let id = 20 + 2 * k + i as u32;
                        let reach = if on { p.request(1, id) } else { p.cancel(1, id) };
                        assert_eq!(reach, Reach::Ipi);
                        last[i] = on;
                    }
                    (0..2).filter(|&i| last[i]).map(|i| 20 + 2 * k + i as u32).collect::<Vec<u32>>()
                })
            })
            .collect();
        let want: Vec<u32> = writers.into_iter().flat_map(|w| w.join().expect("writer")).collect();
        stop.store(true, Ordering::Release);
        let seen = drainer.join().expect("drainer");
        assert_eq!(seen, want, "a request was lost to the drain that raced it");
    }
    /// An enable asked and applied, then a disable asked, leaves the identity off: a remote disable is never dropped.
    ///
    /// Mutation: skip the `work` bit of a cancel in `MsiPending::set` (canary `msi-remote-disable-lost-canary`): the file keeps the bit.
    #[test]
    fn enable_then_disable_ends_off() {
        let p = Pending::new();
        let file = File::new();
        p.hart_init(1, |_| {});
        assert_eq!(p.request(1, 9), Reach::Ipi);
        file.drain(&p, 1);
        assert_eq!(p.cancel(1, 9), Reach::Ipi);
        file.drain(&p, 1);
        assert_eq!(file.ids(), Vec::<u32>::new());
    }

    /// A disable asked and applied, then an enable asked, leaves the identity on.
    ///
    /// Mutation: have `drain` call `disable` for every `work` bit: the file stays empty.
    #[test]
    fn disable_then_enable_ends_on() {
        let p = Pending::new();
        let file = File::new();
        p.hart_init(1, |_| {});
        assert_eq!(p.cancel(1, 9), Reach::Ipi);
        file.drain(&p, 1);
        assert_eq!(p.request(1, 9), Reach::Ipi);
        file.drain(&p, 1);
        assert_eq!(file.ids(), vec![9]);
    }

    /// A request made right after the drain read its last word is applied by the next drain: the IPI that request sent finds `dirty`.
    ///
    /// Mutation: clear `dirty` after the words in `MsiPending::drain_at`: that drain returns early and the identity is never enabled.
    #[test]
    fn request_at_scan_end_survives() {
        let p = Pending::new();
        let file = File::new();
        p.hart_init(1, |_| {});
        assert_eq!(p.request(1, 9), Reach::Ipi);
        let mut late = None;
        p.drain_at(1, |id, on| { if on { file.0.borrow_mut().insert(id); } }, |at| {
            if at == Point::Scanned {
                late = Some(p.request(1, 10));
            }
        });
        assert_eq!(late, Some(Reach::Ipi));
        assert_eq!(file.ids(), vec![9]);
        file.drain(&p, 1);
        assert_eq!(file.ids(), vec![9, 10]);
    }

    /// A disable asked after the drain took the request, before it read the state, is what the drain applies.
    ///
    /// Mutation: read `ids` before taking the `work` word in `MsiPending::drain_at`: the first drain enables the identity.
    #[test]
    fn cancel_during_drain_wins() {
        let p = Pending::new();
        let file = File::new();
        p.hart_init(1, |_| {});
        assert_eq!(p.request(1, 9), Reach::Ipi);
        p.drain_at(1, |id, on| { if on { file.0.borrow_mut().insert(id); } else { file.0.borrow_mut().remove(&id); } }, |at| {
            if at == Point::Taken {
                assert_eq!(p.cancel(1, 9), Reach::Ipi);
            }
        });
        assert_eq!(file.ids(), Vec::<u32>::new(), "the drain applied the state it took, not the one asked since");
        file.drain(&p, 1);
        assert_eq!(file.ids(), Vec::<u32>::new());
    }

    /// `pending` is true from the request until the hart's drain takes it, and never for a hart that is not up.
    ///
    /// Mutation: drop the `up` test in `MsiPending::pending`: a hart that never came up holds a free forever.
    #[test]
    fn pending_spans_request_to_drain() {
        let p = Pending::new();
        let file = File::new();
        assert_eq!(p.cancel(2, 9), Reach::AtInit);
        assert!(!p.pending(2, 9), "a hart that is not up has no file to differ");
        p.hart_init(1, |_| {});
        assert!(!p.pending(1, 9));
        assert_eq!(p.cancel(1, 9), Reach::Ipi);
        assert!(p.pending(1, 9));
        assert!(!p.pending(1, 10) && !p.pending(1, 0) && !p.pending(7, 9));
        file.drain(&p, 1);
        assert!(!p.pending(1, 9));
    }

    /// An identity the hart's drain has taken and not written yet is still pending: its file differs from the state asked for.
    ///
    /// Canary `msi-pending-ends-early-canary`.
    #[test]
    fn pending_lasts_until_file_write() {
        let p = Pending::new();
        p.hart_init(1, |_| {});
        assert_eq!(p.cancel(1, 9), Reach::Ipi);
        let (mut taken, mut written) = (Vec::new(), Vec::new());
        p.drain_at(1, |id, _| written.push((id, p.pending(1, id))), |at| {
            if at == Point::Taken {
                taken.push(p.pending(1, 9));
            }
        });
        assert!(taken[0], "the request reads as applied, its file untouched");
        assert_eq!(written, vec![(9, true)]);
        assert!(!p.pending(1, 9));
    }

    /// A hart that writes its own file moves the state asked for too: neither a disable still queued for it nor the sweep of a later
    /// bring-up undoes the write.
    ///
    /// Canary `msi-own-write-unrecorded-canary`.
    #[test]
    fn own_write_outlives_queued_request() {
        let p = Pending::new();
        let file = File::new();
        let write = |id: u32, on: bool| { let mut f = file.0.borrow_mut(); if on { f.insert(id) } else { f.remove(&id) }; };
        p.hart_init(1, |id| write(id, true));
        assert_eq!(p.cancel(1, 9), Reach::Ipi);
        p.set_own(1, 9, true, write);
        assert_eq!(file.ids(), vec![9]);
        file.drain(&p, 1);
        assert_eq!(file.ids(), vec![9], "the queued disable won over the later enable");
        p.set_own(1, 9, false, write);
        p.hart_init(1, |id| write(id, true));
        assert_eq!(file.ids(), Vec::<u32>::new(), "the bring-up enabled an identity its hart had disabled");
        p.set_own(1, 400, true, write);
        assert_eq!(file.ids(), vec![400], "an identity past the tables is written as it was asked");
    }

    fn window() -> UserMsi {
        UserMsi::new()
    }

    fn harts<const W: usize, const N: usize>(ids: &[usize]) -> CpuSet<W, N> {
        let mut m = CpuSet::<W, N>::EMPTY;
        for h in ids {
            m.set(*h);
        }
        m
    }

    /// An identity freed while another hart still has to apply its disable is not reissued, and nothing else reaches it, until the
    /// mailbox is drained.
    ///
    /// Mutation: clear the identity's `retiring` bit unconditionally in `UserMsi::settle` (canary
    /// `msi-free-reissue-pending-disable-canary`): the new owner gets the identity at once.
    #[test]
    fn free_waits_for_remote_disable() {
        let p = Pending::new();
        let file = File::new();
        let w = window();
        p.hart_init(1, |_| {});
        let a = w.alloc(|| Some(100), |h, i| p.pending(h, i)).expect("first identity");
        assert_eq!(a, 100);
        assert_eq!(w.place(a, 1), Some(harts(&[])));
        assert_eq!(p.request(1, a), Reach::Ipi);
        file.drain(&p, 1);
        w.free(a, |h, i| { p.cancel(h, i); });
        assert!(!w.owned(a), "a freed identity still routes to its old owner");
        let b = w.alloc(|| None, |h, i| p.pending(h, i)).expect("second identity");
        assert_ne!(b, a, "reissued before the remote file applied the disable");
        file.drain(&p, 1);
        assert_eq!(file.ids(), Vec::<u32>::new());
        w.free(b, |_, _| {});
        assert_eq!(w.alloc(|| None, |h, i| p.pending(h, i)), Some(a), "still held after the disable was applied");
    }

    /// An identity no file holds is reissued at once, and so is one whose file is on the hart that frees it.
    ///
    /// Mutation: never clear `retiring` in `UserMsi::settle`: the identity never comes back.
    #[test]
    fn free_without_pending_reissues() {
        let p = Pending::new();
        let w = window();
        let a = w.alloc(|| Some(100), |h, i| p.pending(h, i)).expect("identity");
        w.free(a, |_, _| panic!("no file holds it"));
        assert_eq!(w.alloc(|| None, |h, i| p.pending(h, i)), Some(a));
        assert_eq!(w.place(a, 0), Some(harts(&[])));
        w.free(a, |h, i| { p.cancel(h, i); });
        assert_eq!(w.alloc(|| None, |h, i| p.pending(h, i)), Some(a), "hart 0 is not up: no disable is queued");
    }

    /// Two binds at once: the one that found an identity settled does not erase the file the other then recorded for it.
    ///
    /// Canary `msi-settle-unlocked-canary`: the second bind runs between the look and the clear, and its hart is forgotten.
    #[test]
    fn settle_excludes_second_bind() {
        let w = window();
        let a = w.alloc(|| Some(100), |_, _| false).expect("identity");
        assert!(w.place(a, 1).is_some());
        w.free(a, |_, _| {});
        let (tx, rx) = std::sync::mpsc::channel();
        let (mine, theirs) = std::thread::scope(|s| {
            let started = std::cell::Cell::new(false);
            let w = &w;
            let mine = w.alloc(|| None, |_, _| {
                if !started.replace(true) {
                    let tx = tx.clone();
                    s.spawn(move || {
                        let id = w.alloc(|| None, |_, _| false).expect("their identity");
                        assert!(w.place(id, 2).is_some());
                        tx.send(id).expect("sent");
                    });
                    // Under the lock the other bind waits for this one, so it cannot report yet.
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                false
            }).expect("my identity");
            (mine, rx.recv().expect("their identity"))
        });
        assert_ne!(mine, theirs);
        let mut files = Vec::new();
        w.free(theirs, |h, _| files.push(h));
        assert_eq!(files, vec![2], "the file that holds the identity was forgotten");
    }

    /// Enabling in a new file names the old one to disable, and an identity outside the window or not handed out is refused.
    ///
    /// Mutation: return `Some(0)` from `UserMsi::place` regardless of the old files: the old hart keeps the identity enabled.
    #[test]
    fn move_names_the_old_files() {
        let w = window();
        let none = |_: u32, _: u32| false;
        let a = w.alloc(|| Some(100), none).expect("identity");
        assert_eq!(w.place(a, 1), Some(harts(&[])));
        assert_eq!(w.place(a, 2), Some(harts(&[1])));
        assert_eq!(w.place(a, 2), Some(harts(&[1])));
        assert_eq!(w.place(a, NR_CPUS as u32), None);
        assert_eq!(w.place(a + 1, 1), None, "an identity nobody holds");
        assert_eq!(w.place(5, 1), None, "a kernel identity below the window");
        assert_eq!(w.place(100 + 32, 1), None);
    }

    /// A hart past 64 is a ring-3 MSI target, and its old file is named for the disable.
    ///
    /// Mutation: refuse `hart >= 64` in `UserMsiOf::place`, or keep one word per identity: hart 100 gets `None`.
    #[test]
    fn move_reaches_hart_100() {
        let w = UserMsiOf::<2, 128>::new();
        let none = |_: u32, _: u32| false;
        let a = w.alloc(|| Some(100), none).expect("identity");
        assert_eq!(w.place(a, 100), Some(harts(&[])));
        assert_eq!(w.place(a, 2), Some(harts(&[100])));
        assert_eq!(w.place(a, 100), Some(harts(&[2])));
        assert_eq!(w.place(a, 128), None, "a hart past the set");
        let mut gone = Vec::new();
        w.free(a, |h, i| gone.push((h, i)));
        assert_eq!(gone, vec![(2, a), (100, a)]);
    }

    /// The enables of an identity past 256 reach a hart's file once the IMSIC implements it, and none past its count does.
    ///
    /// Mutation: refuse `id >= 256` in `MsiPending::set` (canary `msi-id-ceiling-canary`): identity 300 is refused.
    #[test]
    fn ids_past_256_reach_files() {
        let p = MsiPending::<4, 32>::new();
        let file = File::new();
        p.set_limit(2048);
        p.hart_init(1, |_| {});
        assert_eq!(p.request(1, 300), Reach::Ipi);
        assert_eq!(p.request(1, 2047), Reach::Ipi);
        assert_eq!(p.request(1, 2048), Reach::Refused, "past riscv,num-ids");
        file.drain(&p, 1);
        assert_eq!(file.ids(), vec![300, 2047]);
        p.set_limit(1000);
        assert_eq!(p.request(1, 999), Reach::Ipi);
        assert_eq!(p.request(1, 1000), Reach::Refused);
        assert_eq!(p.cancel(1, 1500), Reach::Refused, "an identity the IMSIC lacks has nothing to disable");
    }

    /// The tables never hold more than their build ceiling, whatever the IMSIC says.
    ///
    /// Mutation: store `limit` unclamped in `MsiPending::set_limit`: identity 256 passes the check and indexes past the tables.
    #[test]
    fn imsic_count_cut_to_tables() {
        let p = Pending::new();
        p.set_limit(2048);
        assert_eq!(p.limit(), 256);
        assert_eq!(p.request(1, 256), Reach::Refused);
        assert_eq!(p.request(1, 255), Reach::AtInit);
        assert!(!p.pending(1, 4000));
    }

    /// The ready set names every hart the build can address: a pin to hart 200 or 100 reaches it.
    ///
    /// Mutation: cut the ready set to 32 harts (canary `ext-ready-u32-canary`): hart 200 falls back to the boot hart.
    #[test]
    fn ready_set_spans_all_harts() {
        let mut ready = CpuSet::<4, 256>::EMPTY;
        for h in [0, 40, 100, 200] {
            ready.set(h);
        }
        assert_eq!(route_for(Some(200), 1, &ready, 0), 200);
        assert_eq!(route_for(Some(100), 1, &ready, 0), 100);
        assert_eq!(route_for(None, 40, &ready, 0), 40, "no pin goes where the line binds");
        assert_eq!(route_for(Some(201), 1, &ready, 7), 7, "a hart that never came up");
        assert_eq!(route_for(Some(256), 1, &ready, 7), 7, "a hart past the set");
        assert_eq!(route_for(None, 300, &ready, 7), 7);
    }

    /// A pinned owner gets its pin, an unpinned one the hart it binds from, each only when that hart takes interrupts.
    ///
    /// Mutation: return `boot` unconditionally in `route_for`: the first assertion reads 0; drop the ready test: a pin to hart 5 holds.
    #[test]
    fn pin_then_binder_then_boot() {
        let mut ready = CpuSet::<1, 64>::EMPTY;
        for h in 0..4 {
            ready.set(h);
        }
        assert_eq!(route_for(Some(3), 1, &ready, 0), 3);
        assert_eq!(route_for(Some(2), 2, &ready, 1), 2);
        assert_eq!(route_for(None, 1, &ready, 0), 1);
        assert_eq!(route_for(Some(5), 1, &ready, 0), 0);
        assert_eq!(route_for(None, 6, &ready, 2), 2);
        let mut only_boot = CpuSet::<1, 64>::EMPTY;
        only_boot.set(0);
        assert_eq!(route_for(Some(3), 1, &only_boot, 0), 0, "a secondary that never came up");
    }

    /// Mutation: take the first line, wired or not, and the service's events share a device's line.
    #[test]
    fn derived_line_is_not_wired() {
        use azos_irq::user_irq::{bindable, derive_line, derived};
        assert!(!derived(0) && !derived(37));
        assert_eq!(derive_line(|l| l != 37), Some(37));
        assert!(derived(37) && bindable(37));
        assert_eq!(derive_line(|_| false), Some(37), "the machine has one");
    }

    /// Lines past 256 are owned, bound and routed like the first ones, and the controller's count bounds them below the table.
    ///
    /// Mutation: size the bitmaps for 256 lines (`W = 8`) or test `irq < 256` in `LineTable::bindable`: line 299 is refused.
    #[test]
    fn lines_past_256_are_ownable() {
        let t = LineTable::<300, 10>::new();
        assert!(t.bindable(299, 300));
        assert!(!t.bindable(300, 300) && !t.bindable(0, 300));
        assert!(!t.bindable(299, 299), "the controller has fewer lines than the table");
        assert!(!t.bindable(20, 10));
        t.mark_kernel(280);
        assert!(!t.bindable(280, 300) && !t.mark(280, 300));
        t.unmark_kernel(280);
        assert!(t.mark(280, 300));
        assert!(t.mark(299, 300));
        assert!(t.owned(299) && t.owned(280) && !t.owned(298) && !t.owned(0));
        assert!(t.unmark(299));
        assert!(!t.owned(299) && t.owned(280), "the neighbour lost its ownership");
        assert!(!t.unmark(299), "a line nobody owns was released");
        t.note_dtb_trigger(290, true);
        t.note_dtb_trigger(291, false);
        assert_eq!((t.dtb_trigger(290), t.dtb_trigger(291), t.dtb_trigger(292)), (Some(true), Some(false), None));
        t.note_dtb_trigger(290, false);
        assert_eq!(t.dtb_trigger(290), Some(false), "a later note overrides");
    }

    /// A route and a first delivery hold any hart index, per line, once per bind.
    ///
    /// Mutation: store the hart in 8 bits (canary `irq-route-u8-canary`): hart 300 reads back as 254.
    #[test]
    fn route_holds_hart_300() {
        let t = LineTable::<300, 10>::new();
        assert_eq!(t.routed_hart(299), None, "a line never bound has no route");
        t.set_route(299, 300);
        t.set_route(10, 200);
        assert_eq!(t.routed_hart(299), Some(300));
        assert_eq!(t.routed_hart(10), Some(200), "the neighbour's route");
        assert_eq!(t.first_delivery(299), None, "reported before any delivery");
        t.note_taken(299, 300);
        assert_eq!(t.first_delivery(299), Some(300));
        assert_eq!(t.first_delivery(299), None, "reported twice");
        t.note_taken(299, 300);
        assert_eq!(t.first_delivery(299), None, "a later delivery of the same bind");
        t.set_route(299, 2);
        assert_eq!(t.routed_hart(299), Some(2), "a later bind moves the line");
        assert_eq!(t.first_delivery(299), None, "the previous bind's delivery was reported again");
        t.note_taken(299, 2);
        assert_eq!(t.first_delivery(299), Some(2));
        assert_eq!(t.routed_hart(300), None, "a line past the table");
        t.set_route(5, 70_000);
        assert_eq!(t.routed_hart(5), None, "a hart the table cannot hold is no route");
    }

    /// A refused bind drops the ownership and keeps the recorded route, which the next bind is told.
    #[test]
    fn refused_bind_keeps_the_route() {
        let _g = setup();
        assert!(user_irq::bind(LINE, 3, |old| old.is_none()));
        assert!(user_irq::owned(LINE));
        let mut told = None;
        assert!(!user_irq::bind(LINE, 5, |old| { told = old; false }));
        assert_eq!(told, Some(3));
        assert!(!user_irq::owned(LINE), "a line nothing delivers stayed owned");
        assert_eq!(user_irq::routed_hart(LINE), Some(3));
        assert!(user_irq::bind(LINE, 5, |old| old == Some(3)));
        assert_eq!(user_irq::routed_hart(LINE), Some(5));
        user_irq::release(LINE, || ());
    }

    /// The controller masks the line while the handler still sees it owned, and never a line nobody owns.
    #[test]
    fn release_masks_before_disowning() {
        // The recorded route outlives a release, and `refused_bind_keeps_the_route` needs a line without one.
        const OTHER_LINE: u32 = LINE + 4;
        let _g = setup();
        assert!(user_irq::bind(OTHER_LINE, 3, |_| true));
        let mut owned = false;
        user_irq::release(OTHER_LINE, || owned = user_irq::owned(OTHER_LINE));
        assert!(owned && !user_irq::owned(OTHER_LINE));
        user_irq::release(OTHER_LINE, || panic!("masked a line nobody owns"));
    }
}
