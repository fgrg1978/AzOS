// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// `PORT_SRC_IRQ` and the ACK: a line bound to a port, its event, and who may ask.

use azos_abi::invoke::{CLASS_DRIVER, DEVICE_IRQ_CPU_ANY};

/// An op through the entry, in the register form.
fn irq_invoke(line: u64, op: u16, w0: u64, w1: u64, w2: u64) -> i64 {
    let mut out = crate::dispatch::SyscallOut::new();
    crate::invoke::sys_invoke(line, azos_abi::invoke::INVOKE_REGS | op as u64, w0, w1, w2, 0, &mut out)
}

/// `PORT_BIND` of the line `line` (`PORT_SRC_IRQ`) on `port`.
fn irq_bind_op(line: u64, port: u64, key: u64, cpu: u64) -> i64 {
    let mut out = crate::dispatch::SyscallOut::new();
    let opw = azos_abi::invoke::INVOKE_REGS | azos_abi::invoke::PORT_BIND as u64;
    crate::invoke::sys_invoke(port, opw, azos_abi::syscall_nr::PORT_SRC_IRQ, line, key, cpu, &mut out)
}

/// `PORT_BIND_F_REMOVE` of the line `line` on `port`.
fn irq_unbind_op(line: u64, port: u64) -> i64 {
    let mut out = crate::dispatch::SyscallOut::new();
    let opw = azos_abi::invoke::INVOKE_REGS | azos_abi::invoke::PORT_BIND as u64;
    let ty = azos_abi::syscall_nr::PORT_SRC_IRQ | azos_abi::syscall_nr::PORT_BIND_F_REMOVE;
    crate::invoke::sys_invoke(port, opw, ty, line, 0, 0, &mut out)
}

fn irq_ack_op(line: u64) -> i64 {
    irq_invoke(line, azos_abi::invoke::DEVICE_IRQ_ACK, 0, 0, 0)
}

/// **`PORT_SRC_IRQ` binds the IRQ to the port its capability names, and the
/// binding delivers to no other port, the one created next at that index
/// included.**
///
/// **Canary.** Bind with the port's index (`PORT.idx(r)`) instead of its
/// reference: `irq_bind_port` refuses the bare index and the bind reads
/// `CapStale`.
#[test]
fn irq_bind_names_its_port() {
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    ring3(a, SLOT_A);
    let port = handle(sys_port_create_typed());
    let irq = held::<Irq>(a, CapPerms::READ, IRQ);

    let bound = handle(irq_bind_op(irq, port, 0xAB, DEVICE_IRQ_CPU_ANY));
    azos_ipc::irq_bind::irq_dispatch(IRQ);
    assert_eq!(sys_port_poll_typed(port, BUF as u64), EVENT);
    let e = take_event(BUF);
    assert_eq!(u64::from_le_bytes(e[..8].try_into().unwrap()), 0xAB, "the key");
    assert_eq!(e[8], azos_abi::syscall_nr::PORT_EVENT_IRQ, "an IRQ event");
    assert_eq!(u64::from_le_bytes(e[16..].try_into().unwrap()), u64::from(IRQ), "the IRQ number");
    assert_eq!(irq_ack_op(bound), 0, "the ACK unmasks");

    let r = resource_of::<Port>(a, port);
    assert_eq!(sys_port_destroy_typed(port), 0);
    let port2 = handle(sys_port_create_typed());
    assert_eq!(PORT.idx(resource_of::<Port>(a, port2)), PORT.idx(r), "precondition: the index was reused");
    azos_ipc::irq_bind::irq_dispatch(IRQ);
    assert_eq!(
        sys_port_poll_typed(port2, BUF as u64),
        errno(Status::Again),
        "the port created next at the index received the old binding's event"
    );
}

/// **An IRQ event reaches ring 3 with the CPU its line is routed to in byte 9**
/// (and 0 in the code); the other events carry 0 there.
///
/// **Canary.** Leave `buf[PORT_EVENT_CPU_OFFSET]` unwritten in
/// `copy_port_event_out`: byte 9 reads 0 for a line routed to CPU 1.
///
/// The bind answers the handle to acknowledge with, never the CPU. Mutant `irq-bind-answers-cpu`.
#[test]
fn irq_event_carries_its_cpu() {
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    ring3(a, SLOT_A);
    let port = handle(sys_port_create_typed());
    let irq = held::<Irq>(a, CapPerms::READ, IRQ);
    // With `IRQ_THREADED` the explicit CPU is the one the reservation runs on.
    ipc_sched_shim::rt::set_reservation_cpu(1);
    let bound = handle(irq_bind_op(irq, port, 0xAB, 1));
    ipc_sched_shim::rt::set_reservation_cpu(0);
    azos_ipc::irq_bind::irq_dispatch(IRQ);
    assert_eq!(sys_port_poll_typed(port, BUF as u64), EVENT);
    let e = take_event(BUF);
    assert_eq!(e[azos_abi::syscall_nr::PORT_EVENT_CPU_OFFSET], 1, "byte 9 is the CPU");
    assert_eq!(u16::from_le_bytes([e[10], e[11]]), 1, "one interrupt was delivered");
    assert_eq!(irq_ack_op(bound), 0);
    // An event that is not an interrupt's carries no CPU.
    azos_ipc::port::port_queue_event_ref(resource_of::<Port>(a, port), event(0x77)).unwrap();
    assert_eq!(sys_port_poll_typed(port, BUF as u64), EVENT);
    assert_eq!(take_event(BUF)[azos_abi::syscall_nr::PORT_EVENT_CPU_OFFSET], 0);
    assert_eq!(event_at_buf(), (0x77, 3, WIDE_SOURCE), "the source is a whole word");
    assert_eq!(take_event(BUF)[12..16], [0; 4], "and the reserved bytes are 0");
}

/// **`PORT_SRC_IRQ` refuses in its documented order.** The op first, then
/// the port's capability (`WRITE`; a bind adds a source, so containment
/// refuses it), then the line's (its right: `READ`), then the CPU; a line
/// another task binds is `Busy`. The ACK of a line nobody binds is
/// `NotFound`, and containment leaves an ACK live. The remove takes the
/// caller's binding and only it.
///
/// **Canaries.** Resolve the port with `get_uncontained`: the contained bind
/// reads 0. Ask `NONE` of the line: the one without `READ` binds. Take
/// the CPU as given: the bind to CPU 9 of 4 reads 0.
#[test]
fn irq_bind_refuses_in_order() {
    use azos_abi::invoke::op;
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let pt_a = ring3(a, SLOT_A);
    let port = handle(sys_port_create_typed());
    let r = resource_of::<Port>(a, port);
    let ro_port = held::<Port>(a, CapPerms::READ, r);
    let irq = held::<Irq>(a, CapPerms::READ, IRQ);
    let wo_irq = held::<Irq>(a, CapPerms::WRITE, IRQ);
    let forged_irq = CapHandle::pack_checked(ty::IRQ, 1, 77).expect("handle fields fit").user_word(a);
    let forged_port = CapHandle::pack_checked(ty::PORT, 1, 78).expect("handle fields fit").user_word(a);
    let any = DEVICE_IRQ_CPU_ANY;

    assert_eq!(irq_invoke(irq, op(CapKind::Device, CLASS_DRIVER, 99), 0, 0, 0), errno(Status::Unsupported), "an unknown op");
    assert_eq!(irq_ack_op(forged_irq), errno(Status::CapStale), "a forged line, ACK");
    assert_eq!(irq_bind_op(forged_irq, port, 1, any), errno(Status::CapStale), "a forged line, bind");
    assert_eq!(irq_bind_op(wo_irq, port, 1, any), errno(Status::CapPerms), "a line without READ");
    assert_eq!(irq_ack_op(wo_irq), errno(Status::CapPerms), "a line without READ, ACK");
    assert_eq!(irq_bind_op(irq, forged_port, 1, any), errno(Status::CapStale), "a forged port");
    assert_eq!(irq_bind_op(irq, port ^ 1 << 40, 1, any), errno(Status::CapStale), "a port handle with a stray bit");
    assert_eq!(irq_bind_op(irq ^ 1 << 40, port, 1, any), errno(Status::CapStale), "a line handle with a stray bit");
    assert_eq!(irq_bind_op(irq, ro_port, 1, any), errno(Status::CapPerms), "a READ-only port");
    assert_eq!(irq_bind_op(irq, irq, 1, any), errno(Status::Invalid), "a line as the port");
    assert_eq!(irq_bind_op(port, port, 1, any), errno(Status::CapKind), "a port as the line");
    assert_eq!(irq_bind_op(irq, port, 1, 9), errno(Status::Invalid), "a CPU that is not online");
    assert_eq!(irq_bind_op(irq, port, 1, u64::MAX - 1), errno(Status::Invalid));
    assert_eq!(irq_ack_op(irq), errno(Status::CapStale), "a seed cannot ACK");
    assert_eq!(azos_ipc::irq_bind::irq_bindings_of(IRQ), 0, "a refused bind stored a binding");

    azos_caps::cap::degraded_set(true);
    assert_eq!(irq_bind_op(irq, port, 1, any), errno(Status::Contained), "a bind is contained");
    azos_caps::cap::degraded_set(false);
    // With `IRQ_THREADED` the explicit CPU is the one the reservation runs on.
    ipc_sched_shim::rt::set_reservation_cpu(2);
    let bound = handle(irq_bind_op(irq, port, 1, 2));
    ipc_sched_shim::rt::set_reservation_cpu(0);

    // A second task holding the line cannot take it from the first.
    ring3(b, SLOT_B);
    let port_b = handle(sys_port_create_typed());
    let irq_b = held::<Irq>(b, CapPerms::READ, IRQ);
    assert_eq!(irq_bind_op(irq_b, port_b, 2, any), errno(Status::Busy), "a line another task binds");
    assert_eq!(irq_unbind_op(irq_b, port_b), errno(Status::NotFound), "a remove takes only the caller's binding");
    assert_eq!(azos_ipc::irq_bind::irq_bindings_of(IRQ), 1);
    become_task(a, pt_a);
    azos_caps::cap::degraded_set(true);
    assert_eq!(irq_ack_op(bound), 0, "an ACK is not contained");
    azos_caps::cap::degraded_set(false);
    assert_eq!(irq_unbind_op(irq, port), 0, "the remove");
    assert_eq!(azos_ipc::irq_bind::irq_bindings_of(IRQ), 0, "the line is bound no more");
    assert_eq!(sys_port_poll_typed(port, BUF as u64), EVENT, "the remove told the port");
    let e = take_event(BUF);
    assert_eq!(e[8], azos_abi::syscall_nr::PORT_EVENT_SOURCE_GONE, "a source-gone event");
    assert_eq!(u16::from_le_bytes([e[10], e[11]]), azos_abi::error::Status::Revoked as u16);
    assert_eq!(u64::from_le_bytes(e[16..].try_into().unwrap()), u64::from(IRQ), "naming the line");
    assert_eq!(irq_ack_op(bound), errno(Status::CapStale), "and the binding cap is stale");
}

/// **A line the kernel has no descriptor for binds nothing:** `NoDevice`, no binding stored, and the remove finds none. It is what
/// `captest` reads of its absent line, for the kernel prints nothing there.
///
/// Mutants: `absent-line-answers-invalid`, `irq-remove-of-nothing-succeeds`.
#[test]
fn absent_line_binds_nothing() {
    const ABSENT: u32 = 1000;
    host_needs!(azos_irq::lines::WIRED_LINES <= ABSENT as usize, "CONFIG_IRQ_DESC_MAX=256");
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    ring3(a, SLOT_A);
    let port = handle(sys_port_create_typed());
    let line = held::<Irq>(a, CapPerms::READ, ABSENT);
    assert_eq!(irq_bind_op(line, port, 1, DEVICE_IRQ_CPU_ANY), errno(Status::NoDevice));
    assert_eq!(azos_ipc::irq_bind::irq_bindings_of(ABSENT), 0);
    assert_eq!(irq_unbind_op(line, port), errno(Status::NotFound));
}

#[test]
fn delegated_binding_acks() {
    use azos_irq::{fake, IrqChip, CHIP};
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    let pt_b = ring3(b, SLOT_B);
    ring3(a, SLOT_A);
    let port = handle(sys_port_create_typed());
    let seed = held::<Irq>(a, CapPerms::READ.union(CapPerms::TRANSFER), IRQ);
    let any = DEVICE_IRQ_CPU_ANY;
    let old = handle(irq_bind_op(seed, port, 1, any));
    assert_eq!(irq_unbind_op(seed, port), 0);
    let bound = handle(irq_bind_op(seed, port, 2, any));
    CHIP.mask(IRQ);
    azos_ipc::irq_bind::irq_dispatch(IRQ);
    assert_eq!(irq_ack_op(seed), errno(Status::CapStale));
    assert_eq!(irq_ack_op(old), errno(Status::CapStale));
    assert!(fake::is_masked(IRQ));

    // The word is the caller's sealed handle, not the table's own.
    assert_ne!(azos_ipc::irq_bind::split_resource(resource_of::<Irq>(a, bound)).1, 0);
    let ack = azos_caps::cap_store::move_cap(a, b, table_handle(a, bound), None).unwrap().user_word(b);
    become_task(b, pt_b);
    assert_eq!(irq_ack_op(ack), 0);
    assert!(!fake::is_masked(IRQ));
    let _ = fake::take_log();
    assert_eq!(irq_ack_op(ack), 0);
    assert!(fake::take_log().is_empty(), "idle ACK wrote the controller");
    assert_eq!(crate::caps::sys_cap_close(ack), 0);
    assert_eq!(irq_ack_op(ack), errno(Status::CapStale));
    assert_eq!(azos_ipc::irq_bind::irq_bindings_of(IRQ), 1);
}

#[test]
fn wrap_sweeps_only_binding_caps() {
    use azos_ipc::irq_bind::{binding_resource, MSI_LINE};
    let _g = serial();
    let (a, b) = (fresh_tid(), fresh_tid());
    let _s = Scene::new(&[a, b]);
    ring3(a, SLOT_A);
    ring3(b, SLOT_B);
    let read = CapPerms::READ;
    let seed = held::<Irq>(a, read, IRQ);
    let msi = held::<Irq>(b, read, MSI_LINE | 1);
    let old = held::<Irq>(a, read, binding_resource(IRQ, 1));
    let copy = held::<Irq>(b, read, binding_resource(IRQ, 2));
    let other = held::<Irq>(b, read, binding_resource(IRQ + 1, 1));
    azos_caps::cap_store::sweep_irq_line(IRQ);
    for (tid, cap) in [(a, old), (b, copy)] {
        assert!(azos_caps::cap_store::with_table(tid, |t| t.peek_raw(table_handle(tid, cap)))
            .flatten().is_none());
    }
    assert_eq!(resource_of::<Irq>(a, seed), IRQ);
    assert_eq!(resource_of::<Irq>(b, msi), MSI_LINE | 1);
    assert_eq!(resource_of::<Irq>(b, other), binding_resource(IRQ + 1, 1), "another line's capability");
}

#[test]
fn full_table_rolls_back_bind() {
    use azos_irq::{IrqChip, CHIP};
    let _g = serial();
    let tid = fresh_tid();
    let _s = Scene::new(&[tid]);
    ring3(tid, SLOT_A);
    let port = handle(sys_port_create_typed());
    let seed = held::<Irq>(tid, CapPerms::READ, IRQ);
    azos_caps::cap_store::with_table(tid, |t| {
        while t.grant::<Irq>(CapPerms::READ, IRQ).is_some() {}
    }).unwrap();
    assert_eq!(irq_bind_op(seed, port, 1, DEVICE_IRQ_CPU_ANY), errno(Status::TableFull));
    assert_eq!(azos_ipc::irq_bind::irq_bindings_of(IRQ), 0);
    assert!(!CHIP.owned(IRQ));
}

/// **A message-signalled slot (`MSI_LINE | k`) does not bind, and nobody is told its message**: with the platform's MSI
/// up, the bind is `Unsupported`, no reply word is written and no vector is taken. Mutant `irq-msi-slot-binds`.
#[test]
fn msi_slot_does_not_bind() {
    use azos_ipc::irq_bind::{set_msi_ops, MsiOps, MSI_LINE};
    static TAKEN: AtomicU32 = AtomicU32::new(0);
    fn alloc() -> Option<u32> {
        TAKEN.fetch_add(1, Ordering::Relaxed);
        Some(77)
    }
    fn free(_: u32) {}
    fn enable(_: u32, _: u32) -> bool { true }
    fn message(id: u32, cpu: u32, _rid: u32) -> Option<(u64, u32)> { Some((0xFEE0_0000 + cpu as u64 * 0x1000, id)) }
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    ring3(a, SLOT_A);
    let port = handle(sys_port_create_typed());
    let slot = held::<Irq>(a, CapPerms::READ, MSI_LINE | 5);
    set_msi_ops(MsiOps { supported: || true, alloc, free, unroute: |_, _| true, enable, message });
    ipc_sched_shim::rt::set_reservation_cpu(2);
    let mut out = crate::dispatch::SyscallOut::new();
    let rc = crate::invoke::sys_invoke(
        port,
        azos_abi::invoke::INVOKE_REGS | azos_abi::invoke::PORT_BIND as u64,
        azos_abi::syscall_nr::PORT_SRC_IRQ, slot, 0x51, 2, &mut out,
    );
    ipc_sched_shim::rt::set_reservation_cpu(0);
    set_msi_ops(MsiOps { supported: || false, alloc: || None, free, unroute: |_, _| true, enable, message });
    assert_eq!(rc, errno(Status::Unsupported));
    assert!(!out.written, "a reply word names the message: {:?}", out.regs);
    assert_eq!(TAKEN.load(Ordering::Relaxed), 0, "a vector was taken");
    assert_eq!(azos_ipc::irq_bind::irq_bindings_of(MSI_LINE | 5), 0, "nothing is bound");
}

/// **An interrupt line answers `PORT_SRC_IRQ` and `DEVICE_IRQ_ACK` through
/// a capability whose mask lists `DRIVER`, and the port a bind reports to is
/// the handle the bind is an op of: `PORT_BIND` steers it (`CTL`).** The port
/// is checked first, then the line.
///
/// **Canary.** Resolve the line with `class_op(ty::IRQ, CLASS_CTL)` in
/// `port_bind_irq`: the bind through the `DRIVER` copy reads `CapPerms`.
#[test]
fn op_mask_gates_irq_ops() {
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    ring3(a, SLOT_A);
    let port = handle(sys_port_create_typed());
    let irq = held::<Irq>(a, CapPerms::READ, IRQ);
    let (drv, rd) = (only(a, irq, CLASS_DRIVER), only(a, irq, CLASS_READ));
    let (port_ctl, port_rd) = (only(a, port, CLASS_CTL), only(a, port, CLASS_READ));
    let denied = errno(Status::CapPerms);
    let any = DEVICE_IRQ_CPU_ANY;

    // The class is checked before the binding generation.
    assert_eq!(irq_ack_op(rd), denied);
    assert_eq!(irq_ack_op(drv), errno(Status::CapStale));
    // The bind: the port's mask first, then the line's.
    assert_eq!(irq_bind_op(rd, port_ctl, 1, any), denied, "the line's mask excludes DRIVER");
    assert_eq!(irq_bind_op(drv, port_rd, 1, any), denied, "the port's mask excludes CTL");
    let bound = handle(irq_bind_op(drv, port_ctl, 0xCD, any));
    azos_ipc::irq_bind::irq_dispatch(IRQ);
    assert_eq!(sys_port_poll_typed(port, BUF as u64), EVENT, "the bind delivers");
    assert_eq!(key_at_buf(), 0xCD);
    assert_eq!(irq_ack_op(bound), 0);
    assert_eq!(irq_ack_op(rd), denied);
}
