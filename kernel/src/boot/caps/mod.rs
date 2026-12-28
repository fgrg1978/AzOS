// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

// The classes `azos_caps::cap_store` charges are bytes, numbered as the ledger's.
const _: () = {
    use azos_caps::cap_store::{KMEM_BOUNCE, KMEM_CAP_TABLE, KMEM_EP_QUEUE, KMEM_IO_RING, KMEM_IRQ_BINDING, KMEM_MEMOBJ_META, KMEM_PORT};
    use azos_sched::domain::KmemClass;
    assert!(KMEM_CAP_TABLE == KmemClass::CapTable as u8);
    assert!(KMEM_EP_QUEUE == KmemClass::EpQueue as u8);
    assert!(KMEM_MEMOBJ_META == KmemClass::MemObjMeta as u8);
    assert!(KMEM_IO_RING == KmemClass::IoRing as u8);
    assert!(KMEM_PORT == KmemClass::Port as u8);
    assert!(KMEM_BOUNCE == KmemClass::Bounce as u8);
    assert!(KMEM_IRQ_BINDING == KmemClass::IrqBinding as u8);
};

fn cap_event(e: azos_caps::cap_store::CapEvent) {
    azos_ipc::port::port_cap_event(e);
    azos_syscall::ioport::ioport_cap_event(e);
    azos_syscall::nicq::nicq_cap_event(e);
}

fn kmem_charge(key: u32, class: u8, bytes: u64) -> bool {
    azos_mm::budget::KmemClass::from_index(class)
        .is_some_and(|c| azos_sched::domain::kmem_charge(key, c, bytes))
}

/// May run under a spinlock. A refusal is recorded in the lock-free ring only.
fn kmem_charge_atomic(key: u32, class: u8, bytes: u64) -> bool {
    azos_mm::budget::KmemClass::from_index(class)
        .is_some_and(|c| azos_sched::domain::kmem_charge_atomic(key, c, bytes))
}

fn kmem_discharge(key: u32, class: u8, bytes: u64) {
    if let Some(c) = azos_mm::budget::KmemClass::from_index(class) {
        azos_sched::domain::kmem_discharge(key, c, bytes);
    }
}

fn path_stop() -> bool {
    azos_sched::scheduler::current_stop_request().is_some()
}

#[cfg(feature = "page-owner")]
fn page_owner_domain() -> u32 {
    azos_sched::scheduler::current_domain().unwrap_or(azos_sched::domain::NONE)
}

/// The Domain whose books named a frame it does not have ends, told once however many frames it gives back.
fn end_program(key: u32) {
    use core::sync::atomic::{AtomicU32, Ordering};
    static LAST: AtomicU32 = AtomicU32::new(azos_sched::domain::NONE);
    if LAST.swap(key, Ordering::Relaxed) == key {
        return;
    }
    let told = azos_sched::scheduler::domain_end(key, azos_abi::ushell::StopReason::RESOURCE);
    crate::kprintln!("[MM] a refused free ended Domain {:#x} ({} task(s))", key, told);
}

fn cap_clock_ns() -> u64 {
    azos_abi::time::ticks_to_ns(azos_time::now(), azos_time::TIMER_FREQ)
}

#[inline(always)]
pub(super) fn install_cap_hooks() {
    // Before the first user task. Unset, a warrant with a deadline reads as expired, and a `RECEIPT` caveat finds none and refuses.
    azos_caps::cap_store::set_cap_event_hook(cap_event);
    azos_caps::cap::message_refs::set_hooks(azos_irq::lines::message_handle_delta, azos_ipc::msi_bind::retire_unheld);
    azos_caps::cap_store::set_kmem_hooks(kmem_charge, kmem_discharge);
    azos_caps::cap_store::set_kmem_atomic_hook(kmem_charge_atomic);
    azos_mm::path_reserve::set_hooks(
        azos_sched::domain::kmem_charge, azos_sched::domain::kmem_try_charge, azos_sched::domain::kmem_discharge, path_stop,
    );
    azos_mm::pmm::set_end_program_hook(end_program);
    #[cfg(feature = "page-owner")]
    azos_mm::page_owner::set_owner_hook(page_owner_domain);
    azos_caps::cap::set_clock(cap_clock_ns);
    const _: () = assert!(azos_actuation::logger::NO_RECEIPT_AGE == azos_caps::cap::NO_RECEIPT);
    azos_caps::cap::set_receipt_probe(azos_actuation::logger::receipt_ages);
    azos_caps::cap::set_window_probe(azos_sched::rt::window_open);
}
