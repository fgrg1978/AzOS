// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

// The classes `azos_caps::cap_store` charges are bytes, numbered as the ledger's.
const _: () = {
    use azos_caps::cap_store::{KMEM_BOUNCE, KMEM_CAP_TABLE, KMEM_EP_QUEUE, KMEM_IO_RING, KMEM_MEMOBJ_META, KMEM_PORT};
    use azos_sched::domain::KmemClass;
    assert!(KMEM_CAP_TABLE == KmemClass::CapTable as u8);
    assert!(KMEM_EP_QUEUE == KmemClass::EpQueue as u8);
    assert!(KMEM_MEMOBJ_META == KmemClass::MemObjMeta as u8);
    assert!(KMEM_IO_RING == KmemClass::IoRing as u8);
    assert!(KMEM_PORT == KmemClass::Port as u8);
    assert!(KMEM_BOUNCE == KmemClass::Bounce as u8);
};

/// The capability store's one event hook (`cap_store::CapEventHook`): the
/// port bindings, then the I/O ports.
fn cap_event(e: azos_caps::cap_store::CapEvent) {
    azos_ipc::port::port_cap_event(e);
    azos_syscall::ioport::ioport_cap_event(e);
}

/// `azos_caps::cap_store::set_kmem_hooks`: charge a Domain's ledger. A class
/// the ledger does not know is refused (the const assertions above keep the
/// numbering equal, so this is unreachable).
fn kmem_charge(key: u32, class: u8, bytes: u64) -> bool {
    azos_mm::budget::KmemClass::from_index(class)
        .is_some_and(|c| azos_sched::domain::kmem_charge(key, c, bytes))
}

/// `azos_caps::cap_store::set_kmem_atomic_hook`: [`kmem_charge`] for a context
/// that may hold a spinlock or be a real-time submit; its refusal is recorded
/// in the lock-free ring only.
fn kmem_charge_atomic(key: u32, class: u8, bytes: u64) -> bool {
    azos_mm::budget::KmemClass::from_index(class)
        .is_some_and(|c| azos_sched::domain::kmem_charge_atomic(key, c, bytes))
}

/// `azos_caps::cap_store::set_kmem_hooks`: give a Domain's ledger back.
fn kmem_discharge(key: u32, class: u8, bytes: u64) {
    if let Some(c) = azos_mm::budget::KmemClass::from_index(class) {
        azos_sched::domain::kmem_discharge(key, c, bytes);
    }
}

/// The monotonic nanoseconds a capability's deadline is compared with
/// (`azos_caps::cap::set_clock`).
fn cap_clock_ns() -> u64 {
    azos_abi::time::ticks_to_ns(azos_drv_sys::timebase::now(), azos_drv_sys::timebase::TIMER_FREQ)
}

#[inline(always)]
pub(super) fn install_cap_hooks() {
    // A channel/io_ring port binding dies with the
    // capability it was made through and follows it when it moves
    // (`azos_ipc::port::port_cap_event`); the I/O ports a thread opened
    // close with theirs (`azos_syscall::ioport::ioport_cap_event`). Before
    // the first user task.
    azos_caps::cap_store::set_cap_event_hook(cap_event);
    // KMEM-CHARGE: the capability table, endpoints and MemObjs a Domain owns
    // are charged to its kernel-memory ledger (`azos_sched::domain`), against
    // its row's `kmem_kib`. Before the first user task.
    azos_caps::cap_store::set_kmem_hooks(kmem_charge, kmem_discharge);
    azos_caps::cap_store::set_kmem_atomic_hook(kmem_charge_atomic);
    // D3/L4: a warrant's deadline is read against the monotonic clock the v2
    // call's deadline uses (`ipc_v2::sys_ipc_call_v2`). Before the first user
    // task: unset, a warrant with a deadline reads as expired.
    azos_caps::cap::set_clock(cap_clock_ns);
    // B3: a `RECEIPT` caveat on a warrant is read against the flight
    // recorder's receipt index (what a device last did, O(1)). Unset, the
    // caveat finds no receipt and refuses. The two "no receipt" ages are one
    // value.
    const _: () = assert!(azos_actuation::logger::NO_RECEIPT_AGE == azos_caps::cap::NO_RECEIPT);
    azos_caps::cap::set_receipt_probe(azos_actuation::logger::receipt_ages);
}
