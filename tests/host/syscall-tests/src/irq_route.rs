// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Exercise the syscall handlers against the host interrupt controller.

use super::harness::serial;
use azos_ipc::irq_bind::{irq_bind_port, irq_bindings_of, irq_unbind_all, Route};
use std::sync::atomic::{AtomicU32, Ordering};

static NEXT_TID: AtomicU32 = AtomicU32::new(0x6B00_0001);
fn fresh_tid() -> u32 {
    NEXT_TID.fetch_add(1, Ordering::SeqCst)
}

/// A line no other test here binds.
const LINE: u32 = 13;

fn port_for(tid: u32) -> u32 {
    azos_ipc::port::port_create_ref(tid as usize).expect("a port")
}

#[test]
fn refused_route_removes_binding() {
    use azos_irq::fake;
    let _g = serial();
    let tid = fresh_tid();
    let port = port_for(tid);
    let bound = irq_bind_port(LINE, tid, port, 1, Route::Any(0)).unwrap();
    fake::refuse(LINE);
    assert!(!route_stored_binding(LINE, tid, bound.serial));
    assert_eq!(irq_bindings_of(LINE), 0);
    fake::reset();
    let next = irq_bind_port(LINE, tid, port, 1, Route::Any(0)).unwrap();
    assert!(route_stored_binding(LINE, tid, next.serial));
    assert!(!route_stored_binding(LINE, tid, bound.serial));
    assert_eq!(irq_bindings_of(LINE), 1);
    irq_unbind_all(&azos_irq::CHIP, tid);
    azos_ipc::port::port_release_all(tid);
}

#[test]
fn absent_binding_is_stale() {
    let _g = serial();
    assert_eq!(sys_irq_ack(LINE, 1), azos_abi::error::Status::CapStale.to_syscall_ret());
}
