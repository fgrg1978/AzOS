// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

//! The raw locks of the scheduler and the heap, and the shootdowns, reach lockdep's graph, and a shootdown under a `SpinLock` is in order.
//! `canary=lockdep-raw-shoot`: one under `POOL_LOCK`. Lockdep reports the cycle and the runner fails the test.

use azos_sync::lockdep::{order_seen, ON, SECTION, SHOOT};
use azos_sync::SpinLock;

static HELD: SpinLock<u32> = SpinLock::new(0);

azos_ktest::ktest_late! {
    fn lockdep_orders_a_shootdown() {
        if !ON {
            return Err("LOCKDEP is not on in this ktest kernel (Kconfig LOCKDEP_KTEST or LOCKDEP_Y)");
        }
        {
            let _held = HELD.lock_irqsave();
            azos_mm::shoot::kernel_page(&HELD as *const _ as usize & !(azos_arch::PAGE_SIZE - 1));
        }
        if !order_seen(HELD.lockdep_key(), SHOOT.key()) {
            return Err("a shootdown under a SpinLock left no order");
        }
        azos_mm::vmm::shootdown_user_range(azos_mm::vmm::kernel_pagetable(), azos_arch::PAGE_SIZE, azos_arch::PAGE_SIZE);
        if !order_seen(SHOOT.key(), SECTION.key()) {
            return Err("a user shootdown does not wait for the user-copy sections");
        }
        for (missing, key) in azos_sched::scheduler::ktest_raw_orders() {
            if !order_seen(SHOOT.key(), key) {
                return Err(missing);
            }
        }
        if !order_seen(SHOOT.key(), azos_mm::slab::class_order_key()) {
            return Err("no shootdown waits for a slab class lock");
        }
        if canary!("lockdep-raw-shoot") {
            azos_sched::scheduler::ktest_shoot_under_pool_lock();
        }
        Ok(())
    }
}
