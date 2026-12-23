// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Every lock kind orders this CPU's device writes while it is still held.

use crate::kmutex::Mutex;
use crate::spinlock::SpinLock;
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::atomic::{AtomicU32, Ordering};

/// Runs `f` and returns, for each call of the ordering step, `(pinned, was the lock still held)`.
fn releases(held: impl Fn() -> bool + 'static, f: impl FnOnce()) -> Vec<(bool, bool)> {
    let seen = Rc::new(RefCell::new(Vec::new()));
    let s = seen.clone();
    azos_arch::ON_RELEASE.with(|h| *h.borrow_mut() = Some(Box::new(move |pinned| s.borrow_mut().push((pinned, held())))));
    f();
    azos_arch::ON_RELEASE.with(|h| *h.borrow_mut() = None);
    let v = seen.borrow().clone();
    v
}

/// Canary: `order_device_writes` dropped from `SpinLock::release`, or moved after `unlock_word`.
#[test]
fn spinlock_guards_order_before_release() {
    let _g = crate::tests::guard();
    static L: SpinLock<u32> = SpinLock::new(0);
    // SAFETY: `L` is static; its first field read is an atomic word.
    let held = || unsafe { &*(L.word_addr() as *const AtomicU32) }.load(Ordering::Relaxed) & 0xff != 0;
    assert_eq!(releases(held, || drop(L.lock())), [(true, true)]);
    assert_eq!(releases(held, || drop(L.lock_irqsave())), [(true, true)]);
    assert_eq!(releases(held, || drop(L.try_lock().expect("free"))), [(true, true)]);
    assert!(!held());
}

/// The holder of a mutex can change CPU, so its release must not clear the mark. Canary: `true` in `Core::unlock`, or the call dropped.
#[test]
fn mutex_orders_before_release_unpinned() {
    let _g = crate::held_table_lock();
    static M: Mutex<u32> = Mutex::new(0);
    assert_eq!(releases(|| M.is_locked(), || drop(M.lock())), [(false, true)]);
}
