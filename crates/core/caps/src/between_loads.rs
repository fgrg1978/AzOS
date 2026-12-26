// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What runs between a reader's `revocation_in_flight` and its load of the slot word (`resolve`, the IPC resolve cache): another hart, for the host tests. Taken before it runs, so a resolve inside it does not run it again. `set_late` runs inside `gate`, after the caveat block's owner tag was checked and before its words are read. `set_held` runs inside `hold`, after the slot was seen unchanged and before the take, and inside `cap_store::revoke_derived`, before the slot is cleared. `set_step` runs inside `CapTable::parent_of`, between a warrant link's slot word and its parent.
#![allow(dead_code, reason = "its users are the endpoint tests; cap-tests builds cap.rs without them")]

std::thread_local! {
    static STEP: core::cell::RefCell<Option<std::boxed::Box<dyn FnOnce()>>> = const { core::cell::RefCell::new(None) };
    static AT: core::cell::RefCell<Option<std::boxed::Box<dyn FnOnce()>>> = const { core::cell::RefCell::new(None) };
    static LATE: core::cell::RefCell<Option<std::boxed::Box<dyn FnOnce()>>> = const { core::cell::RefCell::new(None) };
    static HELD: core::cell::RefCell<Option<std::boxed::Box<dyn FnOnce()>>> = const { core::cell::RefCell::new(None) };
}

pub(crate) fn set_step(f: impl FnOnce() + 'static) {
    STEP.with(|a| *a.borrow_mut() = Some(std::boxed::Box::new(f)));
}

pub(crate) fn run_step() {
    if let Some(f) = STEP.with(|a| a.borrow_mut().take()) {
        f();
    }
}

pub(crate) fn ran_step() -> bool {
    STEP.with(|a| a.borrow().is_none())
}

pub(crate) fn set_held(f: impl FnOnce() + 'static) {
    HELD.with(|a| *a.borrow_mut() = Some(std::boxed::Box::new(f)));
}

pub(crate) fn run_held() {
    if let Some(f) = HELD.with(|a| a.borrow_mut().take()) {
        f();
    }
}

pub(crate) fn ran_held() -> bool {
    HELD.with(|a| a.borrow().is_none())
}

pub(crate) fn set_late(f: impl FnOnce() + 'static) {
    LATE.with(|a| *a.borrow_mut() = Some(std::boxed::Box::new(f)));
}

pub(crate) fn run_late() {
    if let Some(f) = LATE.with(|a| a.borrow_mut().take()) {
        f();
    }
}

pub(crate) fn ran_late() -> bool {
    LATE.with(|a| a.borrow().is_none())
}

pub(crate) fn set(f: impl FnOnce() + 'static) {
    AT.with(|a| *a.borrow_mut() = Some(std::boxed::Box::new(f)));
}

pub(crate) fn run() {
    if let Some(f) = AT.with(|a| a.borrow_mut().take()) {
        f();
    }
}

pub(crate) fn ran() -> bool {
    AT.with(|a| a.borrow().is_none())
}
