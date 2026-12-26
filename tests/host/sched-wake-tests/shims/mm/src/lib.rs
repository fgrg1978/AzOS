// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host stand-in for `azos_mm`. The real crate pulls `azos_arch` inline asm, which the host cannot compile.
//! `budget.rs` is the kernel file, via a top-level `#[path]`. A `mod` nested inside another resolves `#[path]` under the outer module's directory.
#[path = "../../../../../../crates/core/mm/src/budget.rs"]
pub mod budget;
#[path = "../../../../../../crates/core/mm/src/stall.rs"]
pub mod stall;
/// For the live-update rows of ipc-tests, whose tasks have a space to bill.
#[path = "../../../../../../crates/core/mm/src/space_bill.rs"]
pub mod space_bill;

/// No pool here: the pages stored are `mm-tests`' and `syscall-tests`'.
pub mod pager {
    use core::sync::atomic::{AtomicBool, Ordering};

    /// A Domain left and its pages are not the joined one's yet.
    pub static OWED: AtomicBool = AtomicBool::new(false);

    pub fn payer_joins<R>(_from: usize, _to: usize, join: impl FnOnce() -> R) -> R {
        OWED.store(true, Ordering::Relaxed);
        join()
    }

    pub fn take_over_pages() {
        OWED.store(false, Ordering::Relaxed);
    }
}

/// The type of the address-space slot every task carries (`task.rs`, pulled
/// above by this suite): only the type, as no test here reaches a space.
pub mod aspace {
    #[repr(C)]
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub struct SpaceSlot {
        pub root: usize,
        pub obj: usize,
    }
}
