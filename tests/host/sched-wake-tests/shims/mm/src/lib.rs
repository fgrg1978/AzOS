// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host stand-in for `azos_mm`. The real crate pulls `azos_arch` inline asm, which the host cannot compile.
//! `budget.rs` is the kernel file, via a top-level `#[path]`. A `mod` nested inside another resolves `#[path]` under the outer module's directory.
#[path = "../../../../../../crates/core/mm/src/budget.rs"]
pub mod budget;
#[path = "../../../../../../crates/core/mm/src/stall.rs"]
pub mod stall;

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
