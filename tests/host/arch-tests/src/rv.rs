// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! riscv64's `trap.rs`, built as the real file. It names its sibling `cpu` for `sstatus.SPP`; the crate root's `cpu` here is x86_64's.

pub mod cpu {
    pub const SSTATUS_SPP: usize = 1 << 8;
}

#[expect(dead_code, reason = "the module is the real source file; the tests drive part of it")]
#[path = "../../../../arch/riscv/src/trap.rs"]
pub mod trap;
