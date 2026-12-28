// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_sched as scheduler;

#[path = "../../../../crates/core/sched/src/image_start.rs"]
#[expect(dead_code, reason = "The host starts an address space and never enters user mode")]
mod image_start;

const USER_STACK_TOP: usize = 0x8000_0000;
const STACK_LATE: bool = azos_mm::pager::STACK_ON_DEMAND || cfg!(feature = "mem-locked-canary");

pub(crate) struct Areas {
    stack_top: usize,
}

impl Areas {
    const FIXED: Self = Self { stack_top: USER_STACK_TOP };
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum LoadError {
    OldBuild,
    Image,
}

mod asid {
    pub fn new_root_word(root: usize) -> usize { root }
}

mod start_seed {
    pub fn seed_va(top: usize) -> usize { top - azos_abi::ushell::START_SEED_BYTES }
}

#[cfg(feature = "sysimage")]
use crate::sysimage;

#[cfg(not(feature = "sysimage"))]
mod sysimage {
    pub static CANARY_CALLS_WRITABLE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

    pub fn map_again(_frame: usize, _root: usize) -> Option<()> { None }
    pub fn log_calls(_root: usize, _calls: (usize, usize)) {}
}

pub(crate) use image_start::{image_seals, load_elf_cached, seal_relro};
