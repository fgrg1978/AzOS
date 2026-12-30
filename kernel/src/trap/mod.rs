// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

#[cfg(feature = "crashdump")]
pub(crate) mod crash;
#[cfg(feature = "personality-foreign")]
pub mod foreign;
pub mod kernel;
pub(crate) mod ras;
mod shown_addr;

pub(crate) use kernel::ArchFrame;
pub use kernel::{Kernel, RESCHED};

/// `addr` as a line of the console or the log may give it.
pub(crate) fn shown(addr: u64) -> shown_addr::Shown {
    let image = (&raw const crate::_text_start as u64, &raw const crate::_kernel_end as u64);
    shown_addr::Shown::new(addr, image, azos_limits::KASLR_PRINT_SLIDE)
}
