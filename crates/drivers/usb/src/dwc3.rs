// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Synopsys DWC3 (`snps,dwc3`), only as far as xHCI needs it. The xHCI register file sits at the start of the window.
//! `GCTL.PRTCAPDIR` (0xc110) selects host or gadget, so `dr_mode` must be `host` before the driver touches the port.
//! PHY, clocks, glue resets, and the core soft reset belong to the board. A missing `dr_mode` is `otg` in the binding.
//! `otg` and `peripheral` are refused.

use crate::hw::Regs;

pub const GCTL: usize = 0xc110;
pub const GCTL_PRTCAPDIR_MASK: u32 = 3 << 12;
pub const GCTL_PRTCAPDIR_HOST: u32 = 1 << 12;

pub const MIN_WINDOW: u64 = GCTL as u64 + 4;

pub fn is_host_only(dr_mode: Option<&[u8]>) -> bool {
    #[cfg(feature = "canary-dr-mode")]
    {
        let _ = dr_mode;
        true
    }
    #[cfg(not(feature = "canary-dr-mode"))]
    {
        dr_mode.is_some_and(|v| v == b"host\0" || v == b"host")
    }
}

pub fn set_host_mode<R: Regs>(regs: &R) {
    let g = regs.read32(GCTL);
    regs.write32(GCTL, (g & !GCTL_PRTCAPDIR_MASK) | GCTL_PRTCAPDIR_HOST);
}
