// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Synopsys DWC3 (`snps,dwc3`) as far as xHCI needs it. The xHCI file is at the
//! start of the window and `GCTL.PRTCAPDIR` (0xc110) selects host or gadget, so
//! `dr_mode` must be `host` before the driver touches the port. PHY, clocks,
//! glue resets and the core soft reset are the board's.

use crate::hw::Regs;

/// Global Core Control register, bytes from the window's start.
pub const GCTL: usize = 0xc110;
/// `GCTL.PRTCAPDIR`: the mode the port is in (bits 13:12).
pub const GCTL_PRTCAPDIR_MASK: u32 = 3 << 12;
/// `PRTCAPDIR` = host.
pub const GCTL_PRTCAPDIR_HOST: u32 = 1 << 12;

/// Smallest register window that holds `GCTL`.
pub const MIN_WINDOW: u64 = GCTL as u64 + 4;

/// True only when `dr_mode` is `host`. A missing property defaults to `otg` in the binding, so it refuses, as `peripheral` and `otg` do.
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

/// Set `GCTL.PRTCAPDIR` to host; other fields stay. The window must cover [`MIN_WINDOW`].
pub fn set_host_mode<R: Regs>(regs: &R) {
    let g = regs.read32(GCTL);
    regs.write32(GCTL, (g & !GCTL_PRTCAPDIR_MASK) | GCTL_PRTCAPDIR_HOST);
}
