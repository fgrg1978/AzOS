// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! [`Board`] from a flattened device tree.

use crate::{Board, BoardError, BoardSource, Console, ConsoleKind, MemRange, Plic, NAME_LEN};

/// A device tree the firmware handed over, read in place.
pub struct Dtb(*const u8);

impl Dtb {
    /// # Safety
    /// `ptr` is 0 or a flattened device tree readable for its own
    /// `totalsize` for as long as this value lives (the precondition of
    /// `azos_dtb::dtb_parse`).
    pub unsafe fn new(ptr: *const u8) -> Self {
        Dtb(ptr)
    }
}

fn lists(compatible: &[u8], name: &[u8]) -> bool {
    compatible.split(|&b| b == 0).any(|c| c == name)
}

fn console_kind(compatible: &[u8]) -> Option<ConsoleKind> {
    if lists(compatible, b"snps,dw-apb-uart") {
        Some(ConsoleKind::DwApb)
    } else if lists(compatible, b"ns16550a") || lists(compatible, b"ns16550") || lists(compatible, b"intel,xscale-uart") {
        Some(ConsoleKind::Ns16550)
    } else if lists(compatible, b"arm,pl011") {
        Some(ConsoleKind::Pl011)
    } else if lists(compatible, b"brcm,bcm2835-aux-uart") {
        Some(ConsoleKind::Bcm2835Aux)
    } else {
        None
    }
}

impl Dtb {
    fn console(&self) -> Option<Console> {
        // SAFETY: `new`'s precondition.
        let node = unsafe { azos_dtb::dtb_stdout_node(self.0) }?;
        let mut found = None;
        // SAFETY: as above.
        unsafe {
            azos_dtb::dtb_devices(self.0, &mut |d| {
                if d.dt_node == node {
                    found = console_kind(d.compatible).map(|kind| (d.base, d.irq, kind));
                }
            });
        }
        let (base, irq, kind) = found?;
        // SAFETY: as above.
        let cell = |prop: &[u8]| unsafe { azos_dtb::dtb_node_u32(self.0, node, prop) };
        let reg_shift = if cfg!(feature = "board-field-falls-to-literal") { 0 } else { cell(b"reg-shift").unwrap_or(0) };
        Some(Console {
            base,
            irq,
            reg_shift: reg_shift.min(3) as u8,
            io_width: if cell(b"reg-io-width") == Some(4) { 4 } else { 1 },
            kind,
        })
    }

    fn plic(&self, base: usize) -> Option<Plic> {
        if base == 0 {
            return None;
        }
        // SAFETY: `new`'s precondition.
        let c = unsafe { azos_dtb::dtb_plic_contexts(self.0) }?;
        Some(Plic { base: base as u64, ndev: c.ndev, s_context: c.s, harts: c.n })
    }

    fn name(&self, info: &azos_dtb::DtbInfo) -> ([u8; NAME_LEN], u8) {
        let mut name = [0u8; NAME_LEN];
        // SAFETY: `new`'s precondition; the root is the node at offset 0.
        let model = unsafe { azos_dtb::dtb_node_prop(self.0, 0, b"model") };
        let src = model.unwrap_or_else(|| azos_dtb::dtb_compatible_str(info));
        let src = src.split(|&b| b == 0).next().unwrap_or(&[]);
        let n = src.len().min(NAME_LEN);
        name[..n].copy_from_slice(&src[..n]);
        (name, n as u8)
    }
}

impl BoardSource for Dtb {
    fn probe(&self) -> Result<Board, BoardError> {
        if self.0.is_null() {
            return Err(BoardError::Absent);
        }
        // SAFETY: `new`'s precondition.
        let info = unsafe { azos_dtb::dtb_parse(self.0) }.ok_or(BoardError::Malformed)?;
        let (name, name_len) = self.name(&info);
        Ok(Board {
            name,
            name_len,
            timebase_hz: info.timer_freq,
            memory: MemRange { base: info.mem_base as u64, size: info.mem_size as u64 },
            console: self.console(),
            // The PLIC is riscv64's (and the host tests'): no other kernel
            // links its reader.
            plic: if cfg!(any(target_arch = "riscv64", not(target_os = "none"))) { self.plic(info.plic_base) } else { None },
        })
    }
}
