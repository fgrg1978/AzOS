// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! [`Board`] from a flattened device tree.

use crate::{Board, BoardError, BoardSource, Console, ConsoleKind, MemRange, Plic, NAME_LEN};

/// The device tree the boot checked, or none.
pub struct Dtb<'a>(Option<azos_dtb::Dtb<'a>>);

impl<'a> Dtb<'a> {
    pub fn new(tree: Option<azos_dtb::Dtb<'a>>) -> Self {
        Dtb(tree)
    }
}

fn lists(compatible: &[u8], name: &[u8]) -> bool {
    compatible.split(|&b| b == 0).any(|c| c == name)
}

fn console_kind(compatible: &[u8]) -> Option<ConsoleKind> {
    if lists(compatible, b"snps,dw-apb-uart") || lists(compatible, b"starfive,jh7110-uart") {
        Some(ConsoleKind::DwApb)
    } else if lists(compatible, b"ns16550a")
        || lists(compatible, b"ns16550")
        || lists(compatible, b"intel,xscale-uart")
        || lists(compatible, b"spacemit,k1-uart")
    {
        Some(ConsoleKind::Ns16550)
    } else if lists(compatible, b"arm,pl011") {
        Some(ConsoleKind::Pl011)
    } else if lists(compatible, b"brcm,bcm2835-aux-uart") {
        Some(ConsoleKind::Bcm2835Aux)
    } else {
        None
    }
}

impl Dtb<'_> {
    fn console(&self, tree: azos_dtb::Dtb<'_>) -> Option<Console> {
        let node = azos_dtb::dtb_stdout_node(tree)?;
        let mut found = None;
        azos_dtb::dtb_devices(tree, &mut |d| {
            if d.dt_node == node {
                found = Some((d.base, d.irq, console_kind(d.compatible)));
            }
        });
        let cell = |prop: &[u8]| azos_dtb::dtb_node_u32(tree, node, prop);
        // A compatible this crate does not list, but that states the 16550 stride or width, is taken as a 16550.
        let (base, irq, kind) = match found? {
            (base, irq, None) if cell(b"reg-shift").is_some() || cell(b"reg-io-width").is_some() => (base, irq, ConsoleKind::Ns16550),
            (base, irq, Some(kind)) => (base, irq, kind),
            (_, _, None) => return None,
        };
        let reg_shift = if cfg!(feature = "board-field-falls-to-literal") { 0 } else { cell(b"reg-shift").unwrap_or(0) };
        Some(Console {
            base,
            irq,
            reg_shift: reg_shift.min(3) as u8,
            io_width: if cell(b"reg-io-width") == Some(4) { 4 } else { 1 },
            kind,
        })
    }

    fn plic(&self, tree: azos_dtb::Dtb<'_>, base: usize) -> Option<Plic> {
        if base == 0 {
            return None;
        }
        // A context map that does not read is empty: every hart has no S-mode context, rather than one guessed from another machine's layout.
        let Some(c) = azos_dtb::dtb_plic_contexts(tree) else {
            return Some(Plic { base: base as u64, ndev: 0, s_context: [(0, 0); crate::PLIC_HARTS], harts: 0 });
        };
        Some(Plic { base: base as u64, ndev: c.ndev, s_context: c.s, harts: c.n })
    }

    fn name(&self, tree: azos_dtb::Dtb<'_>, info: &azos_dtb::DtbInfo) -> ([u8; NAME_LEN], u8) {
        let mut name = [0u8; NAME_LEN];
        // The root is the node at offset 0.
        let model = azos_dtb::dtb_node_prop(tree, 0, b"model");
        let src = model.unwrap_or_else(|| azos_dtb::dtb_compatible_str(info));
        let src = src.split(|&b| b == 0).next().unwrap_or(&[]);
        let n = src.len().min(NAME_LEN);
        name[..n].copy_from_slice(&src[..n]);
        (name, n as u8)
    }
}

impl BoardSource for Dtb<'_> {
    fn probe(&self) -> Result<Board, BoardError> {
        let tree = self.0.ok_or(BoardError::Absent)?;
        let info = azos_dtb::dtb_parse(tree).ok_or(BoardError::Malformed)?;
        let (name, name_len) = self.name(tree, &info);
        Ok(Board {
            name,
            name_len,
            timebase_hz: info.timer_freq,
            memory: MemRange { base: info.mem_base as u64, size: info.mem_size as u64 },
            console: self.console(tree),
            // Only riscv64 and the host tests link the PLIC reader.
            plic: if cfg!(any(target_arch = "riscv64", not(target_os = "none"))) { self.plic(tree, info.plic_base) } else { None },
        })
    }
}
