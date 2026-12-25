// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What the ring-3 driver of a function may read of its configuration space.

use crate::{walk_capabilities, Bdf, ConfigSpace, CAP_ID_MSI, CAP_ID_MSIX, HEADER_TYPE_MASK, OFF_HEADER_TYPE};

/// Base class of the bridges.
const CLASS_BRIDGE: u32 = 0x06;

/// May ring 3 read the configuration page of `bdf` itself, as the function answers now? Only a bridge of the chipset (host,
/// ISA/LPC): on bus 0, with no bus behind it, and without a message, whose address and data would be in the page.
/// `class` is the whole class code.
/// Canary `config-live-message-canary`: one with a message is shown too.
pub fn live_page_ok<C: ConfigSpace>(cfg: &C, bdf: Bdf, class: u32) -> bool {
    let caps = walk_capabilities(cfg, bdf);
    let message = caps.iter().any(|c| c.id == CAP_ID_MSI || c.id == CAP_ID_MSIX) && !cfg!(feature = "config-live-message-canary");
    bdf.bus == 0 && class >> 16 == CLASS_BRIDGE && cfg.read8(bdf, OFF_HEADER_TYPE) & HEADER_TYPE_MASK == 0 && !caps.cut && !message
}

/// Bytes a view shows: the header and the standard capabilities, not the extended space.
pub const CONFIG_VIEW_BYTES: usize = 256;
const WORDS: usize = CONFIG_VIEW_BYTES / 4;

struct View([u32; WORDS]);

impl ConfigSpace for View {
    fn read32(&self, _: Bdf, offset: u16) -> u32 {
        self.0.get(offset as usize / 4).copied().unwrap_or(u32::MAX)
    }
    fn write32(&mut self, _: Bdf, offset: u16, val: u32) {
        if let Some(w) = self.0.get_mut(offset as usize / 4) {
            *w = val;
        }
    }
}

/// The configuration space of `bdf` as its driver may see it, with the message of every MSI capability (address and data, what
/// raises an interrupt when written) as 0. `None` for a capability list that does not end: a message could be past the cut.
///
/// The list is walked in the copy, so a function that answers two ways cannot show one list and hide another.
/// Canary `config-view-message-canary`: the message stays.
pub fn config_view<C: ConfigSpace>(cfg: &C, bdf: Bdf) -> Option<[u32; WORDS]> {
    let mut view = View(core::array::from_fn(|i| cfg.read32(bdf, 4 * i as u16)));
    let caps = walk_capabilities(&view, bdf);
    if caps.cut {
        return None;
    }
    for msi in caps.iter().filter(|c| c.id == CAP_ID_MSI && !cfg!(feature = "config-view-message-canary")) {
        let wide = view.read16(bdf, msi.offset + 2) & 1 << 7 != 0;
        for at in (4..=if wide { 12 } else { 8 }).step_by(4) {
            view.write32(bdf, msi.offset + at, 0);
        }
    }
    Some(view.0)
}
