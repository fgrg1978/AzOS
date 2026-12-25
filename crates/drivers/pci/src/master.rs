// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Bus Master Enable as one mechanism: a function masters the bus only when a driver enabled it and, with an IOMMU, only
//! while the unit holds it. A device can ignore the bit, so this backs the unit, it does not replace it.

use crate::{
    clear_command_bits, set_command_bits, walk_capabilities, Bdf, ConfigSpace, FunctionInfo, CAP_ID_PCI_EXPRESS,
    CMD_BUS_MASTER, HEADER_TYPE_BRIDGE, HEADER_TYPE_MASK, OFF_BAR0, OFF_COMMAND, OFF_HEADER_TYPE, OFF_VENDOR_ID, VENDOR_ID_NONE,
};

/// Header type 2, a CardBus bridge.
const HEADER_TYPE_CARDBUS: u8 = 2;

/// When the boot looks at a function's Bus Master Enable: before any driver binds, or after they settled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MasterGate {
    Before,
    After,
}

/// What the boot knows of one function when it applies [`master_off`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Standing {
    /// An IOMMU unit is up.
    pub unit: bool,
    /// The unit holds it Block or Translate.
    pub confined: bool,
    /// A kernel driver bound it.
    pub bound: bool,
}

impl Standing {
    /// `held`: a unit is up, and it holds the function. Under IOMMU_BYPASS the unit holds nothing, so the gates judge as
    /// with no unit.
    pub const fn new(held: (bool, bool), bound: bool, bypass: bool) -> Self {
        Standing { unit: held.0 && !bypass, confined: held.1 && !bypass, bound }
    }

    /// The `standing` word of the decision record: bit 0 a unit is up, bit 1 it holds the function, bit 2 a driver bound it.
    pub const fn bits(self) -> u8 {
        self.unit as u8 | (self.confined as u8) << 1 | (self.bound as u8) << 2
    }
}

/// Whether to clear a function's Bus Master Enable. Where a unit confines, or the build fails closed without one too, nothing
/// masters the bus before a driver asks; afterwards a function the unit does not hold is cleared, and with no unit one no
/// driver bound.
pub const fn master_off(fail_closed: bool, gate: MasterGate, s: Standing) -> bool {
    let closes = fail_closed || (s.unit && !cfg!(feature = "unit-fails-open-canary"));
    closes && match gate {
        MasterGate::Before => true,
        MasterGate::After => !s.confined && (s.unit || !s.bound),
    }
}

/// Kconfig `DMA_MASTER_NEEDS_IOMMU`: with no unit driven, no kernel driver of a PCI function is probed, and the build fails
/// closed for every endpoint. `unit_up`: the boot drives an IOMMU unit.
pub const fn needs_absent_unit(needs_unit: bool, unit_up: bool) -> bool {
    needs_unit && !unit_up
}

/// A bridge forwards the DMA of what sits behind it, so its Bus Master Enable stays on. The header type says so, not
/// the class: a host or other bridge function of header type 0 is an endpoint that masters the bus for itself.
fn forwards(cfg: &impl ConfigSpace, f: &FunctionInfo) -> bool {
    matches!(cfg.read8(f.bdf, OFF_HEADER_TYPE) & HEADER_TYPE_MASK, HEADER_TYPE_BRIDGE | HEADER_TYPE_CARDBUS)
}

/// Clear a function's Bus Master Enable whatever the policy, except a bridge's. True when it was set.
pub fn stop_master<C: ConfigSpace>(cfg: &mut C, f: &FunctionInfo) -> bool {
    if cfg!(feature = "master-left-on-canary") || forwards(cfg, f) {
        return false;
    }
    let was_on = cfg.read16(f.bdf, OFF_COMMAND) & CMD_BUS_MASTER != 0;
    if was_on {
        clear_command_bits(cfg, f.bdf, CMD_BUS_MASTER);
    }
    was_on
}

/// Hear of each endpoint that may master the bus with nothing to confine it, once both gates ran.
pub fn unconfined_masters<C: ConfigSpace>(
    cfg: &C, funcs: &[Option<FunctionInfo>], standing: impl Fn(&FunctionInfo) -> Option<Standing>, mut note: impl FnMut(&FunctionInfo, Standing),
) {
    for f in funcs.iter().flatten() {
        let Some(s) = standing(f).filter(|s| !s.confined) else { continue };
        if !forwards(cfg, f) && cfg.read16(f.bdf, OFF_COMMAND) & CMD_BUS_MASTER != 0 {
            note(f, s);
        }
    }
}

/// Apply [`master_off`] to a function. True when it cleared a bit that was set.
pub fn close_master<C: ConfigSpace>(cfg: &mut C, f: &FunctionInfo, fail_closed: bool, gate: MasterGate, s: Standing) -> bool {
    master_off(fail_closed, gate, s) && stop_master(cfg, f)
}

/// The boot's pass at `gate`: `standing` is what the boot knows of a function (`None`: leave it), `cleared` hears of each one cleared.
pub fn close_all<C: ConfigSpace>(
    cfg: &mut C, funcs: &[Option<FunctionInfo>], fail_closed: bool, gate: MasterGate,
    mut standing: impl FnMut(&FunctionInfo) -> Option<Standing>, mut cleared: impl FnMut(&FunctionInfo),
) {
    for f in funcs.iter().flatten() {
        if standing(f).is_some_and(|s| close_master(cfg, f, fail_closed, gate, s)) {
            cleared(f);
        }
    }
}

/// Device Capabilities, from the PCI Express capability, and its Function Level Reset bit.
const EXP_DEVCAP: u16 = 4;
const DEVCAP_FLR: u32 = 1 << 28;
/// Device Control and, in the high half, Device Status, whose error bits clear when written 1.
const EXP_DEVCTL: u16 = 8;
const DEVCTL_FLR: u32 = 1 << 15;
const DEVSTA_PENDING: u32 = 1 << 21;
/// A function that was reset need not answer before this.
const FLR_WAIT_US: u32 = 100_000;
const BARS: usize = 6;

/// Whether a function can be shown to have ended its DMA for good.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    /// It was reset: it masters nothing, and turning its bus mastering on again starts nothing it was asked before.
    Confirmed,
    /// It may still write memory, now or when it masters the bus again.
    NotConfirmed,
}

/// End the DMA of `bdf`: clear Bus Master Enable, wait up to `pending_us` for its transactions to end, then reset it. Without the
/// reset it would still hold the queues it was given, and write to them when the next driver's memory turns its bus mastering
/// on. Its BARs and control registers are put back, its bus mastering stays off. A function that offers no Function Level Reset,
/// or a caller that may not wait for one (`may_reset`; it takes 100 ms), is not confirmed.
/// `wait` tries the closure until it is true or the microseconds are over.
///
/// Canary `stop-no-pending-wait-canary`: it is reset with transactions still on their way.
pub fn stop_function<C: ConfigSpace>(
    cfg: &mut C, bdf: Bdf, pending_us: u32, may_reset: bool, wait: &dyn Fn(u32, &mut dyn FnMut() -> bool) -> bool,
) -> Stop {
    let gone = |cfg: &C| cfg.read16(bdf, OFF_VENDOR_ID) == VENDOR_ID_NONE;
    if gone(cfg) || cfg.read8(bdf, OFF_HEADER_TYPE) & HEADER_TYPE_MASK != 0 {
        return Stop::NotConfirmed;
    }
    clear_command_bits(cfg, bdf, CMD_BUS_MASTER);
    let Some(exp) = walk_capabilities(cfg, bdf).find(CAP_ID_PCI_EXPRESS).map(|c| c.offset) else { return Stop::NotConfirmed };
    if !may_reset || cfg.read32(bdf, exp + EXP_DEVCAP) & DEVCAP_FLR == 0 {
        return Stop::NotConfirmed;
    }
    // All ones, a function that left the bus, reads as pending.
    let idle = |cfg: &C| {
        cfg.read16(bdf, OFF_COMMAND) & CMD_BUS_MASTER == 0 && cfg.read32(bdf, exp + EXP_DEVCTL) & DEVSTA_PENDING == 0
    };
    if !cfg!(feature = "stop-no-pending-wait-canary") {
        // One that never ends them is what the reset is for too.
        wait(pending_us, &mut || idle(cfg));
    }
    let bars: [u32; BARS] = core::array::from_fn(|i| cfg.read32(bdf, OFF_BAR0 + 4 * i as u16));
    let command = cfg.read16(bdf, OFF_COMMAND) & !CMD_BUS_MASTER;
    let control = cfg.read32(bdf, exp + EXP_DEVCTL) & 0xffff & !DEVCTL_FLR;
    cfg.write32(bdf, exp + EXP_DEVCTL, control | DEVCTL_FLR);
    wait(FLR_WAIT_US, &mut || false);
    if gone(cfg) || !idle(cfg) {
        return Stop::NotConfirmed;
    }
    for (i, &bar) in bars.iter().enumerate() {
        cfg.write32(bdf, OFF_BAR0 + 4 * i as u16, bar);
    }
    cfg.write32(bdf, exp + EXP_DEVCTL, control);
    set_command_bits(cfg, bdf, command);
    Stop::Confirmed
}
