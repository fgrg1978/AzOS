// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Bus Master Enable as one mechanism: a function masters the bus only when a driver enabled it and, with an IOMMU, only
//! while the unit holds it. A device can ignore the bit, so this backs the unit, it does not replace it.

use crate::{
    clear_command_bits, ConfigSpace, FunctionInfo, CMD_BUS_MASTER, HEADER_TYPE_BRIDGE, HEADER_TYPE_MASK, OFF_COMMAND,
    OFF_HEADER_TYPE,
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
