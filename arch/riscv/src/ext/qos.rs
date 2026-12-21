// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Partition allocation and time protection on riscv64 (`azos_arch_api::qos`).
//!
//! Ssqosid's RCID ([`super::ssqosid`]) is the tag. CBQRI capacity controllers
//! apportion by it (Kconfig `RV_CBQRI`, RISC-V CBQRI 1.0): the
//! `riscv,cbqri-capacity` nodes. Each RCID gets the plan's slice of the
//! controller's first 64 capacity blocks. `cc_block_mask` (0x20) holds the
//! mask. `cc_alloc_ctl` (0x18) commits it with `CONFIG_LIMIT` for each access
//! type (0 data, 1 code). A controller with no code/data split refuses access
//! type 1, and that refusal is not an error. `BUSY` (bit 39) clears when the
//! request finishes. `STATUS` (bits 38:32) is 1 on success. How many RCIDs a
//! controller holds is its `riscv,cbqri-rcid` count. With that property
//! missing, it holds as many ids as the tag can carry.
//!
//! RISC-V has no architected branch-predictor or L1 flush. Time protection
//! is the partition alone, so [`caps`] is empty.

use azos_arch_api::qos::{self, Regs};

/// `cc_capabilities`: VER 7:0, NCBLKS 23:8, FRCID 24.
pub const CC_CAPABILITIES: usize = 0x00;
/// `cc_alloc_ctl`: OP 4:0, AT 7:5, RCID 19:8, STATUS 38:32, BUSY 39.
pub const CC_ALLOC_CTL: usize = 0x18;
/// `cc_block_mask`: NCBLKS bits, one 64-bit word per 64 blocks.
pub const CC_BLOCK_MASK: usize = 0x20;

pub const OP_CONFIG_LIMIT: u64 = 1;
pub const AT_DATA: u64 = 0;
pub const AT_CODE: u64 = 1;
const STATUS_SUCCESS: u64 = 1;
const BUSY: u64 = 1 << 39;
/// Give up on `BUSY` after this many polls.
const BUSY_POLLS: usize = 100_000;

/// Bits 23:8 of `cc_capabilities` (NCBLKS).
pub const fn ncblks(caps: u64) -> u16 {
    ((caps >> 8) & 0xFFFF) as u16
}

/// OP, AT, and RCID packed for `cc_alloc_ctl`.
pub const fn alloc_word(op: u64, at: u64, rcid: u16) -> u64 {
    (op & 0x1F) | (at & 0x7) << 5 | ((rcid as u64) & 0xFFF) << 8
}

/// Install `mask` as RCID `rcid`'s capacity (`ncblks` blocks on `r`).
/// Words after the first mask word are written as zero, then `CONFIG_LIMIT`
/// runs for data and for code. `false` if the data request fails or never
/// finishes. A code refusal is ignored.
pub fn configure(r: &impl Regs, ncblks: u16, rcid: u16, mask: u64) -> bool {
    let words = mask_words(ncblks);
    for at in [AT_DATA, AT_CODE] {
        for w in 0..words {
            r.write64(CC_BLOCK_MASK + 8 * w, if w == 0 { mask } else { 0 });
        }
        r.write64(CC_ALLOC_CTL, alloc_word(OP_CONFIG_LIMIT, at, rcid));
        let mut done = None;
        for _ in 0..BUSY_POLLS {
            let v = r.read64(CC_ALLOC_CTL);
            if v & BUSY == 0 {
                done = Some((v >> 32) & 0x7F);
                break;
            }
            core::hint::spin_loop();
        }
        if at == AT_DATA && done != Some(STATUS_SUCCESS) && !cfg!(feature = "cbqri-status-ignored-canary") {
            return false;
        }
    }
    true
}

/// Program every recorded controller from `plan`. A refusal invalidates
/// `ctl` and returns `false`: nothing from the call counts as isolated.
pub fn apply_plan(ctl: &qos::MmioControllers, plan: &qos::Plan) -> bool {
    if plan.is_empty() {
        return true;
    }
    let mut ok = true;
    ctl.for_each(|base, size, width, max_id| {
        // SAFETY: the boot recorded `base` after mapping the node's window `base..base + size`.
        let r = unsafe { qos::Mapped::new(base, size) };
        let w = width.min(64) as u8;
        plan.for_each(|id, rank, count| {
            // An RCID this controller cannot name has no limit to set: not isolated, not an error.
            if id <= max_id {
                ok &= qos::cbm(w, rank, count).is_some_and(|m| configure(&r, width, id, m));
            }
        });
    });
    if !ok {
        ctl.invalidate();
    }
    ok
}

/// The controllers the boot recorded (`kernel/src/boot/qos.rs`).
pub static CONTROLLERS: qos::MmioControllers = qos::MmioControllers::new();

/// Capacity controller this boot can program for the partition tag.
pub fn controller() -> qos::Controller {
    let tag_max = super::ssqosid::max_partition();
    let (cbm_width, ids) = if azos_arch_api::isa::riscv64::CBQRI.allowed() { CONTROLLERS.common() } else { (0, 0) };
    qos::Controller {
        kind: if cbm_width != 0 { qos::Kind::Cbqri } else { qos::Kind::None },
        tag_max,
        alloc_max: ids.min(tag_max),
        cbm_width,
    }
}

/// The device tree's `riscv,cbqri-capacity` nodes, under RV_CBQRI.
pub fn dt_spec() -> Option<qos::DtSpec> {
    use azos_arch_api::isa::{riscv64::CBQRI, ExtPolicy};
    CBQRI.allowed().then_some(qos::DtSpec {
        compat: "riscv,cbqri-capacity",
        into: &CONTROLLERS,
        read: dt_read,
        tags: super::ssqosid::available(),
        require: CBQRI == ExtPolicy::Require,
    })
}

fn mask_words(ncblks: u16) -> usize {
    (ncblks as usize).div_ceil(64).max(1)
}

/// Mapped bytes for `ncblks` blocks, through the last `cc_block_mask` word.
pub fn window_end(ncblks: u16) -> usize {
    CC_BLOCK_MASK + 8 * mask_words(ncblks)
}

pub(crate) fn dt_read(base: usize, size: usize, rcids: Option<u32>) -> Option<(u16, u16)> {
    if size < window_end(1) {
        return None;
    }
    // SAFETY: the boot mapped the node's window `base..base + size` before asking.
    let r = unsafe { qos::Mapped::new(base, size) };
    let blocks = ncblks(r.read64(CC_CAPABILITIES));
    if blocks == 0 || size < window_end(blocks) {
        return None;
    }
    let max_id = rcids.map_or(super::ssqosid::max_partition(), |c| c.saturating_sub(1).min(u16::MAX as u32) as u16);
    Some((blocks, max_id))
}

/// RISC-V has no architected predictor or L1 flush, so there is nothing to report.
pub const fn caps() -> u8 {
    0
}
