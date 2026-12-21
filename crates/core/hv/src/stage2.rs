// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A kernel frame is one translation granule. Stage-2 pages are 4 KiB, so one frame covers `frame_bytes / 4096` guest pages.

use azos_arch_api::{Hypervisor, Stage2Root, StageError, StagePerms, StageTableMem, STAGE_PAGE};

pub trait FrameSource {
    fn frames(&self) -> usize;
    /// Host-physical address of frame `idx`, `None` past the end.
    fn frame(&self, idx: usize) -> Option<u64>;
    /// Bytes per frame: a multiple of [`STAGE_PAGE`].
    fn frame_bytes(&self) -> u64;
}

/// On failure the leaves written so far are unmapped again.
/// Interior table pages stay until [`Hypervisor::stage2_destroy`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MapFailure {
    pub err: StageError,
    pub at: u64,
}

/// Consecutive guest pages from `gpa`. Returns the bytes mapped.
pub fn map_frames(
    hv: &dyn Hypervisor,
    s2: &Stage2Root,
    mem: &mut dyn StageTableMem,
    gpa: u64,
    src: &dyn FrameSource,
    perms: StagePerms,
) -> Result<u64, MapFailure> {
    let fb = src.frame_bytes();
    if fb == 0 || fb % STAGE_PAGE != 0 {
        return Err(MapFailure { err: StageError::Misaligned, at: gpa });
    }
    if gpa % STAGE_PAGE != 0 {
        return Err(MapFailure { err: StageError::Misaligned, at: gpa });
    }
    let total = (src.frames() as u64).checked_mul(fb);
    let end = total.and_then(|t| gpa.checked_add(t));
    match end {
        Some(e) if e <= 1u64 << hv.gpa_bits() => {}
        _ => return Err(MapFailure { err: StageError::OutOfRange, at: gpa }),
    }
    let mut at = gpa;
    for i in 0..src.frames() {
        let Some(base) = src.frame(i) else {
            // The object shrank. Only a prefix got mapped.
            rollback(hv, s2, mem, gpa, at);
            return Err(MapFailure { err: StageError::NotMapped, at });
        };
        let mut off = 0;
        while off < fb {
            if let Err(err) = hv.stage2_map(s2, mem, at, base + off, perms) {
                rollback(hv, s2, mem, gpa, at);
                return Err(MapFailure { err, at });
            }
            at += STAGE_PAGE;
            off += STAGE_PAGE;
        }
    }
    Ok(at - gpa)
}

fn rollback(hv: &dyn Hypervisor, s2: &Stage2Root, mem: &mut dyn StageTableMem, from: u64, to: u64) {
    if cfg!(feature = "canary-no-rollback") {
        return;
    }
    let mut a = from;
    while a < to {
        let _ = hv.stage2_unmap(s2, mem, a);
        a += STAGE_PAGE;
    }
}

/// How many pages were mapped. A hole is skipped.
/// Flush the guest TLB before reusing the frames.
pub fn unmap_range(
    hv: &dyn Hypervisor,
    s2: &Stage2Root,
    mem: &mut dyn StageTableMem,
    gpa: u64,
    bytes: u64,
) -> Result<u64, StageError> {
    if gpa % STAGE_PAGE != 0 || bytes % STAGE_PAGE != 0 {
        return Err(StageError::Misaligned);
    }
    let mut n = 0;
    let mut a = gpa;
    let end = gpa.checked_add(bytes).ok_or(StageError::OutOfRange)?;
    while a < end {
        match hv.stage2_unmap(s2, mem, a) {
            Ok(_) => n += 1,
            Err(StageError::NotMapped) => {}
            Err(e) => return Err(e),
        }
        a += STAGE_PAGE;
    }
    Ok(n)
}
