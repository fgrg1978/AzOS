// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `limit` 0 is no budget. [`admit`] never reports [`Refusal::NoFrames`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Empty,
    OverBudget { frames: u32, limit: u32 },
    TooLarge { frames: u32, max_run: u32 },
    NoFrames { frames: u32 },
}
pub fn admit(bytes: u64, frame_bytes: u64, limit: u32, max_run: u32) -> Result<u32, Refusal> {
    if bytes == 0 {
        return Err(Refusal::Empty);
    }
    let frames = bytes.div_ceil(frame_bytes);
    // A run past `u32` is past every limit as well: report the ceiling hit.
    let Ok(frames) = u32::try_from(frames) else {
        return Err(Refusal::TooLarge { frames: u32::MAX, max_run });
    };
    if frames > max_run {
        return Err(Refusal::TooLarge { frames, max_run });
    }
    if limit != 0 && frames > limit {
        return Err(Refusal::OverBudget { frames, limit });
    }
    Ok(frames)
}

/// The frames that stage an image whose row budget is `row` (pages): the
/// ring-3 default when no row is known, never unbounded.
pub fn staging_frames(row: Option<u32>, frame_bytes: u64) -> u32 {
    let units = row.unwrap_or(azos_topology::RING3_DEFAULT_PAGES);
    azos_topology::frames_for(units as u64, frame_bytes).min(u32::MAX as u64) as u32
}

impl Refusal {

    pub fn frames(self) -> u32 {
        match self {
            Refusal::Empty => 0,
            Refusal::OverBudget { frames, .. } | Refusal::TooLarge { frames, .. } | Refusal::NoFrames { frames } => frames,
        }
    }
}
