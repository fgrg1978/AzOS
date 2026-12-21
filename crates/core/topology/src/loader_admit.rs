// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `limit` 0 is no budget. [`admit`] never reports [`Refusal::NoFrames`].
/// Why an image is not staged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The image has no bytes.
    Empty,
    /// More frames than the row's budget.
    OverBudget {
        /// Frames the image needs.
        frames: u32,
        /// The row's budget in frames.
        limit: u32,
    },
    /// More frames than one allocator run can form.
    TooLarge {
        /// Frames the image needs.
        frames: u32,
        /// The longest run the allocator forms.
        max_run: u32,
    },
    /// Fewer frames free than the image needs.
    NoFrames {
        /// Frames the image needs.
        frames: u32,
    },
}
/// Frames that stage `bytes`, or why the image is refused.
pub fn admit(bytes: u64, frame_bytes: u64, limit: u32, max_run: u32) -> Result<u32, Refusal> {
    if bytes == 0 {
        return Err(Refusal::Empty);
    }
    let frames = bytes.div_ceil(frame_bytes);
    // Larger than `u32` is past every budget. Report the ceiling.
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

/// Frames that may stage an image with row budget `row`, in pages.
/// No row: the ring-3 default. Never unbounded.
pub fn staging_frames(row: Option<u32>, frame_bytes: u64) -> u32 {
    let units = row.unwrap_or(crate::RING3_DEFAULT_PAGES);
    crate::frames_for(units as u64, frame_bytes).min(u32::MAX as u64) as u32
}

impl Refusal {
    /// The frames the image asked for; none for an empty file.
    pub fn frames(self) -> u32 {
        match self {
            Refusal::Empty => 0,
            Refusal::OverBudget { frames, .. } | Refusal::TooLarge { frames, .. } | Refusal::NoFrames { frames } => frames,
        }
    }
}
