// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameFormat {
    /// Baseline JPEG, what [`FramePool::commit`](crate::FramePool::commit) assumes.
    Jpeg,
    Yuyv,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameInfo {
    pub format: FrameFormat,
    /// 0 when unknown (a JPEG carries its own size).
    pub width: u16,
    pub height: u16,
}

impl FrameInfo {
    pub const JPEG: FrameInfo = FrameInfo { format: FrameFormat::Jpeg, width: 0, height: 0 };

    pub const fn yuyv(width: u16, height: u16) -> FrameInfo {
        FrameInfo { format: FrameFormat::Yuyv, width, height }
    }

    /// All zero is [`FrameInfo::JPEG`], so a zeroed slot reads as one.
    pub(crate) const fn pack(self) -> u64 {
        let f = match self.format {
            FrameFormat::Jpeg => 0u64,
            FrameFormat::Yuyv => 1,
        };
        f | (self.width as u64) << 8 | (self.height as u64) << 24
    }

    pub(crate) const fn unpack(v: u64) -> FrameInfo {
        FrameInfo {
            format: if v & 0xff == 1 { FrameFormat::Yuyv } else { FrameFormat::Jpeg },
            width: (v >> 8) as u16,
            height: (v >> 24) as u16,
        }
    }
}

pub trait FrameSink {
    /// A driver streams only while someone reads.
    fn wanted(&self) -> bool;
    /// Held until commit or abort. `None`: the pool refuses a frame now (its policy, or another producer), so the driver drops it.
    #[allow(clippy::mut_from_ref, reason = "the claim is exclusive until commit or abort")]
    fn claim(&self) -> Option<&mut [u8]>;
    fn commit(&self, len: usize, stamp: u64, info: FrameInfo);
    fn abort(&self);
}
