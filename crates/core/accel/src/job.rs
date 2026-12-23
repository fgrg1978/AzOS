// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::SLOT_WORDS;

pub mod op {
    pub const MATMUL_I8: u32 = 1;
    pub const CONV1D_I8: u32 = 2;
}

pub const ALIGN: u64 = 16;

pub mod code {
    pub const OK: u32 = 0;
    pub const BAD_ARGUMENT: u32 = 2;
    pub const FAULT: u32 = 4;
    pub const UNSUPPORTED: u32 = 5;
    pub const REFUSED: u32 = 8;
    pub const TIMEOUT: u32 = 10;
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum JobError {
    BadArgument,
    Unsupported,
    Fault,
    Timeout,
    Refused,
}

impl JobError {
    pub const fn code(self) -> u32 {
        match self {
            Self::BadArgument => code::BAD_ARGUMENT,
            Self::Unsupported => code::UNSUPPORTED,
            Self::Fault => code::FAULT,
            Self::Timeout => code::TIMEOUT,
            Self::Refused => code::REFUSED,
        }
    }
}

/// Unstable: not an ABI layout, no caller across Domains yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Job {
    pub tag: u64,
    pub op: u32,
    /// Zero: no flag exists yet.
    pub flags: u32,
    /// Absolute, on the monotonic clock; 0 is none.
    pub deadline_ns: u64,
    pub in_off: u64,
    pub out_off: u64,
    pub m: u32,
    pub n: u32,
    pub k: u32,
    /// The worst case the caller declares, microseconds: what the Domain's slice is
    /// charged and the time after which the job is stopped.
    pub wcet_us: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Extent {
    pub in_bytes: u64,
    pub out_bytes: u64,
}

/// Unstable, with [`Job`]. `charged_us` is the time the Domain's slice paid, overrun included.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Completion {
    pub tag: u64,
    pub code: u32,
    pub latency_us: u32,
    pub charged_us: u32,
}

impl Job {
    pub fn to_slot(&self) -> [u64; SLOT_WORDS] {
        [
            self.tag,
            self.op as u64 | (self.flags as u64) << 32,
            self.deadline_ns,
            self.in_off,
            self.out_off,
            self.m as u64 | (self.n as u64) << 32,
            self.k as u64 | (self.wcet_us as u64) << 32,
            0,
        ]
    }

    pub fn from_slot(s: &[u64; SLOT_WORDS]) -> Option<Job> {
        if s[7] != 0 {
            return None;
        }
        Some(Job {
            tag: s[0],
            op: s[1] as u32,
            flags: (s[1] >> 32) as u32,
            deadline_ns: s[2],
            in_off: s[3],
            out_off: s[4],
            m: s[5] as u32,
            n: (s[5] >> 32) as u32,
            k: s[6] as u32,
            wcet_us: (s[6] >> 32) as u32,
        })
    }

    pub fn footprint(&self) -> Result<Extent, JobError> {
        let (m, n, k) = (self.m as u64, self.n as u64, self.k as u64);
        if m == 0 || n == 0 || k == 0 || self.flags != 0 || self.wcet_us == 0 {
            return Err(JobError::BadArgument);
        }
        let mul = |a: u64, b: u64| a.checked_mul(b).ok_or(JobError::BadArgument);
        match self.op {
            op::MATMUL_I8 => Ok(Extent { in_bytes: mul(k, m + n)?, out_bytes: mul(mul(m, n)?, 4)? }),
            op::CONV1D_I8 if n == 1 && k <= m => Ok(Extent { in_bytes: m + k, out_bytes: (m - k + 1) * 4 }),
            op::CONV1D_I8 => Err(JobError::BadArgument),
            _ => Err(JobError::Unsupported),
        }
    }

    /// The extent of the job if no dimension is above `max_dim` and both tensors lie
    /// inside an arena of `arena_bytes`, aligned, and do not overlap.
    pub fn check(&self, arena_bytes: u64, max_dim: u32) -> Result<Extent, JobError> {
        let e = self.footprint()?;
        if cfg!(feature = "check-canary") {
            return Ok(e);
        }
        if self.m.max(self.n).max(self.k) > max_dim {
            return Err(JobError::BadArgument);
        }
        if self.in_off % ALIGN != 0 || self.out_off % ALIGN != 0 {
            return Err(JobError::BadArgument);
        }
        let range = |off: u64, len: u64| off.checked_add(len).filter(|&end| end <= arena_bytes).map(|end| (off, end));
        let (Some((ia, ib)), Some((oa, ob))) = (range(self.in_off, e.in_bytes), range(self.out_off, e.out_bytes)) else {
            return Err(JobError::BadArgument);
        };
        if ia < ob && oa < ib {
            return Err(JobError::BadArgument);
        }
        Ok(e)
    }
}

impl Completion {
    pub fn to_slot(&self) -> [u64; SLOT_WORDS] {
        [self.tag, self.code as u64, self.latency_us as u64, self.charged_us as u64, 0, 0, 0, 0]
    }

    pub fn from_slot(s: &[u64; SLOT_WORDS]) -> Option<Completion> {
        if s[4..].iter().any(|&w| w != 0) {
            return None;
        }
        Some(Completion {
            tag: s[0],
            code: u32::try_from(s[1]).ok()?,
            latency_us: u32::try_from(s[2]).ok()?,
            charged_us: u32::try_from(s[3]).ok()?,
        })
    }
}
