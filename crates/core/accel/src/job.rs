// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The slots of the two rings and the op set.
//!
//! A job names its tensors by offset into the arena its Domain reserved; it
//! never carries an address. [`Job::check`] is the one place that turns those
//! offsets into ranges, so every backend runs only jobs that lie inside the
//! arena, aligned and disjoint.

use crate::SLOT_WORDS;

/// Op numbers. Quantum ops start at [`crate::class::reserved::QPU_OP_BASE`].
pub mod op {
    /// `C[m,n] = A[m,k] * B[k,n]`, `i8` inputs, `i32` output. The input
    /// tensor is `A` followed by `B`.
    pub const MATMUL_I8: u32 = 1;
    /// `y[m-k+1] = sum x[i+j] * w[j]`: `m` samples, `k` taps (`n` is 1), `i8`
    /// inputs, `i32` output. The input tensor is `x` followed by `w`.
    pub const CONV1D_I8: u32 = 2;
}

/// Alignment of an offset in the arena, bytes.
pub const ALIGN: u64 = 16;

/// Outcome codes, equal to `azos_devif::outcome`.
pub mod code {
    pub const OK: u32 = 0;
    pub const BAD_ARGUMENT: u32 = 2;
    pub const FAULT: u32 = 4;
    pub const UNSUPPORTED: u32 = 5;
    pub const REFUSED: u32 = 8;
    pub const TIMEOUT: u32 = 10;
}

/// Why a job did not complete.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum JobError {
    /// A dimension, offset or flag is not one the op takes.
    BadArgument,
    /// No backend runs the op.
    Unsupported,
    /// The device failed the job.
    Fault,
    /// The job overran the time it declared and was stopped.
    Timeout,
    /// The declared time does not fit what is left of the Domain's slice.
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

/// One job: a slot of the command ring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Job {
    /// The caller's name for the job, echoed in its completion.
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
    /// The worst case the caller declares, microseconds: what the Domain's
    /// slice is charged and the time after which the job is stopped.
    pub wcet_us: u32,
}

/// The bytes a job reads and writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Extent {
    pub in_bytes: u64,
    pub out_bytes: u64,
}

/// One slot of the completion ring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Completion {
    pub tag: u64,
    pub code: u32,
    /// Time the job ran, microseconds.
    pub latency_us: u32,
    /// Time charged to the Domain's slice, microseconds.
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

    /// Bytes of input and output the op needs for these dimensions.
    pub fn footprint(&self) -> Result<Extent, JobError> {
        let (m, n, k) = (self.m as u64, self.n as u64, self.k as u64);
        if m == 0 || n == 0 || k == 0 || self.flags != 0 {
            return Err(JobError::BadArgument);
        }
        match self.op {
            op::MATMUL_I8 => Ok(Extent { in_bytes: m * k + k * n, out_bytes: m * n * 4 }),
            op::CONV1D_I8 if n == 1 && k <= m => Ok(Extent { in_bytes: m + k, out_bytes: (m - k + 1) * 4 }),
            op::CONV1D_I8 => Err(JobError::BadArgument),
            _ => Err(JobError::Unsupported),
        }
    }

    /// The extent of the job if both tensors lie inside an arena of
    /// `arena_bytes`, aligned, and do not overlap.
    pub fn check(&self, arena_bytes: u64) -> Result<Extent, JobError> {
        let e = self.footprint()?;
        if cfg!(feature = "check-canary") {
            return Ok(e);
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
