// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]

//! The software backend. Integer arithmetic only, so the result is the same
//! on every ISA and the kernel's soft-float targets need no FP.

use azos_accel::backend::Backend;
use azos_accel::class::{backend_id, Class};
use azos_accel::job::{op, Extent, Job, JobError};

/// The software backend. It offers `mem_bytes` of "device" memory: what the
/// reservations of all its contexts may add up to.
pub struct Soft {
    pub mem_bytes: u64,
}

fn split<'a>(arena: &'a mut [u8], job: &Job, ext: Extent) -> Result<(&'a [u8], &'a mut [u8]), JobError> {
    let (i, o) = (usize::try_from(job.in_off).map_err(|_| JobError::Fault)?, usize::try_from(job.out_off).map_err(|_| JobError::Fault)?);
    let (il, ol) = (ext.in_bytes as usize, ext.out_bytes as usize);
    if i < o {
        let (lo, hi) = arena.split_at_mut(o);
        Ok((lo.get(i..i + il).ok_or(JobError::Fault)?, hi.get_mut(..ol).ok_or(JobError::Fault)?))
    } else {
        let (lo, hi) = arena.split_at_mut(i);
        Ok((hi.get(..il).ok_or(JobError::Fault)?, lo.get_mut(o..o + ol).ok_or(JobError::Fault)?))
    }
}

fn matmul(a: &[u8], b: &[u8], m: usize, n: usize, k: usize, out: &mut [u8]) {
    for i in 0..m {
        for j in 0..n {
            let mut acc: i32 = 0;
            for p in 0..k {
                let prod = (a[i * k + p] as i8 as i32) * (b[p * n + j] as i8 as i32);
                acc = if cfg!(feature = "narrow-acc-canary") { (acc as i8).wrapping_add(prod as i8) as i32 } else { acc.wrapping_add(prod) };
            }
            out[(i * n + j) * 4..][..4].copy_from_slice(&acc.to_le_bytes());
        }
    }
}

fn conv1d(x: &[u8], w: &[u8], out: &mut [u8]) {
    let (len, taps) = (x.len(), w.len());
    for i in 0..=len - taps {
        let mut acc: i32 = 0;
        for j in 0..taps {
            acc = acc.wrapping_add((x[i + j] as i8 as i32) * (w[j] as i8 as i32));
        }
        out[i * 4..][..4].copy_from_slice(&acc.to_le_bytes());
    }
}

impl Backend for Soft {
    const ID: u32 = backend_id::SOFT;
    const CLASS: Class = Class::Npu;

    fn memory_bytes(&self) -> u64 {
        self.mem_bytes
    }

    fn supports(&self, o: u32) -> bool {
        matches!(o, op::MATMUL_I8 | op::CONV1D_I8)
    }

    fn run(&mut self, job: &Job, ext: Extent, arena: &mut [u8]) -> Result<(), JobError> {
        let (input, out) = split(arena, job, ext)?;
        let (m, n, k) = (job.m as usize, job.n as usize, job.k as usize);
        match job.op {
            op::MATMUL_I8 => matmul(&input[..m * k], &input[m * k..], m, n, k, out),
            op::CONV1D_I8 => conv1d(&input[..m], &input[m..], out),
            _ => return Err(JobError::Unsupported),
        }
        Ok(())
    }

    fn reset(&mut self) {}
}
