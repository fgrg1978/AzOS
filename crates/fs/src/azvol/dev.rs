// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The block device an azvol volume sits on, addressed in 4096-byte blocks.

pub use azos_drv_api::block::{BlockDev, BlockError};
use azos_drv_api::block::BlockReq;

use alloc::vec::Vec;

const BLOCK: usize = super::layout::BLOCK_SIZE;
const SECTORS: u64 = (BLOCK / azos_drv_api::block::SECTOR) as u64;

/// A device-level failure. The volume maps it to [`super::Error::Io`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DevError;

impl From<BlockError> for DevError {
    fn from(_: BlockError) -> DevError {
        DevError
    }
}

pub trait Blocks: BlockDev {
    /// Size in azvol blocks. A trailing partial block is not used.
    fn block_count(&self) -> u64 {
        self.geometry().sectors / SECTORS
    }

    /// Read `buf.len() / BLOCK_SIZE` blocks at `first`. `buf.len()` is a non-zero multiple of the block size.
    fn read_blocks(&mut self, first: u64, buf: &mut [u8]) -> Result<(), DevError> {
        let sector = first.checked_mul(SECTORS).ok_or(DevError)?;
        Ok(self.submit(BlockReq::read(sector, buf))?)
    }

    fn write_blocks(&mut self, first: u64, buf: &[u8]) -> Result<(), DevError> {
        let sector = first.checked_mul(SECTORS).ok_or(DevError)?;
        Ok(self.submit(BlockReq::write(sector, buf))?)
    }

    /// Writes before this call are durable before writes after it: a flush, never a write that is only FUA. A device that cannot confirm it fails, and the volume fails closed.
    fn barrier(&mut self) -> Result<(), DevError> {
        Ok(self.flush()?)
    }

    /// `buf` at block `first`, durable on return (`MetaCommit`: one FUA write, or the write and a flush). The caller's [`Blocks::barrier`] before it orders what it commits.
    fn commit_blocks(&mut self, first: u64, buf: &[u8]) -> Result<(), DevError> {
        let sector = first.checked_mul(SECTORS).ok_or(DevError)?;
        Ok(azos_drv_api::block::write_durable(self, azos_drv_api::block::FsOp::MetaCommit, sector, buf)?)
    }

    /// Sector of the boot disk where `block` starts on a plain window onto it. A transforming wrapper (the verity tree) returns `None`, and so does a volume on another disk. Only the swap file uses it.
    fn raw_sector(&self, block: u64) -> Option<u64> {
        if block >= self.block_count() {
            return None;
        }
        Some(self.medium_start()? + block * SECTORS)
    }

    /// [`Blocks::raw_sector`] on whichever disk, with the disk's number.
    fn disk_sector(&self, block: u64) -> Option<(u32, u64)> {
        if block >= self.block_count() {
            return None;
        }
        self.disk_start().map(|(disk, at)| (disk, at + block * SECTORS))
    }

    /// TRIM `runs` (`(first block, blocks)`), a hint (Kconfig `BLK_DISCARD`) whose answer is ignored. Only blocks no tree names, after the superblock that stopped naming them is durable and before reuse.
    fn discard_blocks(&mut self, runs: &[(u64, u32)]) -> Result<(), DevError> {
        let mut sectors = Vec::with_capacity(runs.len());
        for &(first, n) in runs {
            let n = u32::try_from(n as u64 * SECTORS).map_err(|_| DevError)?;
            sectors.push((first.checked_mul(SECTORS).ok_or(DevError)?, n));
        }
        Ok(self.discard(&sectors)?)
    }
}

impl<T: BlockDev + ?Sized> Blocks for T {}
