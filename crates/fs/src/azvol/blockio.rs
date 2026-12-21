// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Data-block I/O of [`Core`]: every block of a tree is read and written here, checked against its crc32c (plain) or opened and sealed with its tag and sequence number (sealed).
//! Flushing the checksum table and the free-space bitmap is here too.

use alloc::vec;
use alloc::vec::Vec;

use super::crc32c::crc32c;
use super::dev::{BlockDev, Blocks};
use super::engine::Core;
use super::layout::{rd32, wr32, BLOCK_SIZE};
use super::seal;
use super::Error;

impl<D: BlockDev> Core<D> {
    fn csum_get(&mut self, blk: u64) -> Result<u32, Error> {
        let (idx, off) = self.geo.table_loc(blk);
        Ok(rd32(self.csum.block(&mut self.dev, &self.geo, idx)?, off))
    }

    fn csum_set(&mut self, blk: u64, v: u32) -> Result<(), Error> {
        let (idx, off) = self.geo.table_loc(blk);
        wr32(self.csum.block_mut(&mut self.dev, &self.geo, idx)?, off, v);
        Ok(())
    }

    /// A sealed volume's table entry for `blk`: tag and sequence number.
    fn entry_get(&mut self, blk: u64) -> Result<([u8; 16], u64), Error> {
        let (idx, off) = self.geo.table_loc(blk);
        Ok(seal::decode_entry(&self.csum.block(&mut self.dev, &self.geo, idx)?[off..]))
    }

    fn entry_set(&mut self, blk: u64, tag: &[u8; 16], seq: u64) -> Result<(), Error> {
        let (idx, off) = self.geo.table_loc(blk);
        seal::encode_entry(tag, seq, &mut self.csum.block_mut(&mut self.dev, &self.geo, idx)?[off..]);
        Ok(())
    }

    /// Write the checksum-table blocks changed since the last call.
    pub fn flush_csums(&mut self) -> Result<(), Error> {
        self.csum.flush(&mut self.dev, &self.geo)
    }

    /// Write the bitmap blocks changed since the last call.
    pub fn flush_bitmap(&mut self) -> Result<(), Error> {
        let idxs = self.bitmap.take_dirty();
        let mut i = 0;
        while i < idxs.len() {
            let mut j = i + 1;
            while j < idxs.len() && idxs[j] == idxs[j - 1] + 1 {
                j += 1;
            }
            let mut buf = vec![0u8; (j - i) * BLOCK_SIZE];
            for (n, k) in idxs[i..j].iter().enumerate() {
                self.bitmap.encode_block(*k, &mut buf[n * BLOCK_SIZE..(n + 1) * BLOCK_SIZE]);
            }
            if self.dev.write_blocks(self.geo.bitmap_start + idxs[i], &buf).is_err() {
                self.bitmap.mark_all_dirty(&self.geo);
                return Err(Error::Io);
            }
            i = j;
        }
        Ok(())
    }

    fn check_range(&self, first: u64, n: u64) -> Result<(), Error> {
        match first.checked_add(n) {
            Some(end) if first >= self.geo.data_start && end <= self.geo.block_count && n > 0 => Ok(()),
            _ => Err(Error::Corrupt("block outside data area")),
        }
    }

    /// Read `out.len() / BLOCK_SIZE` data blocks and verify each against the checksum table.
    /// On a sealed volume, open each block. [`Error::Auth`] wipes `out`. No byte of a failed block is returned.
    pub fn read_run(&mut self, first: u64, out: &mut [u8]) -> Result<(), Error> {
        let n = (out.len() / BLOCK_SIZE) as u64;
        self.check_range(first, n)?;
        self.dev.read_blocks(first, out).map_err(|_| Error::Io)?;
        if self.geo.sealed {
            for i in 0..n {
                let blk = first + i;
                let (tag, seq) = self.entry_get(blk)?;
                let key = self.seal.as_ref().ok_or(Error::KeyRequired)?;
                if !key.open(blk, seq, &tag, &mut out[i as usize * BLOCK_SIZE..(i as usize + 1) * BLOCK_SIZE]) {
                    out.fill(0);
                    return Err(Error::Auth(blk));
                }
            }
            return Ok(());
        }
        for i in 0..n {
            let blk = &out[i as usize * BLOCK_SIZE..(i as usize + 1) * BLOCK_SIZE];
            if crc32c(blk) != self.csum_get(first + i)? {
                return Err(Error::Checksum(first + i));
            }
        }
        Ok(())
    }

    /// Write data blocks and record their checksums.
    /// A sealed volume seals each under a fresh sequence number and records the tag.
    pub fn write_run(&mut self, first: u64, data: &[u8]) -> Result<(), Error> {
        let n = (data.len() / BLOCK_SIZE) as u64;
        self.check_range(first, n)?;
        if self.geo.sealed {
            let txn = self.txn_gen();
            let mut ct = data.to_vec();
            let mut tags = Vec::with_capacity(n as usize);
            for i in 0..n {
                let blk = first + i;
                let key = self.seal.as_mut().ok_or(Error::KeyRequired)?;
                let seq = key.next_seq(txn)?;
                tags.push((key.seal(blk, seq, &mut ct[i as usize * BLOCK_SIZE..(i as usize + 1) * BLOCK_SIZE]), seq));
            }
            self.dev.write_blocks(first, &ct).map_err(|_| Error::Io)?;
            for (i, (tag, seq)) in tags.iter().enumerate() {
                self.entry_set(first + i as u64, tag, *seq)?;
            }
            return Ok(());
        }
        self.dev.write_blocks(first, data).map_err(|_| Error::Io)?;
        for i in 0..n {
            let c = crc32c(&data[i as usize * BLOCK_SIZE..(i as usize + 1) * BLOCK_SIZE]);
            self.csum_set(first + i, c)?;
        }
        Ok(())
    }

}
