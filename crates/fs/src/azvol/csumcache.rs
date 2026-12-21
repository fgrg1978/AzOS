// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Cache of the checksum-table blocks (`csum_start..`): the crc32c of a plain volume's data blocks, the tag and sequence entries of a sealed one's.
//! The block I/O reads and edits entries through [`CsumCache::block`] and [`CsumCache::block_mut`] and holds no reference between calls, so the residency and eviction policy lives here alone.
//! Dirty blocks are written back on eviction or at commit ([`CsumCache::flush`]).

use alloc::vec;
use alloc::vec::Vec;

use super::dev::{BlockDev, Blocks};
use super::layout::{Geometry, BLOCK_SIZE};
use super::Error;

const CACHE_BLOCKS: usize = 16;

struct Entry {
    idx: u64,
    bytes: Vec<u8>,
    dirty: bool,
}

#[derive(Default)]
pub struct CsumCache {
    // Least recently used first. Sequential data I/O usually hits the last entry.
    blocks: Vec<Entry>,
}

impl CsumCache {
    fn load<D: BlockDev>(&mut self, dev: &mut D, geo: &Geometry, idx: u64) -> Result<&mut Entry, Error> {
        if let Some(pos) = self.blocks.iter().rposition(|entry| entry.idx == idx) {
            self.blocks[pos..].rotate_left(1);
        } else {
            let mut bytes = if self.blocks.len() == CACHE_BLOCKS {
                let victim = &self.blocks[0];
                if victim.dirty {
                    dev.write_blocks(geo.csum_start + victim.idx, &victim.bytes).map_err(|_| Error::Io)?;
                }
                self.blocks.remove(0).bytes
            } else {
                vec![0; BLOCK_SIZE]
            };
            dev.read_blocks(geo.csum_start + idx, &mut bytes).map_err(|_| Error::Io)?;
            self.blocks.push(Entry { idx, bytes, dirty: false });
        }
        Ok(self.blocks.last_mut().unwrap())
    }

    pub fn block<D: BlockDev>(&mut self, dev: &mut D, geo: &Geometry, idx: u64) -> Result<&[u8], Error> {
        Ok(&self.load(dev, geo, idx)?.bytes)
    }

    /// The block for editing: it is marked dirty.
    pub fn block_mut<D: BlockDev>(&mut self, dev: &mut D, geo: &Geometry, idx: u64) -> Result<&mut [u8], Error> {
        let entry = self.load(dev, geo, idx)?;
        entry.dirty = true;
        Ok(&mut entry.bytes)
    }

    /// Writes the dirty blocks, adjacent ones in one request.
    pub fn flush<D: BlockDev>(&mut self, dev: &mut D, geo: &Geometry) -> Result<(), Error> {
        let mut dirty: Vec<_> = self.blocks.iter_mut().filter(|entry| entry.dirty).collect();
        dirty.sort_unstable_by_key(|entry| entry.idx);
        let mut i = 0;
        while i < dirty.len() {
            let mut j = i + 1;
            while j < dirty.len() && dirty[j].idx == dirty[j - 1].idx + 1 {
                j += 1;
            }
            let mut buf = Vec::with_capacity((j - i) * BLOCK_SIZE);
            for entry in &dirty[i..j] {
                buf.extend_from_slice(&entry.bytes);
            }
            dev.write_blocks(geo.csum_start + dirty[i].idx, &buf).map_err(|_| Error::Io)?;
            for entry in &mut dirty[i..j] {
                entry.dirty = false;
            }
            i = j;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use azos_drv_api::block::{self, BlockData, BlockError, BlockReq};

    struct TableDev {
        first: u64,
        bytes: Vec<u8>,
        reads: Vec<u64>,
        writes: Vec<(u64, u32)>,
        fail_write: bool,
    }

    impl BlockDev for TableDev {
        fn geometry(&self) -> block::Geometry {
            block::Geometry { sectors: self.first + (self.bytes.len() / block::SECTOR) as u64, fua: false }
        }

        fn submit(&mut self, req: BlockReq<'_>) -> Result<(), BlockError> {
            let offset = (req.sector - self.first) as usize * block::SECTOR;
            match req.data {
                BlockData::Read(out) => {
                    out.copy_from_slice(&self.bytes[offset..offset + out.len()]);
                    self.reads.push(req.sector);
                }
                BlockData::Write(data) if !self.fail_write => {
                    self.bytes[offset..offset + data.len()].copy_from_slice(data);
                    self.writes.push((req.sector, req.count));
                }
                BlockData::Write(_) => return Err(BlockError::Io),
                _ => return Err(BlockError::Unsupported),
            }
            Ok(())
        }
    }

    const SECTORS_PER_BLOCK: u32 = (BLOCK_SIZE / block::SECTOR) as u32;

    fn setup() -> (CsumCache, Geometry, TableDev) {
        let geo = Geometry::new(1 + (CACHE_BLOCKS as u64 + 1) * super::super::layout::CSUMS_PER_BLOCK).unwrap();
        let dev = TableDev {
            first: geo.csum_start * u64::from(SECTORS_PER_BLOCK),
            bytes: vec![0; geo.csum_blocks as usize * BLOCK_SIZE],
            reads: Vec::new(),
            writes: Vec::new(),
            fail_write: false,
        };
        (CsumCache::default(), geo, dev)
    }

    #[test]
    fn clean_eviction_skips_write() {
        let (mut cache, geo, mut dev) = setup();
        for idx in 0..CACHE_BLOCKS as u64 {
            cache.block(&mut dev, &geo, idx).unwrap();
        }
        cache.block(&mut dev, &geo, 0).unwrap();
        cache.block(&mut dev, &geo, CACHE_BLOCKS as u64).unwrap();
        cache.block(&mut dev, &geo, 0).unwrap();
        cache.block(&mut dev, &geo, 1).unwrap();

        assert_eq!(dev.reads.len(), CACHE_BLOCKS + 2);
        assert_eq!(dev.reads.last(), Some(&(dev.first + u64::from(SECTORS_PER_BLOCK))));
        assert!(dev.writes.is_empty());
    }

    #[test]
    fn failed_writeback_keeps_dirty_victim() {
        let (mut cache, geo, mut dev) = setup();
        cache.block_mut(&mut dev, &geo, 0).unwrap()[0] = 17;
        for idx in 1..CACHE_BLOCKS as u64 {
            cache.block(&mut dev, &geo, idx).unwrap();
        }

        dev.fail_write = true;
        let next = CACHE_BLOCKS as u64;
        assert!(matches!(cache.block(&mut dev, &geo, next), Err(Error::Io)));
        assert_eq!(dev.reads.len(), CACHE_BLOCKS);
        dev.fail_write = false;
        cache.block(&mut dev, &geo, next).unwrap();

        assert_eq!(dev.writes, [(dev.first, SECTORS_PER_BLOCK)]);
        assert_eq!(cache.block(&mut dev, &geo, 0).unwrap()[0], 17);
        assert_eq!(dev.reads.len(), CACHE_BLOCKS + 2);
    }

    #[test]
    fn flush_coalesces_adjacent_blocks() {
        let (mut cache, geo, mut dev) = setup();
        cache.block_mut(&mut dev, &geo, 1).unwrap()[0] = 17;
        cache.block_mut(&mut dev, &geo, 0).unwrap()[0] = 23;
        cache.flush(&mut dev, &geo).unwrap();
        cache.flush(&mut dev, &geo).unwrap();

        assert_eq!(dev.writes, [(dev.first, 2 * SECTORS_PER_BLOCK)]);
        assert_eq!((dev.bytes[0], dev.bytes[BLOCK_SIZE]), (23, 17));
    }
}
