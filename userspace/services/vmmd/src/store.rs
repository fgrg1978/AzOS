// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A disk on one open `Cap<File>`. Forward skips by reading. Backward goes on from the start of the same file: the name may be another file by then.
//! One call spends at most [`WORK_BYTES`] (renewed by `refill`). Past that, `IoError::Again` and the position stays where the work got. The next call continues. A flush spends a whole budget.

use crate::blk::{BlockStore, IoError};
use azos_virtio_proto::blk::SECTOR_SIZE;

const SKIP: usize = 4096;
/// Bytes of file work (skipped or transferred) one renewal allows: 16 calls.
pub const WORK_BYTES: usize = 16 * SKIP;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Edge {
    Start,
    End,
}

pub trait SeqFile {
    /// Read at the position; 0 at the end of the file.
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, IoError>;
    fn write(&mut self, data: &[u8]) -> Result<usize, IoError>;
    /// Move the position of the open file, and answer it.
    fn seek_edge(&mut self, edge: Edge) -> Result<u64, IoError>;
    fn sync(&mut self) -> Result<(), IoError>;
}

pub struct SeqStore<F: SeqFile> {
    file: F,
    /// Where the file's position is; `None` after an error left it unknown.
    pos: Option<u64>,
    sectors: u64,
    ro: bool,
    /// Work left before the next [`BlockStore::refill`].
    left: usize,
    /// Times the position went back to the start.
    pub rewinds: u32,
}

impl<F: SeqFile> SeqStore<F> {
    /// The disk is as large as the file that is open, whatever its name says now.
    pub fn open(mut file: F, ro: bool) -> Result<Self, IoError> {
        let bytes = file.seek_edge(Edge::End)?;
        file.seek_edge(Edge::Start)?;
        Ok(Self::new(file, bytes, ro))
    }

    /// `bytes` rounded down to whole sectors. `file` is open at its start.
    pub fn new(file: F, bytes: u64, ro: bool) -> Self {
        SeqStore { file, pos: Some(0), sectors: bytes / SECTOR_SIZE as u64, ro, left: WORK_BYTES, rewinds: 0 }
    }

    #[cfg(test)]
    pub fn file_mut(&mut self) -> &mut F {
        &mut self.file
    }

    /// `Again`: the budget ran out nearer `off`, never past it. The next call continues.
    fn seek(&mut self, off: u64) -> Result<(), IoError> {
        let mut pos = match self.pos {
            Some(p) if p <= off => p,
            _ => {
                self.pos = None;
                self.file.seek_edge(Edge::Start)?;
                self.rewinds += 1;
                0
            }
        };
        self.pos = None;
        let mut skip = [0u8; SKIP];
        while pos < off {
            #[cfg(not(feature = "canary-store-unbounded"))]
            if self.left == 0 {
                self.pos = Some(pos);
                return Err(IoError::Again);
            }
            let n = (off - pos).min(SKIP as u64) as usize;
            match self.file.read(&mut skip[..n])? {
                0 => return Err(IoError::Device),
                got => {
                    pos += got as u64;
                    self.left = self.left.saturating_sub(got);
                }
            }
        }
        self.pos = Some(pos);
        Ok(())
    }

    /// Spend `bytes` of the budget on a transfer; `Again` when none is left.
    fn spend(&mut self, bytes: usize) -> Result<(), IoError> {
        #[cfg(not(feature = "canary-store-unbounded"))]
        if self.left == 0 {
            return Err(IoError::Again);
        }
        self.left = self.left.saturating_sub(bytes);
        Ok(())
    }
}

impl<F: SeqFile> BlockStore for SeqStore<F> {
    fn capacity(&self) -> u64 {
        self.sectors
    }

    fn read_only(&self) -> bool {
        self.ro
    }

    fn refill(&mut self) {
        self.left = WORK_BYTES;
    }

    fn read(&mut self, sector: u64, buf: &mut [u8]) -> Result<(), IoError> {
        let off = sector * SECTOR_SIZE as u64;
        self.seek(off)?;
        self.spend(buf.len())?;
        self.pos = None;
        let mut done = 0;
        while done < buf.len() {
            match self.file.read(&mut buf[done..])? {
                0 => return Err(IoError::Device),
                n => done += n,
            }
        }
        self.pos = Some(off + done as u64);
        Ok(())
    }

    fn write(&mut self, sector: u64, data: &[u8]) -> Result<(), IoError> {
        let off = sector * SECTOR_SIZE as u64;
        self.seek(off)?;
        self.spend(data.len())?;
        self.pos = None;
        let mut done = 0;
        while done < data.len() {
            match self.file.write(&data[done..])? {
                0 => return Err(IoError::Device),
                n => done += n,
            }
        }
        self.pos = Some(off + done as u64);
        Ok(())
    }

    /// A flush spends a whole budget, so a guest that loops on them gets one per pass.
    fn flush(&mut self) -> Result<(), IoError> {
        #[cfg(not(feature = "canary-flush-unmetered"))]
        self.spend(WORK_BYTES)?;
        self.file.sync()
    }
}
