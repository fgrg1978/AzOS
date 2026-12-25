// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! An in-place write by runs: gather the bytes, hang the clusters they need, write neighbours together.

use super::*;

/// What a write of a whole file does with an entry of that name, decided under the claim.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum There {
    Replace,
    /// Left alone, and the write is done.
    Keep,
    /// Left alone, and the write fails.
    Refuse,
}

impl There {
    /// The answer of a write that found an entry of the name and leaves it.
    pub(super) fn taken(self) -> Result<(), ()> {
        if self == There::Refuse { Err(()) } else { Ok(()) }
    }
}

/// An empty file, queued under write-back: durable at fsync or sync.
pub(super) fn make_empty(v: &'static Vol, key: &crate::vfs::InodeKey, there: There) -> Result<(), crate::vfs::FsErr> {
    use crate::vfs::FsErr;
    let f = FName::of_key(v, key).map_err(fs_err)?;
    // Refused or failed, nothing was written. The entry only says which it was.
    write_file_queued_at_in(v, &f, &[], there).map_err(|()| {
        if there == There::Refuse && lookup_entry(v, f.dir, &f.name).is_ok() { FsErr::Exists } else { FsErr::Io }
    })
}

/// Most bytes one write gathers before it makes room for them (Kconfig `FAT32_WRITE_RUN_KB`).
const WRITE_RUN: usize = azos_limits::FAT32_WRITE_RUN_KB * 1024;

/// The volume's buffer for [`WRITE_RUN`], made at the mount so no write asks the heap.
pub(super) fn run_buf_make(v: &'static Vol) {
    if WRITE_RUN == 0 || v.run_buf.lock().is_some() { return; }
    let mut b = alloc::vec::Vec::new();
    if b.try_reserve_exact(WRITE_RUN).is_err() { return; }
    b.resize(WRITE_RUN, 0);
    *v.run_buf.lock() = Some(b);
}

/// The volume's run buffer, given back on drop.
pub(super) struct RunBuf {
    v: &'static Vol,
    pub(super) bytes: alloc::vec::Vec<u8>,
}

impl RunBuf {
    /// `None` for a write of one sector, and while another write has it: that write goes a sector at a time and waits for nobody.
    pub(super) fn lend(v: &'static Vol, len: usize) -> Option<RunBuf> {
        if len <= SECTOR_SIZE { return None; }
        let bytes = v.run_buf.try_lock()?.take()?;
        Some(RunBuf { v, bytes })
    }
}

impl Drop for RunBuf {
    fn drop(&mut self) {
        *self.v.run_buf.lock() = Some(core::mem::take(&mut self.bytes));
    }
}

/// Bytes in hand for the file, where they lie in the buffer: its first byte is the start of a sector.
pub(super) struct Gathered {
    pub(super) bytes: core::ops::Range<usize>,
    /// The caller gave all that was asked.
    whole: bool,
}

/// What `take` gives of the `left` bytes at `pos`, `at` bytes into the write, as far as `buf` goes. Short: whole sectors only.
pub(super) fn gather(pos: u32, left: usize, buf: &mut [u8], take: &mut Move<'_>, at: usize) -> Gathered {
    let from = pos as usize % SECTOR_SIZE;
    let end = buf.len().min(from.saturating_add(left));
    let n = take(at, &mut buf[from..end]).min(end - from);
    if n == end - from { return Gathered { bytes: from..end, whole: true }; }
    Gathered { bytes: from..((from + n) / SECTOR_SIZE * SECTOR_SIZE).max(from), whole: false }
}

/// A file's clusters, found and hung as a write goes through them.
pub(super) struct FileChain<'a> {
    pub(super) v: &'static Vol,
    pub(super) bytes_per_clus: u32,
    pub(super) spc: u32,
    pub(super) data_start: u32,
    /// The cluster the first new one was hung after.
    pub(super) first_link: &'a mut Option<u32>,
    /// The last one found and its place. A walk from the first per sector is quadratic.
    pub(super) at: Option<(u32, u32)>,
}

impl FileChain<'_> {
    /// The cluster at place `index`, hung if the chain ends before it.
    fn cluster(&mut self, first: u32, index: u32) -> Result<u32, FsError> {
        let c = match self.at {
            Some((i, c)) if i == index && !cfg!(feature = "fw-chain-walk-canary") => c,
            Some((i, c)) if i + 1 == index && !cfg!(feature = "fw-chain-walk-canary") => {
                chain_nth_or_extend(self.v, c, 1, self.first_link)?
            }
            _ => chain_nth_or_extend(self.v, first, index, self.first_link)?,
        };
        self.at = Some((index, c));
        Ok(c)
    }
}

/// `written` and `e` advance only past a sector the device accepted. Fewer than `len`: `take` gave a sector short.
/// `first` is in `buf` already.
pub(super) fn write_loop(
    chain: &mut FileChain<'_>, e: &mut OpenFileEntry,
    len: usize,
    take: &mut Move<'_>,
    buf: &mut [u8],
    first: Option<Gathered>,
    written: &mut usize,
) -> Result<(), FsError> {
    let mut next = first;
    while *written < len {
        let g = match next.take() {
            Some(g) => g,
            None => gather(e.pos, len - *written, buf, take, *written),
        };
        if g.bytes.is_empty() { break; }
        write_gathered(chain, e, buf, g.bytes, written)?;
        if !g.whole { break; }
    }
    Ok(())
}

/// The bytes `bytes` of `buf` at `e.pos`: every cluster they need hung first, then one write for each run of neighbours.
fn write_gathered(
    chain: &mut FileChain<'_>, e: &mut OpenFileEntry, buf: &mut [u8], bytes: core::ops::Range<usize>, written: &mut usize,
) -> Result<(), FsError> {
    const SECTOR: u32 = SECTOR_SIZE as u32;
    let (v, bpc, spc) = (chain.v, chain.bytes_per_clus, chain.spc);
    let (from_pos, from_written) = (e.pos, *written);
    // The file's place of the buffer's first byte.
    let base = e.pos - bytes.start as u32;
    let sectors = (bytes.end as u32).div_ceil(SECTOR);
    let last = (base + (bytes.end - 1) as u32) / bpc;
    // Extend from an already located cluster when possible. Include the first
    // cluster of an append in the run so it does not need its own FAT writes.
    let (index, start) = chain.at.filter(|(index, _)| *index <= base / bpc).unwrap_or((0, e.first_cluster));
    match chain_nth_or_extend(v, start, last - index, chain.first_link) {
        Ok(_) | Err(FsError::NoSpace) => {} // A prefix can still fit.
        Err(e) => return Err(e),
    }

    let mut done = 0;
    while done < sectors {
        let pos = base + done * SECTOR;
        let mut index = pos / bpc;
        let mut cluster = chain.cluster(e.first_cluster, index)?;
        // spc bounds the sector, and cluster_first_sector proved first + spc fits.
        let in_cluster = pos % bpc / SECTOR;
        let first = cluster_first_sector(chain.data_start, cluster, spc).ok_or(FsError::Io)? + in_cluster;
        let mut n = (spc - in_cluster).min(sectors - done);
        while done + n < sectors {
            // A cluster somewhere else on the disk, or none, is the next round's.
            match chain.cluster(e.first_cluster, index + 1) {
                Ok(next) if next == cluster + 1 => cluster = next,
                _ => break,
            }
            index += 1;
            n = (n + spc).min(sectors - done);
        }
        for k in done..done + n {
            let at = (k * SECTOR) as usize;
            let covered = bytes.start.max(at)..bytes.end.min(at + SECTOR_SIZE);
            if covered.len() < SECTOR_SIZE {
                let sector = &mut buf[at..at + SECTOR_SIZE];
                keep_rest(v, first + (k - done), sector, covered.start - at..covered.end - at, base + covered.start as u32, e.size)?;
            }
        }
        let run = (done * SECTOR) as usize..((done + n) * SECTOR) as usize;
        let taken = write_sectors(v, first, &buf[run]);
        let landed = (((done + taken) * SECTOR) as usize).min(bytes.end).saturating_sub(bytes.start);
        if taken > 0 {
            *written = from_written + landed;
            e.pos = from_pos + landed as u32;
            if e.pos > e.size { e.size = e.pos; }
            e.dirty = true;
        }
        if taken < n { return Err(FsError::Io); }
        done += n;
    }
    Ok(())
}

/// The bytes of a partly covered sector that the write does not give, as they are in the file. `pos` is the place of the first
/// covered one: from the size on, zeros, so nothing of an earlier file shows.
fn keep_rest(
    v: &'static Vol, sector_no: u32, sector: &mut [u8], covered: core::ops::Range<usize>, pos: u32, size: u32,
) -> Result<(), FsError> {
    let mut old = [0u8; SECTOR_SIZE];
    if covered.start != 0 || pos < size {
        read_sector(v, sector_no, &mut old).map_err(|()| FsError::Io)?;
    }
    if pos >= size { old[covered.start..].fill(0); }
    sector[..covered.start].copy_from_slice(&old[..covered.start]);
    sector[covered.end..].copy_from_slice(&old[covered.end..]);
    Ok(())
}
