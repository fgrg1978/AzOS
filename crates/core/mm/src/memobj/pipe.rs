// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The end counts of a pipe region, which the kernel keeps for its holders.

use super::*;

// A pipe's end counts live on the holder, and the kernel is their only writer,
// so a kill cannot leave a count it had given up. The creator holds both; a
// hand-over counts the receiver in the same step; `MEMOBJ_END_DROP` and exit
// give the rest up and reopen a lock the task died owning. The first page is
// read through the direct map ([`ATTR_NO_KERNEL_MAP`] is never a pipe here).
// Wakes are collected under the lock and rung after it.

/// [`MemHolder::ends`]: the read end.
pub const PIPE_END_READ: u8 = 1;
/// [`MemHolder::ends`]: the write end.
pub const PIPE_END_WRITE: u8 = 2;

fn end_of_bit(bit: u8) -> azos_bytepipe::End {
    if bit == PIPE_END_WRITE { azos_bytepipe::End::Write } else { azos_bytepipe::End::Read }
}

/// Wakes owed by a pipe operation: `(region reference, offset of the word)`.
/// A task holds at most a handful of pipe regions, 4 words each; a wake that does
/// not fit is not lost for good, the sleeper's own timeout finds the change.
struct PipeWakes {
    at: [(u32, u32); 32],
    n: usize,
}

impl PipeWakes {
    const fn new() -> Self {
        Self { at: [(0, 0); 32], n: 0 }
    }
    fn push(&mut self, r: u32, off: usize) {
        if self.n < self.at.len() {
            self.at[self.n] = (r, off as u32);
            self.n += 1;
        }
    }
    /// Wake the sleepers on every word collected. Called with no lock held.
    fn ring(self) {
        for &(obj, offset) in &self.at[..self.n] {
            host().wake_shared(obj, offset);
        }
    }
}

/// The pipe header on the first page of `region`, if it is one the kernel may
/// read and its magic word says it is a pipe.
pub(super) fn pipe_header(region: &MemObj) -> Option<azos_bytepipe::Header> {
    // A Paged object is a file's pages: never a pipe (a file may hold the magic
    // word, and the header's recovery writes), and its first page may not be in
    // the cache at all (no frame to read). A page a clone shares is never
    // written: the header's counts would change under the clone too.
    if region.page_count == 0
        || region.attrs & KERNEL_BLIND != 0
        || region.kind == MemKind::Paged
        || region.pages.has(Mark::Cow, 0)
    {
        return None;
    }
    let va = crate::addr::phys_to_virt(region.frame(0)?);
    // SAFETY: the first frame of a live region the table lock pins, page
    // aligned, at least HEADER_BYTES long, mapped in the direct map.
    unsafe { azos_bytepipe::Header::at(va) }
}

/// Give up the `bits` of `holder` on `region` (`r` its reference), counted and
/// woken as a task's `MEMOBJ_END_DROP` or its death does. Table lock held.
fn drop_bits_locked(region: &mut MemObj, r: u32, hi: usize, bits: u8, wakes: &mut PipeWakes) {
    let held = region.holders[hi].ends & bits;
    region.holders[hi].ends &= !bits;
    if let Some(h) = pipe_header(region) {
        for bit in [PIPE_END_READ, PIPE_END_WRITE] {
            if held & bit != 0 {
                h.drop_end(end_of_bit(bit), |off| wakes.push(r, off));
            }
        }
    }
}

/// Count the `new` ends for holder `hi`, undoing the ones already counted if a
/// count has no room. `Full` then. Table lock held.
fn hold_bits_locked(region: &mut MemObj, hi: usize, bits: u8) -> Result<(), MemObjError> {
    let new = bits & !region.holders[hi].ends;
    if new == 0 {
        return Ok(());
    }
    if let Some(h) = pipe_header(region) {
        let mut counted = 0u8;
        for bit in [PIPE_END_READ, PIPE_END_WRITE] {
            if new & bit != 0 {
                if !h.add_end(end_of_bit(bit)) {
                    // Never zero here: this holder's earlier bits kept a count.
                    for undo in [PIPE_END_READ, PIPE_END_WRITE] {
                        if counted & undo != 0 {
                            h.drop_end(end_of_bit(undo), |_| {});
                        }
                    }
                    return Err(MemObjError::Full);
                }
                counted |= bit;
            }
        }
    }
    region.holders[hi].ends |= new;
    Ok(())
}

/// A moved reference carries its ends to the receiver `ti`; an end both held
/// was counted twice and is counted once now. Table lock held.
pub(super) fn ends_merge_locked(region: &mut MemObj, from: u8, ti: usize) {
    let overlap = from & region.holders[ti].ends;
    if overlap != 0 {
        if let Some(h) = pipe_header(region) {
            for bit in [PIPE_END_READ, PIPE_END_WRITE] {
                if overlap & bit != 0 {
                    // The receiver still holds the end: not the last.
                    h.drop_end(end_of_bit(bit), |_| {});
                }
            }
        }
    }
    region.holders[ti].ends |= from;
}

/// The creator of the region `r` holds both ends of what may become a pipe.
/// Nothing is counted: `BytePipe::init` writes the creator's one reader and
/// one writer itself.
pub fn pipe_creator_ends(tid: u32, r: u32) {
    let Some(key) = holder_key(tid) else { return };
    let mut regions = MEMOBJS.lock();
    if let Ok(i) = live_index(&regions, r) {
        if let Some(hi) = holder_index(&regions[i], key) {
            regions[i].holders[hi].ends = PIPE_END_READ | PIPE_END_WRITE;
        }
    }
}

/// Hand `tid` the `ends` of the pipe region `r` it already holds a reference
/// on (a spawn's move list: fd 0 reads, any other fd writes): the ends it did
/// not hold are counted. `Closed` if `tid` holds no reference, `Full` if a
/// count has no room. A region that is no pipe is left alone.
pub fn memobj_pipe_hold(tid: u32, r: u32, ends: u8) -> Result<(), MemObjError> {
    let key = holder_key(tid).ok_or(MemObjError::Closed)?;
    let mut regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    let hi = holder_index(&regions[i], key).ok_or(MemObjError::Closed)?;
    hold_bits_locked(&mut regions[i], hi, ends & (PIPE_END_READ | PIPE_END_WRITE))
}

/// [`memobj_pipe_hold`] for a fork: `child` holds the ends `parent` holds.
#[cfg(any(test, feature = "ktest", feature = "personality-linux", feature = "personality-foreign"))]
pub fn memobj_pipe_inherit(parent: u32, child: u32, r: u32) -> Result<(), MemObjError> {
    let (Some(parent), Some(child)) = (holder_key(parent), holder_key(child)) else {
        return Err(MemObjError::Closed);
    };
    let mut regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    let pi = holder_index(&regions[i], parent).ok_or(MemObjError::Closed)?;
    let ci = holder_index(&regions[i], child).ok_or(MemObjError::Closed)?;
    let ends = regions[i].holders[pi].ends;
    hold_bits_locked(&mut regions[i], ci, ends)
}

/// `MEMOBJ_END_DROP`: `tid` gives up the `ends` it holds on the pipe region
/// `r`. `BadArg` for no end, or an end `tid` does not hold; the last holder of
/// an end wakes its peers.
pub fn memobj_pipe_drop(tid: u32, r: u32, ends: u8) -> Result<(), MemObjError> {
    let key = holder_key(tid).ok_or(MemObjError::Closed)?;
    let mut wakes = PipeWakes::new();
    {
        let mut regions = MEMOBJS.lock();
        let i = live_index(&regions, r)?;
        let hi = holder_index(&regions[i], key).ok_or(MemObjError::Closed)?;
        let bits = ends & (PIPE_END_READ | PIPE_END_WRITE);
        if bits == 0 || bits != ends || bits & !regions[i].holders[hi].ends != 0 {
            return Err(MemObjError::BadArg);
        }
        drop_bits_locked(&mut regions[i], r, hi, bits, &mut wakes);
    }
    wakes.ring();
    Ok(())
}

/// `tid` lets go of the region `r` altogether (a typed release, a refused
/// hand-over undone): whatever ends it still holds are given up first.
pub fn memobj_pipe_drop_all_ref(tid: u32, r: u32) {
    if let Some(key) = holder_key(tid) {
        pipe_drop_all_ref_key(key, r)
    }
}

pub(super) fn pipe_drop_all_ref_key(key: u32, r: u32) {
    let mut wakes = PipeWakes::new();
    {
        let mut regions = MEMOBJS.lock();
        let Ok(i) = live_index(&regions, r) else { return };
        let Some(hi) = holder_index(&regions[i], key) else { return };
        let held = regions[i].holders[hi].ends;
        if held != 0 {
            drop_bits_locked(&mut regions[i], r, hi, held, &mut wakes);
        }
    }
    wakes.ring();
}

/// The Domain `key` is gone: every end it holds on every region is given up and
/// every lock word it died owning is opened, so its peers see end of file,
/// `BrokenPipe` or a free lock instead of waiting for a holder that will not come.
/// The ring publishes an index only after the bytes are copied, so a lock
/// opened under a holder killed mid-copy exposes no half-written data.
pub(super) fn pipe_drop_all(key: u32) {
    // Regions in small batches: the wake table is bounded, the regions are not.
    let (mut next, slots) = (0usize, slots());
    while next < slots {
        let mut wakes = PipeWakes::new();
        {
            let mut regions = MEMOBJS.lock();
            while next < slots && wakes.n + 4 <= wakes.at.len() {
                let i = next;
                next += 1;
                if !taken(i) {
                    continue;
                }
                let Some(hi) = holder_index(&regions[i], key) else { continue };
                let held = regions[i].holders[hi].ends;
                let r = LAYOUT.pack(i as u32, regions[i].generation);
                if held != 0 {
                    drop_bits_locked(&mut regions[i], r, hi, held, &mut wakes);
                }
                // A lock is opened whatever the task still held: it may have
                // given an end up while another thread of it was inside a
                // call on the ring.
                if let Some(h) = pipe_header(&regions[i]) {
                    h.recover_locks(azos_bytepipe::owner_of(u64::from(key)), |off| wakes.push(r, off));
                }
            }
        }
        wakes.ring();
    }
}
