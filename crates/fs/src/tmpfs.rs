// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! RAM filesystem. `/` and `/tmp` are separate instances, so one cannot fill the other.
//!
//! A present file's key is its slot and a 48-bit id. It follows a rename and
//! names nothing once the entry is gone. A file not there yet is the directory's
//! slot and id plus the leaf. `/tmp` evicts the oldest closed file to fit a
//! write. `/` refuses it. A full entry table is `NoSpace` on both. An unlink
//! of an open file keeps the entry until the last close.

extern crate alloc;

use alloc::alloc::{alloc, dealloc, Layout};
use core::ptr;
use azos_abi::fs::RenameMode;
use azos_common::caller_mem::{hand_out, take_in, Move};
use core::sync::atomic::{AtomicUsize, Ordering};
use azos_sync::SpinLock;
use crate::vfs::{DirEach, DirEnt, FileStat, FileSystem, FsErr, InodeKey, StatFs, INODE_KEY_LEN, MAX_PATH};

/// Kconfig `TMPFS_MAX_FILES` (default 64).
pub const TMPFS_MAX_FILES: usize = azos_limits::TMPFS_MAX_FILES;
/// Kconfig `TMPFS_MAX_KB` (default 2048, 2 MiB).
pub const TMPFS_MAX_BYTES: usize = azos_limits::TMPFS_MAX_KB * 1024;
/// Kconfig `TMPFS_TOTAL_KB`.
pub const TMPFS_TOTAL_BYTES: usize = azos_limits::TMPFS_TOTAL_KB * 1024;
/// Longest name including its NUL.
pub const TMPFS_NAME_LEN: usize = 64;
pub const FS_TYPE_TMPFS: u32 = 2;

/// `parent` of an entry directly under the mount point.
const MOUNT_DIR: u16 = u16::MAX;
/// `parent` of an unlinked file that is still open.
const ORPHAN: u16 = u16::MAX - 1;

/// Bytes of a key before the leaf name: slot (`u16`) and id (48 bits).
const KEY_HEAD: usize = 8;
/// Last id handed out. A wrapped id could match a stale key, so creation stops here.
const ID_MAX: u64 = (1 << 48) - 1;

const _: () = assert!(KEY_HEAD + TMPFS_NAME_LEN - 1 <= INODE_KEY_LEN);
const _: () = assert!(TMPFS_MAX_FILES < ORPHAN as usize);

struct Entry {
    /// NUL-padded; not NUL-terminated at exactly `TMPFS_NAME_LEN`.
    name:     [u8; TMPFS_NAME_LEN],
    data:     *mut u8,
    capacity: usize,
    /// Logical size. 0 for a directory.
    size:     usize,
    /// Lower is older; refreshed by every write.
    seq:      u32,
    /// Never repeats (see [`ID_MAX`]). A key with a freed entry's id names nothing.
    id:       u64,
    /// Open count (`opened` / `released`).
    refs:     u16,
    parent:   u16,
    is_dir:   bool,
    active:   bool,
}

// SAFETY: the data pointer is only touched under the instance's lock.
unsafe impl Send for Entry {}

const EMPTY_ENTRY: Entry = Entry {
    name: [0; TMPFS_NAME_LEN], data: ptr::null_mut(), capacity: 0, size: 0,
    seq: 0, id: 0, refs: 0, parent: MOUNT_DIR, is_dir: false, active: false,
};

/// One part in this many of the total stays for the instances that keep their files, `/` first: scratch space never takes it.
const KEPT_SHARE: usize = 8;

/// File data several instances may hold together.
pub struct Budget {
    held: AtomicUsize,
    limit: usize,
}

impl Budget {
    pub const fn new(limit: usize) -> Self {
        Budget { held: AtomicUsize::new(0), limit }
    }

    /// How far an instance may bring the total; `scratch` is one that evicts.
    fn ceiling(&self, scratch: bool) -> usize {
        if scratch { self.limit - self.limit / KEPT_SHARE } else { self.limit }
    }

    /// Count `more` bytes, or `false` and nothing changes. The heap's own lock orders the memory; this only counts.
    fn take(&self, more: usize, scratch: bool) -> bool {
        let fits = |h: usize| h.checked_add(more).filter(|&n| n <= self.ceiling(scratch));
        more == 0 || self.held.fetch_update(Ordering::Relaxed, Ordering::Relaxed, fits).is_ok()
    }

    fn give(&self, back: usize) {
        self.held.fetch_sub(back, Ordering::Relaxed);
    }

    fn left(&self, scratch: bool) -> usize {
        self.ceiling(scratch).saturating_sub(self.held.load(Ordering::Relaxed))
    }
}

/// What every mounted instance shares.
static TOTAL: Budget = Budget::new(TMPFS_TOTAL_BYTES);

struct State {
    entries:    [Entry; TMPFS_MAX_FILES],
    used_bytes: usize,
    next_seq:   u32,
    next_id:    u64,
    /// A write past the byte bound evicts the oldest file first.
    evicts:     bool,
    total:      &'static Budget,
}

/// Path components. Empty ones (`a//b`, a trailing `/`) are dropped.
fn components(path: &[u8]) -> impl Iterator<Item = &[u8]> {
    path.split(|&b| b == b'/').filter(|c| !c.is_empty())
}

fn name_is(stored: &[u8; TMPFS_NAME_LEN], name: &[u8]) -> bool {
    name.len() < TMPFS_NAME_LEN && stored[..name.len()] == *name && stored[name.len()] == 0
}

fn name_of(e: &Entry) -> &[u8] {
    let n = e.name.iter().position(|&b| b == 0).unwrap_or(TMPFS_NAME_LEN);
    &e.name[..n]
}

impl State {
    const fn new(evicts: bool, total: &'static Budget) -> Self {
        State { entries: [EMPTY_ENTRY; TMPFS_MAX_FILES], used_bytes: 0, next_seq: 1, next_id: 1, evicts, total }
    }

    fn find(&self, parent: u16, name: &[u8]) -> Option<usize> {
        self.entries.iter().position(|e| e.active && e.parent == parent && name_is(&e.name, name))
    }

    /// Directory of the last component, and that component. Longer than [`MAX_PATH`] names nothing.
    fn split<'a>(&self, path: &'a [u8]) -> Result<(u16, &'a [u8]), FsErr> {
        let len = components(path).map(|c| c.len() + 1).sum::<usize>().saturating_sub(1);
        if len >= MAX_PATH { return Err(FsErr::NameTooLong); }
        let mut dir = MOUNT_DIR;
        let mut parts = components(path).peekable();
        loop {
            let c = parts.next().ok_or(FsErr::Invalid)?;
            if c.len() >= TMPFS_NAME_LEN { return Err(FsErr::NameTooLong); }
            if parts.peek().is_none() { return Ok((dir, c)); }
            dir = match self.find(dir, c) {
                Some(i) if self.entries[i].is_dir => i as u16,
                Some(_) => return Err(FsErr::NotDir),
                None => return Err(FsErr::NotFound),
            };
        }
    }

    fn lookup(&self, path: &[u8]) -> Result<Option<usize>, FsErr> {
        let (dir, leaf) = self.split(path)?;
        Ok(self.find(dir, leaf))
    }

    fn existing(&self, path: &[u8]) -> Result<usize, FsErr> {
        self.lookup(path)?.ok_or(FsErr::NotFound)
    }

    fn children(&self, dir: usize) -> u64 {
        self.entries.iter().filter(|e| e.active && e.parent == dir as u16).count() as u64
    }

    fn free_slot(&self) -> Result<usize, FsErr> {
        let free = self.entries.iter().position(|e| !e.active);
        if cfg!(feature = "tmpfs-bound-canary") {
            return Ok(free.unwrap_or(self.entries.len() - 1));
        }
        free.ok_or(FsErr::NoSpace)
    }

    fn bump(&mut self) -> u32 {
        let s = self.next_seq;
        self.next_seq = s.wrapping_add(1);
        s
    }

    fn new_id(&mut self) -> Result<u64, FsErr> {
        let id = self.next_id;
        if id > ID_MAX { return Err(FsErr::NoSpace); }
        self.next_id = id + 1;
        Ok(id)
    }

    fn insert(&mut self, parent: u16, name: &[u8], is_dir: bool) -> Result<usize, FsErr> {
        let slot = self.free_slot()?;
        let id = self.new_id()?;
        let seq = self.bump();
        let e = &mut self.entries[slot];
        *e = EMPTY_ENTRY;
        e.name[..name.len()].copy_from_slice(name);
        e.parent = parent;
        e.is_dir = is_dir;
        e.seq = seq;
        e.id = id;
        e.active = true;
        Ok(slot)
    }

    fn key_of(&self, slot: usize) -> InodeKey {
        let mut bytes = [0u8; INODE_KEY_LEN];
        bytes[..2].copy_from_slice(&(slot as u16).to_le_bytes());
        bytes[2..KEY_HEAD].copy_from_slice(&self.entries[slot].id.to_le_bytes()[..6]);
        InodeKey { bytes }
    }

    /// Key for `leaf` in `dir`, present or not. [`ORPHAN`] names nothing.
    fn key_in(&self, dir: u16, leaf: &[u8]) -> InodeKey {
        let mut bytes = [0u8; INODE_KEY_LEN];
        bytes[..2].copy_from_slice(&dir.to_le_bytes());
        if dir < ORPHAN {
            bytes[2..KEY_HEAD].copy_from_slice(&self.entries[dir as usize].id.to_le_bytes()[..6]);
        }
        bytes[KEY_HEAD..KEY_HEAD + leaf.len()].copy_from_slice(leaf);
        InodeKey { bytes }
    }

    /// Directory and leaf, or the entry itself when there is no leaf. `None` if either is gone.
    fn target<'k>(&self, key: &'k InodeKey) -> Option<(u16, &'k [u8])> {
        let slot = u16::from_le_bytes([key.bytes[0], key.bytes[1]]);
        let mut id = [0u8; 8];
        id[..6].copy_from_slice(&key.bytes[2..KEY_HEAD]);
        let id = u64::from_le_bytes(id);
        let n = key.bytes[KEY_HEAD..].iter().position(|&b| b == 0).unwrap_or(INODE_KEY_LEN - KEY_HEAD);
        let leaf = &key.bytes[KEY_HEAD..KEY_HEAD + n];
        if slot != MOUNT_DIR {
            let e = self.entries.get(slot as usize)?;
            if !e.active || e.id != id || (!leaf.is_empty() && !e.is_dir) { return None; }
        }
        Some((slot, leaf))
    }

    fn resolve(&self, key: &InodeKey) -> Option<usize> {
        let (slot, leaf) = self.target(key)?;
        if leaf.is_empty() {
            return (slot != MOUNT_DIR).then_some(slot as usize);
        }
        self.find(slot, leaf)
    }

    /// Shrink file `idx` to `len` and give the spare allocation back, so [`TMPFS_MAX_BYTES`] bounds the heap.
    fn cut(&mut self, idx: usize, len: usize) {
        let e = &mut self.entries[idx];
        self.used_bytes -= e.size - len;
        self.total.give(e.size - len);
        e.size = len;
        if e.data.is_null() || len == e.capacity { return; }
        let fresh = if len == 0 {
            ptr::null_mut()
        } else {
            // SAFETY: `len` is not zero.
            let p = unsafe { alloc(Layout::from_size_align_unchecked(len, 1)) };
            // Out of memory: the larger allocation stays, uncounted.
            if p.is_null() { return; }
            // SAFETY: `p` holds `len` bytes and the old data at least that.
            unsafe { ptr::copy_nonoverlapping(e.data, p, len); }
            p
        };
        // SAFETY: allocated with `e.capacity` in `put`.
        unsafe { dealloc(e.data, Layout::from_size_align_unchecked(e.capacity, 1)); }
        e.data = fresh;
        e.capacity = len;
    }

    /// Take `idx` off its name. Open files stay, unnamed, until the last close.
    fn remove(&mut self, idx: usize) {
        let e = &mut self.entries[idx];
        if e.refs > 0 {
            e.parent = ORPHAN;
            e.name = [0; TMPFS_NAME_LEN];
        } else {
            self.free(idx);
        }
    }

    fn free(&mut self, idx: usize) {
        let e = &mut self.entries[idx];
        if !e.data.is_null() {
            // SAFETY: allocated with this capacity and alignment in `put`.
            unsafe { dealloc(e.data, Layout::from_size_align_unchecked(e.capacity, 1)); }
        }
        self.used_bytes -= e.size;
        self.total.give(e.size);
        *e = EMPTY_ENTRY;
    }

    /// Free the oldest named file nothing has open, except `keep`. Directories and followed files stay.
    fn evict_oldest(&mut self, keep: Option<usize>) -> bool {
        let victim = (0..TMPFS_MAX_FILES)
            .filter(|&i| {
                let e = &self.entries[i];
                e.active && !e.is_dir && e.parent != ORPHAN && e.refs == 0 && Some(i) != keep
            })
            .min_by_key(|&i| self.entries[i].seq);
        match victim {
            Some(v) => { self.free(v); true }
            None => false,
        }
    }

    /// Is directory `dir` the entry `of`, or inside it?
    fn beneath(&self, dir: u16, of: usize) -> bool {
        let mut up = dir;
        while up != MOUNT_DIR {
            if up as usize == of { return true; }
            up = self.entries[up as usize].parent;
        }
        false
    }

    /// Write `len` bytes of `take` at `offset`, growing the file. A gap reads back as zeros. The bytes written: a short `take`
    /// leaves the file ending where they do, with the rest of its room kept for the next write, or as it was.
    fn put(&mut self, slot: usize, offset: usize, len: usize, take: &mut Move<'_>) -> Result<usize, FsErr> {
        let end = offset.checked_add(len)
            .filter(|&e| e <= TMPFS_MAX_BYTES)
            .ok_or(FsErr::NoSpace)?;
        // The first bytes before any file makes room: a write that gets none changes nothing.
        let mut head = [0u8; 64];
        let first = len.min(head.len());
        let got = if len == 0 { 0 } else { take(0, &mut head[..first]).min(first) };
        if got == 0 && len != 0 { return Ok(0); }
        let existing = Some(slot);
        let old_size = self.entries[slot].size;
        let new_size = end.max(old_size);
        let more = new_size - old_size;
        while self.used_bytes + more > TMPFS_MAX_BYTES || !self.total.take(more, self.evicts) {
            if !self.evicts || !self.evict_oldest(existing) { return Err(FsErr::NoSpace); }
        }
        let capacity = self.entries[slot].capacity;

        let mut grown = None;
        if new_size > capacity {
            // SAFETY: `new_size > capacity >= 0`, so it is not zero.
            let fresh = unsafe { alloc(Layout::from_size_align_unchecked(new_size, 1)) };
            if fresh.is_null() {
                self.total.give(more);
                return Err(FsErr::NoSpace);
            }
            // SAFETY: `fresh` holds `new_size` bytes; the old data holds `old_size`.
            unsafe {
                ptr::write_bytes(fresh, 0, new_size);
                if old_size > 0 { ptr::copy_nonoverlapping(self.entries[slot].data, fresh, old_size); }
            }
            grown = Some((fresh, new_size));
        } else if offset > old_size {
            // SAFETY: `offset <= new_size <= capacity`; the bytes past the old
            // size may be left over from a truncate.
            unsafe { ptr::write_bytes(self.entries[slot].data.add(old_size), 0, offset - old_size); }
        }

        let seq = self.bump();
        let e = &mut self.entries[slot];
        e.seq = seq;
        if let Some((fresh, cap)) = grown {
            if !e.data.is_null() {
                // SAFETY: allocated with `e.capacity` by an earlier `put`.
                unsafe { dealloc(e.data, Layout::from_size_align_unchecked(e.capacity, 1)); }
            }
            e.data = fresh;
            e.capacity = cap;
        }
        let mut n = got;
        if len != 0 {
            // SAFETY: `end <= new_size <= e.capacity`, and the lock keeps the allocation.
            let to = unsafe { core::slice::from_raw_parts_mut(e.data.add(offset), len) };
            to[..got].copy_from_slice(&head[..got]);
            if got == first && first < len {
                n += take(first, &mut to[first..]).min(len - first);
            }
        }
        let kept = old_size.max(offset + n);
        e.size = kept;
        self.used_bytes = self.used_bytes - old_size + kept;
        self.total.give(new_size - kept);
        Ok(n)
    }
}

pub struct TmpFs {
    state: SpinLock<State>,
}

impl TmpFs {
    /// Bytes of heap the files hold (the allocations, not their sizes).
    #[cfg(test)]
    pub fn heap_bytes(&self) -> usize {
        self.state.lock().entries.iter().filter(|e| e.active).map(|e| e.capacity).sum()
    }

    /// `evicts`: a write past the byte bound frees the oldest file instead of failing.
    pub const fn new(evicts: bool) -> Self {
        Self::sharing(evicts, &TOTAL)
    }

    /// [`new`](Self::new) under a budget of its own instead of [`TMPFS_TOTAL_BYTES`].
    pub const fn sharing(evicts: bool, total: &'static Budget) -> Self {
        TmpFs { state: SpinLock::new(State::new(evicts, total)) }
    }
}

/// Mounted at `/`: refuses what does not fit.
pub static TMPFS_ROOT: TmpFs = TmpFs::new(false);
/// Mounted at `/tmp`: scratch space, evicts the oldest file to fit a write.
pub static TMPFS_TMP: TmpFs = TmpFs::new(true);

impl FileSystem for TmpFs {
    fn device_backed(&self) -> bool { false }

    fn fs_type(&self) -> u32 { FS_TYPE_TMPFS }
    fn follows_links(&self) -> bool { false }

    fn mount(&self) -> Result<(), FsErr> { Ok(()) }

    fn sync(&self) -> Result<(), FsErr> { Ok(()) }

    /// The entry's key when `name` exists. Otherwise the leaf's key, which names nothing yet. `None` if the path is illegal.
    fn key_for(&self, name: &[u8]) -> Option<InodeKey> {
        if components(name).any(|c| c.contains(&0)) { return None; }
        let st = self.state.lock();
        let (dir, leaf) = match st.split(name) {
            Ok(v) => v,
            Err(FsErr::NotFound | FsErr::NotDir) => {
                let leaf = components(name).last()?;
                return (leaf.len() < TMPFS_NAME_LEN).then(|| st.key_in(ORPHAN, leaf));
            }
            Err(_) => return None,
        };
        Some(match st.find(dir, leaf) {
            Some(i) => st.key_of(i),
            None => st.key_in(dir, leaf),
        })
    }

    fn stat(&self, key: &InodeKey) -> Result<FileStat, FsErr> {
        let st = self.state.lock();
        let i = st.resolve(key).ok_or(FsErr::NotFound)?;
        let e = &st.entries[i];
        Ok(if e.is_dir { FileStat::dir(st.children(i)) } else { FileStat::file(e.size as u64, 0) })
    }

    fn read_all(&self, key: &InodeKey, _st: &FileStat, dst: &mut [u8]) -> Result<usize, FsErr> {
        self.read_at(key, 0, dst)
    }

    /// Replace the whole file. A missing leaf is created.
    fn write_all(&self, key: &InodeKey, src: &[u8]) -> Result<(), FsErr> {
        let mut st = self.state.lock();
        let slot = match st.resolve(key) {
            Some(i) if st.entries[i].is_dir => return Err(FsErr::Io),
            Some(i) => i,
            None => {
                let (dir, leaf) = st.target(key).ok_or(FsErr::Io)?;
                if leaf.is_empty() || dir == ORPHAN { return Err(FsErr::Io); }
                let mut name = [0u8; TMPFS_NAME_LEN];
                name[..leaf.len()].copy_from_slice(leaf);
                st.insert(dir, &name[..leaf.len()], false).map_err(|_| FsErr::Io)?
            }
        };
        st.cut(slot, 0);
        st.put(slot, 0, src.len(), &mut hand_out(src)).map(|_| ()).map_err(|_| FsErr::Io)
    }

    fn unlink(&self, key: &InodeKey) -> Result<(), FsErr> {
        let mut st = self.state.lock();
        match st.resolve(key) {
            Some(i) if !st.entries[i].is_dir => { st.remove(i); Ok(()) }
            _ => Err(FsErr::Io),
        }
    }

    fn read_at(&self, key: &InodeKey, offset: u64, dst: &mut [u8]) -> Result<usize, FsErr> {
        let len = dst.len();
        self.read_with(key, offset, len, &mut take_in(dst)).unwrap_or(Ok(0))
    }

    /// The bytes are copied under the instance's lock.
    fn read_with(&self, key: &InodeKey, offset: u64, len: usize, put: &mut Move<'_>) -> Option<Result<usize, FsErr>> {
        let Ok(offset) = usize::try_from(offset) else { return Some(Ok(0)) };
        let st = self.state.lock();
        let Some(i) = st.resolve(key) else { return Some(Ok(0)) };
        let e = &st.entries[i];
        if e.is_dir || offset >= e.size || len == 0 { return Some(Ok(0)); }
        let n = len.min(e.size - offset);
        // SAFETY: `offset + n <= e.size <= e.capacity`, and the lock keeps the allocation and every other user out.
        Some(Ok(put(0, unsafe { core::slice::from_raw_parts_mut(e.data.add(offset), n) }).min(n)))
    }

    /// Write the file the key names. A gone file is not created again.
    fn write_at(&self, key: &InodeKey, offset: u64, src: &[u8]) -> Result<usize, FsErr> {
        self.write_with(key, offset, src.len(), &mut hand_out(src)).unwrap_or(Err(FsErr::Io))
    }

    fn write_inside(&self, key: &InodeKey, offset: u64, src: &[u8]) -> Result<usize, FsErr> {
        let mut st = self.state.lock();
        let i = st.resolve(key).filter(|&i| !st.entries[i].is_dir).ok_or(FsErr::NotFound)?;
        let fits = src.len().min((st.entries[i].size as u64).saturating_sub(offset) as usize);
        // Inside the size, so inside `usize`.
        let n = if fits == 0 { 0 } else { st.put(i, offset as usize, fits, &mut hand_out(&src[..fits]))? };
        Ok(if n == fits { src.len() } else { n })
    }

    fn write_with(&self, key: &InodeKey, offset: u64, len: usize, take: &mut Move<'_>) -> Option<Result<usize, FsErr>> {
        let Ok(offset) = usize::try_from(offset) else { return Some(Err(FsErr::NoSpace)) };
        if len == 0 { return Some(Ok(0)); }
        let mut st = self.state.lock();
        let Some(i) = st.resolve(key).filter(|&i| !st.entries[i].is_dir) else { return Some(Err(FsErr::Io)) };
        Some(st.put(i, offset, len, take))
    }

    fn streaming(&self) -> bool { true }

    fn keys_follow_file(&self) -> bool { true }

    /// File bytes live in the page cache too, so `mmap` and `read`/`write` share pages.
    fn page_cached(&self) -> bool { true }

    fn opened(&self, key: &InodeKey) {
        let mut st = self.state.lock();
        if let Some(i) = st.resolve(key) {
            st.entries[i].refs = st.entries[i].refs.saturating_add(1);
        }
    }

    fn released(&self, key: &InodeKey) -> bool {
        let mut st = self.state.lock();
        let Some(i) = st.resolve(key) else { return false };
        let e = &mut st.entries[i];
        e.refs = e.refs.saturating_sub(1);
        if e.refs == 0 && e.parent == ORPHAN {
            st.free(i);
            return true;
        }
        false
    }

    fn create(&self, key: &InodeKey) -> Result<(), FsErr> {
        match self.create_new(key) {
            Err(FsErr::Exists) => Ok(()),
            r => r,
        }
    }

    fn create_new(&self, key: &InodeKey) -> Result<(), FsErr> {
        let mut st = self.state.lock();
        if st.resolve(key).is_some() { return Err(FsErr::Exists); }
        let (dir, leaf) = st.target(key).ok_or(FsErr::NotFound)?;
        if leaf.is_empty() || dir == ORPHAN { return Err(FsErr::NotFound); }
        let mut name = [0u8; TMPFS_NAME_LEN];
        name[..leaf.len()].copy_from_slice(leaf);
        st.insert(dir, &name[..leaf.len()], false).map(|_| ())
    }

    fn truncate(&self, key: &InodeKey, len: u64) -> Result<(), FsErr> {
        let len = usize::try_from(len).map_err(|_| FsErr::NoSpace)?;
        if len > TMPFS_MAX_BYTES { return Err(FsErr::NoSpace); }
        let mut st = self.state.lock();
        let i = st.resolve(key).ok_or(FsErr::NotFound)?;
        if st.entries[i].is_dir { return Err(FsErr::IsDir); }
        if len > st.entries[i].size {
            return st.put(i, len - 1, 1, &mut hand_out(&[0])).map(|_| ());
        }
        st.cut(i, len);
        Ok(())
    }

    fn mkdir(&self, name: &[u8]) -> Result<(), FsErr> {
        let mut st = self.state.lock();
        let (dir, leaf) = st.split(name)?;
        if st.find(dir, leaf).is_some() { return Err(FsErr::Exists); }
        st.insert(dir, leaf, true).map(|_| ())
    }

    fn rmdir(&self, name: &[u8]) -> Result<(), FsErr> {
        let mut st = self.state.lock();
        let i = st.existing(name)?;
        if !st.entries[i].is_dir { return Err(FsErr::NotDir); }
        if st.children(i) != 0 { return Err(FsErr::NotEmpty); }
        st.free(i);
        Ok(())
    }

    /// A file replaces a file. A directory is never the target and cannot move into itself.
    fn rename(&self, from: &[u8], to: &[u8]) -> Result<(), FsErr> {
        self.rename_as(from, to, RenameMode::Replace)
    }

    fn rename_as(&self, from: &[u8], to: &[u8], mode: RenameMode) -> Result<(), FsErr> {
        let mut st = self.state.lock();
        let src = st.existing(from)?;
        let (dir, leaf) = st.split(to)?;
        let dest = st.find(dir, leaf);
        if mode == RenameMode::NoReplace && dest.is_some() { return Err(FsErr::Exists); }
        if mode == RenameMode::Exchange && dest.is_none() { return Err(FsErr::NotFound); }
        if dest == Some(src) { return Ok(()); }
        if st.beneath(dir, src) { return Err(FsErr::Invalid); }
        if let Some(d) = dest.filter(|_| mode == RenameMode::Exchange) {
            let (name, parent) = (st.entries[src].name, st.entries[src].parent);
            if st.beneath(parent, d) { return Err(FsErr::Invalid); }
            (st.entries[src].name, st.entries[src].parent) = (st.entries[d].name, st.entries[d].parent);
            (st.entries[d].name, st.entries[d].parent) = (name, parent);
            return Ok(());
        }
        let src_dir = st.entries[src].is_dir;
        if let Some(d) = dest {
            if st.entries[d].is_dir && !src_dir { return Err(FsErr::IsDir); }
            if src_dir || st.entries[d].is_dir { return Err(FsErr::Exists); }
            st.remove(d);
        }
        let e = &mut st.entries[src];
        e.name = [0; TMPFS_NAME_LEN];
        e.name[..leaf.len()].copy_from_slice(leaf);
        e.parent = dir;
        Ok(())
    }

    /// Keeps no times.
    fn set_times(&self, key: &InodeKey, _: Option<u64>, _: Option<u64>) -> Result<(), FsErr> {
        self.stat(key).map(|_| ())
    }

    fn statfs(&self) -> Result<StatFs, FsErr> {
        let st = self.state.lock();
        let active = st.entries.iter().filter(|e| e.active).count();
        Ok(StatFs {
            fs_type: FS_TYPE_TMPFS, block_size: 1,
            blocks: TMPFS_MAX_BYTES.min(st.total.ceiling(st.evicts)) as u64,
            blocks_free: TMPFS_MAX_BYTES.saturating_sub(st.used_bytes).min(st.total.left(st.evicts)) as u64,
            files: TMPFS_MAX_FILES as u64,
            files_free: (TMPFS_MAX_FILES - active) as u64,
            name_max: (TMPFS_NAME_LEN - 1) as u32,
        })
    }

    /// Cookie is the slot to resume at.
    fn readdir_each(&self, dir: &[u8], cookie: u64, each: DirEach<'_>) -> Result<bool, FsErr> {
        let st = self.state.lock();
        let d = if components(dir).next().is_none() {
            MOUNT_DIR
        } else {
            let i = st.existing(dir)?;
            if !st.entries[i].is_dir { return Err(FsErr::NotDir); }
            i as u16
        };
        let start = usize::try_from(cookie).unwrap_or(usize::MAX);
        let mut out = DirEnt::new();
        for i in start..TMPFS_MAX_FILES {
            let e = &st.entries[i];
            if !e.active || e.parent != d { continue; }
            let size = if e.is_dir { st.children(i) } else { e.size as u64 };
            if !out.set(name_of(e), e.is_dir, size) { return Err(FsErr::NameTooLong); }
            if !each(&out, i as u64 + 1) { return Ok(false); }
        }
        Ok(true)
    }
}
