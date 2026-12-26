// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The tests of the object table: what they share. Each file of `tests/` is one subject.

use super::*;
#[path = "tests/holders.rs"]
mod holders;
#[path = "tests/words.rs"]
mod words;
#[path = "tests/maps.rs"]
mod maps;
#[path = "tests/refs.rs"]
mod refs;
#[path = "tests/kinds.rs"]
mod kinds;
#[path = "tests/revoke.rs"]
mod revoke;
#[path = "tests/paged.rs"]
mod paged;
#[path = "tests/purge.rs"]
mod purge;
#[path = "tests/spaces.rs"]
mod spaces;
#[path = "tests/guards.rs"]
mod guards;
#[path = "tests/holds.rs"]
mod holds;
#[path = "tests/page_map.rs"]
mod page_map;
#[path = "tests/table.rs"]
mod table;
#[path = "tests/ahead.rs"]
mod ahead;
use crate::cap::objref;
use crate::memobj_cap::*;
use core::sync::atomic::AtomicUsize;
use crate::cap::targets::{IoRing, Shm};
use crate::cap::{Cap, CapPerms};
use crate::cap_store;

// A TID below `MAX_TASKS` is the task-pool slot of the same number.
const A: u32 = 21;
const B: u32 = 22;
const C: u32 = 23;
const STALE: MemObjError = MemObjError::Cap(CapError::Stale);

/// The page shim is shared with the io_ring and port suites.
fn setup() -> std::sync::MutexGuard<'static, ()> {
    let g = crate::harness::serial();
    __memobj_reset_for_tests();
    for tid in [A, B, C] {
        cap_store::reset(tid);
    }
    g
}

const MAP_OP: u16 = azos_abi::invoke::op(azos_abi::cap::CapKind::MemObj, azos_abi::invoke::CLASS_CTL, 0);

fn create(tid: u32) -> (Cap<Shm>, u32) {
    let cap = memobj_create_cap(tid, 1, &MemSpec::anon(MemPerms::ReadWrite)).expect("create");
    (cap, cap_store::get(tid, cap, CapPerms::READ).expect("a fresh capability resolves"))
}

fn mint(tid: u32, r: u32) -> Cap<Shm> {
    mint_with(tid, r, CapPerms::RW)
}

fn mint_with(tid: u32, r: u32, perms: CapPerms) -> Cap<Shm> {
    objref::grant_packed::<Shm>(tid, perms, r).expect("mint")
}

fn acquire(tid: u32, cap: Cap<Shm>) -> Result<usize, MemObjError> {
    cap_store::with_table(tid, |t| memobj_acquire_cap(tid, t, cap, azos_abi::invoke::MEMOBJ_ACQUIRE))
        .expect("a live tid")
        .map(|(pages, _)| pages)
}

fn release(tid: u32, cap: Cap<Shm>) -> Result<(), MemObjError> {
    cap_store::with_table(tid, |t| memobj_release_cap(tid, t, cap)).expect("a live tid")
}

fn refs(shm_id: u32) -> Option<u32> {
    memobj_info(shm_id).map(|(_, refs, _)| refs)
}

fn rows(r: u32) -> usize {
    let regions = MEMOBJS.lock();
    let i = live_index(&regions, r).expect("a live object");
    regions[i].holders.iter().filter(|h| h.refs > 0).count()
}

/// `tid` runs in the address space `root` until `f` returns, and its exit ends that space.
fn in_space(tid: u32, root: usize, f: impl FnOnce()) {
    azos_sched::shim_set_space(tid, root);
    f();
    azos_sched::shim_set_space(tid, 0);
}

/// `thread` is a second thread of `leader`'s Domain until dropped.
struct Thread(u32);
impl Thread {
    fn of(thread: u32, leader: u32) -> Self {
        azos_sched::shim_join_domain(thread, leader);
        Thread(thread)
    }
}
impl Drop for Thread {
    fn drop(&mut self) {
        azos_sched::shim_join_domain(self.0, 0);
    }
}

/// The uncached scan [`memobj_resolve_mapped`]'s cache is held to.
fn resolve_by_scan(tid: u32, va: usize) -> Option<(u32, usize)> {
    let page = azos_arch::PAGE_SIZE;
    let regions = MEMOBJS.lock();
    for (i, region) in regions.iter().enumerate() {
        if !region.active || region.attrs & ATTR_NO_KERNEL_MAP != 0 {
            continue;
        }
        for h in region.holders.iter() {
            if h.refs == 0 || h.key != holder_key(tid).unwrap() || h.map_va == 0 {
                continue;
            }
            let span = h.map_pages.min(region.page_count) * page;
            if va >= h.map_va && va - h.map_va < span {
                let off = va - h.map_va;
                if region.frame(off / page).is_none() {
                    continue;
                }
                return Some((LAYOUT.pack(i as u32, region.generation), off));
            }
        }
    }
    None
}

/// One leaf per page, and what runs while the copy is made.
struct ModelLeaves {
    frames: Vec<usize>,
    leaves: Vec<Option<(usize, bool)>>,
    refuse_write: bool,
    during_copy: Option<Box<dyn FnOnce()>>,
    copied: u32,
    removed: u32,
}

impl ModelLeaves {
    fn of(r: u32, pages: usize) -> Self {
        let frames = (0..pages).map(|k| memobj_page_phys_ref(r, k).unwrap().unwrap()).collect();
        ModelLeaves { frames, leaves: vec![None; pages], refuse_write: false, during_copy: None, copied: 0, removed: 0 }
    }
    fn writable(&self) -> Option<bool> {
        self.leaves.iter().map(|l| l.map(|(_, w)| w)).collect::<Option<Vec<_>>>().map(|w| w.iter().all(|&w| w))
    }
}

impl ChildLeaves for ModelLeaves {
    fn copy(&mut self) -> bool {
        self.copied += 1;
        self.leaves = self.frames.iter().map(|&f| Some((f, true))).collect();
        if let Some(f) = self.during_copy.take() {
            f();
        }
        true
    }
    fn leaf(&self, va: usize) -> Option<(usize, bool)> {
        *self.leaves.get((va - 0x4000_0000) / azos_arch::PAGE_SIZE)?
    }
    fn set_write(&mut self, write: bool) {
        let w = write && !self.refuse_write;
        self.leaves.iter_mut().flatten().for_each(|l| l.1 = w);
    }
    fn remove(&mut self) {
        self.removed += 1;
        self.leaves.iter_mut().for_each(|l| *l = None);
    }
}

// Canary discipline: each test names the `--features memobj-...-canary`
// switch that puts its hole back; the gate row runs it alone and requires it to fail.

use std::sync::Mutex as StdMutex;

/// `(root, va, pages)` of every unmap and `(root, va, pages, write)` of
/// every protect the hooks saw.
static UNMAPS: StdMutex<Vec<(usize, usize, usize)>> = StdMutex::new(Vec::new());
static PROTECTS: StdMutex<Vec<(usize, usize, usize, bool)>> = StdMutex::new(Vec::new());

fn rec_unmap(root: usize, va: usize, pages: usize) {
    UNMAPS.lock().unwrap().push((root, va, pages));
}
fn rec_protect(root: usize, va: usize, pages: usize, write: bool, _sparse: bool) -> usize {
    PROTECTS.lock().unwrap().push((root, va, pages, write));
    pages
}

/// Installs the hooks and clears the record; dropped, it removes them.
struct Hooks;
impl Hooks {
    fn install() -> Hooks {
        UNMAPS.lock().unwrap().clear();
        PROTECTS.lock().unwrap().clear();
        set_unmap_hook(rec_unmap);
        set_protect_hook(rec_protect);
        cap_store::set_move_hook(memobj_moved);
        cap_store::set_swept_hook(memobj_warrant_swept_keeping);
        Hooks
    }
}
impl Drop for Hooks {
    fn drop(&mut self) {
        __clear_hooks_for_tests();
        cap_store::__clear_move_hook_for_tests();
        cap_store::__clear_swept_hook_for_tests();
    }
}

const ROOT_A: usize = 0xA000;
const VA: usize = 0x6000_0000;

fn transfer(from: u32, to: u32, cap: Cap<Shm>, dup: bool, rights: Option<CapPerms>) -> Result<Cap<Shm>, CapError> {
    let x = cap_store::CapXfer { rights, ..cap_store::CapXfer::new(cap.raw(), dup) };
    let mut out = [crate::cap::CAP_NULL; 1];
    cap_store::move_caps(from, to, &[x], false, &mut out)?;
    Ok(Cap::<Shm>::from_raw(out[0]))
}

const ROOT_B: usize = 0xB000;
const ROOT_C: usize = 0xC000;
const VA_B: usize = 0x6100_0000;
const VA_C: usize = 0x6200_0000;

fn unmaps() -> Vec<(usize, usize, usize)> {
    let mut v = UNMAPS.lock().unwrap().clone();
    v.sort();
    v
}

/// Give back every reference of `tids` on `r` the way their exits do.
fn release_all_holders(tids: &[u32], r: u32) {
    for &tid in tids {
        let _ = memobj_take_mapping_ref(tid, r);
        while memobj_release_ref(tid, r).is_ok() {}
    }
}

/// `A` creates an object of `pages` pages and maps it at `(ROOT_A, VA)`;
/// the capability and the packed reference.
fn created_and_mapped_by_a(pages: usize) -> (Cap<Shm>, u32) {
    azos_sched::shim_set_current(A, 0x1000);
    let cap = memobj_create_cap(A, pages, &MemSpec::anon(MemPerms::ReadWrite)).expect("create");
    let r = cap_store::get(A, cap, CapPerms::READ).unwrap();
    assert_eq!(memobj_note_mapping_ref(A, r, sp(ROOT_A), VA, pages, MapAccess::RW), Ok(true));
    (cap, r)
}

/// `from` shares `cap` with `to` (a DUP: the warrant tree gains a child),
/// `to` takes its reference and maps `n` pages at `(root, va)`; the
/// receiver's capability.
fn shared_and_mapped(from: u32, to: u32, cap: Cap<Shm>, root: usize, va: usize, n: usize) -> Cap<Shm> {
    let shared = transfer(from, to, cap, true, None).expect("the share lands");
    acquire(to, shared).expect("the receiver takes a reference");
    let r = cap_store::get(to, shared, CapPerms::READ).unwrap();
    assert_eq!(memobj_note_mapping_ref(to, r, sp(root), va, n, MapAccess::RW), Ok(true));
    shared
}

// A file stands in as a byte vector. The file layer's side is `tests/host/fs-tests`.

use core::sync::atomic::AtomicBool;
use azos_mm::pager::{PageIoError, PAGE_KEY_LEN};

struct FileBacking {
    data: StdMutex<Vec<u8>>,
    reads: AtomicUsize,
    /// Bytes asked for in each read.
    read_lens: StdMutex<Vec<usize>>,
    /// `(byte offset, length)` of every write-back.
    writes: StdMutex<Vec<(u64, usize)>>,
    fail_reads: AtomicBool,
    fail_writes: AtomicBool,
    /// Run (with no lock of ours held) once the bytes are read, before the fill returns.
    in_read: StdMutex<Option<fn(u32)>>,
    /// The key of every read.
    read_keys: StdMutex<Vec<PageKey>>,
    /// Run (with no lock of ours held) inside every write-back.
    in_write: StdMutex<Option<fn(u32)>>,
    /// Run (with no lock of ours held) after the page was copied out, before the write-back returns.
    after_write: StdMutex<Option<fn(u32)>>,
    cur: AtomicU32,
    /// Pins and unpins the regions made (`PageBacking::pin`).
    pins: AtomicU32,
    unpins: AtomicU32,
    /// Pages `note_dirty` was told about.
    noted: AtomicUsize,
}

impl PageBacking for FileBacking {
    fn note_dirty(&self, _k: &PageKey, pages: usize) {
        self.noted.fetch_add(pages, Ordering::SeqCst);
    }

    fn pin(&self, _k: &PageKey) {
        self.pins.fetch_add(1, Ordering::SeqCst);
    }

    fn unpin(&self, _k: &PageKey) {
        self.unpins.fetch_add(1, Ordering::SeqCst);
    }

    fn read_page(&self, k: &PageKey, off: u64, dst: &mut [u8]) -> Result<usize, PageIoError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.read_lens.lock().unwrap().push(dst.len());
        self.read_keys.lock().unwrap().push(*k);
        let hook = *self.in_read.lock().unwrap();
        if let Some(f) = hook {
            f(self.cur.load(Ordering::SeqCst));
        }
        if self.fail_reads.load(Ordering::SeqCst) {
            return Err(PageIoError::Io);
        }
        let d = self.data.lock().unwrap();
        let off = off as usize;
        if off >= d.len() {
            return Ok(0);
        }
        let n = dst.len().min(d.len() - off);
        dst[..n].copy_from_slice(&d[off..off + n]);
        Ok(n)
    }

    fn write_page(&self, _k: &PageKey, off: u64, src: &[u8]) -> Result<(), PageIoError> {
        let hook = *self.in_write.lock().unwrap();
        if let Some(f) = hook {
            f(self.cur.load(Ordering::SeqCst));
        }
        if self.fail_writes.load(Ordering::SeqCst) {
            return Err(PageIoError::Io);
        }
        self.writes.lock().unwrap().push((off, src.len()));
        let mut d = self.data.lock().unwrap();
        let off = off as usize;
        assert!(off + src.len() <= d.len(), "a write-back lengthened the file");
        d[off..off + src.len()].copy_from_slice(src);
        drop(d);
        let hook = *self.after_write.lock().unwrap();
        if let Some(f) = hook {
            f(self.cur.load(Ordering::SeqCst));
        }
        Ok(())
    }
}

/// A file of `len` bytes, byte `p` being `p % 251 + 1` (never 0, so a zero
/// is the cache's, not the file's).
fn file(len: usize) -> &'static FileBacking {
    Box::leak(Box::new(FileBacking {
        data: StdMutex::new((0..len).map(|p| (p % 251 + 1) as u8).collect()),
        reads: AtomicUsize::new(0),
        read_lens: StdMutex::new(Vec::new()),
        writes: StdMutex::new(Vec::new()),
        fail_reads: AtomicBool::new(false),
        fail_writes: AtomicBool::new(false),
        in_read: StdMutex::new(None),
        read_keys: StdMutex::new(Vec::new()),
        in_write: StdMutex::new(None),
        after_write: StdMutex::new(None),
        cur: AtomicU32::new(0),
        pins: AtomicU32::new(0),
        unpins: AtomicU32::new(0),
        noted: AtomicUsize::new(0),
    }))
}

const FKEY: PageKey = PageKey([7; PAGE_KEY_LEN]);
const PAGE: usize = azos_arch::PAGE_SIZE;

/// The cache's frame of page `i`, which must be in the cache.
fn cached(r: u32, i: usize) -> &'static mut [u8] {
    let p = memobj_page_phys_ref(r, i).unwrap().expect("page is in the cache");
    // SAFETY: a frame of a live object, in a single-threaded test.
    unsafe { core::slice::from_raw_parts_mut(crate::addr::phys_to_virt(p) as *mut u8, PAGE) }
}

fn fbyte(p: usize) -> u8 {
    (p % 251 + 1) as u8
}

/// A 3-page window at file page 5, ending 100 bytes into the third page.
fn window() -> (&'static FileBacking, u32, usize) {
    let page = azos_arch::PAGE_SIZE;
    let size = 7 * page + 100;
    let f = file(size);
    let r = memobj_create_paged(f, FKEY, 5, 3, size as u64, MemPerms::ReadWrite).expect("create");
    f.cur.store(r, Ordering::SeqCst);
    (f, r, 5 * page)
}

fn grow_file(f: &FileBacking, by: usize) {
    let mut d = f.data.lock().unwrap();
    let n = d.len();
    d.extend((n..n + by).map(fbyte));
}
fn create_volatile(tid: u32, pages: usize) -> (Cap<Shm>, u32) {
    let spec = MemSpec::anon(MemPerms::ReadWrite).with_attrs(ATTR_VOLATILE);
    let cap = memobj_create_cap(tid, pages, &spec).expect("create volatile");
    (cap, cap_store::get(tid, cap, CapPerms::READ).expect("resolves"))
}

static LOCKED_ASKED: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

fn nobody_is_locked(_key: u32) -> bool {
    LOCKED_ASKED.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    false
}

/// The Domain of task `A` is on a `mem = "locked"` row.
fn a_is_locked(key: u32) -> bool {
    key == azos_sched::task_domain(A as usize)
}

/// `(subject, [what, bytes, reason])` of the `Rule::Purge` records written
/// after record `base`.
fn purge_records_since(base: u64) -> Vec<(u32, [u64; 3])> {
    let mut v = Vec::new();
    azos_decision::for_each(|r| {
        if r.seq > base && r.rule == azos_decision::Rule::Purge as u8 {
            v.push((r.subject, r.n));
        }
    });
    v
}

/// B joins A's Domain, with its own space, until dropped.
struct TwoSpaces;
impl TwoSpaces {
    fn new() -> Self {
        azos_sched::shim_join_domain(B, A);
        azos_sched::shim_set_space(A, ROOT_A);
        azos_sched::shim_set_space(B, ROOT_B);
        TwoSpaces
    }
}
impl Drop for TwoSpaces {
    fn drop(&mut self) {
        for t in [A, B] {
            azos_sched::shim_set_space(t, 0);
            azos_sched::shim_set_shared(t, None);
        }
        azos_sched::shim_join_domain(B, 0);
    }
}

include!("../memobj_file_tests.rs");
include!("../memobj_dirty_tests.rs");
include!("../memobj_sweep_rights_tests.rs");
