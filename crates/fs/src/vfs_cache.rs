// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::*;

/// Called in task context, with no lock of this crate held. May wait for the medium. Fill and write-back use raw `read_at` / `write_at`. Making those cache-aware would recurse.
/// `fs` and `key` name the file. `size` is the file's length now.
pub struct PageCacheHooks {
    /// Up to `len` bytes from `off` handed to `put`, nothing past `size`, filling pages it does not hold. A short `put` ends the read with what it took. Re-attach at `size` if the length differs, writing dirty pages back at the old length first.
    /// A shorter file drops its pages. A longer one keeps them except the page of the old end, whose trailing zeros are file bytes now. `None` (no object, no frame): the caller reads the backend.
    pub read: fn(fs: &'static dyn FileSystem, key: &InodeKey, size: u64, off: u64, len: usize, put: &mut Move<'_>) -> Option<usize>,
    /// `len` bytes from `take` at `off`, all inside `size`: bytes written, and pages that were clean. A short `take` ends the write with what it gave.
    /// `None`: nothing written, and the caller writes the backend.
    pub write: fn(fs: &'static dyn FileSystem, key: &InodeKey, size: u64, off: u64, len: usize, take: &mut Move<'_>) -> Option<(usize, usize)>,
    /// Every dirty page back through raw `write_at`, a mapping's included. Clean on `Ok`.
    pub writeback: fn(fs: &'static dyn FileSystem, key: &InodeKey) -> Result<(), FsErr>,
    /// [`writeback`](Self::writeback) for every file of the filesystem.
    pub flush_fs: fn(fs: &'static dyn FileSystem) -> Result<(), FsErr>,
    /// Forget pages from byte `from`, dirty or not. `key: None` is every file (an unmount).
    pub drop: fn(fs: &'static dyn FileSystem, key: Option<&InodeKey>, from: u64),
    /// `Some`: the pages of the file are old from now on, and none is served or written back. It waits for nothing. `None`: drop the pages
    /// marked so, whatever name their file has now, except one that is busy.
    pub expire: fn(fs: &'static dyn FileSystem, key: Option<&InodeKey>),
    /// The name of files changed: every object whose key `to` answers a new one for takes it. [`GONE_KEY`]: its pages have nowhere to go.
    pub rekey: fn(fs: &'static dyn FileSystem, to: &dyn Fn(&InodeKey) -> Option<InodeKey>),
    /// Pages the cache can hold: what the dirty share is a share of.
    pub capacity_pages: fn() -> usize,
    /// The Domain of the task that is calling.
    pub domain: fn() -> u32,
    /// Dirty pages `domain` may hold before its writers write back.
    pub domain_budget: fn(domain: u32) -> usize,
    /// Milliseconds. A dirty page's age is read on this clock.
    pub now_ms: fn() -> u64,
    /// Wake the flusher (`fs-wb`). The dirty share crossed its watermark.
    pub wake: fn(),
}

static CACHE_HOOKS: SpinLock<Option<&'static PageCacheHooks>> = SpinLock::new(None);

/// Install the cache once the object table is up, or `None` to remove it and forget the dirty-page tracking.
pub fn vfs_page_cache_hooks(h: Option<&'static PageCacheHooks>) {
    *CACHE_HOOKS.lock() = h;
    if h.is_none() {
        DIRTY.lock().iter_mut().for_each(|e| *e = NO_DIRTY);
    }
}

fn page_hooks() -> Option<&'static PageCacheHooks> {
    *CACHE_HOOKS.lock()
}

/// Whether a page cache is installed. The file bytes are then held once.
pub fn page_cache_installed() -> bool {
    page_hooks().is_some()
}

fn cached(b: &dyn FileSystem) -> Option<&'static PageCacheHooks> {
    if b.streaming() && b.page_cached() { page_hooks() } else { None }
}

/// Dirty pages one Domain holds in one file. A write-back is per file and clears every Domain.
#[derive(Clone, Copy)]
struct DirtyFile {
    fs: Option<&'static dyn FileSystem>,
    key: InodeKey,
    /// Pages `domain` dirtied since the last write-back. 0 means the slot is free.
    pages: u32,
    since_ms: u64,
    domain: u32,
    /// The write-back that is writing these pages ([`dirty_begin`]), 0 for none. A page dirtied meanwhile goes to another slot.
    by: u32,
}

const NO_DIRTY: DirtyFile = DirtyFile { fs: None, key: ZEROED_KEY, pages: 0, since_ms: 0, domain: 0, by: 0 };

/// One slot per file and Domain, and one more while a write-back has the first. A write with no free slot is written through at once.
static DIRTY: SpinLock<[DirtyFile; MAX_FILES]> = SpinLock::new([NO_DIRTY; MAX_FILES]);

fn dirty_is(e: &DirtyFile, fs: &dyn FileSystem, key: Option<&InodeKey>) -> bool {
    e.pages != 0
        && key.map_or(true, |k| e.key == *k)
        && e.fs.is_some_and(|f| {
            core::ptr::addr_eq(f as *const dyn FileSystem, fs as *const dyn FileSystem) && f.fs_type() == fs.fs_type()
        })
}

fn dirty_clear(fs: &dyn FileSystem, key: Option<&InodeKey>) {
    for e in DIRTY.lock().iter_mut() {
        if dirty_is(e, fs, key) {
            *e = NO_DIRTY;
        }
    }
}

/// A write-back of `key` (`None`: every file of `fs`) begins: the pages known now are its own.
fn dirty_begin(fs: &dyn FileSystem, key: Option<&InodeKey>) -> u32 {
    static NUMBER: AtomicU32 = AtomicU32::new(1);
    let by = NUMBER.fetch_add(1, Ordering::Relaxed).max(1);
    for e in DIRTY.lock().iter_mut() {
        if e.by == 0 && dirty_is(e, fs, key) { e.by = by; }
    }
    by
}

/// It ended: its pages are clean, or as dirty and as old as before.
fn dirty_end(by: u32, written: bool) {
    for e in DIRTY.lock().iter_mut().filter(|e| e.by == by) {
        if written { *e = NO_DIRTY; } else { e.by = 0; }
    }
}

/// `false` when there is no free slot for a new file.
fn dirty_note(fs: &'static dyn FileSystem, key: &InodeKey, newly: usize, now: u64, dom: u32) -> bool {
    let mut t = DIRTY.lock();
    let newly = u32::try_from(newly).unwrap_or(u32::MAX);
    if let Some(e) = t.iter_mut().find(|e| e.by == 0 && dirty_is(e, fs, Some(key)) && e.domain == dom) {
        e.pages = e.pages.saturating_add(newly);
        return true;
    }
    // A mapping may have dirtied the pages already. The slot still records at least one, so the file stays known.
    match t.iter_mut().find(|e| e.pages == 0) {
        Some(e) => {
            *e = DirtyFile { fs: Some(fs), key: *key, pages: newly.max(1), since_ms: now, domain: dom, by: 0 };
            true
        }
        None => false,
    }
}

/// Pages made dirty by a store that did not pass through [`cache_write`] (the kernel writing a futex word of a mapped page): counted as a write's, for the file and the writing Domain. No flush and no throttle here: the caller may hold the futex table.
pub(crate) fn page_cache_note_dirty(b: &'static dyn FileSystem, key: &InodeKey, pages: usize) {
    let Some(h) = cached(b) else { return };
    let _ = dirty_note(b, key, pages, (h.now_ms)(), (h.domain)());
}

/// Dirty pages of every file, and of Domain `dom`.
fn dirty_totals(dom: u32) -> (usize, usize) {
    let t = DIRTY.lock();
    let mut all = 0usize;
    let mut mine = 0usize;
    for e in t.iter().filter(|e| e.pages != 0) {
        all += e.pages as usize;
        if e.domain == dom {
            mine += e.pages as usize;
        }
    }
    (all, mine)
}

/// Slots this pass gave up on, so a failed file is not met again.
type Skip = [bool; MAX_FILES];

fn dirty_oldest(only: Option<u32>, skip: &Skip) -> Option<(usize, DirtyFile)> {
    DIRTY.lock().iter().enumerate()
        .filter(|(i, e)| e.pages != 0 && e.by == 0 && !skip[*i] && only.map_or(true, |d| e.domain == d))
        .min_by_key(|(_, e)| e.since_ms)
        .map(|(i, e)| (i, *e))
}

fn skip_file(skip: &mut Skip, v: &DirtyFile) {
    let Some(fs) = v.fs else { return };
    for (i, e) in DIRTY.lock().iter().enumerate() {
        if dirty_is(e, fs, Some(&v.key)) {
            skip[i] = true;
        }
    }
}

/// Filesystems on which a write-back nobody waited for failed. The next fsync or volume flush of that one answers `Io` once.
/// The pages stay dirty and are tried again.
static WB_FAILED: SpinLock<[Option<&'static dyn FileSystem>; MAX_MOUNTS]> = SpinLock::new([None; MAX_MOUNTS]);

fn wb_failed(fs: &'static dyn FileSystem) {
    let mut t = WB_FAILED.lock();
    if t.iter().flatten().any(|f| same_backend(*f, fs)) { return; }
    // A free slot is there: an unmount gives its own back.
    if let Some(e) = t.iter_mut().find(|e| e.is_none()) { *e = Some(fs); }
}

pub(super) fn wb_take_failed(fs: &dyn FileSystem) -> Result<(), FsErr> {
    match WB_FAILED.lock().iter_mut().find(|e| e.is_some_and(|f| same_backend(f, fs))) {
        Some(e) => { *e = None; Err(FsErr::Io) }
        None => Ok(()),
    }
}

fn over_watermark(dirty: usize, cap: usize) -> bool {
    cap != 0 && dirty as u64 * 100 >= cap as u64 * azos_limits::FS_WRITEBACK_WATERMARK_PCT as u64
}

/// Gone on a backend whose keys follow the file, so the dirty pages have nowhere to go.
fn file_is_gone(b: &'static dyn FileSystem, key: &InodeKey) -> bool {
    b.keys_follow_file() && b.stat(key).is_err()
}

fn drop_dead_files(b: &'static dyn FileSystem) {
    if !b.keys_follow_file() { return; }
    let mut from = 0;
    while from < MAX_FILES {
        let mut keys = [ZEROED_KEY; 8];
        let mut n = 0;
        {
            let dirty = DIRTY.lock();
            while from < MAX_FILES && n < keys.len() {
                let e = &dirty[from];
                from += 1;
                if e.fs.is_some_and(|f| same_backend(f, b)) {
                    keys[n] = e.key;
                    n += 1;
                }
            }
        }
        for k in &keys[..n] {
            if file_is_gone(b, k) {
                page_cache_drop(b, Some(k), 0);
            }
        }
    }
}

/// [`page_cache_flush_file`] for the flusher. A file destroyed with dirty pages is no failure.
fn dirty_flush(v: &DirtyFile) -> Result<(), FsErr> {
    let Some(fs) = v.fs else { return Ok(()) };
    match page_cache_flush_file(fs, &v.key) {
        Err(e) if !file_is_gone(fs, &v.key) => Err(e),
        // Evicted, or unlinked and closed: its pages have nowhere to go.
        Err(_) => { page_cache_drop(fs, Some(&v.key), 0); Ok(()) }
        Ok(()) => Ok(()),
    }
}

/// Dirty pages back, a mapping's included, before a raw read or discard of the bytes.
pub(crate) fn page_cache_flush_file(b: &'static dyn FileSystem, key: &InodeKey) -> Result<(), FsErr> {
    let Some(h) = cached(b) else { return Ok(()) };
    let by = dirty_begin(b, Some(key));
    let r = (h.writeback)(b, key);
    dirty_end(by, r.is_ok());
    r
}

/// [`page_cache_flush_file`], plus a write-back nobody waited for since then.
pub(crate) fn page_cache_fsync(b: &'static dyn FileSystem, key: &InodeKey) -> Result<(), FsErr> {
    page_cache_flush_file(b, key)?;
    if cached(b).is_none() { return Ok(()); }
    wb_take_failed(b)
}

/// Every dirty page of `b`. An earlier write-back nobody waited for is reported once.
pub(crate) fn page_cache_flush_fs(b: &'static dyn FileSystem) -> Result<(), FsErr> {
    let Some(h) = cached(b) else { return Ok(()) };
    drop_dead_files(b);
    let by = dirty_begin(b, None);
    let r = (h.flush_fs)(b);
    dirty_end(by, r.is_ok());
    r?;
    wb_take_failed(b)
}

/// The name changed hands. Drop its pages unless the key follows the file and the pages are still its own.
pub(super) fn forget_name(b: &'static dyn FileSystem, key: &InodeKey) {
    if !b.keys_follow_file() {
        page_cache_drop(b, Some(key), 0);
    }
}

pub(super) fn rekey(b: &'static dyn FileSystem, to: &dyn Fn(&InodeKey) -> Option<InodeKey>) {
    if let Some(h) = cached(b) { (h.rekey)(b, to); }
}

/// Drop pages from byte `from`, dirty ones included. The bytes under them changed, or the file is gone. `key: None` is every file of `b`.
pub(crate) fn page_cache_drop(b: &'static dyn FileSystem, key: Option<&InodeKey>, from: u64) {
    let Some(h) = cached(b) else { return };
    // First: a page dirtied after the drop stays known.
    if from == 0 {
        dirty_clear(b, key);
    }
    (h.drop)(b, key, from);
}

/// [`PageCacheHooks::expire`].
pub(crate) fn page_cache_expire(b: &'static dyn FileSystem, key: Option<&InodeKey>) {
    if let Some(h) = cached(b) { (h.expire)(b, key); }
}

/// Aged files, then past the watermark the oldest until under it. A failure is skipped for the rest of the pass so it cannot starve the files behind it. Returns whether it wrote.
pub(crate) fn page_cache_writeback_due(now_ms: u64) -> bool {
    let Some(h) = page_hooks() else { return false };
    let cap = (h.capacity_pages)();
    let mut skip: Skip = [false; MAX_FILES];
    let mut wrote = false;
    for _ in 0..MAX_FILES {
        let (total, _) = dirty_totals(0);
        let Some((_, v)) = dirty_oldest(None, &skip) else { break };
        let aged = now_ms.saturating_sub(v.since_ms) >= azos_limits::FS_WRITEBACK_MAX_AGE_MS as u64;
        if !aged && !over_watermark(total, cap) {
            break;
        }
        match dirty_flush(&v) {
            Ok(()) => wrote = true,
            Err(_) => {
                if let Some(fs) = v.fs { wb_failed(fs); }
                skip_file(&mut skip, &v);
            }
        }
    }
    wrote
}

/// Wake the flusher past the watermark. Over budget, write this Domain's files back first. A failed write-back is remembered. The buffered write still succeeds.
/// After a write that dirtied pages.
pub(super) fn page_cache_throttle() {
    let Some(h) = page_hooks() else { return };
    let dom = (h.domain)();
    let budget = (h.domain_budget)(dom);
    let cap = (h.capacity_pages)();
    let mut skip: Skip = [false; MAX_FILES];
    for _ in 0..MAX_FILES {
        let (total, mine) = dirty_totals(dom);
        if over_watermark(total, cap) {
            (h.wake)();
        }
        if mine <= budget {
            break;
        }
        let Some((_, v)) = dirty_oldest(Some(dom), &skip) else { break };
        if dirty_flush(&v).is_err() {
            if let Some(fs) = v.fs { wb_failed(fs); }
            skip_file(&mut skip, &v);
        }
    }
}

/// `Ok(None)` when the cache does not serve this read, and the backend holds every byte the cache was given.
/// If `handle` no longer names the opened file, skip the cache and write the dirty pages back first.
/// `Err` when they could not be written back: the backend would answer bytes older than an accepted write.
pub(super) fn cache_read(
    b: &'static dyn FileSystem,
    key: &InodeKey,
    handle: Option<u64>,
    offset: u64,
    len: usize,
    put: &mut Move<'_>,
) -> Result<Option<usize>, FsErr> {
    let Some(h) = cached(b) else { return Ok(None) };
    let Ok((size, is_dir, cookie)) = b.stat_brief(key) else { return Ok(None) };
    if is_dir {
        return Ok(None);
    }
    if handle.is_some_and(|hd| !b.handle_names(hd, cookie)) {
        return page_cache_flush_file(b, key).map(|()| None);
    }
    if offset >= size {
        return Ok(Some(0));
    }
    let want = len.min((size - offset).min(usize::MAX as u64) as usize);
    match (h.read)(b, key, size, offset, want, put) {
        Some(n) => Ok(Some(n)),
        None => page_cache_flush_file(b, key).map(|()| None),
    }
}

/// `len` bytes of `io` at `offset`, through the cache when it serves the file and to the backend otherwise. `None` as [`Io::write_raw`]'s.
/// The caller has the file's turn ([`writers::hold`]): the size read here is the file's until the bytes are written. `dirtied`: it owes a [`page_cache_throttle`].
pub(super) fn cache_write(
    b: &'static dyn FileSystem, key: &InodeKey, offset: u64, len: usize, io: &mut Io<'_>, dirtied: &mut bool,
) -> Result<Option<usize>, FsErr> {
    // A volume can turn read-only under an open file. No page of it would ever be written.
    if b.read_only() { return Err(FsErr::ReadOnly); }
    let Some(h) = cached(b).filter(|_| len != 0) else { return io.write_raw(b, key, offset, 0, len) };
    let (Ok((size, false, _)), Some(end)) = (b.stat_brief(key), offset.checked_add(len as u64)) else {
        return io.write_raw(b, key, offset, 0, len);
    };
    if end <= size {
        return write_inside(h, b, key, size, offset, len, io, dirtied);
    }
    // The bytes before the old end go through the cache: a page left as it was would answer the old bytes and be written back over the new
    // ones. Dropping it instead would lose what another writer has just put there.
    let inside = match size.checked_sub(offset) {
        Some(n) if !cfg!(feature = "cache-old-end-canary") => n as usize,
        _ => 0,
    };
    if inside > 0 {
        match write_inside(h, b, key, size, offset, inside, io, dirtied)? {
            Some(n) if n == inside => {}
            short => return Ok(short),
        }
    }
    // Past the end: the backend's ordered path. Dirty pages go first, so they cannot disagree with the old end's page.
    let past = match page_cache_flush_file(b, key) {
        Ok(()) => io.write_raw(b, key, offset, inside, len),
        Err(_) => Err(FsErr::Io),
    };
    match past {
        Ok(Some(n)) => Ok(Some(inside + n)),
        // The bytes before the end are written: a short count, and the error is the next call's.
        Ok(None) | Err(_) if inside > 0 => Ok(Some(inside)),
        r => r,
    }
}

/// A write whose bytes all lie inside the file.
fn write_inside(
    h: &PageCacheHooks, b: &'static dyn FileSystem, key: &InodeKey, size: u64, offset: u64, len: usize, io: &mut Io<'_>, dirtied: &mut bool,
) -> Result<Option<usize>, FsErr> {
    let Some((n, newly)) = (h.write)(b, key, size, offset, len, &mut |at, part| io.collect(at, part)) else {
        // Declined: dirty pages go to the backend first, then the pages this write overlaps are dropped.
        page_cache_flush_file(b, key).map_err(|_| FsErr::Io)?;
        let r = io.write_raw(b, key, offset, 0, len);
        (h.drop)(b, Some(key), offset);
        return r;
    };
    if n == 0 {
        return Ok(Some(0));
    }
    let now = (h.now_ms)();
    let dom = (h.domain)();
    if !azos_limits::FS_WRITEBACK || !dirty_note(b, key, newly, now, dom) {
        // No flusher, or no slot to track it: the write is made durable-ish now, as a raw write would have been.
        page_cache_flush_file(b, key).map_err(|_| FsErr::Io)?;
    } else {
        *dirtied = true;
    }
    Ok(Some(n))
}

/// Mount tmpfs at `/` and `/tmp`. Call after the heap is up.
pub fn init() {
    const FULL: &str = "[FS] mount table or root tmpfs full at boot";
    vfs_mount_fs(b"/", &crate::tmpfs::TMPFS_ROOT).expect(FULL);
    // `/tmp` is an entry of `/`, so a listing shows it. The mount shadows the entry.
    vfs_mkdir(b"/tmp").expect(FULL);
    vfs_mount_fs(b"/tmp", &crate::tmpfs::TMPFS_TMP).expect(FULL);
}
