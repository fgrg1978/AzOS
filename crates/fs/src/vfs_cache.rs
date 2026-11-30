// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::*;

/// Called in task context, with no lock of this crate held. May wait for the medium. Fill and write-back use raw `read_at` / `write_at`. Making those cache-aware would recurse.
/// `fs` and `key` name the file. `size` is the file's length now.
pub struct PageCacheHooks {
    /// Bytes from `off`, nothing past `size`, filling pages it does not hold. Re-attach at `size` if the length differs, writing dirty pages back at the old length first.
    /// A shorter file drops its pages. A longer one keeps them except the page of the old end, whose trailing zeros are file bytes now. `None` (no object, no frame): the caller reads the backend.
    pub read: fn(fs: &'static dyn FileSystem, key: &InodeKey, size: u64, off: u64, dst: &mut [u8]) -> Option<usize>,
    /// `src` at `off`, all inside `size`: bytes written, and pages that were clean. `None`: the caller writes the backend.
    pub write: fn(fs: &'static dyn FileSystem, key: &InodeKey, size: u64, off: u64, src: &[u8]) -> Option<(usize, usize)>,
    /// Every dirty page back through raw `write_at`, a mapping's included. Clean on `Ok`.
    pub writeback: fn(fs: &'static dyn FileSystem, key: &InodeKey) -> Result<(), FsErr>,
    /// [`writeback`](Self::writeback) for every file of the filesystem.
    pub flush_fs: fn(fs: &'static dyn FileSystem) -> Result<(), FsErr>,
    /// Forget pages from byte `from`, dirty or not. `key: None` is every file (an unmount).
    pub drop: fn(fs: &'static dyn FileSystem, key: Option<&InodeKey>, from: u64),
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
}

const NO_DIRTY: DirtyFile = DirtyFile { fs: None, key: ZEROED_KEY, pages: 0, since_ms: 0, domain: 0 };

/// One slot per file and Domain. A write with no free slot is written through at once.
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

/// `false` when there is no free slot for a new file.
fn dirty_note(fs: &'static dyn FileSystem, key: &InodeKey, newly: usize, now: u64, dom: u32) -> bool {
    let mut t = DIRTY.lock();
    let newly = u32::try_from(newly).unwrap_or(u32::MAX);
    if let Some(e) = t.iter_mut().find(|e| dirty_is(e, fs, Some(key)) && e.domain == dom) {
        e.pages = e.pages.saturating_add(newly);
        return true;
    }
    // A mapping may have dirtied the pages already. The slot still records at least one, so the file stays known.
    match t.iter_mut().find(|e| e.pages == 0) {
        Some(e) => {
            *e = DirtyFile { fs: Some(fs), key: *key, pages: newly.max(1), since_ms: now, domain: dom };
            true
        }
        None => false,
    }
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
        .filter(|(i, e)| e.pages != 0 && !skip[*i] && only.map_or(true, |d| e.domain == d))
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

/// Bit `fs_type()`: a write-back nobody waited for failed. The next fsync or volume flush of that filesystem answers `Io` once.
/// The pages stay dirty and are tried again.
static WB_FAILED: AtomicU32 = AtomicU32::new(0);

fn wb_failed(fs: &dyn FileSystem) {
    WB_FAILED.fetch_or(1u32.checked_shl(fs.fs_type()).unwrap_or(0), Ordering::Relaxed);
}

fn wb_take_failed(fs: &dyn FileSystem) -> Result<(), FsErr> {
    let bit = 1u32.checked_shl(fs.fs_type()).unwrap_or(0);
    if WB_FAILED.fetch_and(!bit, Ordering::Relaxed) & bit != 0 { Err(FsErr::Io) } else { Ok(()) }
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

/// Write the file's dirty pages back. On `Ok`, drop what was counted, not what landed while the write-back ran.
fn dirty_flush(h: &PageCacheHooks, v: &DirtyFile, now: u64) -> Result<(), FsErr> {
    let Some(fs) = v.fs else { return Ok(()) };
    // The rows now: (domain, pages). More Domains than rows are cleared whole.
    let mut rows = [(0u32, 0u32); 8];
    let mut n = 0;
    for e in DIRTY.lock().iter().filter(|e| dirty_is(e, fs, Some(&v.key))) {
        if n < rows.len() {
            rows[n] = (e.domain, e.pages);
            n += 1;
        }
    }
    if let Err(e) = (h.writeback)(fs, &v.key) {
        if !file_is_gone(fs, &v.key) {
            return Err(e);
        }
        // Destroyed with dirty pages (evicted, or unlinked and closed): drop them. This is not a failure.
        page_cache_drop(fs, Some(&v.key), 0);
        return Ok(());
    }
    for e in DIRTY.lock().iter_mut() {
        if dirty_is(e, fs, Some(&v.key)) {
            let seen = rows[..n].iter().find(|r| r.0 == e.domain).map_or(u32::MAX, |r| r.1);
            e.pages = e.pages.saturating_sub(seen);
            if e.pages != 0 {
                e.since_ms = now;
            } else {
                *e = NO_DIRTY;
            }
        }
    }
    Ok(())
}

/// Dirty pages back, a mapping's included, before a raw read or discard of the bytes.
pub(crate) fn page_cache_flush_file(b: &'static dyn FileSystem, key: &InodeKey) -> Result<(), FsErr> {
    let Some(h) = cached(b) else { return Ok(()) };
    (h.writeback)(b, key)?;
    dirty_clear(b, Some(key));
    Ok(())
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
    (h.flush_fs)(b)?;
    dirty_clear(b, None);
    wb_take_failed(b)
}

/// The name changed hands. Drop its pages unless the key follows the file and the pages are still its own.
pub(super) fn forget_name(b: &'static dyn FileSystem, key: &InodeKey) {
    if !b.keys_follow_file() {
        page_cache_drop(b, Some(key), 0);
    }
}

/// Drop pages from byte `from`, dirty ones included. The bytes under them changed, or the file is gone. `key: None` is every file of `b`.
pub(crate) fn page_cache_drop(b: &'static dyn FileSystem, key: Option<&InodeKey>, from: u64) {
    let Some(h) = cached(b) else { return };
    (h.drop)(b, key, from);
    if from == 0 {
        dirty_clear(b, key);
    }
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
        match dirty_flush(h, &v, now_ms) {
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
fn page_cache_throttle(h: &PageCacheHooks, dom: u32, now: u64) {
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
        if dirty_flush(h, &v, now).is_err() {
            if let Some(fs) = v.fs { wb_failed(fs); }
            skip_file(&mut skip, &v);
        }
    }
}

/// `None` when the cache does not serve this read.
/// If `handle` no longer names the opened file, skip the cache and write the dirty pages back first.
pub(super) fn cache_read(
    b: &'static dyn FileSystem,
    key: &InodeKey,
    handle: Option<u64>,
    offset: u64,
    dst: &mut [u8],
) -> Option<usize> {
    let h = cached(b)?;
    let (size, is_dir, cookie) = b.stat_brief(key).ok()?;
    if is_dir {
        return None;
    }
    if handle.is_some_and(|hd| !b.handle_names(hd, cookie)) {
        let _ = page_cache_flush_file(b, key);
        return None;
    }
    if offset >= size {
        return Some(0);
    }
    let want = dst.len().min((size - offset) as usize);
    let got = (h.read)(b, key, size, offset, &mut dst[..want]);
    if got.is_none() {
        // The caller reads the backend: dirty pages must be on it first.
        let _ = page_cache_flush_file(b, key);
    }
    got
}

/// `None`: not cached, so the caller does the plain `write_at`.
pub(super) fn cache_write(b: &'static dyn FileSystem, key: &InodeKey, offset: u64, src: &[u8]) -> Option<Result<usize, FsErr>> {
    let h = cached(b)?;
    let (size, is_dir, _) = b.stat_brief(key).ok()?;
    if is_dir || src.is_empty() {
        return None;
    }
    let end = offset.checked_add(src.len() as u64)?;
    if end > size {
        // Past the end: the backend's ordered path. Dirty pages go first, so they cannot disagree with the old end's page.
        if page_cache_flush_file(b, key).is_err() {
            return Some(Err(FsErr::Io));
        }
        return Some(b.write_at(key, offset, src));
    }
    let Some((n, newly)) = (h.write)(b, key, size, offset, src) else {
        // Declined: dirty pages go to the backend first, then the pages this write overlaps are dropped.
        if page_cache_flush_file(b, key).is_err() {
            return Some(Err(FsErr::Io));
        }
        let r = b.write_at(key, offset, src);
        (h.drop)(b, Some(key), offset);
        return Some(r);
    };
    let now = (h.now_ms)();
    let dom = (h.domain)();
    if !azos_limits::FS_WRITEBACK || !dirty_note(b, key, newly, now, dom) {
        // No flusher, or no slot to track it: the write is made durable-ish now, as a raw write would have been.
        if page_cache_flush_file(b, key).is_err() {
            return Some(Err(FsErr::Io));
        }
    } else {
        page_cache_throttle(h, dom, now);
    }
    Some(Ok(n))
}

/// Mount tmpfs at `/` and `/tmp`. Call after the heap is up.
pub fn init() {
    const FULL: &str = "[FS] mount table or root tmpfs full at boot";
    vfs_mount_fs(b"/", &crate::tmpfs::TMPFS_ROOT).expect(FULL);
    // `/tmp` is an entry of `/`, so a listing shows it. The mount shadows the entry.
    vfs_mkdir(b"/tmp").expect(FULL);
    vfs_mount_fs(b"/tmp", &crate::tmpfs::TMPFS_TMP).expect(FULL);
}
