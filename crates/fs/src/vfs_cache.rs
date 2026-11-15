// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::*;

// ─── The page cache seam (storage L11, part B) ──────────────────────────────
//
// File data of a [`FileSystem::page_cached`] backend goes through the unified
// page cache: one `MemKind::Paged` MemObj per window of a file
// (`azos_ipc::memobj`), filled and written back through `FsPageBacking`
// (`pagecache.rs`) over the backend's `read_at`/`write_at`. This crate does not
// depend on the object table, so the kernel installs the cache as a table of
// function pointers ([`PageCacheHooks`], the idiom of `pi_owner::set_graph_id`), and with
// none installed every path below is the one this file had before: `read_at` /
// `write_at` on the backend.
//
// **The backing stays raw.** The cache's fill and write-back are `read_at` /
// `write_at`; making those cache-aware would recurse. The cache layer is the
// two streaming branches of `vfs_read`/`vfs_write` and the coherence rules
// below, nothing else.
//
// **A write inside the file dirties pages; a write that reaches past the end
// of the file does not go through the cache.** A cached object clamps to the
// size it was made with and never lengthens the file, so an extension takes
// the backend's own ordered path (data and chain, then the directory entry in
// a later epoch: the FAT32 power-loss order, unchanged): the file's dirty
// pages are written back first and the extension is a plain `write_at`. The
// cache is told the new length by the next call and re-attaches the file at
// it, keeping every page but the one that held the old end. An append is thus
// written through, as it was before the cache: it holds no dirty page, so it
// has nothing to charge to a Domain's budget or to age, and it costs the
// backend's write plus the refill of one page, not a flush or a refill of the
// whole file (`appends_write_through_and_do_not_refill_the_file`). What it does
// not get is write-behind: caching an append in the cache needs the object
// table to lengthen an object, and the directory entry's epoch to be held
// back, which is the object table's change to make.
//
// **Coherence.** Everything that reads or discards a file's bytes behind the
// cache settles it first: `fsync` and the volume's `sync` write back; unlink,
// truncate, rename, replace and O_TRUNC write back or drop (a dirty page left
// behind would be written back by `write_at(CREATE)` into a file that was
// removed, or into the file that replaced it); the content stamp of an image
// is only given for bytes that are on the backend.
//
// **Policy.** This file keeps, per file with dirty pages and per Domain that
// dirtied them, the pages dirtied and when the first one was (`DIRTY`). The
// flusher (`page_cache_writeback_due`, run by `fat32_writeback_tick`) writes a
// file back when its oldest dirty page is `FS_WRITEBACK_MAX_AGE_MS` old or
// when the dirty pages are `FS_WRITEBACK_WATERMARK_PCT` of the cache; a writer
// whose Domain is over its budget writes back its own files before the write
// returns. A file whose write-back fails stays tracked and is left aside for
// the rest of the pass, so the files behind it are still written; the failure
// is kept (`WB_FAILED`) and is the next `fsync` or `sync`'s verdict, once. A
// file several Domains write has one entry per Domain, so each is charged its
// own pages. Pages dirtied through a writable mapping are the cache's to
// track: they reach the backend at the file's `fsync` and at `sync`.

/// The kernel's page cache, as this crate calls it. Every call is made in task
/// context with no lock of this crate held, and may wait for the medium.
/// `fs` and `key` name the file; `size` is the file's length now.
pub struct PageCacheHooks {
    /// Up to `dst.len()` bytes of the file from byte `off`, filling the pages
    /// it does not hold from the file. `size` is the file's length: the cache
    /// serves nothing past it and re-attaches a window it holds at another
    /// size, and a file it holds at another length than `size` (the file grew
    /// or shrank through the backend) is re-attached at `size`: dirty pages
    /// written back at the old length first. A SHORTER file has its pages
    /// dropped; a LONGER one (an append, which this layer sends to the backend,
    /// see the module note) keeps them except the page that held the old end,
    /// which has zeros after it that are bytes now, so a file that is appended
    /// to and read is not refilled whole at every append. `None`: the cache
    /// cannot serve this file now (no object, no frame) and the caller reads
    /// the backend.
    pub read: fn(fs: &'static dyn FileSystem, key: &InodeKey, size: u64, off: u64, dst: &mut [u8]) -> Option<usize>,
    /// Write `src` at `off`, all of it inside `size`: the bytes written and the
    /// pages that were clean before. `None`: the caller writes the backend.
    pub write: fn(fs: &'static dyn FileSystem, key: &InodeKey, size: u64, off: u64, src: &[u8]) -> Option<(usize, usize)>,
    /// Write every dirty page of the file back through `write_at`; they are
    /// clean when it answers `Ok`, whoever dirtied them (a mapping included).
    /// Its cost is the file's dirty pages, none for a clean file: this layer
    /// calls it before every extension and every raw read or discard.
    pub writeback: fn(fs: &'static dyn FileSystem, key: &InodeKey) -> Result<(), FsErr>,
    /// [`writeback`](Self::writeback) for every file of the filesystem.
    pub flush_fs: fn(fs: &'static dyn FileSystem) -> Result<(), FsErr>,
    /// Forget the pages of the file that hold a byte at or after `from`,
    /// dirty or not (the file changed under them, or is gone); `key: None`:
    /// every file of the filesystem (an unmount).
    pub drop: fn(fs: &'static dyn FileSystem, key: Option<&InodeKey>, from: u64),
    /// Pages the cache can hold: what the dirty share is a share of.
    pub capacity_pages: fn() -> usize,
    /// The Domain of the task that is calling.
    pub domain: fn() -> u32,
    /// Dirty pages `domain` may hold before its writers write back.
    pub domain_budget: fn(domain: u32) -> usize,
    /// Milliseconds, the clock a dirty page's age is read on (the same one
    /// `fat32_writeback_tick` is called with).
    pub now_ms: fn() -> u64,
    /// Wake the flusher (the `fs-wb` task): the dirty share crossed its
    /// watermark.
    pub wake: fn(),
}

static CACHE_HOOKS: SpinLock<Option<&'static PageCacheHooks>> = SpinLock::new(None);

/// Install the kernel's page cache (boot, once, after the object table is up),
/// or remove it (`None`: a host suite between rows). Removing forgets what this
/// file tracked of the cache's dirty pages.
pub fn vfs_page_cache_hooks(h: Option<&'static PageCacheHooks>) {
    *CACHE_HOOKS.lock() = h;
    if h.is_none() {
        DIRTY.lock().iter_mut().for_each(|e| *e = NO_DIRTY);
    }
}

fn page_hooks() -> Option<&'static PageCacheHooks> {
    *CACHE_HOOKS.lock()
}

/// Is a page cache installed? The FAT32 block cache then stops retaining the
/// file data it reads for the cache's fills (`fat32_read_with`): the bytes are
/// held once, in the page cache.
pub fn page_cache_installed() -> bool {
    page_hooks().is_some()
}

/// The hooks, when `b`'s data goes through the cache.
fn cached(b: &dyn FileSystem) -> Option<&'static PageCacheHooks> {
    if b.streaming() && b.page_cached() { page_hooks() } else { None }
}

/// Dirty pages one Domain holds in a file of the cache. A file several
/// Domains write has one entry per Domain, so each is charged its own pages
/// against its own budget; a write-back is per file and clears all of them.
#[derive(Clone, Copy)]
struct DirtyFile {
    fs: Option<&'static dyn FileSystem>,
    key: InodeKey,
    /// Pages dirtied by writes of `domain` through this file layer since the
    /// last write-back; 0 = the slot is free.
    pages: u32,
    since_ms: u64,
    domain: u32,
}

const NO_DIRTY: DirtyFile = DirtyFile { fs: None, key: ZEROED_KEY, pages: 0, since_ms: 0, domain: 0 };

/// One slot per file and Domain that has dirty pages; `MAX_FILES` of them. A
/// write that finds no slot for its file and Domain is not tracked (see
/// `dirty_note`): it is made durable at once, as a write-through build would.
static DIRTY: SpinLock<[DirtyFile; MAX_FILES]> = SpinLock::new([NO_DIRTY; MAX_FILES]);

fn dirty_is(e: &DirtyFile, fs: &dyn FileSystem, key: Option<&InodeKey>) -> bool {
    e.pages != 0
        && key.map_or(true, |k| e.key == *k)
        && e.fs.is_some_and(|f| {
            core::ptr::addr_eq(f as *const dyn FileSystem, fs as *const dyn FileSystem) && f.fs_type() == fs.fs_type()
        })
}

/// Forget the tracking of the file (`key`) or of every file (`None`) of `fs`.
fn dirty_clear(fs: &dyn FileSystem, key: Option<&InodeKey>) {
    for e in DIRTY.lock().iter_mut() {
        if dirty_is(e, fs, key) {
            *e = NO_DIRTY;
        }
    }
}

/// Count `newly` pages of a file as dirty at `now` for `dom`. `false` when the
/// table has no slot for a new file.
fn dirty_note(fs: &'static dyn FileSystem, key: &InodeKey, newly: usize, now: u64, dom: u32) -> bool {
    let mut t = DIRTY.lock();
    let newly = u32::try_from(newly).unwrap_or(u32::MAX);
    if let Some(e) = t.iter_mut().find(|e| dirty_is(e, fs, Some(key)) && e.domain == dom) {
        e.pages = e.pages.saturating_add(newly);
        return true;
    }
    // A write over pages that were already dirty (a mapping dirtied them)
    // still makes the file known: a slot holds at least one page.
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

/// Slots a write-back pass gave up on (the file's write-back failed): it moves
/// on to the next file instead of meeting the same one again.
type Skip = [bool; MAX_FILES];

/// The entry whose oldest dirty page is oldest, among those of `only` Domain
/// when given and not in `skip`, with its slot.
fn dirty_oldest(only: Option<u32>, skip: &Skip) -> Option<(usize, DirtyFile)> {
    DIRTY.lock().iter().enumerate()
        .filter(|(i, e)| e.pages != 0 && !skip[*i] && only.map_or(true, |d| e.domain == d))
        .min_by_key(|(_, e)| e.since_ms)
        .map(|(i, e)| (i, *e))
}

/// Give up on every entry of `v`'s file for this pass.
fn skip_file(skip: &mut Skip, v: &DirtyFile) {
    let Some(fs) = v.fs else { return };
    for (i, e) in DIRTY.lock().iter().enumerate() {
        if dirty_is(e, fs, Some(&v.key)) {
            skip[i] = true;
        }
    }
}

/// Filesystems (bit `fs_type()`) with a write-back no caller waited for that
/// failed (the flusher's, or a writer's throttle): the next
/// [`page_cache_fsync`] or volume flush of THAT filesystem answers `Io` once,
/// the way `fsync` reports an earlier write-back error. The pages stay dirty
/// and tracked, so they are tried again.
static WB_FAILED: AtomicU32 = AtomicU32::new(0);

fn wb_failed(fs: &dyn FileSystem) {
    WB_FAILED.fetch_or(1u32.checked_shl(fs.fs_type()).unwrap_or(0), Ordering::Relaxed);
}

fn wb_take_failed(fs: &dyn FileSystem) -> Result<(), FsErr> {
    let bit = 1u32.checked_shl(fs.fs_type()).unwrap_or(0);
    if WB_FAILED.fetch_and(!bit, Ordering::Relaxed) & bit != 0 { Err(FsErr::Io) } else { Ok(()) }
}

/// Is `dirty` of `cap` pages over the `FS_WRITEBACK_WATERMARK_PCT` share?
fn over_watermark(dirty: usize, cap: usize) -> bool {
    cap != 0 && dirty as u64 * 100 >= cap as u64 * azos_limits::FS_WRITEBACK_WATERMARK_PCT as u64
}

/// Is the file a key of a [`FileSystem::keys_follow_file`] backend named
/// destroyed? Its dirty pages have nowhere to go.
fn file_is_gone(b: &'static dyn FileSystem, key: &InodeKey) -> bool {
    b.keys_follow_file() && b.stat(key).is_err()
}

/// Drop the pages of every file of `b` the cache tracks as dirty whose file is
/// destroyed ([`file_is_gone`]).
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

/// Write the cache's dirty pages of `v`'s file back (every Domain's: a
/// write-back is per file); the file is clean in the tracking when it answers
/// `Ok`, minus what each Domain dirtied since the rows were read.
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
        // Its file was destroyed with the pages dirty (evicted, or unlinked
        // and closed): they are not worth writing, and not a failure.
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

/// Write the file's dirty pages back (all of them, a mapping's included), the
/// settling every raw reader or discarder of the file's bytes needs first.
pub(crate) fn page_cache_flush_file(b: &'static dyn FileSystem, key: &InodeKey) -> Result<(), FsErr> {
    let Some(h) = cached(b) else { return Ok(()) };
    (h.writeback)(b, key)?;
    dirty_clear(b, Some(key));
    Ok(())
}

/// [`page_cache_flush_file`] as an `fsync` needs it: a write-back no caller
/// waited for that failed since (`WB_FAILED`) is this call's verdict too.
pub(crate) fn page_cache_fsync(b: &'static dyn FileSystem, key: &InodeKey) -> Result<(), FsErr> {
    page_cache_flush_file(b, key)?;
    if cached(b).is_none() { return Ok(()); }
    wb_take_failed(b)
}

/// Write every dirty page of `b` back: the volume's `sync` and unmount. An
/// earlier write-back nobody waited for that failed is reported once.
pub(crate) fn page_cache_flush_fs(b: &'static dyn FileSystem) -> Result<(), FsErr> {
    let Some(h) = cached(b) else { return Ok(()) };
    drop_dead_files(b);
    (h.flush_fs)(b)?;
    dirty_clear(b, None);
    wb_take_failed(b)
}

/// The name `key` stood for changed hands: forget its cached pages, unless
/// the key names the file ([`FileSystem::keys_follow_file`]) and they go on
/// being its own.
pub(super) fn forget_name(b: &'static dyn FileSystem, key: &InodeKey) {
    if !b.keys_follow_file() {
        page_cache_drop(b, Some(key), 0);
    }
}

/// Forget the file's pages from byte `from` (`key: None`: every file of `b`),
/// dirty ones too: the file changed under them or is gone.
pub(crate) fn page_cache_drop(b: &'static dyn FileSystem, key: Option<&InodeKey>, from: u64) {
    let Some(h) = cached(b) else { return };
    (h.drop)(b, key, from);
    if from == 0 {
        dirty_clear(b, key);
    }
}

/// The flusher's pass at `now_ms`: write back the files whose oldest dirty
/// page is `FS_WRITEBACK_MAX_AGE_MS` old, and, over `FS_WRITEBACK_WATERMARK_PCT`
/// of the cache, the oldest ones until under it. Whether it wrote. A file whose
/// write-back fails stays tracked (the next pass tries it again) and is left
/// aside for the rest of this one, so it cannot starve the files behind it; the
/// failure is kept for the next fsync or sync (`WB_FAILED`).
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

/// After a cached write: the dirty share of the cache wakes the flusher, and a
/// Domain over its budget writes its own files back before its write returns.
/// A file that cannot be written back is left aside and the next one is tried;
/// the write itself was buffered, so it succeeds, and the failure is kept for
/// the next fsync or sync (`WB_FAILED`).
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

/// A `read_at` of the file through the cache. `None`: the file is not cached
/// (no cache, a backend that does not use one, no entry, the cache declined).
///
/// `handle` is the read handle of a read-only stream: when the name no longer
/// stands for the file the stream opened ([`FileSystem::handle_names`]) the
/// cache is not asked, and the dirty pages of the file under the name go to
/// the backend first, for the stream's own read to see them.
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

/// A `write_at` of the file through the cache. `None`: not cached, the caller
/// does the plain `write_at`.
pub(super) fn cache_write(b: &'static dyn FileSystem, key: &InodeKey, offset: u64, src: &[u8]) -> Option<Result<usize, FsErr>> {
    let h = cached(b)?;
    let (size, is_dir, _) = b.stat_brief(key).ok()?;
    if is_dir || src.is_empty() {
        return None;
    }
    let end = offset.checked_add(src.len() as u64)?;
    if end > size {
        // An extension: the backend's own ordered path (module note). The
        // file's dirty pages go first, so the extension and the write-back of
        // the page that holds the old end cannot disagree.
        if page_cache_flush_file(b, key).is_err() {
            return Some(Err(FsErr::Io));
        }
        return Some(b.write_at(key, offset, src));
    }
    let Some((n, newly)) = (h.write)(b, key, size, offset, src) else {
        // Declined: the write goes to the backend, so the file's dirty pages
        // go first and the pages the write overlaps are forgotten after.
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
        // No flusher (write-through build) or no slot to track it in: the
        // write is made durable-ish now, as a raw write would have been.
        if page_cache_flush_file(b, key).is_err() {
            return Some(Err(FsErr::Io));
        }
    } else {
        page_cache_throttle(h, dom, now);
    }
    Some(Ok(n))
}

// ─── Filesystem initialisation ────────────────────────────────────────────────

/// Mount the RAM file systems: tmpfs at `/` and at `/tmp`.
/// Must be called after the heap is initialised.
pub fn init() {
    const FULL: &str = "[FS] mount table or root tmpfs full at boot";
    vfs_mount_fs(b"/", &crate::tmpfs::TMPFS_ROOT).expect(FULL);
    // `/tmp` is an entry of `/`, so a listing of it shows it; the mount
    // shadows the entry.
    vfs_mkdir(b"/tmp").expect(FULL);
    vfs_mount_fs(b"/tmp", &crate::tmpfs::TMPFS_TMP).expect(FULL);
}
