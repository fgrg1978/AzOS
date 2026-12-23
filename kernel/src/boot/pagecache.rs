// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Once, before the first mount, so a filesystem that takes the cache is never also read through the backend.
//! A Domain with no frame budget takes the watermark's share of the cache (Kconfig `MM_FILE_CACHE_PCT` of RAM at most).

use azos_common::caller_mem::Move;
use azos_fs::{FileSystem, FsErr, FsPageBacking, InodeKey, PageCacheHooks};
use azos_syscall::file_map;

use crate::kprintln;

fn name(fs: &'static dyn FileSystem, key: &InodeKey) -> Option<(&'static FsPageBacking, azos_mm::pager::PageKey)> {
    Some((azos_fs::backing_of(fs)?, FsPageBacking::page_key(key)))
}

fn read(fs: &'static dyn FileSystem, key: &InodeKey, size: u64, off: u64, len: usize, put: &mut Move<'_>) -> Option<usize> {
    let (b, k) = name(fs, key)?;
    file_map::cache_read_with(b, &k, size, off, len, put)
}

fn write(fs: &'static dyn FileSystem, key: &InodeKey, size: u64, off: u64, len: usize, take: &mut Move<'_>) -> Option<(usize, usize)> {
    let (b, k) = name(fs, key)?;
    file_map::cache_write_with(b, &k, size, off, len, take)
}

fn writeback(fs: &'static dyn FileSystem, key: &InodeKey) -> Result<(), FsErr> {
    let Some((b, k)) = name(fs, key) else { return Ok(()) };
    file_map::cache_writeback(b, Some(&k)).map_err(|()| FsErr::Io)
}

fn flush_fs(fs: &'static dyn FileSystem) -> Result<(), FsErr> {
    let Some(b) = azos_fs::backing_of(fs) else { return Ok(()) };
    file_map::cache_writeback(b, None).map_err(|()| FsErr::Io)
}

fn forget(fs: &'static dyn FileSystem, key: Option<&InodeKey>, from: u64) {
    let Some(b) = azos_fs::backing_of(fs) else { return };
    let k = key.map(FsPageBacking::page_key);
    if !file_map::cache_forget(b, k.as_ref(), from) {
        // Held pages are marked stale. Reads miss to the backend. Writes fail with `Io` until a later forget.
        azos_records::kerr!("[FS] page cache: pages of a changed file are held; the file is unserved until they go");
    }
}

fn rekey(fs: &'static dyn FileSystem, to: &dyn Fn(&InodeKey) -> Option<InodeKey>) {
    let Some(b) = azos_fs::backing_of(fs) else { return };
    file_map::cache_rekey(b, &|k| to(&InodeKey { bytes: k.0 }).map(|k| FsPageBacking::page_key(&k)));
}

fn expire(fs: &'static dyn FileSystem, key: Option<&InodeKey>) {
    let Some(b) = azos_fs::backing_of(fs) else { return };
    match key {
        Some(k) => file_map::cache_expire(b, &FsPageBacking::page_key(k)),
        None => file_map::cache_drop_expired(b),
    }
}

fn capacity_pages() -> usize {
    file_map::CACHE_PAGES.min(azos_mm::memobj::cache_limit())
}

/// The cache's part of RAM, and a Domain's part of the cache.
fn set_limits() {
    let all = (azos_mm::pmm::total_pages() / 100).saturating_mul(azos_limits::MM_FILE_CACHE_PCT as usize);
    let domain = match azos_limits::MM_FILE_CACHE_DOMAIN_PCT as usize {
        100 => usize::MAX,
        pct => (all / 100).saturating_mul(pct),
    };
    azos_mm::memobj::set_cache_limits(all, domain);
}

fn domain() -> u32 {
    azos_caps::cap_store::domain_key_of(azos_sched::current_proc_tid())
}

fn domain_budget(domain: u32) -> usize {
    let (_, limit) = azos_sched::domain::used_limit(domain);
    budget_pages(limit as usize, capacity_pages())
}

/// `limit == 0` uses `capacity`: the kernel's own tasks, and a key that names no Domain.
fn budget_pages(limit: usize, capacity: usize) -> usize {
    let pages = if limit == 0 { capacity } else { limit };
    pages * azos_limits::FS_WRITEBACK_WATERMARK_PCT as usize / 100
}

static HOOKS: PageCacheHooks = PageCacheHooks {
    read,
    write,
    writeback,
    flush_fs,
    drop: forget,
    expire,
    rekey,
    capacity_pages,
    domain,
    domain_budget,
    now_ms: super::fs_wb_now_ms,
    wake: super::fs_wb_wake,
};

pub(crate) fn install_page_cache() {
    set_limits();
    azos_fs::vfs_page_cache_hooks(Some(&HOOKS));
    // boot canary: printed only when the hooks stuck, with the kernel Domain's `limit == 0` budget.
    if !azos_fs::page_cache_installed() {
        azos_records::kerr!("[FS] page cache NOT installed: the file layer refused the hooks");
        return;
    }
    kprintln!(
        "[FS] page cache installed: {} objects of {} pages, {} pages at most, dirty watermark {}%, kernel budget {} pages, write-back {}",
        file_map::CACHE_OBJECTS,
        azos_ipc::memobj::MAX_MEMOBJ_PAGES,
        capacity_pages(),
        azos_limits::FS_WRITEBACK_WATERMARK_PCT,
        domain_budget(azos_sched::domain::NONE),
        if azos_limits::FS_WRITEBACK { "by age" } else { "through" },
    );
}
