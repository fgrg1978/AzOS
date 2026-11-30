// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Page-cache backing over a mounted filesystem. Pages move through `read_at`/`write_at`.
//! One `'static` value per filesystem, handed to `memobj_create_paged`.

use alloc::boxed::Box;

use azos_mm::pager::{PageBacking, PageIoError, PageKey, PAGE_KEY_LEN};
use azos_sync::SpinLock;

use crate::vfs::{self, FdTableN, FileSystem, InodeKey, INODE_KEY_LEN};

pub struct FsPageBacking(&'static dyn FileSystem);

impl FsPageBacking {
    pub const fn new(fs: &'static dyn FileSystem) -> Self {
        Self(fs)
    }

    pub const fn page_key(key: &InodeKey) -> PageKey {
        PageKey(key.bytes)
    }
}

// The key crosses as bytes: the two lengths are one number.
const _: () = assert!(INODE_KEY_LEN == PAGE_KEY_LEN);

impl PageBacking for FsPageBacking {
    fn read_page(&self, key: &PageKey, off: u64, dst: &mut [u8]) -> Result<usize, PageIoError> {
        self.0.read_at(&InodeKey { bytes: key.0 }, off, dst).map_err(|_| PageIoError::Io)
    }

    fn write_page(&self, key: &PageKey, off: u64, src: &[u8]) -> Result<(), PageIoError> {
        match self.0.write_at(&InodeKey { bytes: key.0 }, off, src) {
            Ok(n) if n == src.len() => Ok(()),
            _ => Err(PageIoError::Io),
        }
    }

    fn pin(&self, key: &PageKey) {
        self.0.opened(&InodeKey { bytes: key.0 });
    }

    fn unpin(&self, key: &PageKey) {
        // The file went with its last holder: nothing is left to write the pages to, and their object slot would be held for ever.
        if self.0.released(&InodeKey { bytes: key.0 }) {
            vfs::page_cache_drop(self.0, Some(&InodeKey { bytes: key.0 }), 0);
        }
    }

    fn gone(&self, key: &PageKey) -> bool {
        self.0.keys_follow_file() && self.0.stat(&InodeKey { bytes: key.0 }).is_err()
    }
}

/// What `mmap` needs of an open file: its page-cache name, and the backing its pages come from.
#[derive(Clone, Copy)]
pub struct PageSource {
    /// One [`FsPageBacking`] per filesystem ([`backing_of`]).
    pub backing: &'static dyn PageBacking,
    pub key: PageKey,
    /// File size, in bytes.
    pub size: u64,
    /// Opened for writing on a backend that takes write-back, so a shared writable mapping may be made.
    pub writable: bool,
}

const BACKINGS: usize = 8;

static POOL: SpinLock<[Option<(usize, &'static FsPageBacking)>; BACKINGS]> = SpinLock::new([None; BACKINGS]);

/// The `'static` [`FsPageBacking`] of `fs`, leaked on first use. `None` past [`BACKINGS`] filesystems.
/// Readers name a file by this value, so they share one object and one copy of each page.
pub fn backing_of(fs: &'static dyn FileSystem) -> Option<&'static FsPageBacking> {
    let id = fs as *const dyn FileSystem as *const () as usize;
    let mut pool = POOL.lock();
    for slot in pool.iter() {
        if let Some((k, b)) = slot {
            if *k == id {
                return Some(b);
            }
        }
    }
    let slot = pool.iter_mut().find(|s| s.is_none())?;
    let b: &'static FsPageBacking = Box::leak(Box::new(FsPageBacking::new(fs)));
    *slot = Some((id, b));
    Some(b)
}

/// Page-cache source of open descriptor `fd`, or `None` when the cache cannot serve it.
/// A device is not addressable that way. A non-streaming inode is a whole-file proxy rewritten on close, and a cache beside it would corrupt the file.
pub fn page_source<const N: usize>(table: &FdTableN<N>, fd: i32) -> Option<PageSource> {
    let (b, opened_for_write) = vfs::fd_file_backing(table, fd)?;
    let fs = b.fs?;
    if !b.streaming || !fs.page_cached() {
        return None;
    }
    Some(PageSource {
        backing: backing_of(fs)?,
        key: FsPageBacking::page_key(&b.key),
        size: b.size,
        writable: opened_for_write && !b.ro_stream,
    })
}
