// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Names must remain beneath the directory; absolute paths and escapes return `BAD_ARGUMENT`.
//! Entries to change cannot end in `.` or `..`.
//! Kernel tree changes need write authority covering the entry; direct endpoint calls use `READ` to name and `WRITE` to change.
//! Reads return `min(len, READ_MAX)` bytes unless they report the end, so truncation cannot pass as a complete file.

use crate::outcome::{self, Out};
use azos_abi::error::Status;
use azos_abi::invoke::{
    NODE_FSYNC, NODE_MKDIRAT, NODE_OPENAT, NODE_READ, NODE_READDIR, NODE_RENAMEAT, NODE_SEEK, NODE_STATAT,
    NODE_STATFS, NODE_TRUNCATEAT, NODE_UNLINKAT, NODE_WRITE,
};
use azos_idl::{azos_interface, Lent, Reader, Wire, Writer};

pub const NODE_ID: u32 = 0x4E4F_4445;
pub const DIR_ID: u32 = 0x4449_5220;

/// Only the VFS gets the root [`Dir`] badge and it checks client authority before forwarding.
/// Open files use different badges.
pub const DIR_BADGE: u32 = 1;

/// The shared region ends with the GPT GUID of the partition to serve, 16 bytes as on the medium, written by the kernel before the server starts. All zero: there is nothing to serve.
/// It names, and gives nothing: the server reaches the partition through the capability its own row holds.
pub const REGION_GUID_BYTES: usize = 16;

/// The kernel's read and write limit, in bytes.
pub const READ_MAX: u32 = azos_abi::syscall_nr::IO_MAX_BYTES as u32;

pub const NOT_FOUND: u32 = 16;
pub const EXISTS: u32 = 17;
pub const NOT_EMPTY: u32 = 18;
pub const IS_DIR: u32 = 19;
pub const NOT_DIR: u32 = 20;
pub const NO_SPACE: u32 = 21;
pub const READ_ONLY: u32 = 22;
pub const NAME_TOO_LONG: u32 = 23;
/// Client-only error for a read longer than requested or short without an end marker.
pub const SHORT_READ: u32 = 24;
/// Containment is armed and the op writes.
pub const CONTAINED: u32 = 25;

/// Protocol refusals map one-to-one to the kernel's `Status` values.
pub const ERRNO_CODES: [(u32, Status); 16] = [
    (outcome::DENIED, Status::Denied),
    (outcome::BAD_ARGUMENT, Status::Invalid),
    (outcome::NOT_READY, Status::Again),
    (outcome::FAULT, Status::Io),
    (outcome::UNSUPPORTED, Status::Unsupported),
    (outcome::BUSY, Status::Busy),
    (outcome::NO_RESOURCE, Status::NoDevice),
    (NOT_FOUND, Status::NotFound),
    (EXISTS, Status::Exists),
    (NOT_EMPTY, Status::NotEmpty),
    (IS_DIR, Status::IsDir),
    (NOT_DIR, Status::NotDir),
    (NO_SPACE, Status::NoSpace),
    (READ_ONLY, Status::ReadOnly),
    (NAME_TOO_LONG, Status::NameTooLong),
    (CONTAINED, Status::Contained),
];

/// Map an unknown errno to [`outcome::FAULT`].
pub fn code_of(e: Status) -> u32 {
    ERRNO_CODES.iter().find(|r| r.1 == e).map_or(outcome::FAULT, |r| r.0)
}

/// Return `None` for a code outside this protocol's refusals.
pub fn errno_of(code: u32) -> Option<Status> {
    ERRNO_CODES.iter().find(|r| r.0 == code).map(|r| r.1)
}

/// Ring-3 names, data, and records use offsets and lengths in a shared region.
/// Names must be NUL-terminated within `len`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Extent {
    pub off: u64,
    pub len: u32,
}

impl Wire for Extent {
    const WORDS: usize = 2;
    const CAPS: usize = 0;
    fn put(&self, w: &mut Writer<'_>) {
        self.off.put(w);
        self.len.put(w);
    }
    fn get(r: &mut Reader<'_>) -> Self {
        let off = u64::get(r);
        Extent { off, len: u32::get(r) }
    }
}

/// Bytes read and whether the file ended within the read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReadDone {
    pub count: u32,
    pub end: bool,
}

impl Wire for ReadDone {
    const WORDS: usize = 2;
    const CAPS: usize = 0;
    fn put(&self, w: &mut Writer<'_>) {
        self.count.put(w);
        self.end.put(w);
    }
    fn get(r: &mut Reader<'_>) -> Self {
        let count = u32::get(r);
        ReadDone { count, end: bool::get(r) }
    }
}

/// Reject reads longer than requested or shorter than `min(len, READ_MAX)` without an end marker.
/// Returns [`outcome::NO_SERVER`] if no server answered, or [`SHORT_READ`] for an invalid answer.
pub fn read_checked<C: NodeCall>(node: &mut C, buf: Extent) -> Result<u32, u32> {
    let d = outcome::served(node.read(buf))?;
    if d.count > buf.len || (d.count < buf.len.min(READ_MAX) && !d.end) {
        return Err(SHORT_READ);
    }
    Ok(d.count)
}

/// `present` is false past the last entry; `cut` means the name in the region is only a prefix.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Entry {
    pub present: bool,
    pub size: u64,
    pub is_dir: bool,
    pub cut: bool,
}

impl Wire for Entry {
    const WORDS: usize = 4;
    const CAPS: usize = 0;
    fn put(&self, w: &mut Writer<'_>) {
        self.present.put(w);
        self.size.put(w);
        self.is_dir.put(w);
        self.cut.put(w);
    }
    fn get(r: &mut Reader<'_>) -> Self {
        let present = bool::get(r);
        let size = u64::get(r);
        let is_dir = bool::get(r);
        Entry { present, size, is_dir, cut: bool::get(r) }
    }
}

/// Marker for an opened file's capability, never constructed.
pub struct OpenNode;

/// Ring-3 servers use shared-region offsets. SYS_INVOKE uses caller addresses.
/// The op numbers must match the kernel constants, as checked by the host fs_protocol test.
#[azos_interface(id = 0x4E4F_4445, level = 1)]
pub trait Node {
    /// Read at most `READ_MAX` bytes and advance the offset by the count. Needs `READ`.
    #[op = NODE_READ]
    #[at_most_once]
    fn read(&mut self, buf: Extent) -> Out<ReadDone>;
    /// Write `buf` at the file's offset; the bytes written. Needs `WRITE`.
    #[op = NODE_WRITE]
    #[at_most_once]
    fn write(&mut self, buf: Extent) -> Out<u32>;
    /// Make the file's writes durable. Any right.
    #[op = NODE_FSYNC]
    #[idempotent]
    fn fsync(&mut self) -> Out<()>;
    /// Move the offset: `whence` 0 is start, 1 current offset, 2 end. Any right.
    #[op = NODE_SEEK]
    #[at_most_once]
    fn seek(&mut self, offset: i64, whence: u32) -> Out<u64>;
}

/// The VFS checks that the caller’s write-tree caveats allow the mutation before forwarding.
#[azos_interface(id = 0x4449_5220, level = 1)]
pub trait Dir {
    /// Use `OpenFlags` rights. Need directory `READ` and write authority for tree changes.
    /// The first `floor` path components root that authority and every symlink resolves there: an absolute
    /// target restarts at the floor and `..` stops at it. A name that climbs above the floor is `BAD_ARGUMENT`.
    #[op = NODE_OPENAT]
    #[at_most_once]
    fn openat(&mut self, name: Extent, flags: u32, floor: u32) -> Out<Lent<OpenNode>>;
    /// Write `STAT_BYTES` to `out`; `floor` is as for [`Dir::openat`].
    #[op = NODE_STATAT]
    #[idempotent]
    fn statat(&mut self, name: Extent, floor: u32, out: Extent) -> Out<()>;
    /// Write the zero-padded `READDIR_NAME_BYTES` name; `floor` is as for [`Dir::openat`].
    /// A link that names nothing at the floor is listed with its own size and type.
    #[op = NODE_READDIR]
    #[idempotent]
    fn readdir(&mut self, name: Extent, floor: u32, index: u32, out: Extent) -> Out<Entry>;
    /// Write `STATFS_BYTES` of capacity and free space; `floor` is as for [`Dir::openat`].
    #[op = NODE_STATFS]
    #[idempotent]
    fn statfs(&mut self, name: Extent, floor: u32, out: Extent) -> Out<()>;
    /// Make the directory `name`. Needs write authority over it.
    #[op = NODE_MKDIRAT]
    #[at_most_once]
    fn mkdirat(&mut self, name: Extent) -> Out<()>;
    /// Remove the entry, or an empty directory with `UNLINK_DIR`. Needs write authority.
    #[op = NODE_UNLINKAT]
    #[at_most_once]
    #[effect(irreversible)]
    fn unlinkat(&mut self, name: Extent, flags: u32) -> Out<()>;
    /// Both names must be beneath this directory and covered by write authority.
    #[op = NODE_RENAMEAT]
    #[at_most_once]
    fn renameat(&mut self, from: Extent, to: Extent) -> Out<()>;
    /// Set the file size in bytes. Needs write authority.
    #[op = NODE_TRUNCATEAT]
    #[idempotent]
    fn truncateat(&mut self, name: Extent, len: u64) -> Out<()>;
}
