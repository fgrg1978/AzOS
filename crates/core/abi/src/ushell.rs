// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The user shell's ABI: the `SYS_SPAWN_EX` request block (what a spawner
//! lends its child, by role), the startup block a spawned child receives (its
//! roles, by name, never by number), and the flag values of
//! `LOG_CONSOLE_WAIT` and `SYS_STOP`.
//!
//! Everything here is little-endian `repr(C)` with its size and offsets
//! asserted below, and pure: the kernel builds a startup block with
//! [`layout_startup`], `libsys` reads it back with [`StartupBlock::read`],
//! and `tests/host/abi-tests` checks both against each other.

use crate::cap::{ty, CapHandle, CapPerms, CapType, DirRights};
use crate::version::{check, Header};

// ── SYS_SPAWN_EX ──────────────────────────────────────────────────────

/// `SpawnReq`'s major ([`crate::version`]). An entry of the lend list names
/// the ROLE the child reads the handle by ([`Role`]), never a descriptor
/// number, and carries the [`Shape`] of what it lends.
pub const SPAWN_REQ_MAJOR: u16 = 3;
/// Minor 1: [`MOVE_F_DIR_CLASSES`]. It adds no field.
pub const SPAWN_REQ_MINOR_DIR_CLASSES: u16 = 1;
/// Minor 2: [`SpawnReq::page_limit`], 8 bytes after the fields of minor 1.
pub const SPAWN_REQ_MINOR_PAGE_LIMIT: u16 = 2;
/// `SpawnReq`'s minor.
pub const SPAWN_REQ_MINOR: u16 = SPAWN_REQ_MINOR_PAGE_LIMIT;
/// The oldest minor the kernel takes.
pub const SPAWN_REQ_MIN_MINOR: u16 = 0;
/// The bytes of the fields of [`SPAWN_REQ_MIN_MINOR`]: a number, since [`SPAWN_REQ_SIZE`] grows with a later minor.
pub const SPAWN_REQ_MIN_SIZE: usize = 64;
/// The bytes of the fixed fields of each minor: one that adds a field adds its size here.
const SPAWN_REQ_FIXED: [usize; SPAWN_REQ_MINOR as usize + 1] = [SPAWN_REQ_MIN_SIZE, 64, 72];
const _: () = assert!(SPAWN_REQ_FIXED[SPAWN_REQ_MINOR as usize] == SPAWN_REQ_SIZE);
/// Header of an empty request. A writer sets `size` to include its tails.
pub const SPAWN_REQ_VERSION: Header = Header::new(SPAWN_REQ_MAJOR, SPAWN_REQ_MINOR, SPAWN_REQ_SIZE);

/// `SpawnReq::flags`: when the caller exits, the kernel force-stops this child
/// ([`StopReason::PARENT_ENDED`]) by the same path `SYS_STOP` takes.
pub const SPAWN_F_DIE_WITH_PARENT: u32 = 1;
// `SpawnReq::flags` bit 2 (1 << 1) is retired, never implemented: a spawn
// that sets it is refused with `Invalid`, like any bit outside `SPAWN_F_KNOWN`.
/// `SpawnReq::flags`: the caller, the console's input owner (or a
/// client of the owner over a call capability on an endpoint it serves: the
/// shell of a terminal server), lends
/// console input to this child for the child's life when the child is a Linux
/// task (a native child has no console read; the flag changes nothing for
/// it). While lent, the child and its descendants read the console through
/// the kernel's line discipline, `^C` is `SIGINT` to the child and its
/// descendants, and the owner's own `LOG_CONSOLE_WAIT` sees no input.
pub const SPAWN_F_CONSOLE_IN: u32 = 4;
/// `SpawnReq::flags` (console login): the child is the session of the user the
/// caller just logged in. The caller must hold a login grant, the one-shot
/// warrant the `keys` interface's `login` op arms for it when a
/// credential was admitted (`azos_syscall::keys`); the grant is spent by this
/// spawn, and the child's Domain (and every Domain beneath it) is owned by the
/// user's root (`owner_root`). Without a live grant the spawn is refused with
/// `Denied` and nothing starts.
///
/// The owner is an opaque, stable account id (`u64`, 0 the system), compared for equality only. It is never
/// a row position, never reused, and carries no meaning a program may compute.
pub const SPAWN_F_USER: u32 = 8;
/// `SpawnReq::flags`: put a handle to the child's Domain (`ty::DOMAIN`, `READ |
/// WRITE`, not to be lent: [`SPAWN_F_DOMAIN_LEND`]) in the caller's table and write it to [`SpawnReq::domain_cap`]
/// before the child runs. It is a capability slot of the caller until the
/// caller closes it, so a spawner asks for one only when it will stop, narrow
/// or watch the child.
pub const SPAWN_F_DOMAIN_CAP: u32 = 16;
/// `SpawnReq::flags`, with [`SPAWN_F_DOMAIN_CAP`] (alone it is `Invalid`): the
/// handle also carries `DUP` and `TRANSFER`, so the caller may lend it. A child
/// of another topology row may hold more than its parent, so for one the spawn
/// is `Denied` unless the topology row of the launch grant it names says
/// `transfer` (the grant then carries `DUP`).
pub const SPAWN_F_DOMAIN_LEND: u32 = 32;
/// Every flag this kernel implements.
pub const SPAWN_F_KNOWN: u32 = SPAWN_F_DIE_WITH_PARENT | SPAWN_F_CONSOLE_IN | SPAWN_F_USER | SPAWN_F_DOMAIN_CAP | SPAWN_F_DOMAIN_LEND;

// ── Roles ───────────────────────────────────────────────────────────────────

/// `Role` word of an unused slot in a construction buffer.
pub const ROLE_NONE: u16 = 0;
/// `Role` word of [`Role::In`].
pub const ROLE_IN: u16 = 1;
/// `Role` word of [`Role::Out`].
pub const ROLE_OUT: u16 = 2;
/// `Role` word of [`Role::Log`].
pub const ROLE_LOG: u16 = 3;
/// `Role` word of [`Role::Console`].
pub const ROLE_CONSOLE: u16 = 4;
/// `Role` word of [`Role::Dir`].
pub const ROLE_DIR: u16 = 5;
/// Reserved `Role` word: the right to open a window on the compositor. No
/// [`Role`] names it, so a spawn that lends it is refused and a program that
/// finds it as an optional entry skips it.
pub const ROLE_SCREEN: u16 = 6;
/// Reserved `Role` word, like [`ROLE_SCREEN`]: the right to open a playback stream.
pub const ROLE_SOUND: u16 = 7;
/// `Role` word of [`Role::Grant`]`(0)`; `Grant(n)` is `ROLE_GRANT + n`.
pub const ROLE_GRANT: u16 = 0x10;
/// How many [`Role::Grant`] roles there are: `Grant(0)..Grant(ROLE_GRANTS)`.
pub const ROLE_GRANTS: u8 = 32;

/// What a handle is lent to a child AS. The child asks for a role by name;
/// nothing is numbered; a personality layer numbers roles itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// What the child reads: a file, a pipe's read end, a lent terminal.
    In,
    /// Where the child's output goes: a file or a pipe's write end.
    Out,
    /// Where the child's diagnostics go (`Out` again for `2>&1`).
    Log,
    /// The console: `Out` and `Log` go there when no handle is lent for
    /// them. Lent with no handle (the console is the child's row's); withheld
    /// by leaving it out.
    Console,
    /// A further handle, numbered by the spawner (`Grant(n)`, `n` below
    /// [`ROLE_GRANTS`]): a tree, an endpoint, a file the child knows to ask for.
    Grant(u8),
    /// The jail of the command: the smallest common ancestor of its operands
    /// and working directory, a `Cap<Dir>` the spawner minted
    /// for it (`NODE_SUBDIR`), lent with the rights it holds or fewer. The
    /// child reads it from its startup block; it is no descriptor.
    Dir,
}

impl Role {
    /// The wire word.
    #[inline(always)]
    pub const fn word(self) -> u16 {
        match self {
            Role::In => ROLE_IN,
            Role::Out => ROLE_OUT,
            Role::Log => ROLE_LOG,
            Role::Console => ROLE_CONSOLE,
            Role::Dir => ROLE_DIR,
            Role::Grant(n) => ROLE_GRANT + n as u16,
        }
    }

    /// The role a wire word names; `None` for [`ROLE_NONE`] or a word this
    /// ABI does not have.
    pub const fn from_word(w: u16) -> Option<Self> {
        match w {
            ROLE_IN => Some(Role::In),
            ROLE_OUT => Some(Role::Out),
            ROLE_LOG => Some(Role::Log),
            ROLE_CONSOLE => Some(Role::Console),
            #[cfg(not(feature = "role-dir-unknown-canary"))]
            ROLE_DIR => Some(Role::Dir),
            _ if w >= ROLE_GRANT && w < ROLE_GRANT + ROLE_GRANTS as u16 => Some(Role::Grant((w - ROLE_GRANT) as u8)),
            _ => None,
        }
    }

    /// Does the child READ what this role lends? A pipe's region lent as
    /// `In` is its read end; as any other role, its write end
    /// (`azos_bytepipe`'s rule, the one the kernel counts the child's ends
    /// by and `libsys` adopts the region by).
    #[inline(always)]
    pub const fn reads(self) -> bool {
        matches!(self, Role::In)
    }

    /// Can a handle of type `kind` be lent as this role? A pipe is lent as its region ([`ty::SHM`]). `Grant` is between the
    /// spawner and the child, so it takes any type; `Console` takes no handle.
    pub fn admits(self, kind: CapType) -> bool {
        match self {
            Role::In => kind == ty::FILE || kind == ty::SHM || kind == ty::ENDPOINT,
            Role::Out | Role::Log => kind == ty::FILE || kind == ty::SHM,
            Role::Dir => kind == ty::FILE,
            Role::Console => false,
            Role::Grant(_) => true,
        }
    }
}

/// `Shape` word of [`Shape::Bytes`].
pub const SHAPE_BYTES: u8 = 0;
/// `Shape` word of [`Shape::Records`].
pub const SHAPE_RECORDS: u8 = 1;

/// What flows through a lent handle: the child that asks for one shape on a
/// handle lent with the other is told so at startup, not fed garbage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Shape {
    /// A byte stream: a file, a byte ring.
    #[default]
    Bytes,
    /// Length-prefixed records (a record ring).
    Records,
}

impl Shape {
    /// The wire word.
    #[inline(always)]
    pub const fn word(self) -> u8 {
        match self {
            Shape::Bytes => SHAPE_BYTES,
            Shape::Records => SHAPE_RECORDS,
        }
    }

    /// The shape a wire word names.
    pub const fn from_word(w: u8) -> Option<Self> {
        match w {
            SHAPE_BYTES => Some(Shape::Bytes),
            SHAPE_RECORDS => Some(Shape::Records),
            _ => None,
        }
    }
}

/// `Move::kind`: a handle, or the console (no handle).
pub const MOVE_KIND_HANDLE: u8 = 0;
/// `Move::kind`: a badged endpoint call capability, moved with `WRITE` alone.
/// The child's topology row must name the endpoint in its `receives` list.
pub const MOVE_KIND_ENDPOINT: u8 = 1;
/// `Move::mflags`: an offered endpoint may be omitted if the row cannot receive it.
pub const MOVE_F_OFFER: u8 = 1;
/// `Move::mflags`: keep the held rights, regardless of the nonzero `perms` mask.
pub const MOVE_F_SAME_RIGHTS: u8 = 2;
/// `Move::mflags`, on a [`Role::Dir`] entry alone: `perms` is a [`DirRights`] word. A kernel of minor 0 refuses the entry; with no
/// flag it would take `READ` for the names too and `WRITE` for every change.
pub const MOVE_F_DIR_CLASSES: u8 = 4;

/// One entry of the counted move tail of [`SpawnReq`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Move {
    /// Capability word in the spawner's table, zero for the console alone.
    pub handle: u64,
    /// [`Role::word`].
    pub role: u16,
    /// [`Shape::word`].
    pub shape: u8,
    /// `MOVE_KIND_*`.
    pub kind: u8,
    /// Nonzero `CapPerms` bits from the caller ([`DirRights`] bits with [`MOVE_F_DIR_CLASSES`]), zero only for the console.
    pub perms: u16,
    /// `MOVE_F_*`.
    pub mflags: u8,
    /// Zero.
    pub pad: u8,
    /// Absolute expiry ceiling, zero to inherit the caller's expiry.
    pub expiry_ns: u64,
    /// The byte of a lent file where the child begins ([`RoleEntry::at`]).
    /// Zero for whatever is not a file.
    pub at: u64,
}

impl Move {
    /// Lend a handle with the caller's rights and expiry. A directory
    /// ([`Role::Dir`]) names its rights: [`with_dir_rights`](Self::with_dir_rights).
    pub const fn handle(role: Role, handle: u64) -> Self {
        Self {
            handle, role: role.word(), shape: SHAPE_BYTES, kind: MOVE_KIND_HANDLE,
            perms: CapPerms::ALL.bits() as u16, mflags: MOVE_F_SAME_RIGHTS, pad: 0, expiry_ns: 0, at: 0,
        }
    }

    /// Lend a directory with exactly `rights`, which the caller holds. [`DirRights::LEND`] among them lets the child lend it on.
    pub const fn with_dir_rights(mut self, rights: DirRights) -> Self {
        self.perms = rights.bits();
        self.mflags = (self.mflags & !MOVE_F_SAME_RIGHTS) | MOVE_F_DIR_CLASSES;
        self
    }

    /// The classes a [`Role::Dir`] entry lends. Without [`MOVE_F_DIR_CLASSES`] it is a writer of minor 0, for whom `READ` was to look
    /// and read and `WRITE` every change. `None` for a word that names anything else.
    pub const fn dir_rights(&self) -> Option<DirRights> {
        const READ: u16 = CapPerms::READ.bits() as u16;
        const WRITE: u16 = CapPerms::WRITE.bits() as u16;
        const BOTH: u16 = READ | WRITE;
        if self.mflags & MOVE_F_DIR_CLASSES != 0 {
            return DirRights::from_bits(self.perms as u64);
        }
        match self.perms {
            READ => Some(DirRights::VIEW),
            WRITE => Some(DirRights::CHANGES),
            BOTH => Some(DirRights::WORK),
            _ => None,
        }
    }

    /// Select explicit rights, a subset of those held by the caller.
    pub const fn with_perms(mut self, perms: CapPerms) -> Self {
        self.perms = perms.bits() as u16;
        self.mflags &= !(MOVE_F_SAME_RIGHTS | MOVE_F_DIR_CLASSES);
        self
    }

    /// The child begins at byte `at` of the lent file, where the caller stood.
    pub const fn starting_at(mut self, at: u64) -> Self {
        self.at = at;
        self
    }

    /// The entry that lends the console ([`Role::Console`]).
    pub const fn console() -> Self {
        Self { perms: 0, mflags: 0, ..Self::handle(Role::Console, 0) }
    }

    /// Hand off the endpoint call right, offered or required.
    pub const fn endpoint(role: Role, handle: u64, offered: bool) -> Self {
        Self {
            kind: MOVE_KIND_ENDPOINT, perms: CapPerms::WRITE.bits() as u16,
            mflags: if offered { MOVE_F_OFFER } else { 0 }, ..Self::handle(role, handle)
        }
    }

    /// The role this entry lends as.
    pub const fn role(&self) -> Option<Role> {
        Role::from_word(self.role)
    }

    /// Does this entry hand over an endpoint call capability?
    pub const fn is_endpoint(&self) -> bool {
        self.kind == MOVE_KIND_ENDPOINT
    }

    /// Is this endpoint offered?
    pub const fn offered(&self) -> bool {
        self.mflags & MOVE_F_OFFER != 0
    }

    /// Are the held rights to be preserved?
    pub const fn same_rights(&self) -> bool {
        self.mflags & MOVE_F_SAME_RIGHTS != 0
    }

    /// Decode one move from wire bytes in the request copy.
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        Some(Self {
            handle: u64::from_le_bytes(b.get(..8)?.try_into().ok()?),
            role: u16::from_le_bytes(b.get(8..10)?.try_into().ok()?),
            shape: *b.get(10)?, kind: *b.get(11)?,
            perms: u16::from_le_bytes(b.get(12..14)?.try_into().ok()?),
            mflags: *b.get(14)?, pad: *b.get(15)?,
            expiry_ns: u64::from_le_bytes(b.get(16..24)?.try_into().ok()?),
            at: u64::from_le_bytes(b.get(24..32)?.try_into().ok()?),
        })
    }

    /// Encode one move in wire order.
    pub fn to_bytes(self) -> [u8; 32] {
        let mut b = [0; 32];
        b[..8].copy_from_slice(&self.handle.to_le_bytes());
        b[8..10].copy_from_slice(&self.role.to_le_bytes());
        b[10] = self.shape;
        b[11] = self.kind;
        b[12..14].copy_from_slice(&self.perms.to_le_bytes());
        b[14] = self.mflags;
        b[15] = self.pad;
        b[16..24].copy_from_slice(&self.expiry_ns.to_le_bytes());
        b[24..].copy_from_slice(&self.at.to_le_bytes());
        b
    }

    fn valid(&self) -> bool {
        let Some(role) = self.role() else { return false };
        let dir = role == Role::Dir;
        if self.pad != 0 || Shape::from_word(self.shape).is_none()
            || CapHandle::from_wire(self.handle).is_none() || (!dir && self.perms & !(CapPerms::ALL.bits() as u16) != 0)
            || self.mflags & !(MOVE_F_OFFER | MOVE_F_SAME_RIGHTS | MOVE_F_DIR_CLASSES) != 0
            || (!dir && self.mflags & MOVE_F_DIR_CLASSES != 0)
            || (self.kind != MOVE_KIND_HANDLE && !self.is_endpoint())
            || (self.offered() && !self.is_endpoint()) || !start_ok(role, self.handle, self.at)
        {
            return false;
        }
        if role == Role::Console {
            return self.handle == 0 && self.perms == 0 && self.mflags == 0
                && !self.is_endpoint() && self.expiry_ns == 0 && self.shape == SHAPE_BYTES;
        }
        if self.handle == 0 || self.perms == 0 {
            return false;
        }
        if self.is_endpoint() && (self.same_rights() || self.perms != CapPerms::WRITE.bits() as u16) {
            return false;
        }
        !dir || (!self.is_endpoint() && !self.same_rights() && self.dir_rights().is_some())
    }
}

/// May an entry that lends `handle` as `role` begin at byte `at`? Only a file has bytes to begin at.
const fn start_ok(role: Role, handle: u64, at: u64) -> bool {
    if at == 0 || cfg!(feature = "role-offset-unchecked-canary") {
        return true;
    }
    let file = match CapHandle::from_wire(handle) {
        Some(h) => h.kind() == crate::cap::ty::FILE.raw(),
        None => false,
    };
    file && at <= LEND_AT_MAX && !matches!(role, Role::Dir)
}

/// The largest start offset of a lent file.
pub const LEND_AT_MAX: u64 = i64::MAX as u64;

/// Fixed prefix of `SYS_SPAWN_EX`. The `version.size` bytes include this prefix,
/// `nmoves` consecutive `Move`s, `argv_bytes` of NUL-terminated strings and
/// `pers_bytes` of opaque personality data, in that order.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SpawnReq {
    /// Version and total byte size of the request.
    pub version: Header,
    /// `SPAWN_F_*`.
    pub flags: u32,
    /// Number of move entries.
    pub nmoves: u32,
    /// Zero on entry, the caller's handle to the child's Domain on success
    /// when [`SPAWN_F_DOMAIN_CAP`] is set.
    pub domain_cap: u64,
    /// Number of NUL-terminated arguments.
    pub argc: u32,
    /// Size of the opaque compatibility tail, zero for native programs.
    pub pers_bytes: u32,
    /// Size of the argument tail.
    pub argv_bytes: u32,
    /// Zero.
    pub reserved32: u32,
    /// Zero.
    pub reserved: [u64; 3],
    /// The most pages, of the running kernel's size, the child's Domain may be charged, in force before the child runs one
    /// instruction ([`SPAWN_REQ_MINOR_PAGE_LIMIT`]). 0 keeps the limit it inherits. A limit above the one in force is
    /// `Denied`, one above `u32::MAX` is `Invalid`; pages its image took already stay charged.
    pub page_limit: u64,
}

/// Size of the fixed [`SpawnReq`] prefix in bytes.
pub const SPAWN_REQ_SIZE: usize = 72;
/// Byte offset of [`SpawnReq::domain_cap`], the word the kernel writes back.
pub const SPAWN_REQ_DOMAIN_CAP_OFFSET: usize = 16;
const _: () = assert!(core::mem::size_of::<Move>() == 32);
const _: () = assert!(core::mem::offset_of!(Move, handle) == 0);
const _: () = assert!(core::mem::offset_of!(Move, role) == 8);
const _: () = assert!(core::mem::offset_of!(Move, shape) == 10);
const _: () = assert!(core::mem::offset_of!(Move, kind) == 11);
const _: () = assert!(core::mem::offset_of!(Move, perms) == 12);
const _: () = assert!(core::mem::offset_of!(Move, mflags) == 14);
const _: () = assert!(core::mem::offset_of!(Move, pad) == 15);
const _: () = assert!(core::mem::offset_of!(Move, expiry_ns) == 16);
const _: () = assert!(core::mem::offset_of!(Move, at) == 24);
const _: () = assert!(core::mem::size_of::<SpawnReq>() == SPAWN_REQ_SIZE);
const _: () = assert!(core::mem::offset_of!(SpawnReq, flags) == 8);
const _: () = assert!(core::mem::offset_of!(SpawnReq, nmoves) == 12);
const _: () = assert!(core::mem::offset_of!(SpawnReq, domain_cap) == SPAWN_REQ_DOMAIN_CAP_OFFSET);
const _: () = assert!(core::mem::offset_of!(SpawnReq, argc) == 24);
const _: () = assert!(core::mem::offset_of!(SpawnReq, pers_bytes) == 28);
const _: () = assert!(core::mem::offset_of!(SpawnReq, argv_bytes) == 32);
const _: () = assert!(core::mem::offset_of!(SpawnReq, reserved32) == 36);
const _: () = assert!(core::mem::offset_of!(SpawnReq, reserved) == 40);
const _: () = assert!(core::mem::offset_of!(SpawnReq, page_limit) == 64);

/// Why a request is malformed before looking at a capability table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpawnReqError {
    /// Invalid version, size, count, flags, padding, strings or move.
    Invalid,
}

impl SpawnReq {
    /// Bound the complete copy using only the first eight bytes of the request.
    pub fn read_len(header: Header, moves_max: usize, args_max: usize) -> Option<usize> {
        check(header, SPAWN_REQ_MAJOR, SPAWN_REQ_MIN_MINOR, SPAWN_REQ_MIN_SIZE).ok()?;
        let max = SPAWN_REQ_SIZE.checked_add(moves_max.checked_mul(core::mem::size_of::<Move>())?)?
            .checked_add(args_max)?;
        let size = header.size as usize;
        (size <= max).then_some(size)
    }

    /// Check the copied prefix and validate the declared lengths before using
    /// any of its tails. The caller also checks the copy length against it.
    pub fn check_header(&self, moves_max: usize, args_max: usize) -> Result<(), SpawnReqError> {
        let e = SpawnReqError::Invalid;
        let moves_bytes = self.nmoves.checked_mul(core::mem::size_of::<Move>() as u32).ok_or(e)?;
        let args_bytes = self.argv_bytes.checked_add(self.pers_bytes).ok_or(e)?;
        let fixed = crate::fixed::len(&SPAWN_REQ_FIXED, self.version.minor) as u32;
        let size = fixed.checked_add(moves_bytes).and_then(|n| n.checked_add(args_bytes)).ok_or(e)?;
        if check(self.version, SPAWN_REQ_MAJOR, SPAWN_REQ_MIN_MINOR, SPAWN_REQ_MIN_SIZE).is_err()
            || self.version.size != size || self.nmoves as usize > moves_max
            || args_bytes as usize > args_max || self.argc > self.argv_bytes
            || self.argc.checked_mul(8).is_none()
            || self.domain_cap != 0 || self.reserved32 != 0 || self.reserved != [0; 3]
            || self.page_limit > u64::from(u32::MAX)
            || self.flags & !SPAWN_F_KNOWN != 0
            || self.flags & (SPAWN_F_DOMAIN_CAP | SPAWN_F_DOMAIN_LEND) == SPAWN_F_DOMAIN_LEND
        {
            return Err(e);
        }
        Ok(())
    }

    /// Decode the fixed prefix from the request copy, as long as its minor has it.
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        let b: [u8; SPAWN_REQ_SIZE] = crate::fixed::fields(b, &SPAWN_REQ_FIXED)?;
        let u32_at = |at: usize| u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
        let u64_at = |at: usize| (u32_at(at) as u64) | ((u32_at(at + 4) as u64) << 32);
        Some(Self {
            version: Header::from_word(u64_at(0)), flags: u32_at(8), nmoves: u32_at(12),
            domain_cap: u64_at(16), argc: u32_at(24), pers_bytes: u32_at(28),
            argv_bytes: u32_at(32), reserved32: u32_at(36),
            reserved: [u64_at(40), u64_at(48), u64_at(56)],
            page_limit: u64_at(64),
        })
    }

    /// The bytes of the fixed fields of this request's own minor: where its tails start, and how much of
    /// [`to_bytes`](Self::to_bytes) a writer puts back over it.
    pub fn fixed_len(&self) -> usize {
        crate::fixed::len(&SPAWN_REQ_FIXED, self.version.minor)
    }

    /// Encode the fixed prefix. The writer appends the three tails.
    pub fn to_bytes(self) -> [u8; SPAWN_REQ_SIZE] {
        let mut b = [0; SPAWN_REQ_SIZE];
        let mut put = |at: usize, bytes: &[u8]| b[at..at + bytes.len()].copy_from_slice(bytes);
        put(0, &self.version.to_word().to_le_bytes());
        put(8, &self.flags.to_le_bytes());
        put(12, &self.nmoves.to_le_bytes());
        put(16, &self.domain_cap.to_le_bytes());
        put(24, &self.argc.to_le_bytes());
        put(28, &self.pers_bytes.to_le_bytes());
        put(32, &self.argv_bytes.to_le_bytes());
        put(36, &self.reserved32.to_le_bytes());
        for (i, word) in self.reserved.iter().enumerate() {
            put(40 + i * 8, &word.to_le_bytes());
        }
        put(64, &self.page_limit.to_le_bytes());
        b
    }

    /// Check the tails decoded from the same contiguous copy, using the
    /// configured move and argument limits. Personality bytes are opaque.
    pub fn check_shape(&self, moves: &[Move], argv: &[u8], pers: &[u8], moves_max: usize, args_max: usize) -> Result<(), SpawnReqError> {
        self.check_header(moves_max, args_max)?;
        let e = Err(SpawnReqError::Invalid);
        if moves.len() != self.nmoves as usize || argv.len() != self.argv_bytes as usize
            || pers.len() != self.pers_bytes as usize || count_cstrs(argv) != Some(self.argc as usize)
        {
            return e;
        }
        for (i, m) in moves.iter().enumerate() {
            if !m.valid() || moves[..i].iter().any(|o| o.role == m.role) {
                return e;
            }
        }
        Ok(())
    }
}

/// How many NUL-terminated strings `blob` holds, or `None` if it is not a
/// sequence of them (empty strings are allowed; a missing final NUL is not).
pub fn count_cstrs(blob: &[u8]) -> Option<usize> {
    if blob.is_empty() {
        return Some(0);
    }
    if *blob.last()? != 0 {
        return None;
    }
    Some(blob.iter().filter(|&&b| b == 0).count())
}

/// Write the space-separated console arguments to `out` as NUL-terminated
/// strings, falling back to the image name when there are no words. Returns
/// (bytes, count), or `None` if the strings do not fit or contain a NUL.
pub fn console_argv(path: &[u8], args: &[u8], out: &mut [u8]) -> Option<(usize, usize)> {
    let (mut al, mut argc) = (0usize, 0usize);
    let name = path.rsplit(|&b| b == b'/').next().unwrap_or(path);
    let mut words = args.split(|&b| b == b' ').filter(|w| !w.is_empty()).peekable();
    let only_name = [name];
    let list: &mut dyn Iterator<Item = &[u8]> =
        if words.peek().is_some() { &mut words } else { &mut only_name.into_iter() };
    for w in list {
        let end = al.checked_add(w.len())?.checked_add(1)?;
        if end > out.len() || w.contains(&0) {
            return None;
        }
        out[al..end - 1].copy_from_slice(w);
        out[end - 1] = 0;
        al = end;
        argc = argc.checked_add(1)?;
    }
    Some((al, argc))
}

// ── The startup block ───────────────────────────────────────────────────────

/// `StartupBlock::magic`: `"KSB3"` read as a little-endian `u32`. It tells a
/// block from whatever else `a1` could point at; the header versions it.
pub const STARTUP_MAGIC: u32 = u32::from_le_bytes(*b"KSB3");
/// `StartupBlock`'s major ([`crate::version`]).
pub const STARTUP_MAJOR: u16 = 3;
/// `StartupBlock`'s minor.
pub const STARTUP_MINOR: u16 = 0;
/// The oldest minor a reader of this ABI takes.
pub const STARTUP_MIN_MINOR: u16 = 0;
/// The bytes of the fields of [`STARTUP_MIN_MINOR`]: a number, since [`STARTUP_BLOCK_SIZE`] grows with a later minor.
pub const STARTUP_MIN_SIZE: usize = 64;
/// The bytes of the fixed fields of each minor: one that adds a field adds its size here.
const STARTUP_FIXED: [usize; STARTUP_MINOR as usize + 1] = [STARTUP_MIN_SIZE];
const _: () = assert!(STARTUP_FIXED[STARTUP_MINOR as usize] == STARTUP_BLOCK_SIZE);
/// Block flag bits a reader must know: it refuses a block with one it does not.
/// An unknown bit outside this range is skipped.
pub const STARTUP_F_REQUIRED: u32 = 0xffff_0000;
/// The spawn flags a child's block carries; the others are the spawner's.
pub const STARTUP_F_KNOWN: u32 = SPAWN_F_CONSOLE_IN;
/// [`RoleEntry::flags`]: a child that cannot read this entry must not run.
pub const ROLE_F_REQUIRED: u8 = 1;
/// How many different roles this ABI names: a reader with this many slots
/// keeps every entry it knows, however many the block counts.
pub const STARTUP_ROLES: usize = 5 + ROLE_GRANTS as usize;
/// Header of an empty startup region. A writer sets `size` to include its tails.
pub const STARTUP_VERSION: Header = Header::new(STARTUP_MAJOR, STARTUP_MINOR, STARTUP_BLOCK_SIZE);

/// Bytes in the kernel-provided seed at native image entry.
pub const START_SEED_BYTES: usize = 16;
/// Bit zero of the seed address records whether the pool was seeded at draw time.
pub const START_SEED_STRONG: usize = 1;

/// Writable slot on the initial user stack. The strength bit lives in the register word.
#[repr(C, align(16))]
pub struct StartSeedSlot {
    /// Seed material the process copies and then wipes at startup.
    pub bytes: [u8; START_SEED_BYTES],
}

const _: () = assert!(core::mem::size_of::<StartSeedSlot>() == START_SEED_BYTES);
const _: () = assert!(core::mem::align_of::<StartSeedSlot>() == 16);

/// One entry of the counted startup role tail, searched by its role word.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RoleEntry {
    /// Capability word in the child's table, zero for the console alone.
    pub handle: u64,
    /// [`Role::word`].
    pub role: u16,
    /// [`Shape::word`].
    pub shape: u8,
    /// [`ROLE_F_REQUIRED`] or zero.
    pub flags: u8,
    /// Zero.
    pub pad: [u8; 4],
    /// The byte of a lent file where the child's first read or write lands:
    /// where the spawner stood in it. The kernel moves the open file there
    /// before the child runs, so a child that never reads this word begins
    /// there too; one that keeps its own place starts it here. Not authority:
    /// the child may use any byte its handle allows. Zero leaves the file
    /// where it stands, and is all that is not a file has.
    pub at: u64,
}

impl RoleEntry {
    /// An unused slot ([`ROLE_NONE`]).
    pub const EMPTY: Self = Self { handle: 0, role: ROLE_NONE, shape: SHAPE_BYTES, flags: 0, pad: [0; 4], at: 0 };

    /// Lend `handle` as `role`, bytes.
    pub const fn new(role: Role, handle: u64) -> Self {
        Self { handle, role: role.word(), ..Self::EMPTY }
    }

    /// The role of this entry.
    pub const fn role(&self) -> Option<Role> {
        Role::from_word(self.role)
    }

    /// Does this ABI name everything the entry says, its handle aside?
    fn known(&self) -> bool {
        self.role().is_some() && Shape::from_word(self.shape).is_some()
            && self.flags & !ROLE_F_REQUIRED == 0 && self.pad == [0; 4]
    }

    fn valid(&self) -> bool {
        self.known() && CapHandle::from_wire(self.handle).is_some() && match self.role() {
            None => false,
            Some(Role::Console) => self.shape == SHAPE_BYTES && self.handle == 0 && self.at == 0,
            Some(role) => self.handle != 0 && start_ok(role, self.handle, self.at),
        }
    }

    /// Decode one entry from its wire bytes.
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        Some(Self {
            handle: u64::from_le_bytes(b.get(..8)?.try_into().ok()?),
            role: u16::from_le_bytes(b.get(8..10)?.try_into().ok()?),
            shape: *b.get(10)?,
            flags: *b.get(11)?,
            pad: b.get(12..16)?.try_into().ok()?,
            at: u64::from_le_bytes(b.get(16..24)?.try_into().ok()?),
        })
    }

    /// Encode one entry in wire order.
    pub fn to_bytes(self) -> [u8; 24] {
        let mut b = [0; 24];
        b[..8].copy_from_slice(&self.handle.to_le_bytes());
        b[8..10].copy_from_slice(&self.role.to_le_bytes());
        b[10] = self.shape;
        b[11] = self.flags;
        b[12..16].copy_from_slice(&self.pad);
        b[16..].copy_from_slice(&self.at.to_le_bytes());
        b
    }
}

/// The entry of `role`, found by its word, wherever it sits.
pub fn role_entry(roles: &[RoleEntry], role: Role) -> Option<RoleEntry> {
    #[cfg(feature = "role-index-as-fd-canary")]
    {
        let i = role.word() as usize;
        return roles.get(i).copied().filter(|r| r.role == role.word());
    }
    #[cfg(not(feature = "role-index-as-fd-canary"))]
    roles.iter().copied().find(|r| r.role == role.word())
}

/// Set an entry in a caller's construction buffer, replacing its role or
/// using the first unused slot. Publish only the populated prefix.
pub fn role_set(roles: &mut [RoleEntry], entry: RoleEntry) -> bool {
    let at = roles.iter().position(|r| r.role == entry.role).or_else(|| roles.iter().position(|r| r.role == ROLE_NONE));
    match at {
        Some(i) => {
            roles[i] = entry;
            true
        }
        None => false,
    }
}

/// Fixed startup prefix, whose address is in `a1` (`x1`) at entry. The counted
/// roles, argv and opaque personality bytes follow in the same region.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StartupBlock {
    /// Version and total region size in bytes.
    pub version: Header,
    /// [`STARTUP_MAGIC`].
    pub magic: u32,
    /// [`STARTUP_F_KNOWN`] flags; [`STARTUP_F_REQUIRED`] says which a reader must know.
    pub flags: u32,
    /// Number of argv strings.
    pub argc: u32,
    /// Number of roles.
    pub nroles: u32,
    /// NUL-separated argv strings.
    pub argv: u64,
    /// Bytes at `argv`.
    pub argv_bytes: u32,
    /// Bytes at `pers`.
    pub pers_bytes: u32,
    /// Opaque compatibility data, zero for an empty tail.
    pub pers: u64,
    /// Address of the consecutive role entries, zero if empty.
    pub roles: u64,
    /// User virtual address of the vDSO, always nonzero: for an image that has no
    /// word of its own for it (`vdso::user_base`).
    pub vdso_base: u64,
}

/// Size of the fixed [`StartupBlock`] prefix in bytes.
pub const STARTUP_BLOCK_SIZE: usize = 64;
const _: () = assert!(core::mem::size_of::<RoleEntry>() == 24);
const _: () = assert!(core::mem::offset_of!(RoleEntry, handle) == 0);
const _: () = assert!(core::mem::offset_of!(RoleEntry, role) == 8);
const _: () = assert!(core::mem::offset_of!(RoleEntry, shape) == 10);
const _: () = assert!(core::mem::offset_of!(RoleEntry, flags) == 11);
const _: () = assert!(core::mem::offset_of!(RoleEntry, pad) == 12);
const _: () = assert!(core::mem::offset_of!(RoleEntry, at) == 16);
const _: () = assert!(core::mem::size_of::<StartupBlock>() == STARTUP_BLOCK_SIZE);
const _: () = assert!(core::mem::offset_of!(StartupBlock, magic) == 8);
const _: () = assert!(core::mem::offset_of!(StartupBlock, flags) == 12);
const _: () = assert!(core::mem::offset_of!(StartupBlock, argc) == 16);
const _: () = assert!(core::mem::offset_of!(StartupBlock, nroles) == 20);
const _: () = assert!(core::mem::offset_of!(StartupBlock, argv) == 24);
const _: () = assert!(core::mem::offset_of!(StartupBlock, argv_bytes) == 32);
const _: () = assert!(core::mem::offset_of!(StartupBlock, pers_bytes) == 36);
const _: () = assert!(core::mem::offset_of!(StartupBlock, pers) == 40);
const _: () = assert!(core::mem::offset_of!(StartupBlock, roles) == 48);
const _: () = assert!(core::mem::offset_of!(StartupBlock, vdso_base) == 56);

/// The startup region's byte size, before rounding to pages for allocation.
pub fn startup_size(nroles: usize, argv_bytes: usize, pers_bytes: usize) -> Option<usize> {
    let end = STARTUP_BLOCK_SIZE.checked_add(nroles.checked_mul(core::mem::size_of::<RoleEntry>())?)?
        .checked_add(argv_bytes)?.checked_add(pers_bytes)?;
    u32::try_from(end).ok()?;
    Some(end)
}

impl StartupBlock {
    /// The bytes of the region at `base` that starts with `prefix`, as its
    /// writer declared them. `None`: not a block this reader reads.
    pub fn region_len(prefix: &[u8], base: u64) -> Option<usize> {
        let b = Self::from_bytes(prefix)?;
        let ok = check(b.version, STARTUP_MAJOR, STARTUP_MIN_MINOR, STARTUP_MIN_SIZE).is_ok() && b.magic == STARTUP_MAGIC
            && base != 0 && base % 16 == 0 && base.checked_add(b.version.size as u64).is_some();
        ok.then_some(b.version.size as usize)
    }

    /// The `len` bytes at user address `ptr` of the `region` at `base`, past
    /// the fixed prefix. An empty tail is empty wherever it points.
    pub fn tail(region: &[u8], base: u64, ptr: u64, len: usize) -> Option<&[u8]> {
        if len == 0 {
            return Some(&[]);
        }
        let at = usize::try_from(ptr.checked_sub(base)?).ok()?;
        if at < STARTUP_MIN_SIZE {
            return None;
        }
        region.get(at..at.checked_add(len)?)
    }

    /// Read the block of this minor or a newer one from its whole `region`
    /// ([`region_len`](Self::region_len) bytes at `base`). An optional flag or
    /// role entry this ABI does not know is skipped, a required one refuses
    /// the block. The known entries go to the start of `roles`, and the
    /// returned block counts only those.
    pub fn read(region: &[u8], base: u64, roles: &mut [RoleEntry]) -> Option<Self> {
        let b = Self::from_bytes(region)?;
        if Self::region_len(region, base)? != region.len() || b.vdso_base == 0
            || b.flags & STARTUP_F_REQUIRED & !STARTUP_F_KNOWN != 0 || b.argc.checked_mul(8).is_none()
        {
            return None;
        }
        let entry = core::mem::size_of::<RoleEntry>();
        let raw = Self::tail(region, base, b.roles, (b.nroles as usize).checked_mul(entry)?)?;
        let argv = Self::tail(region, base, b.argv, b.argv_bytes as usize)?;
        Self::tail(region, base, b.pers, b.pers_bytes as usize)?;
        if count_cstrs(argv)? != b.argc as usize {
            return None;
        }
        let mut kept = 0;
        for e in raw.chunks_exact(entry) {
            let e = RoleEntry::from_bytes(e)?;
            if !e.known() {
                if e.flags & ROLE_F_REQUIRED != 0 {
                    return None;
                }
                continue;
            }
            if !e.valid() || roles[..kept].iter().any(|o| o.role == e.role) {
                return None;
            }
            *roles.get_mut(kept)? = e;
            kept += 1;
        }
        Some(Self { nroles: kept as u32, ..b })
    }

    /// Check the prefix a writer of this ABI lays out: the exact size, the
    /// tails in order and no flag it does not know.
    fn validate_header(&self, base: u64, moves_max: usize) -> bool {
        let nroles = self.nroles as usize;
        let Some(size) = startup_size(nroles, self.argv_bytes as usize, self.pers_bytes as usize) else { return false };
        if check(self.version, STARTUP_MAJOR, STARTUP_MIN_MINOR, STARTUP_MIN_SIZE).is_err()
            || self.magic != STARTUP_MAGIC || self.version.size as usize != size
            || self.vdso_base == 0 || self.flags & !STARTUP_F_KNOWN != 0
            || base == 0 || base % 16 != 0 || base.checked_add(size as u64).is_none()
            || nroles > moves_max || self.argc > self.argv_bytes || self.argc.checked_mul(8).is_none()
        {
            return false;
        }
        let roles_at = base + STARTUP_BLOCK_SIZE as u64;
        let argv_at = roles_at + (nroles * core::mem::size_of::<RoleEntry>()) as u64;
        let pers_at = argv_at + self.argv_bytes as u64;
        self.roles == if nroles == 0 { 0 } else { roles_at }
            && self.argv == if self.argv_bytes == 0 { 0 } else { argv_at }
            && self.pers == if self.pers_bytes == 0 { 0 } else { pers_at }
    }

    /// Check the prefix and role entries a writer of this ABI lays out at `base`.
    /// A reader takes more than this: [`read`](Self::read).
    pub fn validate(&self, base: u64, roles: &[RoleEntry], moves_max: usize) -> bool {
        self.validate_header(base, moves_max) && self.nroles as usize == roles.len()
            && roles.iter().enumerate().all(|(i, r)| r.valid() && !roles[..i].iter().any(|o| o.role == r.role))
    }

    fn to_bytes(self) -> [u8; STARTUP_BLOCK_SIZE] {
        let mut o = [0u8; STARTUP_BLOCK_SIZE];
        let mut put = |at: usize, b: &[u8]| o[at..at + b.len()].copy_from_slice(b);
        put(0, &self.version.to_word().to_le_bytes());
        put(8, &self.magic.to_le_bytes());
        put(12, &self.flags.to_le_bytes());
        put(16, &self.argc.to_le_bytes());
        put(20, &self.nroles.to_le_bytes());
        put(24, &self.argv.to_le_bytes());
        put(32, &self.argv_bytes.to_le_bytes());
        put(36, &self.pers_bytes.to_le_bytes());
        put(40, &self.pers.to_le_bytes());
        put(48, &self.roles.to_le_bytes());
        put(56, &self.vdso_base.to_le_bytes());
        o
    }

    /// Decode the fixed prefix of a startup block from its bytes, as long as its minor has it.
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        let b: [u8; STARTUP_BLOCK_SIZE] = crate::fixed::fields(b, &STARTUP_FIXED)?;
        let u32_at = |at: usize| u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
        let u64_at = |at: usize| (u32_at(at) as u64) | ((u32_at(at + 4) as u64) << 32);
        Some(Self {
            version: Header::from_word(u64_at(0)), magic: u32_at(8), flags: u32_at(12),
            argc: u32_at(16), nroles: u32_at(20), argv: u64_at(24), argv_bytes: u32_at(32),
            pers_bytes: u32_at(36), pers: u64_at(40), roles: u64_at(48), vdso_base: u64_at(56),
        })
    }
}

/// Lay out the prefix, consecutive roles, argv and opaque personality data
/// in `out`, mapped at `base` (16-byte aligned). Returns the bytes used, or `None` if the region or its contents are invalid.
#[allow(clippy::too_many_arguments, reason = "one parameter per startup-block field")]
pub fn layout_startup(
    out: &mut [u8], base: u64, argv: &[u8], argc: u32, pers: &[u8], flags: u32,
    roles: &[RoleEntry], vdso_base: u64, moves_max: usize,
) -> Option<usize> {
    let end = startup_size(roles.len(), argv.len(), pers.len())?;
    if end > out.len() || count_cstrs(argv)? != argc as usize {
        return None;
    }
    base.checked_add(end as u64)?;
    let argv_at = STARTUP_BLOCK_SIZE + roles.len() * core::mem::size_of::<RoleEntry>();
    let pers_at = argv_at + argv.len();
    let ptr = |at: usize, len: usize| if len == 0 { 0 } else { base + at as u64 };
    let block = StartupBlock {
        version: Header::new(STARTUP_MAJOR, STARTUP_MINOR, end), magic: STARTUP_MAGIC, flags,
        argc, nroles: roles.len() as u32, argv: ptr(argv_at, argv.len()), argv_bytes: argv.len() as u32,
        pers: ptr(pers_at, pers.len()), pers_bytes: pers.len() as u32,
        roles: ptr(STARTUP_BLOCK_SIZE, roles.len()), vdso_base,
    };
    if !block.validate(base, roles, moves_max) {
        return None;
    }
    out[..STARTUP_BLOCK_SIZE].copy_from_slice(&block.to_bytes());
    for (bytes, role) in out[STARTUP_BLOCK_SIZE..argv_at].chunks_exact_mut(core::mem::size_of::<RoleEntry>()).zip(roles) {
        bytes.copy_from_slice(&role.to_bytes());
    }
    out[argv_at..pers_at].copy_from_slice(argv);
    out[pers_at..end].copy_from_slice(pers);
    Some(end)
}

// ── LOG_CONSOLE_WAIT ──────────────────────────────────────────────────

/// `LOG_CONSOLE_WAIT` timeout: wait with no deadline.
pub const CONSOLE_WAIT_FOREVER: u64 = u64::MAX;

/// Terminal v2 read_event request header, used to identify an external input wait.
pub const TERMINAL_READ_EVENT: u64 = (0x5445_524du64 << 32) | (2 << 16) | 9;


// ── SYS_STOP ──────────────────────────────────────────────────────

/// `how`: ask the target to stop. Its interruptible waits end with `Interrupted`.
pub const KILL_REQUEST: u64 = 1;
/// `how`: stop the target at its next return to user mode (or wake). It ends
/// with the exit note `Stopped { forced, reason }`.
pub const KILL_FORCE: u64 = 2;
/// `flags`: the target and every descendant.
pub const KILL_SUBTREE: u64 = 1;
/// `flags`: the end of each Domain stopped, and of each one it starts meanwhile, takes back all it lent, as a revoke of every
/// capability it holds. The first extra result says if that is over, as the one of `SYS_CAP_REVOKE` does: `CAP_REVOKE_PENDING`
/// while one of them lives or something of it has not ended, 0 when all has, `STOP_LOANS_LEFT` when all has but for what one had closed. Ask again with the same words: a call that finds nobody
/// left answers 0 tasks told. Without the flag an end is a close, and what was lent stays with what it was lent from.
pub const STOP_WITHDRAW: u64 = 2;
/// The parent chain a caller is looked for in, at most this many steps up.
pub const KILL_MAX_ANCESTRY: usize = 8;

/// Why a task is asked to stop: `SYS_STOP`'s `a2`, kept in the target's stop
/// record and in the exit note a forced stop ends it with. Bits 0..16 are a
/// reason of the native table (1..=[`StopReason::LAST`]), bits 16..24 a tag
/// the caller chooses (the Linux personality puts the signal number there);
/// a word with anything else is refused.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct StopReason(u32);

impl StopReason {
    /// Someone at a console or a shell asked (`stop`, `^C`).
    pub const OPERATOR: Self = Self(1);
    /// A supervisor ends a component to restart or replace it.
    pub const SUPERVISOR: Self = Self(2);
    /// The system is going down.
    pub const SHUTDOWN: Self = Self(3);
    /// The task's parent ended and the task was started to die with it.
    pub const PARENT_ENDED: Self = Self(4);
    /// A grace period ran out; the original reason rides in the tag.
    pub const DEADLINE: Self = Self(5);
    /// The task held a resource it had to give back.
    pub const RESOURCE: Self = Self(6);
    /// A test ended it.
    pub const TEST: Self = Self(7);
    /// The highest reason of the table.
    pub const LAST: u16 = 7;

    const TAG_SHIFT: u32 = 16;

    /// The same reason with `tag` in its tag byte.
    #[inline(always)]
    pub const fn with_tag(self, tag: u8) -> Self {
        Self(self.0 & 0xffff | (tag as u32) << Self::TAG_SHIFT)
    }

    /// The reason of the table.
    #[inline(always)]
    pub const fn code(self) -> u16 {
        self.0 as u16
    }

    /// The caller's tag (0: none).
    #[inline(always)]
    pub const fn tag(self) -> u8 {
        (self.0 >> Self::TAG_SHIFT) as u8
    }

    /// The word `SYS_STOP` takes.
    #[inline(always)]
    pub const fn word(self) -> u32 {
        self.0
    }

    /// The reason a `SYS_STOP` word names: `None` for a reason outside the
    /// table or a bit above the tag.
    pub const fn from_word(w: u64) -> Option<Self> {
        let code = w & 0xffff;
        if w >> 24 != 0 || code == 0 || code > Self::LAST as u64 {
            return None;
        }
        Some(Self(w as u32))
    }
}

/// Are `SYS_STOP`'s words after the handle and the reason well formed: `how`
/// one of [`KILL_REQUEST`] / [`KILL_FORCE`], `flags` within [`KILL_SUBTREE`] and
/// [`STOP_WITHDRAW`],
/// and `a4` zero. `a4` is the grace deadline a stop will carry; until it has a
/// meaning a non-zero word is refused, so a program cannot come to depend on
/// it being ignored.
pub const fn stop_args_ok(how: u64, flags: u64, a4: u64) -> bool {
    let a4 = if cfg!(feature = "stop-a4-ignored-canary") { 0 } else { a4 };
    (how == KILL_REQUEST || how == KILL_FORCE) && flags & !(KILL_SUBTREE | STOP_WITHDRAW) == 0 && a4 == 0
}
