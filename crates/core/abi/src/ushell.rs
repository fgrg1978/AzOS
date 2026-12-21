// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The user shell's ABI: the `SYS_SPAWN_EX` request block (what a spawner
//! lends its child, by role), the startup block a spawned child receives (its
//! roles, by name, never by number), and the flag values of
//! `LOG_CONSOLE_WAIT` and `SYS_STOP`.
//!
//! Everything here is little-endian `repr(C)` with its size and offsets
//! asserted below, and pure: the kernel builds a startup block with
//! [`layout_startup`], `libsys` reads it back with [`StartupBlock::validate`],
//! and `tests/host/abi-tests` checks both against each other.

use crate::version::{check, Header};

// ── SYS_SPAWN_EX ──────────────────────────────────────────────────────

/// `SpawnReq`'s major ([`crate::version`]). An entry of the lend list names
/// the ROLE the child reads the handle by ([`Role`]), never a descriptor
/// number, and carries the [`Shape`] of what it lends.
pub const SPAWN_REQ_MAJOR: u16 = 1;
/// `SpawnReq`'s minor.
pub const SPAWN_REQ_MINOR: u16 = 0;
/// The oldest minor the kernel takes.
pub const SPAWN_REQ_MIN_MINOR: u16 = 0;
/// The bytes of the fields of [`SPAWN_REQ_MIN_MINOR`].
pub const SPAWN_REQ_MIN_SIZE: usize = SPAWN_REQ_SIZE;
/// The header a writer of this ABI fills in [`SpawnReq::version`].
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
/// warrant the `keys` interface's `login` op arms for its Domain when a
/// credential was admitted (`azos_syscall::keys`); the grant is spent by this
/// spawn, and the child's Domain (and every Domain beneath it) is owned by the
/// user's root (`owner_root`). Without a live grant the spawn is refused with
/// `Denied` and nothing starts.
pub const SPAWN_F_USER: u32 = 8;
/// `SpawnReq::flags`: put a handle to the child's Domain (`ty::DOMAIN`, `READ |
/// WRITE`) in the caller's table and write it to [`SpawnReq::domain_cap`]
/// before the child runs. It is a capability slot of the caller until the
/// caller closes it, so a spawner asks for one only when it will stop, narrow
/// or watch the child.
pub const SPAWN_F_DOMAIN_CAP: u32 = 16;
/// Every flag this kernel implements.
pub const SPAWN_F_KNOWN: u32 = SPAWN_F_DIE_WITH_PARENT | SPAWN_F_CONSOLE_IN | SPAWN_F_USER | SPAWN_F_DOMAIN_CAP;

/// Most entries in a lend list, and most roles a startup block carries.
pub const SPAWN_MAX_MOVES: usize = 8;
/// Roles a startup block describes.
pub const STARTUP_ROLES: usize = 8;
/// Most bytes of NUL-separated argv strings.
pub const SPAWN_ARGV_MAX: usize = 1024;
/// Most bytes of NUL-separated `KEY=VALUE` strings.
pub const SPAWN_ENV_MAX: usize = 1024;
/// Most argv strings.
pub const SPAWN_ARGC_MAX: usize = 16;
/// Most environment strings.
pub const SPAWN_ENVC_MAX: usize = 16;
/// Most bytes of the working directory, its NUL excluded.
pub const SPAWN_CWD_MAX: usize = 64;

// ── Roles ───────────────────────────────────────────────────────────────────

/// `Role` word of an empty startup slot.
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
/// `Role` word of [`Role::Grant`]`(0)`; `Grant(n)` is `ROLE_GRANT + n`.
pub const ROLE_GRANT: u16 = 0x10;
/// How many [`Role::Grant`] roles there are: `Grant(0)..Grant(ROLE_GRANTS)`.
pub const ROLE_GRANTS: u8 = 8;

/// What a handle is lent to a child AS. The child asks for a role by name;
/// nothing is numbered. The Linux personality alone turns roles into
/// descriptors (`In` 0, `Out` 1, `Log` 2, `Grant(n)` 3 + n).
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
    /// A directory the child works beneath: a `Cap<Dir>` the spawner minted
    /// for it (`NODE_SUBDIR`), lent with the rights it holds or fewer. The
    /// child reads it from its startup block; it is no descriptor and the
    /// Linux personality does not number it.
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

    /// The descriptor the Linux personality gives this role (`In` 0, `Out`
    /// 1, `Log` 2, `Grant(n)` 3 + n); `None` for the console, which is not a
    /// handle. The one place a role becomes a number.
    pub const fn linux_fd(self) -> Option<usize> {
        match self {
            Role::In => Some(0),
            Role::Out => Some(1),
            Role::Log => Some(2),
            Role::Console | Role::Dir => None,
            Role::Grant(n) => Some(3 + n as usize),
        }
    }

    /// The role the Linux personality lends descriptor `fd` as (the inverse
    /// of [`Role::linux_fd`]); `None` past `Grant(ROLE_GRANTS - 1)`.
    pub const fn from_linux_fd(fd: usize) -> Option<Self> {
        match fd {
            0 => Some(Role::In),
            1 => Some(Role::Out),
            2 => Some(Role::Log),
            _ if fd < 3 + ROLE_GRANTS as usize => Some(Role::Grant((fd - 3) as u8)),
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

/// `Move::kind`: a handle (a `Cap<File>`, moved; a pipe's `Cap<Shm>`, shared;
/// none for [`Role::Console`]).
pub const MOVE_KIND_HANDLE: u32 = 0;
/// `Move::kind`: a call capability on an endpoint (`Cap<Endpoint>`, `WRITE`,
/// badged, held with `TRANSFER` and without `READ`). It is moved, with the
/// call right alone, and the child's topology row must name the endpoint in
/// its `receives` list: otherwise the spawn is refused (`Denied`).
pub const MOVE_KIND_ENDPOINT: u32 = 1;
/// `Move::kind` flag, with [`MOVE_KIND_ENDPOINT`] only: offered, not
/// required. A child whose row does not receive the endpoint is started
/// without the role (the caller keeps the handle).
pub const MOVE_F_OFFER: u32 = 1 << 8;
/// The low byte of `Move::kind`: the kind of the entry.
pub const MOVE_KIND_MASK: u32 = 0xFF;

/// One lend-list entry: give the caller's `handle` to the child as `role`,
/// with rights `perms` (a subset of what the caller holds; 0 keeps them).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Move {
    /// [`Role::word`]: the role the child reads the handle by.
    pub role: u16,
    /// [`Shape::word`]: what flows through it.
    pub shape: u8,
    /// Zero.
    pub pad: u8,
    /// A `Cap<File>` descriptor the caller holds, a
    /// `Cap<Shm>` (a POSIX pipe's region: **shared** with the child, which
    /// gets a derived copy and a reference of its own, while the caller keeps
    /// its handle and its mapping); with [`MOVE_KIND_ENDPOINT`], a call
    /// capability on an endpoint; 0 with [`Role::Console`], which lends none.
    pub handle: u32,
    /// `CapPerms` bits the child gets; 0 = the caller's. An endpoint entry
    /// takes 0 or `WRITE`: the child gets the call right and nothing else.
    pub perms: u32,
    /// [`MOVE_KIND_HANDLE`] or [`MOVE_KIND_ENDPOINT`], with [`MOVE_F_OFFER`] on
    /// an endpoint entry.
    pub kind: u32,
}

impl Move {
    /// An entry that lends `handle` as `role`, bytes, the caller's rights.
    pub const fn handle(role: Role, handle: u32) -> Self {
        Self { role: role.word(), shape: SHAPE_BYTES, pad: 0, handle, perms: 0, kind: MOVE_KIND_HANDLE }
    }

    /// The entry that lends the console ([`Role::Console`]).
    pub const fn console() -> Self {
        Self::handle(Role::Console, 0)
    }

    /// An entry that hands the endpoint call right `handle` as `role`,
    /// `offered` or required.
    pub const fn endpoint(role: Role, handle: u32, offered: bool) -> Self {
        Self {
            role: role.word(),
            shape: SHAPE_BYTES,
            pad: 0,
            handle,
            perms: 0,
            kind: MOVE_KIND_ENDPOINT | if offered { MOVE_F_OFFER } else { 0 },
        }
    }

    /// The role this entry lends as.
    pub const fn role(&self) -> Option<Role> {
        Role::from_word(self.role)
    }

    /// Does this entry hand over an endpoint call capability?
    pub const fn is_endpoint(&self) -> bool {
        self.kind & MOVE_KIND_MASK == MOVE_KIND_ENDPOINT
    }

    /// Is this endpoint entry offered rather than required?
    pub const fn offered(&self) -> bool {
        self.kind & MOVE_F_OFFER != 0
    }

    /// Is `kind` one this kernel reads: a handle with no flag, or an
    /// endpoint, offered or not.
    const fn kind_known(&self) -> bool {
        self.kind == MOVE_KIND_HANDLE || self.kind == MOVE_KIND_ENDPOINT || self.kind == MOVE_KIND_ENDPOINT | MOVE_F_OFFER
    }
}

/// The `SYS_SPAWN_EX` request block.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SpawnReq {
    /// [`SPAWN_REQ_VERSION`]; the kernel checks it against
    /// [`SPAWN_REQ_MAJOR`], [`SPAWN_REQ_MIN_MINOR`] and [`SPAWN_REQ_MIN_SIZE`].
    pub version: Header,
    /// `SPAWN_F_*`.
    pub flags: u32,
    /// Strings at `argv_ptr`, at most [`SPAWN_ARGC_MAX`]; must match.
    pub argc: u32,
    /// NUL-separated argv strings (each ends with a NUL), or 0.
    pub argv_ptr: u64,
    /// Bytes at `argv_ptr`, at most [`SPAWN_ARGV_MAX`].
    pub argv_bytes: u32,
    /// Strings at `env_ptr`, at most [`SPAWN_ENVC_MAX`]; must match.
    pub envc: u32,
    /// NUL-separated `KEY=VALUE` strings, or 0.
    pub env_ptr: u64,
    /// Bytes at `env_ptr`, at most [`SPAWN_ENV_MAX`].
    pub env_bytes: u32,
    /// Entries used in `moves`.
    pub nmoves: u32,
    /// NUL-terminated working directory, or 0.
    pub cwd_ptr: u64,
    /// Zero in. With [`SPAWN_F_DOMAIN_CAP`], out: the handle of the child's
    /// Domain (`ty::DOMAIN`, `READ | WRITE`) when the spawn started a child,
    /// else 0. The kernel writes it
    /// before the child runs, so a block that asks must be writable memory: a
    /// read-only one is `Fault` and nothing is created.
    pub domain_cap: u32,
    /// Zero: a block that sets it is refused.
    pub reserved: u32,
    /// The lend list: at most one entry per role.
    pub moves: [Move; SPAWN_MAX_MOVES],
}

/// Size of [`SpawnReq`] in bytes.
pub const SPAWN_REQ_SIZE: usize = 192;
const _: () = assert!(core::mem::size_of::<Move>() == 16);
const _: () = assert!(core::mem::size_of::<SpawnReq>() == SPAWN_REQ_SIZE);
const _: () = assert!(core::mem::offset_of!(SpawnReq, flags) == 8);
const _: () = assert!(core::mem::offset_of!(SpawnReq, argv_ptr) == 16);
const _: () = assert!(core::mem::offset_of!(SpawnReq, env_ptr) == 32);
const _: () = assert!(core::mem::offset_of!(SpawnReq, cwd_ptr) == 48);
const _: () = assert!(core::mem::offset_of!(SpawnReq, nmoves) == 44);
/// Byte offset of [`SpawnReq::domain_cap`], the one word the kernel writes back.
pub const SPAWN_REQ_DOMAIN_CAP_OFFSET: usize = 56;
const _: () = assert!(core::mem::offset_of!(SpawnReq, domain_cap) == SPAWN_REQ_DOMAIN_CAP_OFFSET);
const _: () = assert!(core::mem::offset_of!(SpawnReq, moves) == 64);

/// Why a [`SpawnReq`] is malformed, before any handle or file is looked at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpawnReqError {
    /// A version header this ABI does not read, the reserved word set,
    /// flags, a count over its limit, a role this ABI does not
    /// have, a role named twice, a shape it does not have, padding not zero,
    /// an entry kind this version does not have (or an endpoint entry
    /// lending the console or asking for more than the call right), a
    /// console entry with a handle or rights, or any other role without a
    /// handle: `Invalid`.
    Invalid,
}

impl SpawnReq {
    /// Check everything that does not need user memory or a capability table.
    pub fn check_shape(&self) -> Result<(), SpawnReqError> {
        let e = Err(SpawnReqError::Invalid);
        if check(self.version, SPAWN_REQ_MAJOR, SPAWN_REQ_MIN_MINOR, SPAWN_REQ_MIN_SIZE).is_err()
            || self.domain_cap != 0
            || self.reserved != 0
        {
            return e;
        }
        if self.flags & !SPAWN_F_KNOWN != 0 {
            return e;
        }
        if self.argv_bytes as usize > SPAWN_ARGV_MAX || self.argc as usize > SPAWN_ARGC_MAX
            || self.env_bytes as usize > SPAWN_ENV_MAX || self.envc as usize > SPAWN_ENVC_MAX
        {
            return e;
        }
        if (self.argv_ptr == 0) != (self.argv_bytes == 0) || (self.env_ptr == 0) != (self.env_bytes == 0) {
            return e;
        }
        let n = self.nmoves as usize;
        if n > SPAWN_MAX_MOVES {
            return e;
        }
        for (i, m) in self.moves[..n].iter().enumerate() {
            let Some(role) = m.role() else { return e };
            if m.pad != 0 || Shape::from_word(m.shape).is_none() || !m.kind_known()
                || m.perms > crate::cap::CapPerms::ALL.bits() as u32
            {
                return e;
            }
            let console = role == Role::Console;
            if console != (m.handle == 0) || (console && (m.perms != 0 || m.is_endpoint())) {
                return e;
            }
            if m.is_endpoint() && m.perms != 0 && m.perms != crate::cap::CapPerms::WRITE.bits() as u32 {
                return e;
            }
            if role == Role::Dir && (m.is_endpoint() || m.perms & !(crate::cap::CapPerms::RW.bits() as u32) != 0) {
                return e;
            }
            if self.moves[..i].iter().any(|o| o.role == m.role) {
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

/// The argument block of a console program the kernel starts
/// (`SYS_SPAWN_EX` by the component manager, `console_mode::console_start`):
/// `args` (words separated by spaces, argv[0] first), or the image's name
/// (the last component of `path`) alone when `args` has no word. Words that
/// no longer fit [`SPAWN_ARGV_MAX`] are dropped, never cut. Returns the NUL-
/// separated strings, their length and their count.
pub fn console_argv(path: &[u8], args: &[u8]) -> ([u8; SPAWN_ARGV_MAX], usize, usize) {
    let mut argv = [0u8; SPAWN_ARGV_MAX];
    let (mut al, mut argc) = (0usize, 0usize);
    let name = path.rsplit(|&b| b == b'/').next().unwrap_or(path);
    let mut words = args.split(|&b| b == b' ').filter(|w| !w.is_empty()).peekable();
    let only_name = [name];
    let list: &mut dyn Iterator<Item = &[u8]> =
        if words.peek().is_some() { &mut words } else { &mut only_name.into_iter() };
    for w in list {
        if al + w.len() + 1 <= argv.len() {
            argv[al..al + w.len()].copy_from_slice(w);
            al += w.len() + 1;
            argc += 1;
        }
    }
    (argv, al, argc)
}

// ── The startup block ───────────────────────────────────────────────────────

/// `StartupBlock::magic`: `"KSB2"` read as a little-endian `u32`. It tells a
/// block from whatever else `a1` could point at; the header versions it.
pub const STARTUP_MAGIC: u32 = u32::from_le_bytes(*b"KSB2");
/// `StartupBlock`'s major ([`crate::version`]).
pub const STARTUP_MAJOR: u16 = 1;
/// `StartupBlock`'s minor.
pub const STARTUP_MINOR: u16 = 0;
/// The oldest minor a reader of this ABI takes.
pub const STARTUP_MIN_MINOR: u16 = 0;
/// The bytes of the fields of [`STARTUP_MIN_MINOR`].
pub const STARTUP_MIN_SIZE: usize = STARTUP_BLOCK_SIZE;
/// The header the kernel writes in [`StartupBlock::version`].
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

/// One role of a startup block: what the spawner lent the child as `role`.
/// A slot's POSITION means nothing; the child finds a role by its word.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RoleEntry {
    /// [`Role::word`], or [`ROLE_NONE`] for an empty slot.
    pub role: u16,
    /// [`Shape::word`].
    pub shape: u8,
    /// Zero.
    pub pad: u8,
    /// A capability handle in the child's own table; 0 for [`Role::Console`],
    /// which lends none. Two roles naming one handle alias it (`2>&1`).
    pub handle: u32,
}

impl RoleEntry {
    /// The slot `role` lends `handle` as, bytes.
    pub const fn new(role: Role, handle: u32) -> Self {
        Self { role: role.word(), shape: SHAPE_BYTES, pad: 0, handle }
    }

    /// The role of this slot (`None` for an empty one).
    pub const fn role(&self) -> Option<Role> {
        Role::from_word(self.role)
    }

    /// Is this slot one this ABI version wrote: empty, or a known role with a
    /// known shape, no padding, and a handle exactly when the role carries one.
    const fn valid(&self) -> bool {
        if self.pad != 0 {
            return false;
        }
        match Role::from_word(self.role) {
            None => self.role == ROLE_NONE && self.shape == 0 && self.handle == 0,
            Some(Role::Console) => self.shape == SHAPE_BYTES && self.handle == 0,
            Some(_) => Shape::from_word(self.shape).is_some() && self.handle != 0,
        }
    }
}

/// The slot of `role` in `roles`, found by its word, wherever it sits.
pub fn role_entry(roles: &[RoleEntry; STARTUP_ROLES], role: Role) -> Option<RoleEntry> {
    // `role-index-as-fd-canary`: the slot is read by the role's word as if
    // the kernel laid the roles out in order, which it does not promise.
    #[cfg(feature = "role-index-as-fd-canary")]
    {
        let i = role.word() as usize;
        return if i < STARTUP_ROLES && roles[i].role == role.word() { Some(roles[i]) } else { None };
    }
    #[cfg(not(feature = "role-index-as-fd-canary"))]
    roles.iter().copied().find(|r| r.role == role.word())
}

/// Put `entry` in `roles`: over the slot that already holds its role, else in
/// the first empty one. `false` when every slot is taken by another role.
pub fn role_set(roles: &mut [RoleEntry; STARTUP_ROLES], entry: RoleEntry) -> bool {
    let at = roles.iter().position(|r| r.role == entry.role).or_else(|| roles.iter().position(|r| r.role == ROLE_NONE));
    match at {
        Some(i) => {
            roles[i] = entry;
            true
        }
        None => false,
    }
}

/// What a child spawned by `SYS_SPAWN_EX` receives: its address is in `a1`
/// (`x1`) at the image's entry point. The strings it points at sit beside it
/// at the top of the child's stack.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StartupBlock {
    /// [`STARTUP_VERSION`]; a reader checks it against [`STARTUP_MAJOR`],
    /// [`STARTUP_MIN_MINOR`] and [`STARTUP_MIN_SIZE`].
    pub version: Header,
    /// [`STARTUP_MAGIC`].
    pub magic: u32,
    /// The request's `SPAWN_F_*` flags.
    pub flags: u32,
    /// argv strings.
    pub argc: u32,
    /// Environment strings.
    pub envc: u32,
    /// NUL-separated argv strings.
    pub argv: u64,
    /// Bytes at `argv`.
    pub argv_bytes: u32,
    /// Bytes at `env`.
    pub env_bytes: u32,
    /// NUL-separated `KEY=VALUE` strings.
    pub env: u64,
    /// The working directory (NUL-terminated), or 0.
    pub cwd: u64,
    /// Bytes of the working directory, NUL excluded.
    pub cwd_bytes: u32,
    /// Zero.
    pub reserved: u32,
    /// The roles lent, in no promised order; empty slots are [`ROLE_NONE`].
    pub roles: [RoleEntry; STARTUP_ROLES],
}

/// Size of [`StartupBlock`] in bytes.
pub const STARTUP_BLOCK_SIZE: usize = 128;
const _: () = assert!(core::mem::size_of::<RoleEntry>() == 8);
const _: () = assert!(core::mem::size_of::<StartupBlock>() == STARTUP_BLOCK_SIZE);
const _: () = assert!(core::mem::offset_of!(StartupBlock, magic) == 8);
const _: () = assert!(core::mem::offset_of!(StartupBlock, flags) == 12);
const _: () = assert!(core::mem::offset_of!(StartupBlock, argc) == 16);
const _: () = assert!(core::mem::offset_of!(StartupBlock, argv) == 24);
const _: () = assert!(core::mem::offset_of!(StartupBlock, argv_bytes) == 32);
const _: () = assert!(core::mem::offset_of!(StartupBlock, env) == 40);
const _: () = assert!(core::mem::offset_of!(StartupBlock, cwd) == 48);
const _: () = assert!(core::mem::offset_of!(StartupBlock, cwd_bytes) == 56);
const _: () = assert!(core::mem::offset_of!(StartupBlock, roles) == 64);

impl StartupBlock {
    /// Is this a block this ABI reads? Checks the header (a newer minor's tail
    /// is not read), the magic, the roles and the limits; the pointers are the
    /// kernel's to have made right.
    pub fn validate(&self) -> bool {
        check(self.version, STARTUP_MAJOR, STARTUP_MIN_MINOR, STARTUP_MIN_SIZE).is_ok()
            && self.magic == STARTUP_MAGIC
            && self.reserved == 0
            && self.argc as usize <= SPAWN_ARGC_MAX
            && self.envc as usize <= SPAWN_ENVC_MAX
            && self.argv_bytes as usize <= SPAWN_ARGV_MAX
            && self.env_bytes as usize <= SPAWN_ENV_MAX
            && self.cwd_bytes as usize <= SPAWN_CWD_MAX
            && self.roles.iter().all(|r| r.valid())
            && self.roles.iter().enumerate().all(|(i, r)| r.role == ROLE_NONE || !self.roles[..i].iter().any(|o| o.role == r.role))
    }

    /// The slot of `role`, by its word ([`role_entry`]).
    pub fn role(&self, role: Role) -> Option<RoleEntry> {
        role_entry(&self.roles, role)
    }

    fn to_bytes(self) -> [u8; STARTUP_BLOCK_SIZE] {
        let mut o = [0u8; STARTUP_BLOCK_SIZE];
        let mut put = |at: usize, b: &[u8]| o[at..at + b.len()].copy_from_slice(b);
        put(0, &self.version.to_word().to_le_bytes());
        put(8, &self.magic.to_le_bytes());
        put(12, &self.flags.to_le_bytes());
        put(16, &self.argc.to_le_bytes());
        put(20, &self.envc.to_le_bytes());
        put(24, &self.argv.to_le_bytes());
        put(32, &self.argv_bytes.to_le_bytes());
        put(36, &self.env_bytes.to_le_bytes());
        put(40, &self.env.to_le_bytes());
        put(48, &self.cwd.to_le_bytes());
        put(56, &self.cwd_bytes.to_le_bytes());
        put(60, &self.reserved.to_le_bytes());
        for (i, r) in self.roles.iter().enumerate() {
            put(64 + 8 * i, &r.role.to_le_bytes());
            put(66 + 8 * i, &[r.shape, r.pad]);
            put(68 + 8 * i, &r.handle.to_le_bytes());
        }
        o
    }

    /// Decode a block from its bytes (the inverse of what [`layout_startup`]
    /// writes): the fields this ABI knows, whatever a newer minor adds after
    /// them. `None` if `b` is shorter than they are.
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < STARTUP_BLOCK_SIZE {
            return None;
        }
        let u32_at = |at: usize| u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
        let u64_at = |at: usize| (u32_at(at) as u64) | ((u32_at(at + 4) as u64) << 32);
        let mut roles = [RoleEntry::default(); STARTUP_ROLES];
        for (i, r) in roles.iter_mut().enumerate() {
            let at = 64 + 8 * i;
            *r = RoleEntry { role: u16::from_le_bytes([b[at], b[at + 1]]), shape: b[at + 2], pad: b[at + 3], handle: u32_at(at + 4) };
        }
        Some(Self {
            version: Header::from_word(u64_at(0)),
            magic: u32_at(8),
            flags: u32_at(12),
            argc: u32_at(16),
            envc: u32_at(20),
            argv: u64_at(24),
            argv_bytes: u32_at(32),
            env_bytes: u32_at(36),
            env: u64_at(40),
            cwd: u64_at(48),
            cwd_bytes: u32_at(56),
            reserved: u32_at(60),
            roles,
        })
    }
}

/// Lay out a startup block and its strings in `out`, which is mapped at user
/// address `base` (16-byte aligned). Order: the block first, then argv, env,
/// and the cwd with its NUL, each 8-byte aligned. Returns the bytes used, or
/// `None` if they do not fit, `base` is misaligned, or a blob is not a
/// sequence of NUL-terminated strings matching its count.
#[allow(clippy::too_many_arguments, reason = "one parameter per startup-block field")]
pub fn layout_startup(
    out: &mut [u8],
    base: u64,
    argv: &[u8],
    argc: u32,
    env: &[u8],
    envc: u32,
    cwd: &[u8],
    flags: u32,
    roles: &[RoleEntry; STARTUP_ROLES],
) -> Option<usize> {
    if base % 16 != 0 || cwd.len() > SPAWN_CWD_MAX || cwd.contains(&0) {
        return None;
    }
    if count_cstrs(argv)? != argc as usize || count_cstrs(env)? != envc as usize {
        return None;
    }
    let align8 = |n: usize| (n + 7) & !7;
    let argv_at = STARTUP_BLOCK_SIZE;
    let env_at = align8(argv_at + argv.len());
    let cwd_at = align8(env_at + env.len());
    let end = if cwd.is_empty() { cwd_at } else { cwd_at + cwd.len() + 1 };
    if end > out.len() {
        return None;
    }
    let ptr = |at: usize, len: usize| if len == 0 { 0 } else { base + at as u64 };
    let block = StartupBlock {
        version: STARTUP_VERSION,
        magic: STARTUP_MAGIC,
        reserved: 0,
        argc,
        envc,
        argv: ptr(argv_at, argv.len()),
        argv_bytes: argv.len() as u32,
        env_bytes: env.len() as u32,
        env: ptr(env_at, env.len()),
        cwd: ptr(cwd_at, cwd.len()),
        cwd_bytes: cwd.len() as u32,
        flags,
        roles: *roles,
    };
    out[..end].fill(0);
    out[..STARTUP_BLOCK_SIZE].copy_from_slice(&block.to_bytes());
    out[argv_at..argv_at + argv.len()].copy_from_slice(argv);
    out[env_at..env_at + env.len()].copy_from_slice(env);
    if !cwd.is_empty() {
        out[cwd_at..cwd_at + cwd.len()].copy_from_slice(cwd);
    }
    Some(end)
}

// ── LOG_CONSOLE_WAIT ──────────────────────────────────────────────────

/// `LOG_CONSOLE_WAIT` timeout: wait with no deadline.
pub const CONSOLE_WAIT_FOREVER: u64 = u64::MAX;

// ── SYS_STOP ──────────────────────────────────────────────────────

/// `how`: ask the target to stop. Its interruptible waits end with `Interrupted`.
pub const KILL_REQUEST: u64 = 1;
/// `how`: stop the target at its next return to user mode (or wake). It ends
/// with the exit note `Stopped { forced, reason }`.
pub const KILL_FORCE: u64 = 2;
/// `flags`: the target and every descendant.
pub const KILL_SUBTREE: u64 = 1;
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
/// one of [`KILL_REQUEST`] / [`KILL_FORCE`], `flags` within [`KILL_SUBTREE`],
/// and `a4` zero. `a4` is the grace deadline a stop will carry; until it has a
/// meaning a non-zero word is refused, so a program cannot come to depend on
/// it being ignored.
pub const fn stop_args_ok(how: u64, flags: u64, a4: u64) -> bool {
    let a4 = if cfg!(feature = "stop-a4-ignored-canary") { 0 } else { a4 };
    (how == KILL_REQUEST || how == KILL_FORCE) && flags & !KILL_SUBTREE == 0 && a4 == 0
}
