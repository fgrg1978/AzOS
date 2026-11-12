// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The user shell's ABI: the `SYS_SPAWN_EX` request block,
//! the startup block a spawned child receives, and the flag values of
//! `LOG_CONSOLE_WAIT` and `SYS_STOP`.
//!
//! Everything here is little-endian `repr(C)` with its size and offsets
//! asserted below, and pure: the kernel builds a startup block with
//! [`layout_startup`], `libsys` reads it back with [`StartupBlock::validate`],
//! and `tests/host/abi-tests` checks both against each other.

// ── SYS_SPAWN_EX ──────────────────────────────────────────────────────

/// The one `SpawnReq` version this kernel accepts. Version 2: a move-list
/// entry says what it hands over ([`Move::kind`]). Version 3: the block is
/// in/out for a request with [`SPAWN_F_DOMAIN_CAP`]: the kernel writes
/// the child's Domain handle into [`SpawnReq::domain_cap`].
pub const SPAWN_REQ_VERSION: u32 = 3;

/// `SpawnReq::flags`: when the caller exits, the kernel force-stops this child
/// ([`StopReason::PARENT_ENDED`]) by the same path `SYS_STOP` takes.
pub const SPAWN_F_DIE_WITH_PARENT: u32 = 1;
/// `SpawnReq::flags`: reserved for mapping the per-task vDSO page
/// (the stop word) before release. Not implemented: refused with `Invalid`.
pub const SPAWN_F_MAP_TASK_PAGE: u32 = 2;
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
/// or watch the child. Without Kconfig `DOMAIN_CAP` the word is written 0.
pub const SPAWN_F_DOMAIN_CAP: u32 = 16;
/// Every flag this kernel implements.
pub const SPAWN_F_KNOWN: u32 = SPAWN_F_DIE_WITH_PARENT | SPAWN_F_CONSOLE_IN | SPAWN_F_USER | SPAWN_F_DOMAIN_CAP;

/// `Move::handle` value meaning "the child's fd is the console". It moves
/// nothing.
pub const MOVE_CONSOLE: u32 = 0xFFFF_FFFF;

/// Most entries in a move list, and the number of child fds (0..=7).
pub const SPAWN_MAX_MOVES: usize = 8;
/// Child fds a startup block describes.
pub const STARTUP_FDS: usize = 8;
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

/// `Move::kind`: a descriptor (a `Cap<File>`, a pipe's `Cap<Shm>` or
/// [`MOVE_CONSOLE`]).
pub const MOVE_KIND_FD: u32 = 0;
/// `Move::kind`: a call capability on an endpoint (`Cap<Endpoint>`, `WRITE`,
/// badged, held with `TRANSFER` and without `READ`). It is moved, with the
/// call right alone, and the child's topology row must name the endpoint in
/// its `receives` list: otherwise the spawn is refused (`Denied`).
pub const MOVE_KIND_ENDPOINT: u32 = 1;
/// `Move::kind` flag, with [`MOVE_KIND_ENDPOINT`] only: offered, not
/// required. A child whose row does not receive the endpoint is started
/// without it (the fd is closed, the caller keeps the handle).
pub const MOVE_F_OFFER: u32 = 1 << 8;
/// The low byte of `Move::kind`: the kind of the entry.
pub const MOVE_KIND_MASK: u32 = 0xFF;

/// One move-list entry: give the caller's `handle` to the child as `child_fd`
/// with rights `perms` (a subset of what the caller holds; 0 keeps them).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Move {
    /// The child's fd, 0..=7.
    pub child_fd: u32,
    /// A `Cap<File>` descriptor the caller holds, a
    /// `Cap<Shm>` (a POSIX pipe's region: **shared** with the child, which
    /// gets a derived copy and a reference of its own, while the caller keeps
    /// its handle and its mapping), or [`MOVE_CONSOLE`]; with
    /// [`MOVE_KIND_ENDPOINT`], a call capability on an endpoint.
    pub handle: u32,
    /// `CapPerms` bits the child gets; 0 = the caller's. An endpoint entry
    /// takes 0 or `WRITE`: the child gets the call right and nothing else.
    pub perms: u32,
    /// [`MOVE_KIND_FD`] or [`MOVE_KIND_ENDPOINT`], with [`MOVE_F_OFFER`] on
    /// an endpoint entry.
    pub kind: u32,
}

impl Move {
    /// Does this entry hand over an endpoint call capability?
    pub const fn is_endpoint(&self) -> bool {
        self.kind & MOVE_KIND_MASK == MOVE_KIND_ENDPOINT
    }

    /// Is this endpoint entry offered rather than required?
    pub const fn offered(&self) -> bool {
        self.kind & MOVE_F_OFFER != 0
    }

    /// Is `kind` one this kernel reads: a descriptor with no flag, or an
    /// endpoint, offered or not.
    const fn kind_known(&self) -> bool {
        self.kind == MOVE_KIND_FD || self.kind == MOVE_KIND_ENDPOINT || self.kind == MOVE_KIND_ENDPOINT | MOVE_F_OFFER
    }
}

/// The `SYS_SPAWN_EX` request block (version 3).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SpawnReq {
    /// [`SPAWN_REQ_VERSION`].
    pub version: u32,
    /// `SPAWN_F_*`.
    pub flags: u32,
    /// NUL-separated argv strings (each ends with a NUL), or 0.
    pub argv_ptr: u64,
    /// Bytes at `argv_ptr`, at most [`SPAWN_ARGV_MAX`].
    pub argv_bytes: u32,
    /// Strings at `argv_ptr`, at most [`SPAWN_ARGC_MAX`]; must match.
    pub argc: u32,
    /// NUL-separated `KEY=VALUE` strings, or 0.
    pub env_ptr: u64,
    /// Bytes at `env_ptr`, at most [`SPAWN_ENV_MAX`].
    pub env_bytes: u32,
    /// Strings at `env_ptr`, at most [`SPAWN_ENVC_MAX`]; must match.
    pub envc: u32,
    /// NUL-terminated working directory, or 0.
    pub cwd_ptr: u64,
    /// Entries used in `moves`.
    pub nmoves: u32,
    /// Zero in. With [`SPAWN_F_DOMAIN_CAP`], out: the handle of the child's
    /// Domain (`ty::DOMAIN`, `READ | WRITE`) when the spawn started a child
    /// and the kernel has Kconfig DOMAIN_CAP, else 0. The kernel writes it
    /// before the child runs, so a block that asks must be writable memory: a
    /// read-only one is `Fault` and nothing is created.
    pub domain_cap: u32,
    /// The move list.
    pub moves: [Move; SPAWN_MAX_MOVES],
}

/// Size of [`SpawnReq`] in bytes.
pub const SPAWN_REQ_SIZE: usize = 184;
const _: () = assert!(core::mem::size_of::<Move>() == 16);
const _: () = assert!(core::mem::size_of::<SpawnReq>() == SPAWN_REQ_SIZE);
const _: () = assert!(core::mem::offset_of!(SpawnReq, argv_ptr) == 8);
const _: () = assert!(core::mem::offset_of!(SpawnReq, env_ptr) == 24);
const _: () = assert!(core::mem::offset_of!(SpawnReq, cwd_ptr) == 40);
const _: () = assert!(core::mem::offset_of!(SpawnReq, nmoves) == 48);
/// Byte offset of [`SpawnReq::domain_cap`], the one word the kernel writes back.
pub const SPAWN_REQ_DOMAIN_CAP_OFFSET: usize = 52;
const _: () = assert!(core::mem::offset_of!(SpawnReq, domain_cap) == SPAWN_REQ_DOMAIN_CAP_OFFSET);
const _: () = assert!(core::mem::offset_of!(SpawnReq, moves) == 56);

/// Why a [`SpawnReq`] is malformed, before any handle or file is looked at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpawnReqError {
    /// Version, flags, a count over its limit, a fd out of range, a fd named
    /// twice, an entry kind this version does not have (or an endpoint entry
    /// naming the console or asking for more than the call right), or padding
    /// not zero: `Invalid`.
    Invalid,
}

impl SpawnReq {
    /// Check everything that does not need user memory or a capability table.
    pub fn check_shape(&self) -> Result<(), SpawnReqError> {
        let e = Err(SpawnReqError::Invalid);
        if self.version != SPAWN_REQ_VERSION || self.domain_cap != 0 {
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
        let mut seen = 0u32;
        for m in &self.moves[..n] {
            if m.child_fd as usize >= STARTUP_FDS || !m.kind_known() || m.perms > crate::cap::CapPerms::ALL.bits() as u32 {
                return e;
            }
            if m.is_endpoint()
                && (m.handle == MOVE_CONSOLE || (m.perms != 0 && m.perms != crate::cap::CapPerms::WRITE.bits() as u32))
            {
                return e;
            }
            let bit = 1u32 << m.child_fd;
            if seen & bit != 0 {
                return e;
            }
            seen |= bit;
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

/// `StartupBlock::magic`: `"KSB1"` read as a little-endian `u32`.
pub const STARTUP_MAGIC: u32 = u32::from_le_bytes(*b"KSB1");
/// `StartupBlock::version`.
pub const STARTUP_VERSION: u32 = 1;

/// A child fd that is not open.
pub const FD_CLOSED: u32 = 0;
/// A child fd that is the console (the console's `WRITE` op for 1 and 2).
pub const FD_CONSOLE: u32 = 1;
/// A child fd that is a capability handle in the child's own table.
pub const FD_HANDLE: u32 = 2;

/// One child fd in a startup block.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StartupFd {
    /// `FD_CLOSED`, `FD_CONSOLE` or `FD_HANDLE`.
    pub kind: u32,
    /// The handle, for `FD_HANDLE`. Two fds naming one handle alias it (`2>&1`).
    pub handle: u32,
}

/// What a child spawned by `SYS_SPAWN_EX` receives: its address is in `a1`
/// (`x1`) at the image's entry point. The strings it points at sit beside it
/// at the top of the child's stack.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StartupBlock {
    /// [`STARTUP_MAGIC`].
    pub magic: u32,
    /// [`STARTUP_VERSION`].
    pub version: u32,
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
    /// The request's `SPAWN_F_*` flags.
    pub flags: u32,
    /// Child fds 0..=7.
    pub fds: [StartupFd; STARTUP_FDS],
}

/// Size of [`StartupBlock`] in bytes.
pub const STARTUP_BLOCK_SIZE: usize = 120;
const _: () = assert!(core::mem::size_of::<StartupFd>() == 8);
const _: () = assert!(core::mem::size_of::<StartupBlock>() == STARTUP_BLOCK_SIZE);
const _: () = assert!(core::mem::offset_of!(StartupBlock, argv) == 16);
const _: () = assert!(core::mem::offset_of!(StartupBlock, env) == 32);
const _: () = assert!(core::mem::offset_of!(StartupBlock, cwd) == 40);
const _: () = assert!(core::mem::offset_of!(StartupBlock, fds) == 56);

impl StartupBlock {
    /// Is this a block this ABI version wrote? Checks magic, version, the fd
    /// kinds and the limits; the pointers are the kernel's to have made right.
    pub fn validate(&self) -> bool {
        self.magic == STARTUP_MAGIC
            && self.version == STARTUP_VERSION
            && self.argc as usize <= SPAWN_ARGC_MAX
            && self.envc as usize <= SPAWN_ENVC_MAX
            && self.argv_bytes as usize <= SPAWN_ARGV_MAX
            && self.env_bytes as usize <= SPAWN_ENV_MAX
            && self.cwd_bytes as usize <= SPAWN_CWD_MAX
            && self.fds.iter().all(|f| f.kind <= FD_HANDLE)
    }

    fn to_bytes(self) -> [u8; STARTUP_BLOCK_SIZE] {
        let mut o = [0u8; STARTUP_BLOCK_SIZE];
        let mut put = |at: usize, b: &[u8]| o[at..at + b.len()].copy_from_slice(b);
        put(0, &self.magic.to_le_bytes());
        put(4, &self.version.to_le_bytes());
        put(8, &self.argc.to_le_bytes());
        put(12, &self.envc.to_le_bytes());
        put(16, &self.argv.to_le_bytes());
        put(24, &self.argv_bytes.to_le_bytes());
        put(28, &self.env_bytes.to_le_bytes());
        put(32, &self.env.to_le_bytes());
        put(40, &self.cwd.to_le_bytes());
        put(48, &self.cwd_bytes.to_le_bytes());
        put(52, &self.flags.to_le_bytes());
        for (i, f) in self.fds.iter().enumerate() {
            put(56 + 8 * i, &f.kind.to_le_bytes());
            put(60 + 8 * i, &f.handle.to_le_bytes());
        }
        o
    }

    /// Decode a block from its bytes (the inverse of what [`layout_startup`]
    /// writes). `None` if `b` is too short.
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < STARTUP_BLOCK_SIZE {
            return None;
        }
        let u32_at = |at: usize| u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
        let u64_at = |at: usize| (u32_at(at) as u64) | ((u32_at(at + 4) as u64) << 32);
        let mut fds = [StartupFd::default(); STARTUP_FDS];
        for (i, f) in fds.iter_mut().enumerate() {
            *f = StartupFd { kind: u32_at(56 + 8 * i), handle: u32_at(60 + 8 * i) };
        }
        Some(Self {
            magic: u32_at(0),
            version: u32_at(4),
            argc: u32_at(8),
            envc: u32_at(12),
            argv: u64_at(16),
            argv_bytes: u32_at(24),
            env_bytes: u32_at(28),
            env: u64_at(32),
            cwd: u64_at(40),
            cwd_bytes: u32_at(48),
            flags: u32_at(52),
            fds,
        })
    }
}

/// Lay out a startup block and its strings in `out`, which is mapped at user
/// address `base` (16-byte aligned). Order: the block first, then argv, env,
/// and the cwd with its NUL, each 8-byte aligned. Returns the bytes used, or
/// `None` if they do not fit, `base` is misaligned, or a blob is not a
/// sequence of NUL-terminated strings matching its count.
#[allow(clippy::too_many_arguments)]
pub fn layout_startup(
    out: &mut [u8],
    base: u64,
    argv: &[u8],
    argc: u32,
    env: &[u8],
    envc: u32,
    cwd: &[u8],
    flags: u32,
    fds: &[StartupFd; STARTUP_FDS],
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
        magic: STARTUP_MAGIC,
        version: STARTUP_VERSION,
        argc,
        envc,
        argv: ptr(argv_at, argv.len()),
        argv_bytes: argv.len() as u32,
        env_bytes: env.len() as u32,
        env: ptr(env_at, env.len()),
        cwd: ptr(cwd_at, cwd.len()),
        cwd_bytes: cwd.len() as u32,
        flags,
        fds: *fds,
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
