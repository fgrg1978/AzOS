// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A child finds a role by name. The Linux personality is the one place a role becomes a descriptor number.

use crate::version::{check, Header};

pub const SPAWN_REQ_MAJOR: u16 = 1;
pub const SPAWN_REQ_MINOR: u16 = 0;
pub const SPAWN_REQ_MIN_MINOR: u16 = 0;
pub const SPAWN_REQ_MIN_SIZE: usize = SPAWN_REQ_SIZE;
pub const SPAWN_REQ_VERSION: Header = Header::new(SPAWN_REQ_MAJOR, SPAWN_REQ_MINOR, SPAWN_REQ_SIZE);

/// The caller exiting force-stops this child ([`StopReason::PARENT_ENDED`]) on the `SYS_STOP` path.
pub const SPAWN_F_DIE_WITH_PARENT: u32 = 1;
// Bit 2 (1 << 1) is refused with `Invalid`, like any bit outside `SPAWN_F_KNOWN`.
/// A native child has no console read, so the flag changes nothing for it. While lent, `^C` is `SIGINT` to the child and its descendants, and the owner's `LOG_CONSOLE_WAIT` sees no input.
pub const SPAWN_F_CONSOLE_IN: u32 = 4;
/// Spends the caller's one-shot login grant. Without a live grant the spawn is `Denied` and nothing starts. The child's Domain is owned by `owner_root`.
pub const SPAWN_F_USER: u32 = 8;
/// Writes the child's Domain handle into [`SpawnReq::domain_cap`] before the child runs. The slot stays the caller's until it closes it.
pub const SPAWN_F_DOMAIN_CAP: u32 = 16;
pub const SPAWN_F_KNOWN: u32 = SPAWN_F_DIE_WITH_PARENT | SPAWN_F_CONSOLE_IN | SPAWN_F_USER | SPAWN_F_DOMAIN_CAP;

pub const SPAWN_MAX_MOVES: usize = 8;
pub const STARTUP_ROLES: usize = 8;
pub const SPAWN_ARGV_MAX: usize = 1024;
pub const SPAWN_ENV_MAX: usize = 1024;
pub const SPAWN_ARGC_MAX: usize = 16;
pub const SPAWN_ENVC_MAX: usize = 16;
pub const SPAWN_CWD_MAX: usize = 64;

pub const ROLE_NONE: u16 = 0;
pub const ROLE_IN: u16 = 1;
pub const ROLE_OUT: u16 = 2;
pub const ROLE_LOG: u16 = 3;
pub const ROLE_CONSOLE: u16 = 4;
pub const ROLE_DIR: u16 = 5;
/// `Grant(n)` is `ROLE_GRANT + n`.
pub const ROLE_GRANT: u16 = 0x10;
pub const ROLE_GRANTS: u8 = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    In,
    Out,
    Log,
    /// Lent with no handle. `Out` and `Log` land here when no handle is lent for them.
    Console,
    Grant(u8),
    /// Not a descriptor. The Linux personality does not number it.
    Dir,
}

impl Role {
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

    /// `In` 0, `Out` 1, `Log` 2, `Grant(n)` 3 + n. `None` for the console. The one place a role becomes a number.
    pub const fn linux_fd(self) -> Option<usize> {
        match self {
            Role::In => Some(0),
            Role::Out => Some(1),
            Role::Log => Some(2),
            Role::Console | Role::Dir => None,
            Role::Grant(n) => Some(3 + n as usize),
        }
    }

    /// `None` past `Grant(ROLE_GRANTS - 1)`.
    pub const fn from_linux_fd(fd: usize) -> Option<Self> {
        match fd {
            0 => Some(Role::In),
            1 => Some(Role::Out),
            2 => Some(Role::Log),
            _ if fd < 3 + ROLE_GRANTS as usize => Some(Role::Grant((fd - 3) as u8)),
            _ => None,
        }
    }

    /// A pipe lent as `In` is its read end. Any other role is the write end.
    #[inline(always)]
    pub const fn reads(self) -> bool {
        matches!(self, Role::In)
    }
}

pub const SHAPE_BYTES: u8 = 0;
pub const SHAPE_RECORDS: u8 = 1;

/// A child that asks for the other shape is told so at startup.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Shape {
    #[default]
    Bytes,
    Records,
}

impl Shape {
    #[inline(always)]
    pub const fn word(self) -> u8 {
        match self {
            Shape::Bytes => SHAPE_BYTES,
            Shape::Records => SHAPE_RECORDS,
        }
    }

    pub const fn from_word(w: u8) -> Option<Self> {
        match w {
            SHAPE_BYTES => Some(Shape::Bytes),
            SHAPE_RECORDS => Some(Shape::Records),
            _ => None,
        }
    }
}

/// A pipe's `Cap<Shm>` is shared: the child gets a derived copy and the caller keeps its handle. [`Role::Console`] lends none.
pub const MOVE_KIND_HANDLE: u32 = 0;
/// The child's topology row must name the endpoint in `receives`, or the spawn is `Denied`.
pub const MOVE_KIND_ENDPOINT: u32 = 1;
/// The child starts without the role and the caller keeps the handle.
pub const MOVE_F_OFFER: u32 = 1 << 8;
pub const MOVE_KIND_MASK: u32 = 0xFF;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Move {
    pub role: u16,
    pub shape: u8,
    pub pad: u8,
    pub handle: u32,
    /// 0 keeps the caller's rights. An endpoint takes 0 or `WRITE`.
    pub perms: u32,
    pub kind: u32,
}

impl Move {
    pub const fn handle(role: Role, handle: u32) -> Self {
        Self { role: role.word(), shape: SHAPE_BYTES, pad: 0, handle, perms: 0, kind: MOVE_KIND_HANDLE }
    }

    pub const fn console() -> Self {
        Self::handle(Role::Console, 0)
    }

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

    pub const fn role(&self) -> Option<Role> {
        Role::from_word(self.role)
    }

    pub const fn is_endpoint(&self) -> bool {
        self.kind & MOVE_KIND_MASK == MOVE_KIND_ENDPOINT
    }

    pub const fn offered(&self) -> bool {
        self.kind & MOVE_F_OFFER != 0
    }

    const fn kind_known(&self) -> bool {
        self.kind == MOVE_KIND_HANDLE || self.kind == MOVE_KIND_ENDPOINT || self.kind == MOVE_KIND_ENDPOINT | MOVE_F_OFFER
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SpawnReq {
    pub version: Header,
    pub flags: u32,
    pub argc: u32,
    pub argv_ptr: u64,
    pub argv_bytes: u32,
    pub envc: u32,
    pub env_ptr: u64,
    pub env_bytes: u32,
    pub nmoves: u32,
    pub cwd_ptr: u64,
    /// Zero on the way in. A read-only block is `Fault` and nothing is created.
    pub domain_cap: u32,
    /// A block that sets it is refused.
    pub reserved: u32,
    pub moves: [Move; SPAWN_MAX_MOVES],
}

pub const SPAWN_REQ_SIZE: usize = 192;
const _: () = assert!(core::mem::size_of::<Move>() == 16);
const _: () = assert!(core::mem::size_of::<SpawnReq>() == SPAWN_REQ_SIZE);
const _: () = assert!(core::mem::offset_of!(SpawnReq, flags) == 8);
const _: () = assert!(core::mem::offset_of!(SpawnReq, argv_ptr) == 16);
const _: () = assert!(core::mem::offset_of!(SpawnReq, env_ptr) == 32);
const _: () = assert!(core::mem::offset_of!(SpawnReq, cwd_ptr) == 48);
const _: () = assert!(core::mem::offset_of!(SpawnReq, nmoves) == 44);
/// The one word the kernel writes back.
pub const SPAWN_REQ_DOMAIN_CAP_OFFSET: usize = 56;
const _: () = assert!(core::mem::offset_of!(SpawnReq, domain_cap) == SPAWN_REQ_DOMAIN_CAP_OFFSET);
const _: () = assert!(core::mem::offset_of!(SpawnReq, moves) == 64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpawnReqError {
    Invalid,
}

impl SpawnReq {
    /// Looks at neither user memory nor a capability table.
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

/// `None` when the last byte is not NUL. Empty strings count.
pub fn count_cstrs(blob: &[u8]) -> Option<usize> {
    if blob.is_empty() {
        return Some(0);
    }
    if *blob.last()? != 0 {
        return None;
    }
    Some(blob.iter().filter(|&&b| b == 0).count())
}

/// Words that no longer fit [`SPAWN_ARGV_MAX`] are dropped, never cut.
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

/// Tells the block from whatever else `a1` could point at.
pub const STARTUP_MAGIC: u32 = u32::from_le_bytes(*b"KSB2");
pub const STARTUP_MAJOR: u16 = 1;
pub const STARTUP_MINOR: u16 = 0;
pub const STARTUP_MIN_MINOR: u16 = 0;
pub const STARTUP_MIN_SIZE: usize = STARTUP_BLOCK_SIZE;
pub const STARTUP_VERSION: Header = Header::new(STARTUP_MAJOR, STARTUP_MINOR, STARTUP_BLOCK_SIZE);

/// A slot's position means nothing. The child finds a role by its word.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RoleEntry {
    pub role: u16,
    pub shape: u8,
    pub pad: u8,
    /// Two roles naming one handle alias it (`2>&1`).
    pub handle: u32,
}

impl RoleEntry {
    pub const fn new(role: Role, handle: u32) -> Self {
        Self { role: role.word(), shape: SHAPE_BYTES, pad: 0, handle }
    }

    pub const fn role(&self) -> Option<Role> {
        Role::from_word(self.role)
    }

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

pub fn role_entry(roles: &[RoleEntry; STARTUP_ROLES], role: Role) -> Option<RoleEntry> {
    // `role-index-as-fd-canary`: the slot is read by the role's word as if the kernel laid the roles out in order, which it does not promise.
    #[cfg(feature = "role-index-as-fd-canary")]
    {
        let i = role.word() as usize;
        return if i < STARTUP_ROLES && roles[i].role == role.word() { Some(roles[i]) } else { None };
    }
    #[cfg(not(feature = "role-index-as-fd-canary"))]
    roles.iter().copied().find(|r| r.role == role.word())
}

/// `false` when every slot is taken by another role.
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

/// Its address is in `a1` (`x1`) at the image's entry. The strings sit beside it at the top of the child's stack.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StartupBlock {
    pub version: Header,
    pub magic: u32,
    pub flags: u32,
    pub argc: u32,
    pub envc: u32,
    pub argv: u64,
    pub argv_bytes: u32,
    pub env_bytes: u32,
    pub env: u64,
    pub cwd: u64,
    pub cwd_bytes: u32,
    pub reserved: u32,
    /// No promised order.
    pub roles: [RoleEntry; STARTUP_ROLES],
}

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
    /// A newer minor's tail is not read. The pointers are the kernel's to have made right.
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

    /// `None` if `b` is shorter than the fields this ABI knows. A newer minor's tail is ignored.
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

/// Block, then argv, env, and the cwd with its NUL, each 8-byte aligned. `base` is 16-byte aligned.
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

/// Wait with no deadline.
pub const CONSOLE_WAIT_FOREVER: u64 = u64::MAX;

/// Interruptible waits end with `Interrupted`.
pub const KILL_REQUEST: u64 = 1;
/// Stops at the next return to user mode. The exit note is `Stopped { forced, reason }`.
pub const KILL_FORCE: u64 = 2;
pub const KILL_SUBTREE: u64 = 1;
pub const KILL_MAX_ANCESTRY: usize = 8;

/// Bits 0..16 are a reason (1..=[`StopReason::LAST`]), bits 16..24 a tag. Anything else is refused.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct StopReason(u32);

impl StopReason {
    pub const OPERATOR: Self = Self(1);
    pub const SUPERVISOR: Self = Self(2);
    pub const SHUTDOWN: Self = Self(3);
    pub const PARENT_ENDED: Self = Self(4);
    /// The original reason rides in the tag.
    pub const DEADLINE: Self = Self(5);
    pub const RESOURCE: Self = Self(6);
    pub const TEST: Self = Self(7);
    pub const LAST: u16 = 7;

    const TAG_SHIFT: u32 = 16;

    #[inline(always)]
    pub const fn with_tag(self, tag: u8) -> Self {
        Self(self.0 & 0xffff | (tag as u32) << Self::TAG_SHIFT)
    }

    #[inline(always)]
    pub const fn code(self) -> u16 {
        self.0 as u16
    }

    #[inline(always)]
    pub const fn tag(self) -> u8 {
        (self.0 >> Self::TAG_SHIFT) as u8
    }

    #[inline(always)]
    pub const fn word(self) -> u32 {
        self.0
    }

    /// `None` for a reason outside the table or a bit above the tag.
    pub const fn from_word(w: u64) -> Option<Self> {
        let code = w & 0xffff;
        if w >> 24 != 0 || code == 0 || code > Self::LAST as u64 {
            return None;
        }
        Some(Self(w as u32))
    }
}

/// `a4` is the grace deadline a stop will carry. Until it has a meaning a non-zero word is refused.
pub const fn stop_args_ok(how: u64, flags: u64, a4: u64) -> bool {
    let a4 = if cfg!(feature = "stop-a4-ignored-canary") { 0 } else { a4 };
    (how == KILL_REQUEST || how == KILL_FORCE) && flags & !KILL_SUBTREE == 0 && a4 == 0
}
