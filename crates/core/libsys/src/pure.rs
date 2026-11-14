// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Pure helpers: no `ecall`, no MMIO, no `rdtime`.
//!
//! **Split out so they can be tested.** The rest of `libsys` is syscall
//! wrappers whose correctness *is* the ABI, and that is checked from ring 3 by
//! `abitest` against the real kernel. These are the parts with a failure
//! mode of their own — arithmetic and byte layout — where a mistake is silent
//! because the syscall still succeeds.
//!
//! `tests/host/libsys-tests` pulls this file in with `#[path]`, so the tested code
//! is the shipped code rather than a copy that can drift.

/// Convert a `rdtime` tick count to nanoseconds at `hz`.
///
/// **The kernel's own conversion, not a copy of it**. A deadline
/// ring 3 computes from `vdso_now_ns` is turned back into ticks by the
/// kernel's `SYS_SLEEP_UNTIL` with `azos_abi::time::ns_to_ticks_ceil`; both
/// directions live in that one module so they cannot drift apart.
///
/// **Two steps, not one.** The obvious `t * 1_000_000_000 / hz` overflows
/// `u64` after about **30 minutes** at 10 MHz — a monotonic clock that jumps
/// backwards half an hour into a flight. The shared version divides first and
/// saturates past `u64::MAX` nanoseconds (~584 years) instead of wrapping.
///
/// `hz == 0` returns 0 rather than dividing: the timebase is read from the
/// vDSO page, and a kernel that has not published one yet leaves it zero.
pub use azos_abi::time::ticks_to_ns;

pub use azos_abi::time::{clock_now_with, ClockError, ClockId, ClockOffsets, ClockWords};

/// The vDSO page's magic (`crates/core/mm/src/vdso.rs`, `VDSO_MAGIC`).
pub const VDSO_MAGIC: u32 = 0x5644_534F;

/// The clock offsets a vDSO page publishes: its `words` if `magic` is
/// [`VDSO_MAGIC`], else [`ClockOffsets::ZERO`] (no page is mapped, every clock
/// reads as the monotonic one). The one reader both ring-3 layers go through
/// (`azos_libsys::vdso_clock_offsets`, `azos_stdrt::time`): each only loads
/// the two page fields, so the check and the seqlock cannot drift apart.
pub fn page_clock_offsets(magic: u32, words: &ClockWords) -> ClockOffsets {
    if magic == VDSO_MAGIC {
        words.read()
    } else {
        ClockOffsets::ZERO
    }
}

/// vDSO `flags` bit 0: `rdtime` reads the counter from ring 3 without a trap
/// into the kernel on this machine (`crates/core/mm/src/vdso.rs`,
/// `VDSO_FLAG_RDTIME_NATIVE`).
pub const VDSO_FLAG_RDTIME_NATIVE: u32 = 1;

/// Does a vDSO page reading `magic` and `flags` say `rdtime` is native?
///
/// Split out of `uptime` for the same reason as the conversion: the rest of
/// that function is page reads and a CSR read. A page with the wrong magic is
/// not a page, and its flags mean nothing.
#[inline]
pub const fn rdtime_is_native(magic: u32, flags: u32) -> bool {
    magic == VDSO_MAGIC && flags & VDSO_FLAG_RDTIME_NATIVE != 0
}

/// Does `s` contain a NUL byte anywhere?
///
/// This is the exact predicate the kernel's `copy_cstr_from_user` needs to
/// terminate: it stops at the FIRST zero byte, so the contract is *contains*
/// a NUL, not *ends with* one. A 256-byte scratch buffer holding
/// `b"/fat/X\0"` plus trailing slack is legal and must not be rejected.
///
/// Cost: O(len), one byte-compare per byte, on paths bounded by the kernel's
/// `PATH_MAX_BYTES`. Every caller is a filesystem
/// syscall — none is on a control-loop hot path. Nothing in the hot path
/// (`sensor_read`, `motor_speed`, `write`) calls this.
#[inline]
pub fn has_nul(s: &[u8]) -> bool {
    let mut i = 0;
    while i < s.len() {
        if s[i] == 0 {
            return true;
        }
        i += 1;
    }
    false
}

/// The name of the absolute path `path` relative to the root directory
/// (`root_dir`): its leading `/`s taken off. What `open_at(root_dir(), ..)`
/// takes for a path a program was given as `/fat/CONFIG.INI`. It resolves
/// nothing and checks nothing: the kernel refuses a `..` that climbs out of
/// the directory, and an empty name, however the name was made.
#[inline]
pub fn below_root(path: &[u8]) -> &[u8] {
    let mut i = 0;
    while i < path.len() && path[i] == b'/' {
        i += 1;
    }
    &path[i..]
}

// The ring over shared memory is `azos_rings::region` (the kernel produces
// into it too, so its layout is shared by both sides). `lib.rs` re-exports it,
// so every `azos_libsys::SpscRing` path resolves.

// ── The standard streams, by role ───────────────────────

/// The console's output stream, as its `WRITE` op takes it.
pub const STDOUT: u64 = 1;
/// The console's diagnostic stream.
pub const STDERR: u64 = 2;

/// Where a role the spawner lent leads, for reading and writing it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stream {
    /// Nothing was lent as the role: no read, no write.
    Unlent,
    /// The console, as the stream the console handle's `WRITE` op takes
    /// (`STDOUT` or `STDERR`). The console has no read.
    Console(u64),
    /// A handle in this process's table (a `Cap<File>`) or a pipe token.
    Handle(u32),
}

/// What `role` leads to, given the roles of the process's startup block, or
/// `None` without one. `Out` and `Log` are the console when the console was
/// lent (always, without a block) and no handle took the role; `In` is never
/// the console. Two roles naming one handle (`2>&1`) lead to the same one.
pub fn stream_of(
    roles: Option<&[azos_abi::ushell::RoleEntry; azos_abi::ushell::STARTUP_ROLES]>,
    role: azos_abi::ushell::Role,
) -> Stream {
    use azos_abi::ushell::{role_entry, Role};
    let console_stream = match role {
        Role::Out => Some(STDOUT),
        Role::Log => Some(STDERR),
        _ => None,
    };
    let Some(roles) = roles else {
        return console_stream.map_or(Stream::Unlent, Stream::Console);
    };
    match role_entry(roles, role) {
        Some(e) if e.handle != 0 => Stream::Handle(e.handle),
        Some(_) => Stream::Unlent,
        None => match console_stream {
            Some(s) if role_entry(roles, Role::Console).is_some() => Stream::Console(s),
            _ => Stream::Unlent,
        },
    }
}

// ── The process fd table ────────────────────────────────

/// Small fds a process has: 0..=7, the ones a `SYS_SPAWN_EX` move list names.
pub const FD_TABLE_LEN: usize = 8;

/// What one small fd is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FdEntry {
    /// Not open.
    Closed,
    /// The console (the console handle's `WRITE` op; there is no console read).
    Console,
    /// A capability handle (a `Cap<File>` descriptor) or a pipe token.
    Handle(u32),
}

/// fds 0..=7 over capabilities, as a startup block lays them out: two fds
/// may name one handle (`2>&1`), and only the LAST close of it reaches the
/// kernel (`SYS_CAP_CLOSE`). Without a startup block 1 and 2 are the
/// console.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FdTable {
    fds: [FdEntry; FD_TABLE_LEN],
}

impl FdTable {
    /// fd 1 and 2 the console, the rest closed.
    pub const fn new() -> Self {
        let mut fds = [FdEntry::Closed; FD_TABLE_LEN];
        fds[1] = FdEntry::Console;
        fds[2] = FdEntry::Console;
        Self { fds }
    }

    /// From a startup block's roles: the Linux numbering (`Role::linux_fd`:
    /// `In` 0, `Out` 1, `Log` 2, `Grant(n)` 3 + n), the console on 1 and 2
    /// when it was lent and no handle took the role. What the fd-numbered
    /// calls of this crate read until they leave it for the C runtime.
    pub fn fd_table_from_roles(roles: &[azos_abi::ushell::RoleEntry; azos_abi::ushell::STARTUP_ROLES]) -> Self {
        use azos_abi::ushell::{role_entry, Role};
        let console = role_entry(roles, Role::Console).is_some();
        let mut t = Self { fds: [FdEntry::Closed; FD_TABLE_LEN] };
        for (fd, slot) in t.fds.iter_mut().enumerate() {
            let Some(role) = Role::from_linux_fd(fd) else { continue };
            *slot = match role_entry(roles, role) {
                Some(e) if e.handle != 0 => FdEntry::Handle(e.handle),
                Some(_) => FdEntry::Closed,
                None if console && matches!(role, Role::Out | Role::Log) => FdEntry::Console,
                None => FdEntry::Closed,
            };
        }
        t
    }

    /// What `fd` is (`Closed` past the table).
    pub fn fd_slot(&self, fd: u64) -> FdEntry {
        if (fd as usize) < FD_TABLE_LEN { self.fds[fd as usize] } else { FdEntry::Closed }
    }

    fn fd_refs(&self, h: u32) -> usize {
        self.fds.iter().filter(|e| **e == FdEntry::Handle(h)).count()
    }

    /// Close `fd`. Returns the handle the kernel must now close (its last
    /// reference went), `None` otherwise.
    pub fn fd_release(&mut self, fd: u64) -> Option<u32> {
        let e = self.fd_slot(fd);
        if (fd as usize) < FD_TABLE_LEN {
            self.fds[fd as usize] = FdEntry::Closed;
        }
        match e {
            FdEntry::Handle(h) if self.fd_refs(h) == 0 => Some(h),
            _ => None,
        }
    }
}

impl Default for FdTable {
    fn default() -> Self {
        Self::new()
    }
}

/// The `i`-th of the NUL-terminated strings in `blob`.
pub fn cstr_at(blob: &[u8], i: usize) -> Option<&[u8]> {
    blob.split(|&b| b == 0).take(azos_abi::ushell::count_cstrs(blob)?).nth(i)
}

/// The value of `key` in a blob of `KEY=VALUE` strings.
pub fn env_lookup<'a>(blob: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    let n = azos_abi::ushell::count_cstrs(blob)?;
    blob.split(|&b| b == 0).take(n).find_map(|kv| {
        kv.strip_prefix(key).and_then(|rest| rest.strip_prefix(b"="))
    })
}

pub use azos_abi::syscall_nr::{port_event_decode, PortEventInfo};
