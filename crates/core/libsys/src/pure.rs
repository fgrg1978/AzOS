// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Pure helpers: no `ecall`, no MMIO, no `rdtime`. Arithmetic and byte layout, where a mistake is silent because the syscall still succeeds. `tests/host/libsys-tests` pulls this file in with `#[path]`, so the tested code is the shipped code.

/// Convert a `rdtime` tick count to nanoseconds at `hz`. The kernel's own conversion, not a copy: `SYS_SLEEP_UNTIL` turns a `vdso_now_ns` deadline back with `azos_abi::time::ns_to_ticks_ceil`, and both directions live in that module so they cannot drift. `hz == 0` returns 0 (the vDSO timebase is still unpublished). Divides first and saturates past `u64::MAX` nanoseconds (~584 years) instead of wrapping. `t * 1_000_000_000 / hz` overflows `u64` after about 30 minutes at 10 MHz.
pub use azos_abi::time::ticks_to_ns;

pub use azos_abi::time::{clock_now_with, ClockError, ClockId, ClockOffsets, ClockRateWords, ClockWords};

/// The vDSO page's magic (same value as `VDSO_MAGIC` in `crates/core/mm/src/vdso.rs`).
pub const VDSO_MAGIC: u32 = 0x5644_534F;

/// The clock offsets a vDSO page publishes: its `words` and `rate` if `magic` is [`VDSO_MAGIC`], else [`ClockOffsets::ZERO`] (no page is mapped, every clock reads as the monotonic one). The one reader both ring-3 layers go through (`azos_libsys::vdso_clock_offsets`, `azos_stdrt::time`): each only loads the page fields, so the check and the seqlock cannot drift apart.
pub fn page_clock_offsets(magic: u32, words: &ClockWords, rate: &ClockRateWords) -> ClockOffsets {
    if magic == VDSO_MAGIC {
        rate.read(words)
    } else {
        ClockOffsets::ZERO
    }
}

/// Is the page's layout of the major this reader was built against? Its words are read at fixed offsets, so a page of another major, or a zero page, is not read as one.
#[inline(always)]
pub fn layout_served(layout_word: u32) -> bool {
    azos_abi::version::Version::from_word(layout_word)
        .serves(azos_abi::version::Version::new(azos_abi::vdso::VDSO_LAYOUT.major, 0))
        .is_ok()
}

/// `page` on a page [`layout_served`] accepts, else `fallback`: the one gate of every reader of a fixed word of the page.
#[inline(always)]
pub fn on_page<T>(layout_word: u32, page: impl FnOnce() -> T, fallback: impl FnOnce() -> T) -> T {
    if layout_served(layout_word) {
        page()
    } else {
        fallback()
    }
}

/// Now on clock `id`: [`clock_now_with`] on a page [`layout_served`] accepts; else the monotonic clock through `call_mono` and every other clock [`ClockError::Unsupported`] (no call returns the offsets).
pub fn clock_now_checked(
    id: ClockId,
    layout_word: u32,
    page_mono: impl FnOnce() -> u64,
    call_mono: impl FnOnce() -> u64,
    offsets: impl FnOnce() -> ClockOffsets,
) -> Result<u64, ClockError> {
    if layout_served(layout_word) {
        return clock_now_with(id, page_mono, offsets);
    }
    if id == ClockId::MONO {
        Ok(call_mono())
    } else {
        Err(ClockError::Unsupported)
    }
}

pub use azos_abi::vdso::VDSO_FLAG_RDTIME_NATIVE;

/// Does a vDSO page reading `magic` and `flags` say `rdtime` is native? A page with the wrong magic is not a page, and its flags mean nothing.
#[inline]
pub const fn rdtime_is_native(magic: u32, flags: u32) -> bool {
    magic == VDSO_MAGIC && flags & VDSO_FLAG_RDTIME_NATIVE != 0
}

/// Does `s` contain a NUL byte anywhere? The kernel's `copy_cstr_from_user` stops at the first zero byte, so the contract is *contains* a NUL, not *ends with* one. A 256-byte scratch buffer holding `b"/fat/X\0"` plus trailing slack is legal and must not be rejected. O(len), one byte-compare per byte, on paths bounded by the kernel's `PATH_MAX_BYTES`.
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

/// The name of the absolute path `path` relative to the root directory (`fs::root`): its leading `/`s taken off. What `fs::open_at(fs::root()?, ..)` takes for a path a program was given as `/fat/CONFIG.INI`. It resolves nothing and checks nothing: the kernel refuses a `..` that climbs out of the directory, and an empty name, however the name was made.
#[inline]
pub fn below_root(path: &[u8]) -> &[u8] {
    let mut i = 0;
    while i < path.len() && path[i] == b'/' {
        i += 1;
    }
    &path[i..]
}

/// The name, beneath the directory whose absolute path is `at`, of the absolute path `path`: `/fat/VM/DISK.IMG` beneath `/fat/VM` is `DISK.IMG`, and `at` itself is `.`. `None` when `path` is not beneath `at`. It resolves nothing: a `..` stays for the kernel to refuse.
#[inline]
pub fn name_beneath<'p>(at: &[u8], path: &'p [u8]) -> Option<&'p [u8]> {
    let at = &at[..at.len() - at.iter().rev().take_while(|&&b| b == b'/').count()];
    let rest = path.strip_prefix(at)?;
    let name = below_root(rest);
    if name.len() == rest.len() && !rest.is_empty() && rest[0] != 0 {
        return None;
    }
    Some(if name.is_empty() || name[0] == 0 { b".\0" } else { name })
}

// The ring over shared memory is `azos_rings::region` (the kernel produces into it too, so its layout is shared by both sides). `lib.rs` re-exports it, so every `azos_libsys::SpscRing` path resolves.

/// The console's output stream, as its `WRITE` op takes it.
pub const STDOUT: u64 = 1;
/// The console's diagnostic stream.
pub const STDERR: u64 = 2;

/// Where a role the spawner lent leads, for reading and writing it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stream {
    /// Nothing was lent as the role: no read, no write.
    Unlent,
    /// The console, as the stream the console handle's `WRITE` op takes (`STDOUT` or `STDERR`). The console has no read.
    Console(u64),
    /// A handle in this process's table (a `Cap<File>`, or the region of a pipe).
    Handle(azos_abi::cap::HandleWord),
}

/// What `role` leads to, given the roles of the process's startup block, or `None` without one. `Out` and `Log` are the console when the console was lent (always, without a block) and no handle took the role. `In` is never the console. Two roles naming one handle (`2>&1`) lead to the same one.
pub fn stream_of(
    roles: Option<&[azos_abi::ushell::RoleEntry]>,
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
        Some(e) if e.handle != 0 => Stream::Handle(e.handle as azos_abi::cap::HandleWord),
        Some(_) => Stream::Unlent,
        None => match console_stream {
            Some(s) if role_entry(roles, Role::Console).is_some() => Stream::Console(s),
            _ => Stream::Unlent,
        },
    }
}

pub use azos_rt_core::startup::{cstr_at, startup_at};

pub use azos_abi::syscall_nr::{port_event_decode, PortEventInfo};

/// Does a kernel of ABI `kernel` serve this program (`abi_matches`'s rule): its major, and a minor at least the program's?
pub fn kernel_serves(kernel: azos_abi::version::Version) -> bool {
    kernel.serves(azos_abi::ABI).is_ok()
}

/// Is the vDSO's page word one a program built for page `floor` runs on: a layout that has the word (1.2, same major)
/// and a power of two from `floor` to 64 KiB?
pub fn page_word_valid(layout_word: u32, word: u32, floor: usize) -> bool {
    let required = azos_abi::version::Version::new(azos_abi::vdso::VDSO_LAYOUT.major, azos_abi::vdso::VDSO_LAYOUT_MINOR_PAGE_SIZE);
    azos_abi::version::Version::from_word(layout_word).serves(required).is_ok()
        && azos_abi::vdso::page_word_ok(word, floor)
}
