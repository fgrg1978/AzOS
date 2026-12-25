// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel passes the `SYS_SPAWN_EX` startup block in the second argument register
//! (`a1`, `x1`, or `rsi`). Zero means the spawner supplied no block.
//! The third register (`a2`, `x2`, `rdx`) holds the tagged seed slot.

#[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64")))]
compile_error!("stdrt start: no entry stub for this ISA: a new ISA names its `_azos_entry` here");

use crate::sys::{self, syscall6};
use azos_abi::syscall_nr::{CAP_INFO_LOOKUP, SYS_CAP_INFO, SYS_EXIT};
pub use azos_abi::ushell::Role;
pub use azos_rt_core::startup::{arg, argc, cap, Lent};

// The x86_64 C ABI wants a return address on the stack. The kernel enters with a jump.
#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".globl _azos_entry",
    ".type _azos_entry, @function",
    "_azos_entry:",
    "    xor ebp, ebp",
    "    and rsp, -16",
    "    call {start}",
    "    ud2",
    ".size _azos_entry, . - _azos_entry",
    start = sym azos_start,
);
#[cfg(target_arch = "riscv64")]
core::arch::global_asm!(
    ".globl _azos_entry",
    ".type _azos_entry, @function",
    "_azos_entry:",
    "    j {start}",
    ".size _azos_entry, . - _azos_entry",
    start = sym azos_start,
);
#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".globl _azos_entry",
    ".type _azos_entry, %function",
    "_azos_entry:",
    "    b {start}",
    ".size _azos_entry, . - _azos_entry",
    start = sym azos_start,
);

/// The loader rejects an image whose ABI note names another version.
#[repr(C, align(4))]
struct AbiNote {
    namesz: u32,
    descsz: u32,
    ty: u32,
    name: [u8; 8],
    desc: u32,
}

#[used]
#[link_section = ".note.azos.abi"]
static ABI_NOTE: AbiNote = AbiNote {
    namesz: 5,
    descsz: 4,
    ty: azos_abi::ABI_NOTE_TYPE,
    name: *b"AZOS\0\0\0\0",
    desc: azos_abi::ABI_VERSION,
};

unsafe extern "C" {
    /// rustc's C entry for a Rust `fn main`.
    fn main(argc: isize, argv: *const *const u8) -> i32;
}

extern "C" fn azos_start(_a0: usize, a1: usize, seed: usize) -> ! {
    // Touching the note from the entry keeps the linker from dropping it.
    core::hint::black_box(&ABI_NOTE);
    // SAFETY: the entry register the kernel passed, before any thread exists. First: every call, an exit included, branches through the base.
    unsafe { azos_rt_core::startup::adopt_vdso(a1) };
    azos_rt_core::page::size();
    // SAFETY: as above.
    if let Err(code) = unsafe { azos_rt_core::startup::init(a1, crate::native::pipe::adopt_role) } {
        exit(i32::from(code));
    }
    crate::thread::adopt_main(crate::thread::stack_pointer());
    // SAFETY: entry owns the kernel's tagged seed slot and calls the program's main once.
    // The startup block already holds the arguments, so main gets an empty argv.
    let code = unsafe {
        crate::rand::init(seed);
        main(0, core::ptr::null())
    };
    exit(code)
}

/// Exit the whole process, other threads included.
pub fn exit(code: i32) -> ! {
    // SAFETY: a plain call.
    unsafe { syscall6(SYS_EXIT, code as u64, 0, 0, 0, 0, 0) };
    sys::trap()
}

/// The byte of a lent file where the spawner stood.
pub(crate) fn start_of(role: Role) -> u64 {
    azos_rt_core::startup::role(role).map_or(0, |l| l.at)
}

/// What the spawner lent as `role`. With no startup block, only the console is lent.
pub fn role(role: Role) -> Option<Lent> {
    azos_rt_core::startup::role(role).map(|l| l.what)
}

/// Endpoint for kernel interface `key` (`azos_devif::key`) carrying `badge`, if the row grants one.
pub fn cap_lookup_host(key: u16, badge: u32) -> Option<azos_abi::cap::HandleWord> {
    // SAFETY: a plain call.
    let r = unsafe {
        syscall6(
            SYS_CAP_INFO,
            0,
            CAP_INFO_LOOKUP,
            azos_abi::cap::ty::ENDPOINT.raw() as u64,
            (key as u64) << 32 | badge as u64,
            0,
            0,
        )
    };
    (r > 0).then_some(r as azos_abi::cap::HandleWord)
}
