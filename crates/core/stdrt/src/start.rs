// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel passes the `SYS_SPAWN_EX` startup block in the second argument register
//! (`a1`, `x1`, or `rsi`). Zero means the spawner supplied no block.
//! The third register (`a2`, `x2`, `rdx`) holds the tagged seed slot.

#[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64")))]
compile_error!("stdrt start: no entry stub for this ISA: a new ISA names its `_azos_entry` here");

use core::cell::UnsafeCell;

use crate::pure::{cstr_at, env_lookup};
use crate::sys::{self, syscall6};
use azos_abi::syscall_nr::{CAP_INFO_LOOKUP, SYS_CAP_INFO, SYS_EXIT, SYS_GETPID};
use azos_abi::ushell::{StartupBlock, STARTUP_BLOCK_SIZE};
pub use azos_abi::ushell::Role;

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

struct State {
    block: Option<StartupBlock>,
}

struct Cell(UnsafeCell<State>);
// SAFETY: written once by `azos_start`, before `main` and so before any thread exists; read-only afterwards.
unsafe impl Sync for Cell {}

static STATE: Cell = Cell(UnsafeCell::new(State { block: None }));

fn state() -> &'static State {
    // SAFETY: see `Cell`.
    unsafe { &*STATE.0.get() }
}

unsafe extern "C" {
    /// rustc's C entry for a Rust `fn main`.
    fn main(argc: isize, argv: *const *const u8) -> i32;
}

extern "C" fn azos_start(_a0: usize, a1: usize, seed: usize) -> ! {
    // Touching the note from the entry keeps the linker from dropping it.
    core::hint::black_box(&ABI_NOTE);
    init(a1);
    // SAFETY: entry owns the kernel's tagged seed slot and calls the program's main once.
    // The startup block already holds the arguments, so main gets an empty argv.
    let code = unsafe {
        crate::rand::init(seed);
        main(0, core::ptr::null())
    };
    exit(code)
}

fn init(a1: usize) {
    if a1 == 0 || a1 % 8 != 0 {
        return;
    }
    // SAFETY: the kernel wrote the block at `a1` on this process's own stack, above the stack pointer it started with; nothing has written there.
    let raw = unsafe { core::slice::from_raw_parts(a1 as *const u8, STARTUP_BLOCK_SIZE) };
    let Some(sb) = StartupBlock::from_bytes(raw).filter(|b| b.validate()) else { return };
    // SAFETY: before `main`; see `Cell`.
    let st = unsafe { &mut *STATE.0.get() };
    st.block = Some(sb);
}

/// Exit the whole process, other threads included.
pub fn exit(code: i32) -> ! {
    // SAFETY: a plain call.
    unsafe { syscall6(SYS_EXIT, code as u64, 0, 0, 0, 0, 0) };
    sys::trap()
}

/// Every thread reports the group leader's task id.
pub fn getpid() -> u32 {
    // SAFETY: a plain call.
    unsafe { syscall6(SYS_GETPID, 0, 0, 0, 0, 0, 0) as u32 }
}

fn blob(ptr: u64, len: u32) -> &'static [u8] {
    if ptr == 0 || len == 0 {
        return &[];
    }
    // SAFETY: the pointer and the length come from a validated startup block the kernel laid out on this process's stack, above its stack pointer.
    unsafe { core::slice::from_raw_parts(ptr as *const u8, len as usize) }
}

/// Zero when there is no startup block.
pub fn argc() -> usize {
    state().block.map_or(0, |b| b.argc as usize)
}

/// Argument 0 is the invoked program name.
pub fn arg(i: usize) -> Option<&'static [u8]> {
    let b = state().block?;
    cstr_at(blob(b.argv, b.argv_bytes), i)
}

/// Environment strings, `KEY=VALUE`, separated by NUL. Empty without a block.
pub fn env_blob() -> &'static [u8] {
    state().block.map_or(&[], |b| blob(b.env, b.env_bytes))
}

pub fn env_at(i: usize) -> Option<&'static [u8]> {
    cstr_at(env_blob(), i)
}

pub fn getenv(key: &[u8]) -> Option<&'static [u8]> {
    env_lookup(env_blob(), key)
}

/// Working directory from the spawner, or `/`. Userspace resolves relative paths against it.
pub fn cwd() -> &'static [u8] {
    match state().block {
        Some(b) if b.cwd != 0 => blob(b.cwd, b.cwd_bytes),
        _ => b"/",
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lent {
    /// This row's console needs no handle.
    Console,
    /// A handle in this process's capability table.
    Handle(u32),
}

/// Roles match on their wire value, whatever the slot order.
/// With no startup block, only the console is lent.
pub fn role(role: Role) -> Option<Lent> {
    let Some(b) = state().block else {
        return (role == Role::Console).then_some(Lent::Console);
    };
    let e = b.role(role)?;
    Some(if e.handle == 0 { Lent::Console } else { Lent::Handle(e.handle) })
}

/// Handle of kind `kind` (`azos_abi::cap::ty`) at resource `resource`. `<= 0` if this task holds none.
pub fn cap_lookup(kind: u8, resource: u32) -> isize {
    // SAFETY: a plain call.
    unsafe { syscall6(SYS_CAP_INFO, 0, CAP_INFO_LOOKUP, kind as u64, resource as u64, 0, 0) }
}

/// Endpoint for kernel interface `key` (`azos_devif::key`) carrying `badge`. `<= 0` if the row grants none.
pub fn cap_lookup_host(key: u16, badge: u32) -> isize {
    // SAFETY: a plain call.
    unsafe {
        syscall6(
            SYS_CAP_INFO,
            0,
            CAP_INFO_LOOKUP,
            azos_abi::cap::ty::ENDPOINT.raw() as u64,
            (key as u64) << 32 | badge as u64,
            0,
            0,
        )
    }
}
