// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Process entry and the main thread's TLS.
//!
//! The kernel does not build a stack of strings. `SYS_SPAWN_EX` leaves a
//! startup block (arguments, roles, opaque personality bytes) and puts its
//! address in the second argument register (`a1` / `x1` / `rsi`).
//! `relibc_start_v1` wants a System V stack: `argc`, `argv`, `envp`, and an
//! auxiliary vector. `relibc_azos_start` builds that from the block. The aux
//! entry that matters is `PT_TLS`, copied from the image's own program headers.
//! lld maps those headers at the start of the read-only segment and defines
//! `__ehdr_start` as the ELF header.
//!
//! relibc addresses TLS through the thread pointer. RISC-V and AArch64 write
//! `tp` / `TPIDR_EL0` from ring 3. On x86_64 it is the FS base, which ring 3
//! cannot write, so the main thread asks the kernel (`DOMAIN_SET_THREAD_POINTER`).

// Entry, thread pointer, and TLS layout differ by ISA. Any other target fails the build.
#[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64")))]
compile_error!("relibc azos start: no entry for this ISA (riscv64, aarch64, x86_64)");

use core::{ffi::c_int, ptr};

use crate::{
    header::sys_auxv::{AT_NULL, AT_PAGESZ, AT_PHDR, AT_PHENT, AT_PHNUM},
    platform::types::c_char,
    start::relibc_start_v1,
};

unsafe extern "C" {
    fn main(argc: isize, argv: *mut *mut c_char, envp: *mut *mut c_char) -> c_int;

    // Linker symbol for the ELF header. It lives in the read-only segment that holds the headers.
    static __ehdr_start: u8;
}

// Image entry. The target spec names `_azos_entry`; libsys's copy is compiled
// out (`--cfg azos_std` in tools/build/relibc_build.sh). Leave the startup
// block and the tagged seed in argument registers two and three.
#[cfg(target_arch = "riscv64")]
core::arch::global_asm!(
    ".globl _azos_entry",
    "_azos_entry:",
    "    andi sp, sp, -16",
    "    call relibc_azos_start",
);

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".globl _azos_entry",
    "_azos_entry:",
    "    mov x9, sp",
    "    and x9, x9, #-16",
    "    mov sp, x9",
    "    bl relibc_azos_start",
);

#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".globl _azos_entry",
    ".type _azos_entry, @function",
    "_azos_entry:",
    "    xor ebp, ebp",
    "    and rsp, -16",
    "    call relibc_azos_start",
    "    ud2",
);

/// ELF64 program header, in the layout `ld_so` reads.
#[repr(C)]
struct Phdr {
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_paddr: u64,
    p_filesz: u64,
    p_memsz: u64,
    p_align: u64,
}

const PT_TLS: u32 = 7;

static mut TLS_PHDR: Phdr =
    Phdr { p_type: PT_TLS, p_flags: 4, p_offset: 0, p_vaddr: 0, p_paddr: 0, p_filesz: 0, p_memsz: 0, p_align: 0 };

/// This image's `PT_TLS` header, read from `__ehdr_start`.
fn image_tls() -> Option<Phdr> {
    let ehdr = ptr::addr_of!(__ehdr_start);
    // SAFETY: the ELF header is mapped and never written: lld puts it at the
    // start of the read-only segment of a static executable.
    let head = unsafe { core::slice::from_raw_parts(ehdr, 64) };
    let word = |b: &[u8], at: usize, n: usize| b[at..at + n].iter().rev().fold(0u64, |v, &x| v << 8 | x as u64);
    // ELF64: `e_phoff` at 32, `e_phentsize` at 54, `e_phnum` at 56.
    let (phoff, phentsize, phnum) = (word(head, 32, 8) as usize, word(head, 54, 2) as usize, word(head, 56, 2) as usize);
    if phentsize != core::mem::size_of::<Phdr>() {
        return None;
    }
    // SAFETY: the program header table follows the ELF header in the same
    // mapped segment (lld's layout), `phnum` entries of `phentsize` bytes.
    let table = unsafe { core::slice::from_raw_parts(ehdr.wrapping_add(phoff), phnum * phentsize) };
    table.chunks_exact(phentsize).find(|p| word(p, 0, 4) as u32 == PT_TLS).map(|p| Phdr {
        p_type: PT_TLS,
        p_flags: word(p, 4, 4) as u32,
        p_offset: word(p, 8, 8),
        p_vaddr: word(p, 16, 8),
        p_paddr: word(p, 24, 8),
        p_filesz: word(p, 32, 8),
        p_memsz: word(p, 40, 8),
        p_align: word(p, 48, 8),
    })
}

/// System V stack for `relibc_start_v1`, filled from the startup block.
///
/// # Safety
/// Once, on the first thread, before anything else runs.
unsafe fn build_stack() -> &'static crate::start::Stack<'static> {
    let argc = azos_libsys::argc();
    let argv = azos_libsys::argv_blob();
    let env = azos_libsys::personality_blob();
    let (words, bytes) = super::startup_layout::startup_stack_size(argc, argv, env).unwrap_or_else(|| azos_libsys::exit(127));
    let table_bytes = words * core::mem::size_of::<usize>();
    let ptr = azos_libsys::mem::map_anon(bytes, azos_libsys::mem::Prot::READ.union(azos_libsys::mem::Prot::WRITE))
        .unwrap_or_else(|_| azos_libsys::exit(127));
    // SAFETY: the new mapping lasts for the process. Its aligned pointer table and string area are disjoint.
    let (stack, strings) = unsafe {
        let table = core::slice::from_raw_parts_mut(ptr.as_ptr().cast::<usize>(), words);
        let strings = core::slice::from_raw_parts_mut(ptr.as_ptr().add(table_bytes), bytes - table_bytes);
        (table, strings)
    };
    let (args, envs) = strings.split_at_mut(argv.len().max(1));
    args[..argv.len()].copy_from_slice(argv);
    envs.copy_from_slice(env);
    let stack_ptr = stack.as_ptr();
    let mut w = 0;
    let mut put = |v: usize| {
        stack[w] = v;
        w += 1;
    };
    // No startup block, so the image has no argv0.
    put(argc.max(1));
    if argc == 0 {
        put(args.as_ptr() as usize);
    }
    for a in args.split_inclusive(|&b| b == 0).take(argc) {
        put(a.as_ptr() as usize);
    }
    put(0);
    for e in envs.split_inclusive(|&b| b == 0) {
        put(e.as_ptr() as usize);
    }
    put(0);
    // One aux phdr: the image's `PT_TLS`, or an empty template when it has none.
    let phdr = unsafe { &mut *ptr::addr_of_mut!(TLS_PHDR) };
    if let Some(tls) = image_tls() {
        *phdr = tls;
    }
    for (k, v) in [
        (AT_PHDR, ptr::from_mut(phdr) as usize),
        (AT_PHENT, core::mem::size_of::<Phdr>()),
        (AT_PHNUM, 1),
        (AT_PAGESZ, azos_libsys::page_size()),
        (AT_NULL, 0),
    ] {
        put(k);
        put(v);
    }
    // SAFETY: `Stack` is a view of the words just written, `argc` first.
    unsafe { &*stack_ptr.cast::<crate::start::Stack<'static>>() }
}

/// Entry from `_azos_entry`.
///
/// # Safety
/// Called once, by `_azos_entry`, with the kernel's startup block and tagged seed slot (or zero).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn relibc_azos_start(_arg: usize, startup_block: usize, seed: usize) -> ! {
    azos_libsys::adopt_vdso(startup_block);
    azos_libsys::startup_init(startup_block);
    // SAFETY: first entry owns the tagged seed slot and the relibc startup stack exclusively.
    let sp = unsafe {
        azos_libsys::rand::init(seed);
        build_stack()
    };
    unsafe { relibc_start_v1(sp, main) }
}

/// Called from `relibc_start_v1` once TLS and the allocator exist.
pub(crate) unsafe fn init() {
    super::fdtab::init_stdio();
}

/// Caller's thread pointer, or 0 while TLS is not installed.
pub fn thread_pointer() -> usize {
    let tp: usize;
    #[cfg(target_arch = "riscv64")]
    unsafe {
        core::arch::asm!("mv {}, tp", out(reg) tp, options(nomem, nostack));
    }
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("mrs {}, tpidr_el0", out(reg) tp, options(nomem, nostack));
    }
    // FS base cannot be read until it is valid. This flag stands in for it.
    #[cfg(target_arch = "x86_64")]
    {
        tp = usize::from(TLS_READY.load(core::sync::atomic::Ordering::Acquire));
    }
    tp
}

/// Point this thread at its TLS (`Tcb::activate`). `tls_end` is the TCB, at the
/// end of the static TLS block. `tls_len` is that block's size.
///
/// # Safety
/// `tls_end - tls_len` .. `tls_end` is the thread's TLS, copied from its template.
pub(crate) unsafe fn activate_tls(tls_end: usize, tls_len: usize) {
    #[cfg(target_arch = "aarch64")]
    {
        // The ABI slot just below the TLS holds a pointer to the TCB.
        let abi_ptr = tls_end - tls_len - 16;
        unsafe {
            ptr::write(abi_ptr as *mut usize, tls_end);
            core::arch::asm!("msr tpidr_el0, {}", in(reg) abi_ptr, options(nostack));
        }
    }
    #[cfg(target_arch = "riscv64")]
    {
        // `tp` addresses the static TLS. The word below it points at the TCB.
        let tls_start = tls_end - tls_len;
        unsafe {
            ptr::write((tls_start - 8) as *mut usize, tls_end);
            core::arch::asm!("mv tp, {}", in(reg) tls_start, options(nostack));
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let _ = tls_len;
        // `rlct_clone` threads start with an FS base. Only the main thread has none here.
        if !TLS_READY.load(core::sync::atomic::Ordering::Acquire) {
            if azos_libsys::set_thread_pointer(tls_end as u64).is_err() {
                azos_libsys::exit(127)
            }
            TLS_READY.store(true, core::sync::atomic::Ordering::Release);
        }
    }
}

/// The main thread has its FS base.
// arch-only: the other ISAs read their thread pointer register.
#[cfg(target_arch = "x86_64")]
static TLS_READY: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
