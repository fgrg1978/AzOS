// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Address-space permissions, views and map growth.

use crate::*;

/// Map far more than any budget allows, and report what was granted.
///
/// **A frame budget applies to every task; nothing in the gate
/// had ever seen it REFUSE.** A quota that never refuses anything is
/// indistinguishable from one that is not wired, and every other assertion in
/// this program passes either way.
///
/// One granule at a time (`SYS_MO_MAP`, anonymous), so the honest observable is
/// the *granted* total: under `mem-quota-canary` the autorun budget is 64
/// pages, so a request for 1 MiB (256 pages) must run dry far short of it. On a
/// normal build the budget is 2048 and the same request is satisfied in full
/// — which is why this reports instead of asserting: one program, two correct
/// outcomes, and the gate row knows which build it booted.
///
/// The request is deliberately well under the user ceiling (32 MiB) so the VA
/// cannot be what bounds it; only the budget or an empty allocator can, and the
/// kernel's own `mem quota refused` counter tells those two apart.
pub(crate) fn report_map_growth() {
    const ASK_BYTES: usize = 1024 * 1024;
    let pages = ASK_BYTES / sys::page_size();
    let mut granted = 0usize;
    while granted < pages
        && map_word(sys::page_size() as u64, sys::Prot::READ_WRITE) > 0
    {
        granted += 1;
    }
    out(b"[ABITEST] map granted ");
    print_i(granted as isize);
    out(b" of ");
    print_i(pages as isize);
    outln(b" pages requested");
}

/// The introspection regions a row is granted are the ones it declares:
/// `ABITEST.ELF`'s row (the autorun row) declares the public region, and the
/// admin one against the task view it holds, and no view region. Each view
/// key (`SHM_INSPECT_NAMES` .. `SHM_INSPECT_USB`) finds no capability, and
/// the public region names no task (`sched/tasks` is the admin region's).
/// The task list is read with no wait: a child is in it when the spawn
/// returns, and gone when its reap does (the kernel writes a row where the
/// task changes). The rest of the list is checked by its users below: a
/// child, its child, an orphan's adopter.
///
/// Canaries: the kernel feature `inspect-view-canary` grants every view region
/// with the public one: the `views: ... not granted` lines go red;
/// `task-view-stale-canary` writes a task's row at the next refresh instead of
/// where it changes: the two task-list lines about the child go red.
pub(crate) fn check_views() {
    use azos_abi::cap::*;
    let public = sys::call_error::word_of(sys::caps::find::<sys::targets::Shm>(SHM_INSPECT_PUBLIC));
    let admin = sys::call_error::word_of(sys::caps::find::<sys::targets::Shm>(SHM_INSPECT_ADMIN));
    let keys = [
        SHM_INSPECT_NAMES, SHM_INSPECT_RPC, SHM_INSPECT_MCP, SHM_INSPECT_COMPONENTS, SHM_INSPECT_LOGINS, SHM_INSPECT_CLOCK,
        SHM_INSPECT_DEVICE, SHM_INSPECT_USB,
    ];
    let granted = keys.iter().filter(|&&k| sys::call_error::word_of(sys::caps::find::<sys::targets::Shm>(k)) > 0).count();
    out(b"[ABITEST] views: public=");
    print_i((public > 0) as isize);
    out(b" admin=");
    print_i((admin > 0) as isize);
    out(b" views=");
    print_i(granted as isize);
    outln(b"");
    expect_true(b"views: the public region is granted", public > 0);
    expect_true(b"views: the admin region is granted against the task view", admin > 0);
    for (k, name) in keys.iter().zip([
        &b"views: inspect.names is not granted"[..],
        b"views: inspect.rpc is not granted",
        b"views: inspect.mcp is not granted",
        b"views: inspect.components is not granted",
        b"views: inspect.logins is not granted",
        b"views: inspect.clock is not granted",
        b"views: inspect.device is not granted",
        b"views: inspect.usb is not granted",
    ]) {
        expect_true(name, sys::call_error::word_of(sys::caps::find::<sys::targets::Shm>(*k)) < 0);
    }
    let tasks = shared::tree()
        .map(|v| v.with(azos_inspect_lib::Source::Public, |r| r.lookup("sched/tasks")).ok().flatten().is_some());
    expect_true(b"views: the public region names no task", tasks == Some(false));
    // The task list (admin) shows this task and a child it starts.
    let child = spawn_child(&[b"nap", b"2000"]);
    expect_true(b"views: spawn a child", child > 0);
    if child <= 0 { return; }
    let mut rows = [(0u32, 0u32, 0u8); 64];
    let n = task_rows(&mut rows).unwrap_or(0).min(rows.len());
    let me = self_tid() as u32;
    expect_true(b"views: the task list shows this task", rows[..n].iter().any(|r| r.0 == me));
    expect_true(b"views: the task list shows the child under it", rows[..n].iter().any(|r| r.0 == child as u32 && r.1 == me));
    let (got, _) = reap_by_tid(child);
    let n = task_rows(&mut rows).unwrap_or(0).min(rows.len());
    expect_true(b"views: the reaped child is off the task list at once", !rows[..n].iter().any(|r| r.0 == child as u32));
    expect_eq(b"views: the child is reaped", got, child);
}

/// W^X (security): a process's store to its own code or read-only
/// data faults (`Faulted(Access)`) and changes nothing. A copy-on-write copy once
/// handed a forked child a private WRITABLE copy that kept the execute bit:
/// writable code (the fork is the Linux personality's now; its row is
/// `lxhello`'s). Canary `cow-ro-canary` (gate row): the stores and the read
/// succeed and these checks fail.
pub(crate) fn check_code_is_read_only() {
    for (what, mode) in [(0u8, &b"store-code"[..]), (1u8, &b"store-rodata"[..])] {
        let pid = spawn_child(&[mode]);
        let (got, st) = if pid > 0 { reap_by_tid(pid) } else { (-1, -1) };
        let ok = got == pid && st == azos_abi::exit_note::code::FAULT_ACCESS;
        if what == 0 {
            expect_true(b"wx: a process's store to its code faults (fault segv)", ok);
        } else {
            expect_true(b"wx: a process's store to read-only data faults (fault segv)", ok);
        }
    }
    // The kernel writing for the process (a `read` into its code) is refused
    // the same way: a user copy breaks copy-on-write, and code is no
    // longer copy-on-write.
    let pid = spawn_child(&[b"read-into-code"]);
    let (got, st) = if pid > 0 { reap_by_tid(pid) } else { (-1, -1) };
    expect_true(b"wx: a read() into a process's code is refused", got == pid && st == 0);
}

/// Read-only data is never executable (VI). A page two `PT_LOAD`
/// segments shared took the union of their permissions, so the `.rodata`
/// on the last `.text` page ran. The loader now maps each page with its own
/// segment's permissions only (and refuses an image whose segments mapped
/// differently share a page), and `user*.ld` starts `.rodata` on a page of
/// its own. A child process calls a `ret` instruction held in `.rodata`: it
/// dies with `Faulted(Access)`. Canary `rodata-exec-canary` (gate row): read-only
/// segments map read-execute, the call returns and the child exits 0x66.
pub(crate) fn check_rodata_not_executable() {
    let pid = spawn_child(&[b"call-rodata"]);
    let (got, st) = if pid > 0 { reap_by_tid(pid) } else { (-1, -1) };
    out(b"[ABITEST] elfperm: the .rodata call child status=");
    print_i(st as isize);
    outln(b"");
    expect_true(b"elfperm: a call into .rodata faults (fault segv)", got == pid && st == azos_abi::exit_note::code::FAULT_ACCESS);
}

/// This program's text is mapped so that an indirect branch must land on a pad, where the CPU checks it (`HWCAP_A64_BTI`, `HWCAP_X86_CET_IBT`): a
/// child that branches beside one dies with `Faulted(LandingPad)`. Without the check it exits 0x66. Canary
/// `user-bti-unguarded-canary`: the bit is published and the child exits 0x66.
pub(crate) fn check_landing_pads() {
    use azos_abi::exit_note::{ExitNote, FaultKind};
    #[cfg(target_arch = "aarch64")]
    let checked = sys::vdso_hwcap() & sys::hwcap::HWCAP_A64_BTI != 0;
    #[cfg(target_arch = "x86_64")]
    let checked = sys::vdso_hwcap() & sys::hwcap::HWCAP_X86_CET_IBT != 0;
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    let checked = false;
    let pid = spawn_child(&[b"off-pad"]);
    let (got, st) = if pid > 0 { reap_by_tid(pid) } else { (-1, -1) };
    out(if checked { b"[ABITEST] cfi: guarded text, child status=" } else { b"[ABITEST] cfi: no guarded text, child status=" });
    print_i(st as isize);
    outln(b"");
    let want = if checked { ExitNote::Faulted(FaultKind::LandingPad).code() } else { 0x66 };
    expect_true(b"cfi: a branch beside a landing pad ends as the hwcap says", got == pid && st == want);
    check_shadow_stack();
}

/// A child that returns where its call did not come from dies with `Faulted(ShadowStack)` where it has a shadow stack
/// (`HWCAP_X86_CET_SHSTK`), and exits 0x66 elsewhere.
fn check_shadow_stack() {
    use azos_abi::exit_note::{ExitNote, FaultKind};
    #[cfg(target_arch = "x86_64")]
    let kept = sys::vdso_hwcap() & sys::hwcap::HWCAP_X86_CET_SHSTK != 0;
    #[cfg(not(target_arch = "x86_64"))]
    let kept = false;
    let pid = spawn_child(&[b"smash"]);
    let (got, st) = if pid > 0 { reap_by_tid(pid) } else { (-1, -1) };
    let want = if kept { ExitNote::Faulted(FaultKind::ShadowStack).code() } else { 0x66 };
    expect_true(b"cfi: a return to another address ends as the hwcap says", got == pid && st == want);
}

/// A word the linker places in the RELRO segment.
#[link_section = ".data.rel.ro"]
static RELRO_WORD: u64 = 0x5245_4c52_4f5f_5744;

/// An image's RELRO is read-only for good (security). Its page cannot be made writable, set `PROT_NONE` (which
/// would free it for a writable zero page) or unmapped, and a store to it faults. Canary `relro-writable-canary`
/// (gate row): the loader seals nothing, the calls succeed and the child's store goes through (status 0x77).
pub(crate) fn check_relro_sealed() {
    use azos_abi::call_error::MemError;
    let bytes = sys::page_size();
    let word = core::hint::black_box(&RELRO_WORD as *const u64 as usize);
    let Some(page) = core::ptr::NonNull::new((word & !(bytes - 1)) as *mut u8) else { return };
    let denied = Err(MemError::Denied);
    // SAFETY: RELRO is sealed against a change of access.
    expect_true(b"relro: mprotect to read-write is refused", unsafe { sys::mem::protect(page, bytes, sys::Prot::READ_WRITE) } == denied);
    // SAFETY: RELRO is sealed against the release of its pages.
    expect_true(b"relro: PROT_NONE is refused", unsafe { sys::mem::protect(page, bytes, sys::Prot::NONE) } == denied);
    // SAFETY: the RELRO page is sealed against unmapping.
    expect_true(b"relro: munmap is refused", unsafe { sys::mem::unmap_anon(page, bytes) } == denied);
    expect_true(b"relro: the word is still there", unsafe { core::ptr::read_volatile(word as *const u64) } == RELRO_WORD);
    let pid = spawn_child(&[b"store-relro"]);
    let (got, st) = if pid > 0 { reap_by_tid(pid) } else { (-1, -1) };
    out(b"[ABITEST] relro: the store child status=");
    print_i(st as isize);
    outln(b"");
    expect_true(b"relro: a store to the RELRO page faults (fault segv)", got == pid && st == azos_abi::exit_note::code::FAULT_ACCESS);
}

/// The word every system call of this program branches through is the kernel's, in a sealed page. `startup`: its
/// startup block. Without one the page is at its fixed place.
pub(crate) fn check_vdso_word_sealed(startup: Option<&azos_abi::ushell::StartupBlock>) {
    let bytes = sys::page_size();
    let word = azos_abi::vdso::base_word();
    let Some(page) = core::ptr::NonNull::new((word & !(bytes - 1)) as *mut u8) else { return };
    // SAFETY: the page is sealed against a change of access.
    let refused = unsafe { sys::mem::protect(page, bytes, sys::Prot::READ_WRITE) } == Err(azos_abi::call_error::MemError::Denied);
    expect_true(b"vdso: the page of the base refuses mprotect", refused);
    let placed = startup.map_or(azos_abi::vdso::VDSO_USER_BASE, |block| block.vdso_base as usize);
    // SAFETY: the word of this program.
    expect_true(b"vdso: the base is the kernel's", unsafe { core::ptr::read_volatile(word as *const usize) } == placed);
}

/// Where six spawns of the same native image land: the image, the stack, the mmap area and the vDSO, each asked of six
/// children of its own. Measured, not asserted: the number of distinct places and how many images stayed at the link
/// address depend on `USER_ASLR` and on the boot's seed, and the gate row that booted the build knows which it wants (a
/// moved image, a fixed draw, a boot without a seed). `spawns` is the fewest any of the four reaped.
pub(crate) fn check_aslr_places() {
    let image = aslr_probe(b"aslr-where");
    let stack = aslr_probe(b"aslr-stack");
    let mmap = aslr_probe(b"aslr-mmap");
    let vdso = aslr_probe(b"aslr-vdso");
    let spawns = image.spawns.min(stack.spawns).min(mmap.spawns).min(vdso.spawns);
    let fields: [(&[u8], usize); 6] = [
        (b"[ABITEST] aslr: places seen=", image.distinct), (b" near=", image.near), (b" spawns=", spawns),
        (b" stack=", stack.distinct), (b" mmap=", mmap.distinct), (b" vdso=", vdso.distinct),
    ];
    for (label, n) in fields {
        out(label);
        print_i(n as isize);
    }
    outln(b"");
}

struct Places {
    distinct: usize,
    near: usize,
    spawns: usize,
}

/// Six children in `mode`, each of which exits with 7 bits of the address it was asked for.
fn aslr_probe(mode: &[u8]) -> Places {
    let mut codes = [0i32; 6];
    let mut spawns = 0;
    for _ in 0..codes.len() {
        let pid = spawn_child(&[mode]);
        let (reaped, st) = if pid > 0 { reap_by_tid(pid) } else { (-1, -1) };
        if reaped == pid && (0..128).contains(&st) {
            codes[spawns] = st;
            spawns += 1;
        }
    }
    let codes = &codes[..spawns];
    let distinct = (0..spawns).filter(|&i| !codes[..i].contains(&codes[i])).count();
    Places { distinct, near: codes.iter().filter(|c| **c & 0x40 != 0).count(), spawns }
}

/// The addresses a program unmaps come back to it, after a quarantine (Kconfig `MM_VA_QUARANTINE_MIB`): a loop of maps does not run
/// out of them, and a stale pointer faults meanwhile.
pub(crate) fn check_address_reuse() {
    let run = |mode: &[u8]| {
        let pid = spawn_child(&[mode]);
        if pid > 0 { reap_by_tid(pid).1 as isize } else { -1 }
    };
    expect_eq(b"reuse: a loop of maps and unmaps never runs out", run(b"mmap-loop"), 0);
    expect_eq(b"reuse: a store to an unmapped page faults (fault segv)", run(b"mmap-stale"), azos_abi::exit_note::code::FAULT_ACCESS as isize);
}

/// `mmap`'s `prot` is honoured (security): a store to a
/// `PROT_READ` mapping faults (`Faulted(Access)`) and a `read()` into it is
/// refused; a `PROT_READ | PROT_WRITE` mapping takes stores; `0` maps
/// nothing (a store faults). Canary `mmap-prot-canary`: every mapping is
/// read-write again and these checks fail.
pub(crate) fn check_mmap_prot() {
    let ro = map_word(4096, sys::Prot::READ);
    expect_true(b"mprot: mmap(PROT_READ)", ro > 0);
    if ro <= 0 { return; }
    // The store faults in a child that maps the same protection, as the
    // fault ends the process that makes it.
    let store = |mode: &[u8]| {
        let pid = spawn_child(&[mode]);
        if pid > 0 { reap_by_tid(pid).1 } else { -1 }
    };
    expect_eq(b"mprot: a store to PROT_READ memory faults (fault segv)", store(b"mmap-ro") as isize, azos_abi::exit_note::code::FAULT_ACCESS as isize);
    expect_eq(b"mprot: PROT_READ memory reads zero", unsafe { core::ptr::read_volatile(ro as *const u8) } as isize, 0);
    let f = open_root(sys::cstr!(b"/fat/CONFIG.INI"), sys::OpenFlags::READ);
    let r = if f >= 0 {
        read_at_word(f as azos_abi::cap::HandleWord, 0, unsafe { core::slice::from_raw_parts_mut(ro as *mut u8, 4) })
    } else { 0 };
    if f >= 0 { let _ = sys::caps::close(f as azos_abi::cap::HandleWord); }
    expect_true(b"mprot: a read() into PROT_READ memory is refused", f >= 0 && r < 0);
    let rw = map_word(4096, sys::Prot::READ_WRITE);
    let ok = rw > 0 && unsafe {
        core::ptr::write_volatile(rw as *mut u8, 9);
        core::ptr::read_volatile(rw as *const u8) == 9
    };
    expect_true(b"mprot: PROT_READ|PROT_WRITE memory takes stores", ok);
    let none = map_word(4096, sys::Prot::NONE);
    expect_true(b"mprot: mmap(PROT_NONE) reserves", none > 0);
    if none > 0 {
        expect_eq(b"mprot: a store to PROT_NONE memory faults (fault segv)", store(b"mmap-none") as isize, azos_abi::exit_note::code::FAULT_ACCESS as isize);
    }
    // Not unmapped: the row stays one call short of a quarter of the
    // filter's room (`seccomp-tests`); the pages go with the task.
}
