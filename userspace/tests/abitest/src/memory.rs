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
    let pages = ASK_BYTES / sys::PAGE_SIZE;
    let mut granted = 0usize;
    while granted < pages
        && map_word(sys::PAGE_SIZE as u64, sys::Prot::READ_WRITE) > 0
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
/// key (`SHM_INSPECT_NAMES` .. `SHM_INSPECT_DEVICE`) finds no capability, and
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
    let public = sys::cap_lookup(sys::ty::SHM.raw(), SHM_INSPECT_PUBLIC);
    let admin = sys::cap_lookup(sys::ty::SHM.raw(), SHM_INSPECT_ADMIN);
    let keys = [
        SHM_INSPECT_NAMES, SHM_INSPECT_RPC, SHM_INSPECT_MCP, SHM_INSPECT_COMPONENTS, SHM_INSPECT_LOGINS, SHM_INSPECT_CLOCK,
        SHM_INSPECT_DEVICE,
    ];
    let granted = keys.iter().filter(|&&k| sys::cap_lookup(sys::ty::SHM.raw(), k) > 0).count();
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
    ]) {
        expect_true(name, sys::cap_lookup(sys::ty::SHM.raw(), *k) < 0);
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
/// data faults (`Faulted(Segv)`) and changes nothing. A copy-on-write copy once
/// handed a forked child a private WRITABLE copy that kept the execute bit:
/// writable code (the fork is the Linux personality's now; its row is
/// `lxhello`'s). Canary `cow-ro-canary` (gate row): the stores and the read
/// succeed and these checks fail.
pub(crate) fn check_code_is_read_only() {
    for (what, mode) in [(0u8, &b"store-code"[..]), (1u8, &b"store-rodata"[..])] {
        let pid = spawn_child(&[mode]);
        let (got, st) = if pid > 0 { reap_by_tid(pid) } else { (-1, -1) };
        let ok = got == pid && st == azos_abi::exit_note::code::FAULT_SEGV;
        if what == 0 {
            expect_true(b"wx: a process's store to its code faults (fault segv)", ok);
        } else {
            expect_true(b"wx: a process's store to read-only data faults (fault segv)", ok);
        }
    }
    // The kernel writing for the process (a `read` into its code) is refused
    // the same way: `copy_to_user` breaks copy-on-write, and code is no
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
/// dies with `Faulted(Segv)`. Canary `rodata-exec-canary` (gate row): read-only
/// segments map read-execute, the call returns and the child exits 0x66.
pub(crate) fn check_rodata_not_executable() {
    let pid = spawn_child(&[b"call-rodata"]);
    let (got, st) = if pid > 0 { reap_by_tid(pid) } else { (-1, -1) };
    out(b"[ABITEST] elfperm: the .rodata call child status=");
    print_i(st as isize);
    outln(b"");
    expect_true(b"elfperm: a call into .rodata faults (fault segv)", got == pid && st == azos_abi::exit_note::code::FAULT_SEGV);
}

/// `mmap`'s `prot` is honoured (security): a store to a
/// `PROT_READ` mapping faults (`Faulted(Segv)`) and a `read()` into it is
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
    expect_eq(b"mprot: a store to PROT_READ memory faults (fault segv)", store(b"mmap-ro") as isize, azos_abi::exit_note::code::FAULT_SEGV as isize);
    expect_eq(b"mprot: PROT_READ memory reads zero", unsafe { core::ptr::read_volatile(ro as *const u8) } as isize, 0);
    let f = open_root(sys::cstr!(b"/fat/CONFIG.INI"), sys::OpenFlags::READ);
    let r = if f >= 0 {
        sys::posix::file_read_typed(f as u32, unsafe { core::slice::from_raw_parts_mut(ro as *mut u8, 4) })
    } else { 0 };
    if f >= 0 { sys::close_typed(f as u32); }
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
        expect_eq(b"mprot: a store to PROT_NONE memory faults (fault segv)", store(b"mmap-none") as isize, azos_abi::exit_note::code::FAULT_SEGV as isize);
    }
    // Not unmapped: the row stays one call short of a quarter of the
    // filter's room (`seccomp-tests`); the pages go with the task.
}
