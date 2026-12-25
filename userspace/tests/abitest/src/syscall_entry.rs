// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The syscall entry contract: registers, stubs, refused arms and unknown numbers.

use crate::*;

#[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64")))]
compile_error!("abitest: no syscall instruction for this ISA (riscv64, aarch64, x86_64)");

// On return, ring 3 may rely on the callee-saved registers, sp/gp/tp and the call's outputs. Everything else is clobbered, and with SYSCALL_LEAN_ENTRY comes back zeroed.
// The cap_info probe passes `SYSCALL_ABI_CANARY_A1` in the second argument register. A kernel built with `syscall-abi-canary` flips a callee-saved bit on the native exit for exactly that value, and its `survive` check goes red.

/// Pattern base of the callee-saved registers (register k gets base + k).
const SYSABI_PAT: u64 = 0x5A00;

/// What the clobbered registers are filled with before the call.
const SYSABI_Q: u64 = 0x7E57;

/// The probe's record: `saved` (the caller's own callee-saved file),
/// `after` (that file after the call), `clob` (the clobbered registers after
/// the call). Sizes cover the largest ISA.
#[repr(C)]
struct SysAbiRec {
    saved: [u64; 14],
    after: [u64; 14],
    clob: [u64; 12],
}

/// riscv64: s0-s11, gp, tp and ra (s11 carries the record's address, so its
/// own "pattern" is that address); clobbered t0-t6, a7.
#[cfg(target_arch = "riscv64")]
fn sysabi_probe(nr: u64, a0: u64, a1: u64, r: &mut SysAbiRec, entry: usize) -> isize {
    let rc: isize;
    unsafe {
        azos_abi::syscall_asm!(riscv;
            "sd s0, 0({b})", "sd s1, 8({b})", "sd s2, 16({b})", "sd s3, 24({b})",
            "sd s4, 32({b})", "sd s5, 40({b})", "sd s6, 48({b})", "sd s7, 56({b})",
            "sd s8, 64({b})", "sd s9, 72({b})", "sd s10, 80({b})", "sd s11, 88({b})",
            "sd gp, 96({b})", "sd tp, 104({b})",
            "mv s11, {b}",
            "li s0, {p0}", "li s1, {p1}", "li s2, {p2}", "li s3, {p3}", "li s4, {p4}",
            "li s5, {p5}", "li s6, {p6}", "li s7, {p7}", "li s8, {p8}", "li s9, {p9}",
            "li s10, {p10}", "li gp, {p12}", "li tp, {p13}",
            "li ra, {q}", "li t0, {q}", "li t1, {q}", "li t2, {q}", "li t3, {q}",
            "li t4, {q}", "li t5, {q}", "li t6, {q}",
            "jalr a6",
            "sd s0, 112(s11)", "sd s1, 120(s11)", "sd s2, 128(s11)", "sd s3, 136(s11)",
            "sd s4, 144(s11)", "sd s5, 152(s11)", "sd s6, 160(s11)", "sd s7, 168(s11)",
            "sd s8, 176(s11)", "sd s9, 184(s11)", "sd s10, 192(s11)", "sd s11, 200(s11)",
            "sd gp, 208(s11)", "sd tp, 216(s11)",
            "sd ra, 224(s11)", "sd t0, 232(s11)", "sd t1, 240(s11)", "sd t2, 248(s11)",
            "sd t3, 256(s11)", "sd t4, 264(s11)", "sd t5, 272(s11)", "sd t6, 280(s11)",
            "sd a7, 288(s11)",
            "mv t0, s11",
            "ld s0, 0(t0)", "ld s1, 8(t0)", "ld s2, 16(t0)", "ld s3, 24(t0)",
            "ld s4, 32(t0)", "ld s5, 40(t0)", "ld s6, 48(t0)", "ld s7, 56(t0)",
            "ld s8, 64(t0)", "ld s9, 72(t0)", "ld s10, 80(t0)", "ld s11, 88(t0)",
            "ld gp, 96(t0)", "ld tp, 104(t0)",
            b = in(reg) r as *mut SysAbiRec,
            p0 = const SYSABI_PAT, p1 = const SYSABI_PAT + 1, p2 = const SYSABI_PAT + 2,
            p3 = const SYSABI_PAT + 3, p4 = const SYSABI_PAT + 4, p5 = const SYSABI_PAT + 5,
            p6 = const SYSABI_PAT + 6, p7 = const SYSABI_PAT + 7, p8 = const SYSABI_PAT + 8,
            p9 = const SYSABI_PAT + 9, p10 = const SYSABI_PAT + 10,
            p12 = const SYSABI_PAT + 12, p13 = const SYSABI_PAT + 13,
            q = const SYSABI_Q,
            in("a7") nr,
            inlateout("a0") a0 as isize => rc,
            in("a1") a1,
            in("a2") 0u64, in("a3") 0u64, in("a4") 0u64, in("a5") 0u64,
            // The template writes every s, t and ra register: the entry rides
            // in a6, which is no argument and which the probed calls leave alone.
            in("a6") entry,
            // ra: the link into the vDSO entry and back.
            out("ra") _,
            lateout("t0") _, lateout("t1") _, lateout("t2") _, lateout("t3") _,
            lateout("t4") _, lateout("t5") _, lateout("t6") _, lateout("a7") _,
        );
    }
    rc
}

/// aarch64: x18-x29 and x30 (x18 is the platform register rustc reserves,
/// which the contract keeps; x28 carries the record's address); clobbered
/// x7-x17.
#[cfg(target_arch = "aarch64")]
fn sysabi_probe(nr: u64, a0: u64, a1: u64, r: &mut SysAbiRec, entry: usize) -> isize {
    let rc: isize;
    unsafe {
        azos_abi::syscall_asm!(aarch64;
            "stp x18, x19, [{b}]", "stp x20, x21, [{b}, #16]", "stp x22, x23, [{b}, #32]",
            "stp x24, x25, [{b}, #48]", "stp x26, x27, [{b}, #64]", "stp x28, x29, [{b}, #80]",
            "mov x28, {b}",
            "mov x18, #{p0}", "mov x19, #{p1}", "mov x20, #{p2}", "mov x21, #{p3}",
            "mov x22, #{p4}", "mov x23, #{p5}", "mov x24, #{p6}", "mov x25, #{p7}",
            "mov x26, #{p8}", "mov x27, #{p9}", "mov x29, #{p11}",
            "mov x7, #{q}", "mov x9, #{q}", "mov x10, #{q}", "mov x11, #{q}",
            "mov x12, #{q}", "mov x13, #{q}", "mov x14, #{q}", "mov x15, #{q}",
            "mov x16, #{q}", "mov x17, #{q}", "mov x30, #{q}",
            "blr x6",
            "stp x18, x19, [x28, #112]", "stp x20, x21, [x28, #128]", "stp x22, x23, [x28, #144]",
            "stp x24, x25, [x28, #160]", "stp x26, x27, [x28, #176]", "stp x28, x29, [x28, #192]",
            "stp x7, x8, [x28, #224]", "stp x9, x10, [x28, #240]", "stp x11, x12, [x28, #256]",
            "stp x13, x14, [x28, #272]", "stp x15, x16, [x28, #288]", "stp x17, x30, [x28, #304]",
            "mov x9, x28",
            "ldp x18, x19, [x9]", "ldp x20, x21, [x9, #16]", "ldp x22, x23, [x9, #32]",
            "ldp x24, x25, [x9, #48]", "ldp x26, x27, [x9, #64]", "ldp x28, x29, [x9, #80]",
            b = in(reg) r as *mut SysAbiRec,
            p0 = const SYSABI_PAT, p1 = const SYSABI_PAT + 1, p2 = const SYSABI_PAT + 2,
            p3 = const SYSABI_PAT + 3, p4 = const SYSABI_PAT + 4, p5 = const SYSABI_PAT + 5,
            p6 = const SYSABI_PAT + 6, p7 = const SYSABI_PAT + 7, p8 = const SYSABI_PAT + 8,
            p9 = const SYSABI_PAT + 9, p11 = const SYSABI_PAT + 11,
            q = const SYSABI_Q,
            in("x8") nr,
            inlateout("x0") a0 as isize => rc,
            in("x1") a1,
            in("x2") 0u64, in("x3") 0u64, in("x4") 0u64, in("x5") 0u64,
            // As riscv64's a6: a register the template and the calls leave alone.
            in("x6") entry,
            lateout("x7") _, lateout("x8") _, lateout("x9") _, lateout("x10") _,
            lateout("x11") _, lateout("x12") _, lateout("x13") _, lateout("x14") _,
            lateout("x15") _, lateout("x16") _, lateout("x17") _,
            // x30: the link into the vDSO entry and back.
            out("x30") _,
        );
    }
    rc
}

/// x86_64: rbx, rbp, r12-r15 (r15 carries the record's address); rcx and
/// r11 are what `sysret` makes them (the return RIP, RFLAGS).
#[cfg(target_arch = "x86_64")]
fn sysabi_probe(nr: u64, a0: u64, a1: u64, r: &mut SysAbiRec, entry: usize) -> isize {
    let rc: isize;
    unsafe {
        azos_abi::syscall_asm!(x86_64;
            "mov [{b}], rbx", "mov [{b} + 8], rbp", "mov [{b} + 16], r12",
            "mov [{b} + 24], r13", "mov [{b} + 32], r14", "mov [{b} + 40], r15",
            "mov r15, {b}",
            "mov rbx, {p0}", "mov rbp, {p1}", "mov r12, {p2}", "mov r13, {p3}", "mov r14, {p4}",
            "lea r12, [rip + 2f]",
            "jmp r11",
            "2:",
            "mov [r15 + 224], rcx", "mov [r15 + 232], r11",
            "mov [r15 + 112], rbx", "mov [r15 + 120], rbp", "mov [r15 + 128], r12",
            "mov [r15 + 136], r13", "mov [r15 + 144], r14", "mov [r15 + 152], r15",
            "mov rcx, r15",
            "mov rbx, [rcx]", "mov rbp, [rcx + 8]", "mov r12, [rcx + 16]",
            "mov r13, [rcx + 24]", "mov r14, [rcx + 32]", "mov r15, [rcx + 40]",
            b = in(reg) r as *mut SysAbiRec,
            p0 = const SYSABI_PAT, p1 = const SYSABI_PAT + 1, p2 = const SYSABI_PAT + 2,
            p3 = const SYSABI_PAT + 3, p4 = const SYSABI_PAT + 4,
            inlateout("rax") nr as isize => rc,
            in("rdi") a0,
            in("rsi") a1,
            in("rdx") 0u64, in("r10") 0u64, in("r8") 0u64, in("r9") 0u64,
            lateout("rcx") _,
            // The entry rides in what `syscall` overwrites: every other free register is written above.
            inlateout("r11") entry => _,
        );
    }
    rc
}

/// Did every callee-saved register come back as the probe set it? (The
/// register that carried the record's address must come back as that
/// address.)
fn sysabi_callee_ok(r: &SysAbiRec) -> bool {
    let base = r as *const SysAbiRec as u64;
    #[cfg(target_arch = "riscv64")]
    let want: [u64; 14] = core::array::from_fn(|k| if k == 11 { base } else { SYSABI_PAT + k as u64 });
    #[cfg(target_arch = "aarch64")]
    let want: [u64; 12] = core::array::from_fn(|k| if k == 10 { base } else { SYSABI_PAT + k as u64 });
    #[cfg(target_arch = "x86_64")]
    let want: [u64; 6] = core::array::from_fn(|k| if k == 5 { base } else { SYSABI_PAT + k as u64 });
    // The link register (riscv64 ra, aarch64 x30, x86_64 r12) carries the
    // return from the vDSO entry: that the probe came back at all shows the
    // kernel kept it, so its pattern is not compared.
    #[cfg(target_arch = "x86_64")]
    let link = 2;
    #[cfg(not(target_arch = "x86_64"))]
    let link = usize::MAX;
    want.iter().zip(r.after.iter()).enumerate().all(|(k, (w, a))| k == link || w == a)
}

/// Did every clobbered register come back zeroed (SYSCALL_LEAN_ENTRY) or as
/// the probe set it (the full restore), never anything else, which would be
/// a value the kernel left? The number register: zero or the number. x86_64: the pair `sysret` writes.
fn sysabi_clobbered_clean(r: &SysAbiRec, nr: u64) -> bool {
    #[cfg(not(target_arch = "x86_64"))]
    let ok = |v: u64| v == 0 || v == SYSABI_Q;
    // clob[0] is riscv64's ra, clob[11] aarch64's x30: the link register into
    // the vDSO entry, not compared.
    #[cfg(target_arch = "riscv64")]
    return r.clob[1..8].iter().all(|&v| ok(v)) && (r.clob[8] == 0 || r.clob[8] == nr);
    #[cfg(target_arch = "aarch64")]
    return ok(r.clob[0]) && (r.clob[1] == 0 || r.clob[1] == nr) && r.clob[2..11].iter().all(|&v| ok(v));
    #[cfg(target_arch = "x86_64")]
    return sysret::sysret_pair(r.clob[0], r.clob[1], azos_abi::vdso::syscall_entry(nr) as u64);
}

pub(crate) fn check_syscall_register_contract() {
    // Literal numbers at every call: `tests/host/seccomp-tests` resolves a
    // raw `ecall`'s a7 from its call sites (getpid 10, yield 11, cap_info 1).
    let mut clean = true;
    let mut r = SysAbiRec { saved: [0; 14], after: [0; 14], clob: [0; 12] };
    let rc = sysabi_probe(10, 0, 0, &mut r, azos_abi::vdso::syscall_entry(10));
    report(b"sysabi: callee-saved registers survive getpid (answered before the table)", sysabi_callee_ok(&r), rc);
    clean &= sysabi_clobbered_clean(&r, 10);
    let rc = sysabi_probe(11, 0, 0, &mut r, azos_abi::vdso::syscall_entry(11));
    report(b"sysabi: callee-saved registers survive yield (a switch away and back)", sysabi_callee_ok(&r), rc);
    clean &= sysabi_clobbered_clean(&r, 11);
    // The one of the three that names `a1`: it carries the kernel canary's mark.
    let rc = sysabi_probe(1, 0, sys::SYSCALL_ABI_CANARY_A1, &mut r, azos_abi::vdso::syscall_entry(1));
    report(b"sysabi: callee-saved registers survive cap_info (through the table)", sysabi_callee_ok(&r), rc);
    clean &= sysabi_clobbered_clean(&r, 1);
    expect_true(b"sysabi: clobbered registers come back zero or as passed, never a kernel value", clean);
}

pub(crate) fn check_kernel_stubs() {
    // The robot-control and platform-info stubs are gone (D6): there is no
    // call to assert a refusal of, and mount, umount and sync went with them
    // (a ring-3 mount was always refused, sync reported success without
    // flushing). What remains is `stat` and `taskinfo`.
    //
    // `stat` is implemented (it was a `-1` stub asserted
    // here as one): the root is a directory.
    let root = sys::fs::root();
    let stat_rc = |r: &Result<sys::Stat, sys::call_error::FsError>| match r { Ok(_) => 0, Err(e) => e.word() };
    let st = root.and_then(|d| sys::fs::stat_at(d, sys::cstr!(b".")));
    expect_eq(b"stat_at(root, .) -> 0", stat_rc(&st), 0);
    expect_true(b"stat_at(root, .) is a directory", st.is_ok_and(|s| s.is_dir()));
    expect_err(b"stat_at(root, no/such) -> negative", stat_rc(&root.and_then(|d| sys::fs::stat_at(d, sys::cstr!(b"no/such")))));

    // sys_taskinfo is `{ 0 }` too — it reports nothing but is not an error.
    // `taskinfo` was a stub returning 0 with an untouched buffer; it reports
    // the calling task. The tid check is what makes this
    // discriminate: a handler that writes the right BYTE COUNT and garbage
    // passes a length assertion and fails this one.
    {
        let mut ti = [0u8; sys::TASKINFO_BYTES];
        expect_eq(b"taskinfo() -> TASKINFO_BYTES",
                  info_word(sys::taskinfo(&mut ti)), sys::TASKINFO_BYTES as isize);
        let tid = u64::from_le_bytes([ti[0], ti[1], ti[2], ti[3],
                                      ti[4], ti[5], ti[6], ti[7]]);
        let owner = sys::vdso_task_map().ok().map(|p| p.counters()).map_or(-1, |c| c.owner_tid as isize);
        expect_eq(b"taskinfo() reports OUR tid", tid as isize, owner);
        expect_err(b"taskinfo() refuses a short buffer",
                   info_word(sys::taskinfo(&mut ti[..sys::TASKINFO_BYTES - 1])));
    }
}

pub(crate) fn check_missing_dispatch_arms() {
    // An unclaimed syscall number falls through to the default arm: the ABI
    // has a defined answer for a number it does not know, `Unsupported`.
    // With SYSCALL_VDSO_ONLY a raw trap is refused before any arm sees it.
    let rc = unknown_syscall();
    if vdso_only() {
        report(b"unknown syscall number, raw, vdso-only -> Denied", rc == -(sys::Status::Denied as isize), rc);
    } else {
        report(b"unknown syscall number -> Unsupported", rc == -(sys::Status::Unsupported as isize), rc);
    }
}

/// Does this kernel refuse a native trap outside the vDSO (its flag)?
fn vdso_only() -> bool {
    // SAFETY: the data page is mapped read-only in every native task.
    let flags = unsafe { core::ptr::read_volatile((sys::vdso_user_base() + azos_abi::vdso::VDSO_FLAGS_OFFSET) as *const u32) };
    flags & azos_abi::vdso::VDSO_FLAG_SYSCALL_VDSO_ONLY != 0
}

/// Call 10 through yield's vDSO entry: `Denied` with SYSCALL_VDSO_ONLY, runs
/// without (and answers `Unsupported`: it is a foreign runtime's). With it, the code page also survives an unmap.
pub(crate) fn check_vdso_call_site() {
    let on = vdso_only();
    const NOT_SERVED: isize = -(sys::Status::Unsupported as isize);
    let mut r = SysAbiRec { saved: [0; 14], after: [0; 14], clob: [0; 12] };
    let rc = sysabi_probe(10, 0, 0, &mut r, azos_abi::vdso::syscall_entry(azos_abi::syscall_nr::SYS_YIELD));
    if on {
        report(b"vdso-only: another number's entry is refused (Denied)", rc == -(sys::Status::Denied as isize), rc);
        let code = core::ptr::NonNull::new((sys::vdso_user_base() + azos_abi::vdso::VDSO_CODE_OFFSET) as *mut u8).expect("nonzero");
        // SAFETY: the kernel protects the vDSO code page against unmapping.
        let _ = unsafe { sys::mem::unmap_anon(code, 0x1000) };
        let again = azos_lx_sys::null_call() as isize;
        report(b"vdso-only: the code page survives an unmap", again == NOT_SERVED, again);
    } else {
        report(b"vdso-off: a call through another entry runs", rc == NOT_SERVED, rc);
    }
}

/// Issue a syscall number no arm claims (999 is above every number in
/// `crates/core/syscall/src/numbers.rs`). Kept local because libsys deliberately
/// exposes no raw-ecall escape hatch.
fn unknown_syscall() -> isize {
    let ret: isize;
    unsafe {
        #[cfg(target_arch = "riscv64")]
        azos_abi::syscall_asm!(riscv;
            "ecall",
            in("a7") 999u64,
            lateout("a0") ret,
            lateout("t0") _, lateout("t1") _, lateout("t2") _, lateout("t3") _,
            lateout("t4") _, lateout("t5") _, lateout("t6") _, lateout("a7") _,
        );
        // x8 mirrors a7.
        #[cfg(target_arch = "aarch64")]
        azos_abi::syscall_asm!(aarch64;
            "svc #0",
            in("x8") 999u64,
            lateout("x0") ret,
            lateout("x7") _, lateout("x8") _, lateout("x9") _, lateout("x10") _,
            lateout("x11") _, lateout("x12") _, lateout("x13") _, lateout("x14") _,
            lateout("x15") _, lateout("x16") _, lateout("x17") _,
        );
        #[cfg(target_arch = "x86_64")]
        azos_abi::syscall_asm!(x86_64;
            "syscall",
            inlateout("rax") 999isize => ret,
            lateout("rcx") _,
            lateout("r11") _,
        );
    }
    ret
}

// These arms have no handler function, so a host build of `handlers.rs` never reaches them. Each refusal is one the arm would not return if its check were gone: a physical address, 0, or a bind result.
pub(crate) fn check_inline_dispatch_arms_refuse() {
    // No `Cap<Irq>`: acknowledging or binding an interrupt is refused before
    // the interrupt controller or the bind table is touched (0 / a CPU
    // otherwise). The handle carries the line's type in the clear and
    // names a slot this image never granted.
    // The bind is a `PORT_BIND` on a port: a real one, so the refusal is the line's.
    let Some(forged_irq) = azos_abi::cap::CapHandle::pack_checked(sys::ty::IRQ, 0, 0x1FF).and_then(|h| sys::CapRef::from_raw(h.to_word())) else { return };
    expect_eq(b"irq_ack(forged Irq handle) -> CapStale",
              word(sys::device::irq_ack(forged_irq).map(drop)), -(sys::Status::CapStale as isize));
    let port = sys::port::create();
    expect_eq(b"irq_bind(forged Irq handle) -> CapStale",
              match &port {
                  Ok(p) => word(sys::device::irq_bind(forged_irq, p.as_ref(), 0, None).map(drop)),
                  Err(e) => -(e.code() as isize),
              }, -(sys::Status::CapStale as isize));
    drop(port);
}
