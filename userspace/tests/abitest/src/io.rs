// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Console, path, port-I/O, process-stream and entropy checks.

use crate::*;

pub(crate) fn check_console_io() {
    // The count given, not the bytes the UART emitted. LF-to-CRLF does not inflate it.
    const MSG: &[u8] = b"[ABITEST] (write returns its input byte count)\n";
    let n = sys::roles::write(sys::roles::Role::Out, MSG).map_or_else(|e| -(e.code() as isize), |n| n as isize);
    expect_eq(b"write(STDOUT) returns MSG.len()", n, MSG.len() as isize);
}

pub(crate) fn check_paths_and_nul() {
    // `UserCStr` scans for a NUL and never sees the slice length.
    // The wrapper rejects a path with no terminator before the ecall.
    expect_eq(
        b"open(unterminated) -> Invalid from libsys",
        open_root(b"/fat/NOT_TERMINATED", sys::OpenFlags::READ),
        sys::E_INVAL,
    );
    expect_eq(
        b"mkdir_at(unterminated) -> Invalid from libsys",
        sys::fs::root().and_then(|d| sys::fs::mkdir_at(d, b"nope")).err().map_or(0, |e| e.word()),
        sys::E_INVAL,
    );

    // A properly terminated path reaches the kernel and gets a kernel answer
    // (not E_INVAL). Asserting a *missing* file keeps this independent of
    // whether a FAT32 image is attached — `qemu-smp` has no disk.
    let rc = open_root(sys::cstr!(b"/definitely/not/here"), sys::OpenFlags::READ);
    expect_true(
        b"open(cstr!, missing) reaches kernel, fails there",
        rc < 0 && rc != sys::E_INVAL,
    );

    // `cstr!` must append exactly one NUL and keep the body intact. Checking
    // the macro's own output is what makes it trustworthy at every call site.
    const P: &[u8] = sys::cstr!(b"/fat/X");
    expect_true(
        b"cstr! appends exactly one NUL",
        P.len() == 7 && P[6] == 0 && P[0] == b'/' && P[5] == b'X',
    );
    expect_true(b"has_nul() agrees with cstr! output", sys::has_nul(P));
    expect_true(b"has_nul() rejects a bare literal", !sys::has_nul(b"/fat/X"));

    // The kernel's predicate is "contains a NUL", not "ends with one" — a
    // scratch buffer with trailing slack is legal and must not be rejected.
    let mut padded = [0u8; 32];
    padded[0] = b'/';
    padded[1] = b'x';
    expect_true(b"has_nul() accepts NUL + trailing slack", sys::has_nul(&padded));
}

/// **Ring-3 port I/O** (`DEVICE_IOPORT_ENABLE`). On every ISA, the op on a
/// port-range handle this task does not hold answers by the ISA's port space:
/// `NoDevice` where there is none (riscv64, aarch64: the seam answers before
/// it looks at the handle), the handle's refusal where there is one. x86_64:
/// a child whose row grants port 0x300 (`ioport.768.1`) reads it in
/// ring 3 (exit 0); a read of 0x304, which no range opens, kills it with #GP as
/// its own fault (`Faulted(Access)`); so does a read of 0x300 by a child that never
/// opened it, and one by a child that opened it, read it, and closed its
/// capability (the revocation takes the open port back). The row also asks for
/// 0x80, a DMA page register: no IOMMU confines what it aims, so the child holds
/// no such capability. This task's row grants no port: `ioport_open` finds nothing.
///
/// **Canaries.** Clear the bitmap's bits where `trap::iomap::fill` sets them
/// (the polarity): `stray` reads 0x304 and exits 3. Make
/// `azos_syscall::ioport::ioport_cap_event` return at once (a revocation
/// that leaves the bitmap loaded): `revoked` reads 0x300 again and exits 3.
/// `canary=dma-ring3-window-anyway` mints 0x80: `dma-page` opens it and exits 0.
pub(crate) fn check_ioports() {
    const E_NOENT: isize = -(sys::Status::NotFound as isize);
    const E_NODEV: isize = -(sys::Status::NoDevice as isize);
    const E_CAPSTALE: isize = -(sys::Status::CapStale as isize);
    let forged = azos_abi::cap::CapHandle::pack_checked(sys::ty::IOPORT, 0x3F, 0x1FF).expect("a slot that fits").to_word();
    let has_ports = azos_limits::X86_IOPORT_BITMAP_PORTS != 0;
    expect_eq(b"ioport: enable on a forged port handle [NoDevice without a port space]",
              word(sys::device::ioport_enable(sys::CapRef::from_raw(forged).expect("an IOPORT word"))),
              if has_ports { E_CAPSTALE } else { E_NODEV });
    expect_eq(b"ioport: open a range this row does not grant",
              word(sys::device::ioport_open(0x300, 1).map(drop)), E_NOENT);
    if !has_ports {
        return;
    }
    for (mode, want, what) in [
        (&b"granted"[..], 0isize, &b"ioport: a granted port reads in ring 3"[..]),
        (b"stray", azos_abi::exit_note::code::FAULT_ACCESS as isize, b"ioport: a port outside the grant faults, the child's fault (fault segv)"),
        (b"closed", azos_abi::exit_note::code::FAULT_ACCESS as isize, b"ioport: a granted port never opened faults (fault segv)"),
        (b"revoked", azos_abi::exit_note::code::FAULT_ACCESS as isize, b"ioport: a port whose capability was closed faults (fault segv)"),
        (b"dma-page", 4, b"ioport: a DMA page register stays refused without an IOMMU"),
    ] {
        let pid = spawn_child(&[b"ioport", mode]);
        if pid <= 0 {
            expect_true(b"ioport: spawn the port child", false);
            continue;
        }
        let mut status: i32 = -12345;
        let mut got = -1isize;
        let mut deadline = Deadline::in_ms(20_000);
        while !deadline.expired() {
            got = domain_wait(pid as u32, &mut status as *mut i32);
            if got > 0 { break; }
            sys::sleep(1);
        }
        expect_eq(b"ioport: port child reaped", got, pid);
        expect_eq(what, status as isize, want);
    }
}

pub(crate) fn check_process_streams(seeded: bool) {
    let Some(print) = shared::stream_print() else {
        expect_true(b"process startup draw", false);
        return;
    };
    let mut buf = [0; 20];
    let pid = spawn_child(&[b"stream-child", dec(print, &mut buf)]);
    let distinct = pid > 0 && reap_by_tid(pid) == (pid, shared::STREAMS_DISTINCT);
    expect_true(b"three distinct process streams", distinct);

    let mut out = [0xa5; 32];
    if !seeded {
        let refused = sys::rand::fill(&mut out) == Err(sys::rand::Error::NotSeeded);
        expect_true(b"strict unseeded draw refused intact", refused && out == [0xa5; 32]);
        return;
    }
    expect_true(b"strong process draw", sys::rand::fill(&mut out).is_ok());
    let first = out;
    let Some(ep) = sys::dev::lookup(sys::dev::key::ENTROPY, 0) else {
        expect_true(b"parent holds Entropy", false);
        return;
    };
    let pid = spawn_child(&[b"stream-rekey"]);
    let mut slow = [0; 8];
    let mut note = -1;
    let mut got = 0;
    let mut deadline = Deadline::in_ms(80_000);
    while pid > 0 && !deadline.expired() {
        got = shared::wait_child(pid as u32, &mut note);
        if got == pid { break }
        if sys::dev::entropy_read(ep, &mut slow).is_err() { break }
        sys::sleep(100);
    }
    expect_true(b"new generation requires the surrendered Entropy handle", pid > 0 && got == pid && note == 0);
    expect_true(b"parent rekeys from its held Entropy handle", sys::rand::fill(&mut out).is_ok() && out != first);
}

/// The kernel-hosted `entropy` endpoint (an endpoint op since D6
/// part A): the call checks the capability first, and a held endpoint either
/// draws from the pool or -- on a boot with no entropy device -- answers
/// `NOT_READY` and writes nothing. Which of the two this boot is, is printed:
/// the gate row that boots this image decides nothing from it, the `entropy:`
/// rows do.
pub(crate) fn check_entropy_read() {
    let mut buf = [0u8; 32];
    expect_eq(b"entropy_read(null handle) reaches no server",
              sys::dev::entropy_read(0, &mut buf).err().map_or(-1, |c| c as isize),
              sys::dev::outcome::NO_SERVER as isize);
    expect_true(b"a refused entropy read writes nothing", buf.iter().all(|b| *b == 0));

    let ep = sys::dev::lookup(sys::dev::key::ENTROPY, 0);
    expect_true(b"lookup(entropy) finds the topology-seeded endpoint", ep.is_some());
    let Some(ep) = ep else { return };
    // A badge the row did not stamp names no capability of this task.
    expect_true(b"lookup(entropy, badge 1) finds nothing", sys::dev::lookup(sys::dev::key::ENTROPY, 1).is_none());
    let draw = |buf: &mut [u8; 32]| match sys::rand::fill(buf) {
        Ok(()) => true,
        Err(sys::rand::Error::NotSeeded | sys::rand::Error::Busy) => {
            expect_true(b"unseeded or interrupted process draw leaves no bytes", *buf == [0; 32]);
            false
        }
        Err(sys::rand::Error::NoKey) => {
            expect_true(b"held Entropy endpoint serves a process rekey", false);
            false
        }
    };
    let (mut first, mut next) = ([0; 32], [0; 32]);
    if draw(&mut first) && draw(&mut next) {
        expect_true(b"successive strong process draws differ", first != next);
    }
    let r = sys::dev::entropy_read(ep, &mut buf);
    if r == Err(sys::dev::outcome::NOT_READY) {
        outln(b"[ABITEST] entropy pool: unseeded on this boot");
        expect_true(b"entropy_read on an unseeded pool writes nothing", buf.iter().all(|b| *b == 0));
        return;
    }
    outln(b"[ABITEST] entropy pool: seeded on this boot");
    expect_true(b"entropy_read(32) is served", r.is_ok());
    // More than one draw's room: the client loops.
    let mut big = [0u8; 100];
    expect_true(b"entropy_read(100) is served in several draws", sys::dev::entropy_read(ep, &mut big).is_ok());
    expect_true(b"entropy_read(100) is not all zero", big.iter().any(|b| *b != 0));
    let mut again = [0u8; 32];
    expect_true(b"a second entropy read is served", sys::dev::entropy_read(ep, &mut again).is_ok());
    expect_true(b"two entropy reads differ", buf != again);
}
