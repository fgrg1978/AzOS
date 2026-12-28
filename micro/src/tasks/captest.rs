// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The ABI cases are `userspace/tests/captest/src/abi_cases.rs`, compiled against this kernel's `ecall`.

use core::sync::atomic::{AtomicU32, Ordering};

use azos_abi::call_error::word_of;
use azos_abi::syscall_nr::{SYS_IPC_REPLY, SYS_SPAWN_EX};
use azos_micro::kernel::{StartInfo, REGION_CONTIG, REGION_PHYS};

use azos_libsys as sys;

use super::line::Line;

#[path = "../../../userspace/tests/captest/src/abi_cases.rs"]
mod abi_cases;

struct Run {
    failures: usize,
}

impl abi_cases::Env for Run {
    const NO_EXCHANGE: isize = -(azos_abi::error::Status::Over as isize);

    fn close_typed(&mut self, handle: usize) -> isize {
        word_of(sys::caps::close(handle))
    }

    fn cap_lookup(&mut self, kind: usize, resource: usize) -> isize {
        word_of(sys::caps::lookup_kind(kind as u8, resource as u32))
    }

    fn fast_call(&mut self, endpoint: usize, w: [usize; 4]) -> isize {
        word_of(sys::fast_ipc_call_ep_status(endpoint, w).map(|_| ()))
    }

    fn fast_reply(&mut self, handle: usize, w: [usize; 4]) -> isize {
        // SAFETY: the register form carries words only.
        unsafe { sys::syscall(SYS_IPC_REPLY, [handle, 0, w[0], w[1], w[2], w[3]]) }
    }

    fn uptime(&mut self) -> usize {
        sys::uptime_ns() as usize
    }

    fn report(&mut self, name: &[u8], ok: bool, rc: isize) {
        Line::new()
            .s(if ok { b"[CAPTEST]   ok   " } else { b"[CAPTEST]  FAIL  " })
            .s(name)
            .s(b" rc=")
            .i(rc)
            .flush();
        if !ok {
            self.failures += 1;
        }
    }
}

/// `nr` with every word zero, which names nothing: a call the kernel refuses.
fn refused(nr: u64) -> isize {
    // SAFETY: no address among the words.
    unsafe { sys::syscall(nr, [0; 6]) }
}

pub extern "C" fn main(_region: usize, info: usize) -> ! {
    // SAFETY: the kernel wrote a `StartInfo` at `info`, in this task's region.
    let info = unsafe { &*(info as *const StartInfo) };
    sys::print(b"[CAPTEST] Starting...\n");
    let mut run = Run { failures: 0 };
    abi_cases::run(&mut run);
    let run = &mut run;
    let mut check = |name: &[u8], ok: bool, rc: isize| abi_cases::Env::report(run, name, ok, rc);

    // The clock is 64 bits wide on every word size: two reply words here.
    let (t0, t1) = (sys::uptime_ns(), sys::uptime_ns());
    check(b"micro: uptime (a1, a2) is a 64-bit clock that does not run backwards", t1 >= t0 && t0 > 0, t1.wrapping_sub(t0) as isize);

    // A number the ABI has not assigned answers `Unsupported`, as in the main kernel;
    // zero, the table's length and a number far past it are unassigned.
    for nr in [0x7fff, 0, 34] {
        let rc = refused(nr);
        check(b"micro: unassigned or absent syscall -> Unsupported", rc == -(azos_abi::error::Status::Unsupported as isize), rc);
    }

    // The granted endpoint: a call is answered by the server, which adds
    // one to the first word and leaves the rest.
    match sys::caps::find::<azos_abi::cap::targets::Endpoint>(0) {
        Ok(ep) => match sys::fast_ipc_call_ep_status(ep.raw(), [1, 2, 3, 4]) {
            Ok(r) => check(b"micro: echo call answers [2,2,3,4]", r == [2, 2, 3, 4], r[0] as isize),
            Err(e) => check(b"micro: echo call answers [2,2,3,4]", false, e.word()),
        },
        Err(e) => check(b"micro: cap_lookup(Endpoint, 0) [granted]", false, e.word()),
    }

    // The device window and the contiguous block the capabilities map are in
    // the start block, and are usable: a byte to the UART, a pattern to the
    // block and back.
    let mut phys = None;
    let mut contig = None;
    for r in &info.regions[..info.n as usize] {
        match r.kind {
            REGION_PHYS => phys = Some(*r),
            REGION_CONTIG => contig = Some(*r),
            _ => {}
        }
    }
    match phys {
        Some(r) => {
            // SAFETY: the window the `mmio.0` capability maps (the UART's
            // transmit register, read and write by the row).
            unsafe { core::ptr::write_volatile(r.base as *mut u8, b'.') };
            sys::print(b"\n");
            check(b"micro: device window mapped (UART byte written)", true, 0);
        }
        None => check(b"micro: device window mapped (UART byte written)", false, -1),
    }
    match contig {
        Some(r) => {
            let words = (r.size / 4).min(64);
            // SAFETY: the start of the block the `shm` capability maps, RW, for the task's life.
            let block = unsafe { core::slice::from_raw_parts(r.base as *const AtomicU32, words) };
            for (w, v) in block.iter().zip(0xC0DE_0000..) {
                w.store(v, Ordering::SeqCst);
            }
            let ok = block.iter().zip(0xC0DE_0000..).all(|(w, v)| w.load(Ordering::SeqCst) == v);
            check(b"micro: contiguous block holds a pattern", ok, words as isize);
        }
        None => check(b"micro: contiguous block holds a pattern", false, -1),
    }

    // Spawn under the launch capabilities of the row, named by handle: one
    // task that works, one that is refused by the PMP. A row no capability
    // covers has no handle to name, and a spawn naming none is refused.
    let spawn = |name: &[u8]| match sys::caps::launch(name) {
        Ok(l) => word_of(sys::domain::spawn(l, name, None).map(|s| s.id)),
        Err(e) => e.word(),
    };
    let rc = spawn(b"SPAWNEE.ELF");
    check(b"micro: spawn_ex(SPAWNEE.ELF) [launch granted]", rc > 0, rc);
    let rc = spawn(b"FAULTER.ELF");
    check(b"micro: spawn_ex(FAULTER.ELF) [launch granted]", rc > 0, rc);
    let rc = word_of(sys::caps::launch(b"ECHO.ELF").map(|l| l.raw()));
    check(b"micro: launch(ECHO.ELF) [no launch grant] -> NotFound", rc == -(azos_abi::error::Status::NotFound as isize), rc);
    let rc = refused(SYS_SPAWN_EX);
    check(b"micro: spawn_ex(no handle) -> CapStale", rc == -(azos_abi::error::Status::CapStale as isize), rc);
    sys::sleep(50);

    let failed = run.failures;
    if failed == 0 {
        sys::print(b"[CAPTEST] ALL PASSED\n");
        sys::exit(0)
    } else {
        Line::new().s(b"[CAPTEST] FAILED: ").i(failed as isize).s(b" check(s)").flush();
        sys::exit(1)
    }
}
