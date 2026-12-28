// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Calls the libsys wrappers and checks the kernel's answer. A denial is any negative `rc`.
//! No `shutdown`, `reboot`, `unlink`, or `kill`. The filter op is irreversible. A stop request to this test's own orphan only ends its wait. Nothing here needs a disk or a NIC.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

// The raw syscalls, the fault and FP probes below select their instructions
// per ISA; on an ISA with no branch the build stops here instead of losing
// a check.
#[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64")))]
compile_error!("abitest: no syscall instruction for this ISA (riscv64, aarch64, x86_64)");

use core::sync::atomic::{AtomicU32, Ordering};

use azos_libsys as sys;
use sys::dev::{MotorCall, MotorClient, Regs};

// The wait bounded by the guest's clock, the kernel's task list and the child
// spawner, shared with the image the children run (`abichild`).
// Each program uses the half of it the other does not.
#[expect(dead_code, reason = "The parent probe shares the task and spawn helpers used by the child")]
#[path = "../../abichild/src/shared.rs"]
mod shared;
use shared::{children_of, dec, handle_of, reap_by_tid, release_orphan, spawn_child, spawn_child_lent, spawn_child_to_lend, task_rows, wait_handle, Deadline};

mod caps;
// arch-only: riscv64 images use no FP registers
#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
mod fpu;
mod file;
mod io;
mod lent_wait;
mod memory;
mod net;
mod ring_checks;
mod process;
mod syscall_entry;
mod threads;
mod vdso;
mod verdict;
// arch-only: what x86_64's `sysret` leaves in rcx and r11; the other two return their clobbered registers zeroed.
#[cfg(target_arch = "x86_64")]
mod sysret;
// arch-only: the F and D registers of riscv64; aarch64 and x86_64 have `fpu`.
#[cfg(target_arch = "riscv64")]
mod fregs;
#[expect(dead_code, reason = "The dump reader shares the layout with the kernel writer")]
#[path = "../../../../crates/core/recovery/src/crashdump.rs"]
mod crashdump;
// arch-only: the vector register file of riscv64 V.
#[cfg(target_arch = "riscv64")]
mod vector;

use caps::*;
// arch-only: riscv64 images use no FP registers
#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
use fpu::*;
use file::*;
use io::*;
use memory::*;
use net::*;
use process::*;
use syscall_entry::*;
use threads::*;
use vdso::*;

static FAILURES: AtomicU32 = AtomicU32::new(0);
static CHECKS: AtomicU32 = AtomicU32::new(0);

fn report(name: &[u8], ok: bool, rc: isize) {
    out(if ok { b"[ABITEST]   ok   " } else { b"[ABITEST]  FAIL  " });
    out(name);
    out(b" rc=");
    print_i(rc);
    out(b"\n");
    CHECKS.fetch_add(1, Ordering::Relaxed);
    if !ok {
        FAILURES.fetch_add(1, Ordering::Relaxed);
    }
}

/// No `core::fmt` here. Widens to `i64` so `isize::MIN` does not overflow on negation.
fn print_i(v: isize) {
    if v < 0 {
        out(b"-");
    }
    let mut n = if v < 0 { (v as i64).unsigned_abs() } else { v as u64 };
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    if n == 0 {
        i -= 1;
        buf[i] = b'0';
    }
    while n > 0 {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    out(&buf[i..]);
}

fn expect_err(name: &[u8], rc: isize) {
    report(name, rc < 0, rc);
}

/// One `write` per line. The console keeps a ring-3 line whole only inside a single write, and a split line is the marker a gate row waits for.
struct LineBuf {
    buf: [u8; 256],
    len: usize,
}

static mut LINE: LineBuf = LineBuf { buf: [0; 256], len: 0 };

fn out(s: &[u8]) {
    // Single-threaded: the threads some checks start print nothing.
    let line = unsafe { &mut *core::ptr::addr_of_mut!(LINE) };
    for &b in s {
        if line.len == line.buf.len() {
            sys::print(&line.buf[..line.len]);
            line.len = 0;
        }
        line.buf[line.len] = b;
        line.len += 1;
        if b == b'\n' {
            sys::print(&line.buf[..line.len]);
            line.len = 0;
        }
    }
}

fn outln(s: &[u8]) {
    out(s);
    out(b"\n");
}

/// The kernel must return exactly `want`.
fn expect_eq(name: &[u8], rc: isize, want: isize) {
    report(name, rc == want, rc);
}

/// The counters `paths` of the introspection tree, all from one refresh that began after this call, so they count
/// everything done before it. -1 for a node that is not there, or with no refresh in time.
fn counters<const N: usize>(paths: [&str; N]) -> [isize; N] {
    use azos_inspect_lib::Source;
    let read = || {
        let tree = shared::tree()?;
        let begun = tree.read_u64("inspect/refreshes").ok()??;
        let period = tree.read_u64("inspect/refresh_ms").ok()??;
        let mut deadline = Deadline::in_ms(2 * period + 10_000);
        // The admin region is stamped last.
        while tree.reader(Source::Admin)?.stamp() <= begun {
            if deadline.expired() {
                return None;
            }
            sys::sleep(5);
        }
        Some(paths.map(|p| tree.read_u64(p).ok().flatten().map_or(-1, |n| n as isize)))
    };
    read().unwrap_or([-1; N])
}

/// Free physical pages of the machine.
fn free_pages() -> isize {
    counters(["memory/pages_free"])[0]
}

/// A count the caller's Domain answered, or the negative status.
fn info_word(r: Result<usize, sys::call_error::DomainError>) -> isize {
    r.map_or_else(|e| -(e.code() as isize), |n| n as isize)
}

/// A device call's answer as the kernel's word: 0, or the negative status.
fn word(r: Result<(), sys::call_error::DeviceError>) -> isize {
    r.err().map_or(0, |e| -(e.code() as isize))
}

/// The kernel must return something strictly positive.
fn expect_pos(name: &[u8], rc: isize) {
    report(name, rc > 0, rc);
}

/// This task's id, or the negative status of the refusal.
fn self_tid() -> isize {
    sys::domain::task_id().map_or_else(|e| -(e.code() as isize), |t| t.raw() as isize)
}

/// The domain wait's word for a child that has not ended yet.
const STILL_RUNNING: isize = -(sys::Status::TimedOut as isize);

/// The domain's wait op as the kernel answers it, without blocking (the rows
/// check its answers): `tid` 0 is any child, another a child by the handle its
/// spawn gave (`shared::wait_child`); a null `status` does not read the note.
fn domain_wait(tid: u32, status: *mut i32) -> isize {
    let mut note = 0;
    let r = if tid == 0 { shared::wait_any(&mut note) } else { shared::wait_child(tid, &mut note) };
    if r > 0 && !status.is_null() {
        // SAFETY: the callers pass a local or null.
        unsafe { *status = note };
    }
    r
}

/// The subreaper op's word: the mark after `op`, or the negative status.
fn task_subreaper(op: u64) -> isize {
    sys::invoke_values::<{ sys::invoke_abi::DOMAIN_ADOPT_ORPHANS }>(sys::invoke_abi::DOMAIN_SELF.to_word(), [op, 0, 0, 0]).0
}

/// **A refused task reads its own receipt** (`VTP_LAST_DECISION`): a child
/// that pledged away the read class is refused twice and finds its Domain's
/// receipts 1 and 2 in its vDSO task page, not a record's id. First, so the
/// QEMU row reads it before any other check runs.
fn check_own_receipt() {
    let pid = spawn_child(&[b"receipt"]);
    expect_true(b"receipt: spawn a child that is refused twice", pid > 0);
    if pid <= 0 {
        return;
    }
    let mut note = 0;
    let mut deadline = Deadline::in_ms(20_000);
    while !deadline.expired() && shared::wait_child(pid as u32, &mut note) <= 0 {
        sys::sleep(1);
    }
    expect_eq(b"receipt: its own receipts 1 and 2 in its vDSO page", note as isize, shared::RECEIPT_OK as isize);
}

/// A plain boolean assertion with no syscall return to show.
fn expect_true(name: &[u8], ok: bool) {
    report(name, ok, if ok { 0 } else { -1 });
}

#[no_mangle]
pub unsafe extern "C" fn _start(_a0: usize, startup: usize) -> ! {
    abitest_main(startup)
}

/// `startup`: the address of the startup block, 0 for a program started without one.
fn abitest_main(startup: usize) -> ! {
    outln(b"[ABITEST] Starting - libsys/kernel ABI conformance");
    if ring_checks::run() {
        finish();
    }
    let tai = open_root(b"/fat/TAI.TST\0", sys::OpenFlags::READ);
    if tai >= 0 {
        let _ = sys::caps::close(tai as azos_abi::cap::HandleWord);
        check_boot_tai();
        finish();
    }
    let entropy = open_root(b"/fat/ENTROPY.TST\0", sys::OpenFlags::READ);
    if entropy >= 0 {
        let mut mode = [0];
        let count = read_at_word(entropy as azos_abi::cap::HandleWord, 0, &mut mode);
        let _ = sys::caps::close(entropy as azos_abi::cap::HandleWord);
        expect_true(b"entropy test mode", count == 1 && matches!(mode[0], b'S' | b'W'));
        check_process_streams(mode[0] == b'S');
        finish();
    }
    // The ring accept-and-connect check is its own mode: only the image the
    // `tcp: accept via ring` rows boot carries the marker, so a check that
    // has not yet passed once cannot turn the general abitest rows red.
    if tcp_ring_mode() {
        outln(b"[ABITEST] mode: tcp accept via ring");
        check_tcp_accept_via_ring();
        check_net_grant();
        finish();
    }

    check_own_receipt();
    check_process();
    // Chain E commit 8: the native syscall register contract. Early, before
    // any check leaves a child behind.
    check_syscall_register_contract();
    check_console_io();
    check_paths_and_nul();
    check_vdso();
    check_hwcap();
    check_uptime_without_a_trap();
    check_sleep_blocks();
    check_kernel_stubs();
    check_missing_dispatch_arms();
    check_vdso_call_site();
    check_inline_dispatch_arms_refuse();
    check_udp_loopback();
    check_udp_empty_datagram();
    check_localhost();
    check_wait_reaps_child();
    check_wait_status_reports_the_exit_code();
    check_waitpid_targets_one_child();
    check_fault_kills_only_the_child();
    check_ioports();
    check_exit_gives_memory_back();
    check_exit_storm();
    check_unreaped_children_are_kept();
    check_views();
    // The memory permissions a process starts with; each starts a child that
    // breaks one and reaps it by TID.
    check_code_is_read_only();
    check_landing_pads();
    check_rodata_not_executable();
    check_relro_sealed();
    // SAFETY: 0, or the address of the whole block that the kernel entered this program with.
    check_vdso_word_sealed(unsafe { (startup as *const azos_abi::ushell::StartupBlock).as_ref() });
    check_mmap_prot();
    check_address_reuse();
    check_aslr_places();
    // Native threads. They reap their own children.
    check_thread_storm();
    check_threads();
    // After the thread checks (their rows stop reading
    // at the last of them), and reaping only their own children by TID.
    check_thread_objects();
    check_parked_walk();
    check_orphans();
    // D6: the foreign-ABI family (trap reflect and resume), a child process.
    check_foreign_abi();
    // aarch64 lazy FP. After the wait()/waitpid() checks: threads, no children.
    #[cfg(target_arch = "aarch64")]
    check_neon_state_is_per_task();
    // x86_64: the same property for XMM0-XMM15 and MXCSR (the images are
    // hard-float; the kernel saves the state on a switch,
    // kernel/src/entry/x86_64/fp.rs).
    // arch-only: x86_64's FP probe (XMM/MXCSR); aarch64 has its NEON twin, riscv64 images use no FP registers.
    #[cfg(target_arch = "x86_64")]
    check_sse_state_is_per_task();
    // riscv64 V: the same property, and a new process's zero file; reaps its child by TID.
    // arch-only: the vector register file of riscv64 V.
    #[cfg(target_arch = "riscv64")]
    vector::check_vector_state();
    // arch-only: the F and D registers of riscv64.
    #[cfg(target_arch = "riscv64")]
    fregs::check_float_state();
    check_udp_client_server();
    // After every check that reaps with `wait()`: the spawned child is reaped
    // by TID, and a notice left behind by a failure here must not be taken by
    // one of those.
    check_endpoint_cap();
    check_entropy_read();
    check_spawn();
    check_wait_is_lent_apart();
    check_child_reads_from_the_offset();
    check_file_moved_by_ipc_outlives_its_sender();
    // The four user-shell calls' refusals. Right after
    // `check_spawn`, while this task has no live child: 611's ancestor check
    // must find nothing below it.
    check_user_shell_calls_refuse();
    // AFTER `check_spawn`, because it spawns and
    // reaps a server of its own and `check_spawn` asserts `waitpid` targets
    // one child: a second live child during those assertions would be a
    // second thing `wait()` could reap.
    check_endpoint_exchange();
    check_file_runs();
    // LAST, and it must stay last: this one LATCHES the machine's e-stop, so
    // every motor write for the rest of the boot is clamped to zero. Any check
    // placed after it would be running on a robot that has been shut down.
    check_estop_is_a_real_safety_path();
    // AFTER the e-stop on purpose, and last of all: this one ALLOCATES, and a
    // check that runs after it would run under whatever memory pressure it
    // leaves. It asserts nothing itself — it reports, and the gate row for the
    // `mem-quota-canary` build reads the number.
    report_map_growth();
    finish();
}

/// The marker file the `tcp: accept via ring` rows copy onto their disk.
const TCP_RING_MARKER: &[u8] = b"/fat/TCPRING.ON\0";

/// Is this boot the `tcp: accept via ring` rows' (their disk carries
/// [`TCP_RING_MARKER`])?
fn tcp_ring_mode() -> bool {
    let h = open_root(TCP_RING_MARKER, sys::OpenFlags::READ);
    if h < 0 {
        return false;
    }
    let _ = sys::caps::close(h as azos_abi::cap::HandleWord);
    true
}

/// Print the summary line the gate rows wait for and exit with the verdict.
fn finish() -> ! {
    let failed = FAILURES.load(Ordering::Relaxed);
    let total = CHECKS.load(Ordering::Relaxed);
    out(b"[ABITEST] ");
    print_i(total as isize);
    outln(b" check(s) run");
    if failed == 0 {
        outln(b"[ABITEST] ALL PASSED");
        sys::exit(0);
    } else {
        out(b"[ABITEST] FAILED: ");
        print_i(failed as isize);
        outln(b" check(s)");
        sys::exit(1);
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // `panic = "abort"` + `overflow-checks = true`: any panic is a board
    // reset, so this must not itself allocate, format, or arithmetic.
    outln(b"[ABITEST] PANIC");
    sys::exit(2);
}

/// `sys::fs::open_root` as the word these checks compare: the handle, or the
/// negative status.
fn open_root(path: &[u8], flags: sys::OpenFlags) -> isize {
    sys::fs::open_root(path, flags).map_or_else(|e| e.word(), |f| f.into_raw() as isize)
}

/// A file handle word as the borrowed handle its kind tag names: a closed one too, which the kernel refuses.
fn file_of(c: azos_abi::cap::HandleWord) -> Result<sys::CapRef<'static, sys::targets::File>, isize> {
    sys::CapRef::from_raw(c).ok_or(-(sys::Status::CapKind as isize))
}

fn read_at_word(c: azos_abi::cap::HandleWord, at: u64, buf: &mut [u8]) -> isize {
    file_of(c).and_then(|f| sys::fs::read_at(f, at, buf).map(|n| n as isize).map_err(|e| e.word())).unwrap_or_else(|e| e)
}

fn write_at_word(c: azos_abi::cap::HandleWord, at: u64, buf: &[u8]) -> isize {
    file_of(c).and_then(|f| sys::fs::write_at(f, at, buf).map(|n| n as isize).map_err(|e| e.word())).unwrap_or_else(|e| e)
}

/// `sys::mem::map_anon` as the word these checks compare: the address, or the
/// negative status.
fn map_word(len: u64, prot: sys::Prot) -> isize {
    sys::mem::map_anon(len as usize, prot).map_or_else(|e| e.word(), |p| p.as_ptr() as isize)
}
