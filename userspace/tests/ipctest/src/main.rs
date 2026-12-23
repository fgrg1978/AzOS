// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Ring-3 IPC probe.
//!
//! `SYS_IPC_FAST_CALL` allocates, wakes the server, then blocks. On four harts a reply in that window loses the wake, so this is 1600 calls (8 x 200) with no sleep between accept and reply.
//! An impostor must be refused, and the client must still collect the legitimate word. A stale `SYS_IPC_REPLY_ACCEPT` is -2, distinct from the impostor's -3, and accepts nothing.
//! Tables are indexed by pool slot. A TID-indexed table died once the board had created its 64th task.
//! A moved `Cap<Shm>` is mapped in both tasks. Both directions carry the word, and the client's old handle is stale.

#![no_std]
#![no_main]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

// `spawn` picks its trap instruction per ISA. An ISA with none stops the
// build here, instead of dropping the trap.
#[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64")))]
compile_error!("ipctest: no syscall instruction for this ISA (riscv64, aarch64, x86_64)");

use core::sync::atomic::{AtomicU32, Ordering};

use azos_abi::cap::CapError;
use azos_abi::syscall_nr::SYS_FOREIGN_FORK;
use sys::call_error::PortError;
use azos_libsys as sys;
use azos_idl::{self as idl, azos_interface, IdlError, MsgDesc, Transport};

mod group;
mod revoke;
mod runner;
mod window;
static RESULTS: runner::Results = runner::Results::new();

/// Kernel word for a typed result: the `ok` value, or `-errno`.
trait Wire {
    fn word(&self) -> isize;
}

macro_rules! wire {
    ($($e:ty),*) => {$(
        impl Wire for $e {
            fn word(&self) -> isize {
                -(self.code() as isize)
            }
        }
    )*};
}
wire!(sys::call_error::IpcError, sys::call_error::PortError, sys::call_error::RingError);

fn answer<T, E: Wire>(r: &Result<T, E>, ok: impl FnOnce(&T) -> isize) -> isize {
    match r {
        Ok(v) => ok(v),
        Err(e) => e.word(),
    }
}

/// Endpoint a word names. Any nonzero word is enough: the kernel checks it.
/// A typed handle is never `CAP_NULL`.
fn ep_ref(ep: azos_abi::cap::HandleWord) -> Option<sys::CapRef<'static, sys::targets::Endpoint>> {
    // SAFETY: not zero.
    (ep != 0).then(|| unsafe { sys::CapRef::from_raw_unchecked(ep) })
}

/// Reply words, or `-errno`. `CAP_NULL` reaches nobody; the kernel refuses
/// it with `-1`.
fn call_ep_status(ep: azos_abi::cap::HandleWord, words: [u64; 4]) -> Result<[u64; 4], isize> {
    match ep_ref(ep) {
        Some(ep) => sys::ipc::call(ep, words).map_err(|e| e.word()),
        None => Err(sys::call_error::IpcError::Refused.word()),
    }
}

fn call_ep(ep: azos_abi::cap::HandleWord, words: [u64; 4]) -> Option<u64> {
    call_ep_status(ep, words).ok().map(|w| w[0])
}

/// Bytes a port call returns when it took an event.
const EVENT_BYTES: isize = 16;

/// Poll as the old integer word: [`EVENT_BYTES`], or `Again` when empty.
fn poll_word(port: &sys::Cap<sys::targets::Port>) -> isize {
    match sys::port::poll(port.as_ref()) {
        Ok(Some(_)) => EVENT_BYTES,
        Ok(None) => E_EAGAIN,
        Err(e) => e.word(),
    }
}

fn wait_word(port: &sys::Cap<sys::targets::Port>, deadline_ns: u64) -> (isize, u64, u8) {
    match sys::port::wait(port.as_ref(), deadline_ns) {
        Ok(Some(ev)) => (EVENT_BYTES, ev.key, ev.source_type),
        Ok(None) => (0, 0, 0),
        Err(e) => (e.word(), 0, 0),
    }
}

/// `SYS_RING_ENTER` on a bare word. The typed call needs a `Ring` this task
/// does not hold, and the handle cannot be rebuilt into one.
fn ring_enter_word(word: azos_abi::cap::HandleWord) -> isize {
    use azos_abi::syscall_nr::SYS_RING_ENTER;
    let ret: isize;
    // SAFETY: the call takes one handle word (every other argument zero, which
    // it requires) and touches no user memory.
    unsafe {
        #[cfg(target_arch = "riscv64")]
        azos_abi::syscall_asm!(riscv;
            "jalr {entry}",
            entry = in(reg) azos_abi::vdso::syscall_entry(SYS_RING_ENTER),
            in("a7") SYS_RING_ENTER,
            inlateout("a0") word as isize => ret,
            in("a1") 0u64, in("a2") 0u64, in("a3") 0u64, in("a4") 0u64, in("a5") 0u64,
            lateout("t0") _, lateout("t1") _, lateout("t2") _, lateout("t3") _,
            lateout("t4") _, lateout("t5") _, lateout("t6") _, lateout("a7") _,
            out("ra") _,
        );
        #[cfg(target_arch = "aarch64")]
        azos_abi::syscall_asm!(aarch64;
            "blr {entry}",
            entry = in(reg) azos_abi::vdso::syscall_entry(SYS_RING_ENTER),
            in("x8") SYS_RING_ENTER,
            inlateout("x0") word as isize => ret,
            in("x1") 0u64, in("x2") 0u64, in("x3") 0u64, in("x4") 0u64, in("x5") 0u64,
            lateout("x7") _, lateout("x8") _, lateout("x9") _, lateout("x10") _,
            lateout("x11") _, lateout("x12") _, lateout("x13") _, lateout("x14") _,
            lateout("x15") _, lateout("x16") _, lateout("x17") _,
            out("x30") _,
        );
        #[cfg(target_arch = "x86_64")]
        azos_abi::syscall_asm!(x86_64;
            "lea r12, [rip + 2f]",
            "jmp {entry}",
            "2:",
            entry = in(reg) azos_abi::vdso::syscall_entry(SYS_RING_ENTER),
            inlateout("rax") SYS_RING_ENTER as isize => ret,
            in("rdi") word as u64,
            in("rsi") 0u64,
            in("rdx") 0u64,
            in("r10") 0u64, in("r8") 0u64, in("r9") 0u64,
            lateout("rcx") _,
            lateout("r11") _,
            out("r12") _,
        );
    }
    ret
}

fn reply_word(handle: u64, words: [u64; 4]) -> isize {
    answer(&sys::ipc::reply(handle, words), |_| 0)
}

/// One log line, one `write`.
///
/// Nine tasks on four harts interleave separate `sys::print` calls mid-line
/// (`A/forked all clients rc=[IPCTEST] child=8`). A hang line is useless when
/// the child index and the sequence number come from different tasks. One
/// syscall per line keeps the UART line in one piece.
struct Line {
    buf: [u8; 128],
    n: usize,
}

impl Line {
    fn new() -> Self {
        Line { buf: [0u8; 128], n: 0 }
    }

    fn s(&mut self, b: &[u8]) -> &mut Self {
        let room = self.buf.len() - self.n;
        let take = if b.len() < room { b.len() } else { room };
        self.buf[self.n..self.n + take].copy_from_slice(&b[..take]);
        self.n += take;
        self
    }

    /// Signed decimal. Widen to `i64` so negating `isize::MIN` does not
    /// overflow. `overflow-checks` plus `panic = "abort"` would reset the board.
    fn i(&mut self, v: isize) -> &mut Self {
        if v < 0 {
            self.s(b"-");
        }
        let mut n = if v < 0 { (v as i64).unsigned_abs() } else { v as u64 };
        let mut tmp = [0u8; 20];
        let mut i = tmp.len();
        if n == 0 {
            i -= 1;
            tmp[i] = b'0';
        }
        while n > 0 {
            i -= 1;
            tmp[i] = b'0' + (n % 10) as u8;
            n /= 10;
        }
        self.s(&tmp[i..])
    }

    fn flush(&mut self) {
        self.s(b"\n");
        sys::print(&self.buf[..self.n]);
        self.n = 0;
    }
}

fn report(name: &[u8], ok: bool, rc: isize) {
    let mut l = Line::new();
    l.s(if ok { b"[IPCTEST]   ok   " } else { b"[IPCTEST]  FAIL  " });
    l.s(name).s(b" rc=").i(rc);
    l.flush();
    RESULTS.record(ok);
}

fn expect_eq(name: &[u8], rc: isize, want: isize) {
    report(name, rc == want, rc);
}

fn expect_pos(name: &[u8], rc: isize) {
    report(name, rc > 0, rc);
}

fn self_tid() -> isize {
    sys::domain::task_id().map_or_else(|e| -(e.code() as isize), |t| t.raw() as isize)
}

fn expect_true(name: &[u8], ok: bool, rc: isize) {
    report(name, ok, rc);
}

/// `Status` values this file asserts. libsys does not re-export them; that
/// layer does not depend on `abi`.
const E_ECAPSTALE: isize = -(sys::Status::CapStale as isize);
const E_EFAULT: isize = -(sys::Status::Fault as isize);
const E_EBUSY: isize = -(sys::Status::Busy as isize);
const E_EAGAIN: isize = -(sys::Status::Again as isize);
const E_EPERM: isize = -1;

// Children report with a fast call on root's endpoint. Direct children
// inherit that capability at fork (`ROOT_EP_INDEX`).
//
// A post is `[MBOX_MAGIC | tag, value, 0, 0]`. `pump()` accepts one, files
// it, and replies 0. Phase A's server loop files the same posts, so a
// verdict and a phase-A call share one accept path.
//
// Accept blocks until some task calls this TID. A child that dies without
// posting would wedge the parent. `heartbeat_main` calls every
// `HB_PERIOD_MS`, so `wait_tag` and phase A's loop re-read their deadline
// at least once a period.

/// Milliseconds of real `mtime` for one child verdict. The board also runs
/// a benchmark, a companion-link handshake (~400k yields / 2 s), and
/// telemetry. A starved child that still answers must not look dead. The
/// QEMU scenario's 180 s ceiling is the real backstop.
const WAIT_MS: u32 = 20_000;

/// Heartbeat period, milliseconds. A blocked accept notices a passed
/// deadline about this late.
const HB_PERIOD_MS: u64 = 500;
/// Refused heartbeat calls before the child exits. An exited parent refuses
/// at once, so the child ends with the run.
const HB_GIVE_UP: u32 = 40;
const HB_RETRY_MS: u64 = 50;

const MBOX_LEN: usize = 32;

/// Top of a mailbox post's word 0, above any phase-A request
/// (`REQ_MAGIC` = 0x0011_xxxx) or reply (`REPLY_MAGIC` = 0x0022_xxxx).
/// One accept path tells a verdict from a protocol call by looking. The tag
/// sits in the low bits.
const MBOX_MAGIC: u64 = 0x00AB_0000;
const MBOX_TAG_MASK: u64 = 0x0000_FFFF;

const TAG_S2_TID: u8 = 3;
const TAG_S2_RC: u8 = 4;
const TAG_CLIENT_GOT: u8 = 5;
/// Phase B tightness: 1 if a slot the fork grant never touched still
/// resolved, 0 if it was refused.
const TAG_CLIENT_TIGHT: u8 = 1;
const TAG_GUESS_SHM: u8 = 6;
const TAG_GUESS_PORT: u8 = 7;
const TAG_GUESS_RING: u8 = 8;
const TAG_T_TID: u8 = 9;
const TAG_T_MASK: u8 = 10;
const TAG_E_SRV_TID: u8 = 12;
const TAG_E_SRV_SAW: u8 = 13;
const TAG_E_CLI_TID: u8 = 14;
const TAG_E_CLI_GOT: u8 = 15;
/// Phase A clients report at `TAG_CHILD_BASE + child_index`. The base sits
/// above the fixed tags, and `TAG_CHILD_BASE + RT_CHILDREN` fits in `MBOX_LEN`.
const TAG_CHILD_BASE: u8 = 16;
/// 1 if `phase_b_client`'s call to root (its grandparent, not its parent)
/// was accepted, 0 if refused.
const TAG_CLIENT_ANCESTOR_CALL: u8 = 24;
const TAG_H_SRV_TID: u8 = 25;
const TAG_H_SRV_SAW: u8 = 26;
const TAG_H_CLI: u8 = 27;
const TAG_R: u8 = 28;
const TAG_L: u8 = 29;
/// Verdict of the `fork()` register canary.
const TAG_CANARY: u8 = 11;
/// Heartbeat posts use the mailbox path. Filed like any other post, never awaited.
const TAG_HEARTBEAT: u8 = 2;

static mut MBOX: [u32; MBOX_LEN] = [0; MBOX_LEN];
static mut MSEEN: [u8; MBOX_LEN] = [0; MBOX_LEN];

/// Parent TID, written in `_start` before any `fork()`. Children post to it.
static mut PARENT_TID: u32 = 0;

// Mailbox calls go through an endpoint capability. Root creates it in
// `_start`, before the first fork, and every direct child inherits it
// (`endpoint_inherit_at_fork`), then finds it again by pool index
// `ROOT_EP_INDEX`. A grandchild holds only its parent's endpoint, posts
// there, and that parent relays to root (`relay_one`).


// `addr_of!`, not indexing. A reference to `static mut` fails the CI warning
// gate. This task is the only writer.
fn mbox_set(tag: usize, v: u32) {
    if tag >= MBOX_LEN {
        return;
    }
    unsafe {
        core::ptr::addr_of_mut!(MBOX).cast::<u32>().add(tag).write(v);
        core::ptr::addr_of_mut!(MSEEN).cast::<u8>().add(tag).write(1);
    }
}

fn mbox_get(tag: usize) -> Option<u32> {
    if tag >= MBOX_LEN {
        return None;
    }
    unsafe {
        if core::ptr::addr_of!(MSEEN).cast::<u8>().add(tag).read() == 0 {
            None
        } else {
            Some(core::ptr::addr_of!(MBOX).cast::<u32>().add(tag).read())
        }
    }
}

/// File `word0` when it is a mailbox post. Shared by `pump` and phase A's
/// server loop, so a verdict on either path is recorded once.
fn file_if_mailbox(word0: u64, word1: u64) -> bool {
    if word0 & !MBOX_TAG_MASK == MBOX_MAGIC {
        mbox_set((word0 & MBOX_TAG_MASK) as usize, word1 as u32);
        true
    } else {
        false
    }
}

/// Post one verdict through `ep` and wait until it is filed. Retry a refusal:
/// the server may not be accepting yet. A dropped verdict looks like a
/// timeout, which looks like a hang.
fn post_to_ep(ep: azos_abi::cap::HandleWord, tag: u8, v: u32) {
    let words = [MBOX_MAGIC | tag as u64, v as u64, 0, 0];
    let mut tries = 0u32;
    while call_ep(ep, words).is_none() && tries < 400 {
        sys::sleep(2);
        tries = tries.saturating_add(1);
    }
}

/// Post one verdict to root. Only a direct child holds root's endpoint
/// (`endpoint_inherit_at_fork`). A grandchild uses [`post_to_ep`] and
/// [`inherited_endpoint_handle`].
fn post(tag: u8, v: u32) {
    post_to_ep(root_endpoint_handle(), tag, v)
}

/// One request, not a drain. Accept blocks when the queue is empty, and only
/// a fast call to this TID wakes it. Draining until empty therefore never returns once
/// it is: the canary's post was filed, the next accept blocked with every
/// child gone, and `wait_tag` never read its deadline.
fn pump() {
    if let Some(req) = sys::ipc::accept() {
        file_if_mailbox(req.words[0], req.words[1]);
        reply_word(req.handle, [0, 0, 0, 0]);
    }
}

/// Relay one mailbox post to root. A fast call reaches only the caller's
/// parent, so a grandchild cannot post to root itself.
fn relay_one() {
    if let Some(req) = sys::ipc::accept() {
        reply_word(req.handle, [0, 0, 0, 0]);
        if req.delivered && req.words[0] & !MBOX_TAG_MASK == MBOX_MAGIC {
            let tag = (req.words[0] & MBOX_TAG_MASK) as u8;
            let v = req.words[1] as u32;
            post(tag, v);
        }
    }
}

/// Call the parent every `HB_PERIOD_MS` for the whole run.
///
/// A blocked accept (`pump`, phase A's loop) returns on the next heartbeat,
/// so a deadline is read even if the awaited child died without posting.
/// The post uses `TAG_HEARTBEAT`: both paths file it, neither counts it.
///
/// One call at a time, which `hb_hold` relies on. An exited parent refuses
/// at once, so `HB_GIVE_UP` refusals in a row end the child with the run.
fn heartbeat_main() -> ! {
    let srv = root_endpoint_handle();
    let words = [MBOX_MAGIC | TAG_HEARTBEAT as u64, 0, 0, 0];
    let mut refused = 0u32;
    loop {
        match call_ep(srv, words) {
            Some(_) => {
                refused = 0;
                sys::sleep(HB_PERIOD_MS);
            }
            None => {
                refused = refused.saturating_add(1);
                if refused >= HB_GIVE_UP {
                    sys::exit(0);
                }
                sys::sleep(HB_RETRY_MS);
            }
        }
    }
}

/// Accept the heartbeat's next call and hold it, unreplied. `None` if none
/// arrives within four periods.
///
/// Phase B's impostor sweep replies to every slot. This task is the server
/// of the heartbeat call, so a reply on that slot would be a real accept
/// and would count as an impostor hit. Holding the call pins the slot: one
/// heartbeat call at a time, so no other exists, and the sweep skips it.
/// Posts that arrive first are filed and answered.
fn hb_hold() -> Option<sys::ipc::Request> {
    let deadline = (sys::uptime() as isize) + 4 * HB_PERIOD_MS as isize * ticks_per_ms();
    while (sys::uptime() as isize) < deadline {
        if let Some(req) = sys::ipc::accept() {
            if req.words[0] == (MBOX_MAGIC | TAG_HEARTBEAT as u64) {
                return Some(req);
            }
            file_if_mailbox(req.words[0], req.words[1]);
            reply_word(req.handle, [0, 0, 0, 0]);
        }
    }
    None
}

/// Ticks per millisecond of [`sys::uptime`], from the vDSO `timebase_hz`.
/// Not a compile-time constant.
///
/// RISC-V CLINT `mtime` is fixed at 10 MHz. aarch64 `CNTVCT_EL0` ticks at
/// `CNTFRQ_EL0`, read at boot — 1 GHz on this QEMU build. A hardcoded
/// `10_000` made every `WAIT_MS` deadline about 100x short there.
///
/// If the vDSO page is missing or unpublished (`hz == 0`), use the RISC-V
/// constant so the division is not by zero.
fn ticks_per_ms() -> isize {
    let hz = sys::vdso_timebase_hz();
    if hz == 0 { 10_000 } else { (hz / 1000) as isize }
}

/// Wait up to `ms` for a tagged verdict. `None` on timeout.
///
/// Read the mailbox before accepting. Phase A's loop may already have filed
/// the verdict, and an accept with nothing pending blocks.
///
/// The bound depends on the heartbeat. `pump()` blocks until some task calls
/// this TID, and the heartbeat calls every `HB_PERIOD_MS`, so the deadline
/// is checked within about one period even if the child died without
/// posting. If the heartbeat is gone too, the QEMU scenario's 180 s ceiling
/// is what ends the run.
///
/// The deadline comes from `uptime()`, not from adding up `sleep()`
/// arguments. Timer jitter under load reaches whole seconds
/// (`[JITTER] timer_isr max_ns 2003100000`), so nominal milliseconds are not
/// wall time. That is how a starved child gets reported dead.
fn wait_tag(tag: u8, ms: u32) -> Option<u32> {
    let deadline = (sys::uptime() as isize) + ms as isize * ticks_per_ms();
    loop {
        if let Some(v) = mbox_get(tag as usize) {
            return Some(v);
        }
        if (sys::uptime() as isize) >= deadline {
            return None;
        }
        pump();
        sys::sleep(2);
    }
}

// `fork_child_entry` enters the child through `sret_to_user`
// (`crates/core/sched/src/process.rs:412`). That restores `pc`, `sp` and
// `satp` and zeroes `a0`..`a7`. Nothing copies `ra`, `gp`, `tp`, `t0`-`t6`
// or `s0`-`s11`, so the child resumes with whatever the kernel task left
// in those registers.
//
// A callee-saved value is corrupt in the child. Passing the client index as
// an argument made all eight children print `child=0`: the counter lived in
// an s-register. `ra` is garbage, so the child must not return from the
// function that called `fork` — that jump would land in the kernel. The
// child path below ends in a diverging call.
//
// Whatever the kernel left in `s0`-`s11` is readable from U-mode.
//
// [`fork_reg_canary`] asserts this directly and **is expected to fail until
// the kernel copies the parent's registers**. The clobber list below lets
// the other phases run. It is a workaround, and this check stays red.

/// Value planted in `s11` across the fork ecall by [`fork_reg_canary`].
const FORK_CANARY: u64 = 0x5AFE_C0DE;
/// `SYS_FOREIGN_FORK`, issued as raw asm because the canary has to survive in
/// a specific register across the `ecall`, which a wrapper cannot express. Only a thread that registered a
/// trap entry may issue it ([`fork_gate`]).
///
/// Fork, rather than `SYS_SPAWN_EX`, because the children are copies of this
/// image: they share its statics and inherit its endpoint grants
/// (`endpoint_inherit_at_fork`). Spawned children would need those endpoints
/// declared in the topology.

/// Role a forked child takes. Passed through memory, never a register or an
/// argument: the child does not receive the parent's registers.
const ROLE_A_CLIENT: u32 = 1;
const ROLE_B_SERVER: u32 = 2;
const ROLE_B_CLIENT: u32 = 3;
const ROLE_C_GUESSER: u32 = 4;
const ROLE_D_EXIT: u32 = 5;
const ROLE_D_PROBE: u32 = 6;
const ROLE_CANARY: u32 = 7;
const ROLE_E_SERVER: u32 = 8;
const ROLE_E_CLIENT: u32 = 9;
const ROLE_HEARTBEAT: u32 = 10;
const ROLE_H_SERVER: u32 = 11;
const ROLE_H_CLIENT: u32 = 12;
const ROLE_R_SERVER: u32 = 13;
const ROLE_R_CLIENT: u32 = 14;
const ROLE_P_SERVER: u32 = 15;
const ROLE_P_CLIENT: u32 = 16;
const ROLE_Q_SERVER: u32 = 17;
const ROLE_Q_CLIENT: u32 = 18;
const ROLE_T_CHILD: u32 = 19;
const ROLE_L_BORROWER: u32 = 20;
const ROLE_L_LENDER: u32 = 21;

static mut ROLE: u32 = 0;
static mut ROLE_ARG: u32 = 0;
/// Child's view of `s11` after the fork ecall.
static mut FORK_S11: u64 = 0;
/// Parent's view of `s11` after the same ecall. Both sides run this code.
/// One static would keep whichever write landed last, and a COW fork puts
/// that write in each task's own copy of the page.
static mut FORK_S11_PARENT: u64 = 0;

/// Fork and run `role` in the child. Returns the child TID to the parent.
/// Does not return in the child.
///
/// `role` and `arg` are stored before the ecall and read back from those
/// statics. The parameters themselves sit in registers the child never got.
fn spawn(role: u32, arg: u32) -> isize {
    unsafe {
        ROLE = role;
        ROLE_ARG = arg;
    }
    let pid: isize;
    let observed: u64;
    unsafe {
        #[cfg(target_arch = "riscv64")]
        azos_abi::syscall_asm!(riscv;
            "jalr {entry}",
            entry = in(reg) azos_abi::vdso::syscall_entry(SYS_FOREIGN_FORK),
            in("a7") SYS_FOREIGN_FORK,
            inlateout("a0") 0isize => pid,
            inout("a1") 0u64 => _,
            // `inout` on an explicit register: the canary is materialised in
            // s11 before the ecall and read back after. In the child that read is
            // whatever the kernel left there — which is the
            // measurement `fork_reg_canary` reports.
            inout("s11") FORK_CANARY => observed,
            // Clobbering the callee-saved registers makes the compiler spill
            // them before the ecall and reload after. The stack is inherited
            // (same `sp`, COW page), so the child gets usable values.
            //
            // Without the clobbers the child dies on its first memory access.
            // The compiler hoisted a static's address into `s10` and emitted
            // `sd s11,24(s10)` after the ecall. In the child `s10` was the
            // kernel leftover `0x80605000`, the store hit `0x80605018`, and
            // the kernel printed `[PAGE FAULT] Killing user task`.
            //
            // Copying the parent's registers in `sret_to_user` is the fix.
            // `fork_reg_canary` stays red until it does. This list only buys
            // the other phases a chance to run. A child killed before its
            // first instruction measures nothing.
            // `sp`, `gp` and `tp` cannot be listed (rustc reserves them).
            // `gp` is safe only because the image has no `__global_pointer$`
            // (no linker script, no `--relax-gp`), so nothing is gp-relative.
            out("ra") _,
            out("t0") _, out("t1") _, out("t2") _, out("t3") _,
            out("t4") _, out("t5") _, out("t6") _,
            // `s0`/`s1` cannot be listed either (LLVM reserves them). The
            // child's first act is a PC-relative call into `child_main`, not
            // a store through a base register filled in before the ecall.
            out("s2") _, out("s3") _, out("s4") _,
            out("s5") _, out("s6") _, out("s7") _, out("s8") _,
            out("s9") _, out("s10") _,
            inout("a2") 0u64 => _, inout("a3") 0u64 => _,
            inout("a4") 0u64 => _, inout("a5") 0u64 => _, out("a6") _,
            lateout("a7") _,
        );
        // aarch64 twin. No kernel exec/fork path exists on aarch64 yet, so
        // this only has to compile. The defect above is the RISC-V
        // `sret_to_user` path; there is nothing to measure here until an
        // aarch64 path exists. `x20` stands in for `s11`: callee-saved, so
        // the compiler spills it around the trap. Not `x19` — LLVM reserves
        // it and rejects it as an `asm!` operand. `x29` (frame pointer) and
        // `x18` (platform register) are reserved too, same as RISC-V
        // `s0`/`s1`/`sp`/`gp`/`tp`.
        #[cfg(target_arch = "aarch64")]
        azos_abi::syscall_asm!(aarch64;
            "blr {entry}",
            entry = in(reg) azos_abi::vdso::syscall_entry(SYS_FOREIGN_FORK),
            in("x8") SYS_FOREIGN_FORK,
            inlateout("x0") 0isize => pid,
            inout("x1") 0u64 => _,
            inout("x20") FORK_CANARY => observed,
            out("lr") _,
            inout("x2") 0u64 => _, inout("x3") 0u64 => _, inout("x4") 0u64 => _,
            inout("x5") 0u64 => _, out("x6") _, out("x7") _,
            out("x9") _, out("x10") _, out("x11") _, out("x12") _,
            out("x13") _, out("x14") _, out("x15") _, out("x16") _, out("x17") _,
            out("x21") _, out("x22") _, out("x23") _, out("x24") _,
            out("x25") _, out("x26") _, out("x27") _, out("x28") _,
            lateout("x8") _,
        );
        // x86_64 twin. `r13` stands in for `s11` (`r12` is the vDSO link):
        // callee-saved, so the compiler must not assume it survives the trap.
        // `rbx` and `rbp` cannot be listed (LLVM reserves them), like RISC-V
        // `s0`/`s1`. The other general registers are clobbered for the same
        // reason; `syscall` itself writes rcx and r11.
        #[cfg(target_arch = "x86_64")]
        azos_abi::syscall_asm!(x86_64;
            "lea r12, [rip + 2f]",
            "jmp {entry}",
            "2:",
            entry = in(reg) azos_abi::vdso::syscall_entry(SYS_FOREIGN_FORK),
            inlateout("rax") SYS_FOREIGN_FORK as isize => pid,
            inout("r13") FORK_CANARY => observed,
            inout("rdi") 0u64 => _, inout("rsi") 0u64 => _, inout("rdx") 0u64 => _,
            inout("r8") 0u64 => _, inout("r9") 0u64 => _, inout("r10") 0u64 => _,
            out("rcx") _, out("r11") _,
            out("r12") _, out("r14") _, out("r15") _,
        );
    }
    if pid == 0 {
        // Child. Only `pc`, `sp` and `a0` survived.
        //
        // Pass `observed` as an argument. Do not store it here. The argument
        // rides in `a0`, and the call is PC-relative (`auipc`+`jalr`), so
        // neither needs a register the child never got. A store here compiled
        // to `sd s11,24(s10)` with `s10` filled in before the ecall, and that
        // store killed the child.
        child_main(observed);
    }
    unsafe { FORK_S11_PARENT = observed };
    pid
}

/// Child entry. Diverges: `ra` holds whatever the kernel left there, so the
/// child must not return through it.
///
/// Static reads below use an `auipc` computed after the fork, so no base
/// register predates the ecall.
fn child_main(observed_s11: u64) -> ! {
    unsafe { FORK_S11 = observed_s11 };
    let role = unsafe { ROLE };
    let arg = unsafe { ROLE_ARG };
    // Log before any other work. A child that dies between `fork` and its
    // first useful instruction looks like one that was never scheduled, and
    // a kill does not always print a fault. Skip `ROLE_D_EXIT`: phase D
    // spawns ninety of them.
    if role != ROLE_D_EXIT {
        let mut l = Line::new();
        l.s(b"[IPCTEST] child_main role=").i(role as isize)
            .s(b" arg=").i(arg as isize)
            .s(b" tid=").i(self_tid())
            .s(b" s11=").i(observed_s11 as isize);
        l.flush();
    }
    match role {
        ROLE_A_CLIENT => phase_a_client(arg),
        ROLE_B_SERVER => phase_b_server(),
        ROLE_B_CLIENT => phase_b_client(arg),
        ROLE_C_GUESSER => phase_c_guesser(),
        ROLE_D_EXIT => sys::exit(0),
        ROLE_D_PROBE => phase_d_probe(),
        ROLE_E_SERVER => phase_e_server(),
        ROLE_E_CLIENT => phase_e_client(arg),
        ROLE_HEARTBEAT => heartbeat_main(),
        ROLE_H_SERVER => phase_h_server(),
        ROLE_H_CLIENT => phase_h_client(arg),
        ROLE_R_SERVER => phase_r_server(),
        ROLE_R_CLIENT => phase_r_client(),
        ROLE_P_SERVER => phase_p_server(),
        ROLE_P_CLIENT => phase_p_client(arg),
        ROLE_Q_SERVER => phase_q_server(),
        ROLE_Q_CLIENT => phase_q_client(),
        ROLE_T_CHILD => phase_t_child(arg),
        ROLE_L_BORROWER => revoke::borrower(),
        ROLE_L_LENDER => revoke::lender(),
        ROLE_CANARY => {
            let seen = unsafe { FORK_S11 };
            post(TAG_CANARY, if seen == FORK_CANARY { 1 } else { 0 });
            sys::exit(0)
        }
        _ => sys::exit(0),
    }
}

/// Does `fork()` give the child the parent's callee-saved registers?
///
/// Stays red until `sret_to_user`'s fork path copies them. The other phases
/// pass parameters through memory. This one checks the register file, so the
/// clobber workaround cannot hide the defect.
fn fork_reg_canary() {
    let pid = spawn(ROLE_CANARY, 0);
    if pid < 0 {
        expect_pos(b"0/fork for canary", pid);
        return;
    }
    // The parent's registers should be intact. Check anyway, so a failure
    // here means the caller was corrupted, distinct from an empty child.
    expect_true(
        b"0/fork preserves the parent's s11",
        unsafe { FORK_S11_PARENT } == FORK_CANARY,
        unsafe { FORK_S11_PARENT } as isize,
    );
    match wait_tag(TAG_CANARY, WAIT_MS) {
        Some(1) => expect_true(b"0/fork preserves the child's s11", true, 1),
        Some(v) => expect_true(b"0/fork preserves the child's s11", false, v as isize),
        None => expect_true(b"0/canary child reported at all", false, -1),
    }
}

// No delay between accept and reply. `SYS_IPC_FAST_CALL` allocates the
// slot, wakes the server, then blocks the caller. A server that answers
// inside that window on another hart wakes a task that is not blocked yet.
// The wake is lost and the client sleeps forever. A `sleep()` between
// accept and reply hides that race.
//
// Needs `-smp >= 2`. On one hart the interleaving cannot happen. Ring 3
// cannot read the hart count (`sys_taskinfo` is 0, `SYS_PLATFORM_INFO` is
// a stub). The log says so, and `tools/gate/ci_check.sh` passes `-smp 4`.
//
// The server does see the request (`SYS_IPC_ACCEPT` delivers the caller
// TID and the four words). This phase does not depend on that. It replies
// `REPLY_MAGIC + slot_idx`. Each client checks the word is in the reply
// range and is not its own request. That catches a client collecting its
// own question: every request word is unique per child and iteration. A
// child's final verdict shares the accept path and is filed, not counted.

/// Clients in the race. The scenario wants at least 8.
const RT_CHILDREN: u32 = 8;
/// Calls per client. The scenario wants at least 200.
const RT_ITERS: u32 = 200;
/// Progress cadence, in iterations. Nothing here is timed. Rare enough that
/// a ~160 us UART write does not dominate. A hang should read as
/// "wedged at seq=137".
const RT_PROGRESS: u32 = 32;
/// Server progress cadence. Printed between a reply and the next accept,
/// never between accept and reply. That gap is the window this phase closes.
const RT_SRV_PROGRESS: u32 = 256;

const REQ_MAGIC: u64 = 0x0011_0000;
const REPLY_MAGIC: u64 = 0x0022_0000;
/// `REQ_MAGIC + idx * RT_STRIDE + k`, so no client or iteration shares a
/// word. `RT_ITERS` stays below this.
const RT_STRIDE: u64 = 1024;

/// A refused call that lasted at least this many `uptime` ticks was probably
/// blocked, then woken with nothing to collect. A faster refusal is
/// immediate. On a 10 MHz clock this is ~100 us; aarch64's timebase is not
/// 10 MHz, so the split is a heuristic. `a0` carries the reply and the error
/// in the same register, and ring 3 cannot tell them apart exactly.
const RT_SPURIOUS_TICKS: isize = 1000;

/// Four counters in one mailbox word. `RT_ITERS` is 200, so each field fits
/// in a byte.
fn pack4(a: u32, b: u32, c: u32, d: u32) -> u32 {
    (a & 0xFF) | ((b & 0xFF) << 8) | ((c & 0xFF) << 16) | ((d & 0xFF) << 24)
}

fn phase_a_client(idx: u32) -> ! {
    let srv = root_endpoint_handle();
    let mut ok = 0u32;
    let mut refused = 0u32;
    let mut refused_slow = 0u32;
    let mut echoed = 0u32;
    let mut bad = 0u32;

    let mut k = 0u32;
    while k < RT_ITERS {
        if k % RT_PROGRESS == 0 {
            let mut l = Line::new();
            l.s(b"[IPCTEST] child=").i(idx as isize).s(b" seq=").i(k as isize);
            l.flush();
        }
        let seq = REQ_MAGIC + idx as u64 * RT_STRIDE + k as u64;
        let t0 = sys::uptime() as isize;
        match call_ep(srv, [seq, 0, 0, 0]) {
            Some(w) => {
                if w == seq {
                    // IPC-2: the slot still held the request when the client
                    // collected. That is the race this phase looks for.
                    echoed = echoed.saturating_add(1);
                } else if w >= REPLY_MAGIC && w < REPLY_MAGIC + sys::ipc::HANDLE_LOG_SLOTS as u64 {
                    ok = ok.saturating_add(1);
                } else {
                    bad = bad.saturating_add(1);
                }
            }
            None => {
                refused = refused.saturating_add(1);
                if (sys::uptime() as isize) - t0 >= RT_SPURIOUS_TICKS {
                    refused_slow = refused_slow.saturating_add(1);
                }
            }
        }
        k += 1;
    }

    let mut l = Line::new();
    l.s(b"[IPCTEST] child=").i(idx as isize)
        .s(b" done=").i(ok as isize)
        .s(b" refused=").i(refused as isize)
        .s(b" (blocked-first=").i(refused_slow as isize)
        .s(b") echo=").i(echoed as isize)
        .s(b" bad=").i(bad as isize);
    l.flush();

    post(TAG_CHILD_BASE + idx as u8, pack4(ok, refused, echoed, bad));
    sys::exit(0);
}

/// `true` once `served` has sat still for `stall` ticks. The clock is read
/// only here, so the caller decides how often.
fn a_stalled(served: u32, seen_served: &mut u32, seen_at: &mut isize, stall: isize) -> bool {
    let now = sys::uptime() as isize;
    if served != *seen_served {
        *seen_served = served;
        *seen_at = now;
        return false;
    }
    now - *seen_at >= stall
}

fn phase_a_race() {
    sys::println(b"[IPCTEST] A: fast-IPC race loop (needs -smp >= 2)");
    let me = self_tid();
    if me <= 0 {
        expect_pos(b"A/getpid", me);
        return;
    }

    let mut forked = 0u32;
    while forked < RT_CHILDREN {
        // Index goes through `ROLE_ARG` (memory). As an argument it arrived
        // as 0 in every child: the counter lived in a register `fork` drops.
        let p = spawn(ROLE_A_CLIENT, forked);
        if p < 0 {
            break;
        }
        forked += 1;
    }
    expect_eq(b"A/forked all clients", forked as isize, RT_CHILDREN as isize);
    if forked == 0 {
        return;
    }

    // Tight loop. A client call is answered `REPLY_MAGIC + slot` and counted.
    // A verdict is a mailbox post: filed, not counted.
    let total = forked.saturating_mul(RT_ITERS);
    let mut served = 0u32;
    let mut accept_fail = 0u32;
    let mut reply_fail = 0u32;
    // `WAIT_MS` with nothing served ends the loop, so a dead client is FAIL
    // lines, not a hang. The clock is read on a mailbox post (verdict or
    // heartbeat) or a failed accept, not on every served call.
    let stall = WAIT_MS as isize * ticks_per_ms();
    let mut seen_served = 0u32;
    let mut seen_at = sys::uptime() as isize;
    let mut stalled = false;
    // Each answer goes out on the next accept's trap (`fast_ipc_reply_accept`).
    // `owed` holds the reply until that turn. A refused reply accepted
    // nothing, so a plain accept follows. The last reply has no accept after
    // it and is sent below the loop.
    let mut owed: Option<(u64, [u64; sys::ipc::WORDS])> = None;
    let mut combined = 0u32;
    while served < total {
        let next = match owed.take() {
            Some((handle, words)) => match sys::ipc::reply_accept(handle, words) {
                Ok(next) => {
                    combined = combined.saturating_add(1);
                    next
                }
                Err(_) => {
                    reply_fail = reply_fail.saturating_add(1);
                    sys::ipc::accept()
                }
            },
            None => sys::ipc::accept(),
        };
        match next {
            Some(req) => {
                if file_if_mailbox(req.words[0], req.words[1]) {
                    // Verdict or heartbeat. Unblock it on the next turn. Do not count it.
                    owed = Some((req.handle, [0, 0, 0, 0]));
                    if a_stalled(served, &mut seen_served, &mut seen_at, stall) {
                        stalled = true;
                        break;
                    }
                    continue;
                }
                // The handle carries a generation. The index is used only to build
                // the magic word the client checks. Replying with the index
                // instead of the handle would reopen the ABA.
                owed = Some((req.handle, [REPLY_MAGIC + req.slot as u64, 0, 0, 0]));
                served = served.saturating_add(1);
                if served % RT_SRV_PROGRESS == 0 {
                    let mut l = Line::new();
                    l.s(b"[IPCTEST] server served=").i(served as isize);
                    l.flush();
                }
            }
            None => {
                // Woken with nothing pending. Bound it, or a dead client spins
                // the server forever.
                accept_fail = accept_fail.saturating_add(1);
                if accept_fail > total {
                    break;
                }
                if a_stalled(served, &mut seen_served, &mut seen_at, stall) {
                    stalled = true;
                    break;
                }
            }
        }
    }
    if let Some((handle, words)) = owed.take() {
        if reply_word(handle, words) != 0 {
            reply_fail = reply_fail.saturating_add(1);
        }
    }
    if stalled {
        let mut l = Line::new();
        l.s(b"[IPCTEST] server stalled: no call served for ").i(WAIT_MS as isize).s(b" ms");
        l.flush();
    }
    let mut l = Line::new();
    l.s(b"[IPCTEST] server served=").i(served as isize)
        .s(b" accept_fail=").i(accept_fail as isize)
        .s(b" reply_fail=").i(reply_fail as isize)
        .s(b" combined=").i(combined as isize);
    l.flush();

    expect_eq(b"A/server served every call", served as isize, total as isize);
    expect_eq(b"A/no failed reply", reply_fail as isize, 0);

    let mut i = 0u32;
    let mut all_ok = 0u32;
    while i < forked {
        match wait_tag(TAG_CHILD_BASE + i as u8, WAIT_MS) {
            Some(v) => {
                let ok = v & 0xFF;
                let refused = (v >> 8) & 0xFF;
                let echoed = (v >> 16) & 0xFF;
                let bad = (v >> 24) & 0xFF;
                all_ok = all_ok.saturating_add(ok);
                expect_eq(b"A/child completed every call", ok as isize, RT_ITERS as isize);
                expect_eq(b"A/child never refused", refused as isize, 0);
                expect_eq(b"A/reply != own request (IPC-2)", echoed as isize, 0);
                expect_eq(b"A/reply word in range", bad as isize, 0);
            }
            None => expect_true(b"A/child reported at all", false, i as isize),
        }
        i += 1;
    }

    let mut l = Line::new();
    l.s(b"[IPCTEST] all=").i(all_ok as isize).s(b" of ").i(total as isize);
    l.s(if all_ok == total { b" OK" } else { b" INCOMPLETE" });
    l.flush();
}

const GOOD2: u64 = 0x0033_0001;
const POISON: u64 = 0x0044_0BAD;
const REQ2: u64 = 0x0055_0002;

/// Milliseconds. The impostor sweeps while the exchange is live: the client
/// has called, the server holds the slot, the server has not answered yet.
const B_CLIENT_DELAY: u64 = 50;
const B_IMPOSTOR_DELAY: u64 = 200;
const B_SERVER_HOLD: u64 = 400;

/// Endpoint capabilities root holds before it creates any: its row's.
/// Written before the first fork.
static mut ROW_EP_COUNT: u32 = 0;

fn count_endpoints() -> u32 {
    (0..64u32).filter(|&i| sys::call_error::word_of(sys::caps::find::<sys::targets::Endpoint>(i)) > 0).count() as u32
}

/// Pool index of the endpoint this server created, found from its handle.
/// Written before the client is forked, same as `PARENT_TID`, so the child
/// can name the grant it inherits.
static mut OWN_EP_INDEX: u32 = u32::MAX;

fn note_own_endpoint(ep: isize) {
    if ep <= 0 { return; }
    for i in 0..64u32 {
        if sys::call_error::word_of(sys::caps::find::<sys::targets::Endpoint>(i)) == ep {
            unsafe { OWN_EP_INDEX = i };
            return;
        }
    }
}

/// Handle of the endpoint the fork grant (`endpoint_inherit_at_fork`) gave
/// this client on its parent's endpoint, looked up by that endpoint's index.
///
/// The child's table is not empty when the grant lands. Inherited
/// descriptors sit at the parent's handles, plus the row's capabilities, so
/// the grant takes some other free slot. The handle has to be looked up.
fn inherited_endpoint_handle() -> azos_abi::cap::HandleWord {
    let i = unsafe { OWN_EP_INDEX };
    let h = sys::call_error::word_of(sys::caps::find::<sys::targets::Endpoint>(i));
    if h > 0 { h as azos_abi::cap::HandleWord } else { 0 }
}

/// Pool index of root's mailbox endpoint. Set in `_start` before the first
/// fork, so every direct child can find the grant it inherits.
static mut ROOT_EP_INDEX: u32 = u32::MAX;

/// This task's capability on root's mailbox endpoint, or 0. A grandchild
/// has none: the fork grant covers the parent's endpoints only.
fn root_endpoint_handle() -> azos_abi::cap::HandleWord {
    let i = unsafe { ROOT_EP_INDEX };
    if i == u32::MAX { return 0; }
    let h = sys::call_error::word_of(sys::caps::find::<sys::targets::Endpoint>(i));
    if h > 0 { h as azos_abi::cap::HandleWord } else { 0 }
}

fn phase_b_server() -> ! {
    let me = self_tid();
    let mut l = Line::new();
    l.s(b"[IPCTEST] B: server tid=").i(me);
    l.flush();

    // The fork grant mints a capability only for an endpoint the parent
    // itself owns (`owner_tid == parent_tid`). This server creates the
    // endpoint, and the client is forked from this task. Forking both from
    // root would make them siblings, which the grant does not cover. Both
    // happen before the client exists.
    let ep = sys::ipc::create_endpoint();
    note_own_endpoint(answer(&ep, |e| e.raw() as isize));
    if ep.is_err() {
        post(TAG_S2_RC, 3);
        sys::exit(0);
    }
    // `me` goes along as `arg`, stored before the fork, same as `PARENT_TID`.
    // The client is root's grandchild, so `PARENT_TID` in its memory still
    // names root. It posts to `me`, and `relay_one` forwards each post.
    let cp = spawn(ROLE_B_CLIENT, me as u32);
    // Announce only after the client exists. The impostor window is timed
    // from this post. Earlier, the sweep would start with nothing to sweep.
    post(TAG_S2_TID, me as u32);
    if cp < 0 {
        post(TAG_S2_RC, 4);
        sys::exit(0);
    }

    // No relay before this accept. `relay_one` blocks in `post` until root
    // pumps, and root does not pump between `TAG_S2_TID` and the sweep (it
    // sleeps, then sweeps). A relay here would park this task for that whole
    // window, so it would never reach `fast_ipc_accept`. REQ2 would still be
    // Pending, not Accepted, and every impostor reply would fail the
    // "never accepted" check instead of the ownership check. The result
    // would still be green, and it would prove less. The client sends
    // nothing until after the real reply, when root is in `wait_tag`'s pump
    // and can take the round trip.
    match sys::ipc::accept().map(|r| r.handle) {
        Some(handle) => {
            // Hold the slot so the impostor has a real window.
            sys::sleep(B_SERVER_HOLD);
            let rc = reply_word(handle, [GOOD2, 0, 0, 0]);
            post(TAG_S2_RC, if rc == 0 { 0 } else { 1 });
        }
        None => post(TAG_S2_RC, 2),
    }

    // The client's three verdicts (tightness, the exchange, the ancestor
    // call), posted only now, in that order. Each is relayed to root.
    relay_one();
    relay_one();
    relay_one();

    sys::exit(0);
}

fn phase_b_client(_immediate_parent: u32) -> ! {
    let mut l = Line::new();
    l.s(b"[IPCTEST] B: client tid=").i(self_tid());
    l.flush();
    sys::sleep(B_CLIENT_DELAY);

    // Tightness: this task should hold exactly one endpoint more than its
    // row (`ROW_EP_COUNT`, what root held before creating any). That one is
    // the grant on its parent's endpoint. A second one means the fork grant
    // minted more than that relation.
    //
    // Measured now, posted later. Every post is a round trip through
    // `phase_b_server`'s `relay_one`, and the server cannot service one
    // until it has entered `fast_ipc_accept` for the exchange below. Posting
    // here would park this client, and the sweep would not find REQ2 held.
    let leaked = count_endpoints() != unsafe { ROW_EP_COUNT } + 1;

    // This task is `phase_b_server`'s child, so the call uses the
    // fork-inherited capability.
    let got = call_ep(inherited_endpoint_handle(), [REQ2, 0, 0, 0]);

    // Verdicts go out only after the exchange has been accepted, held, and
    // answered. They go to `phase_b_server`, not root: this task is a
    // grandchild and holds only its parent's endpoint. The server relays
    // each one. Order among these three posts does not matter. Root's wait
    // order does: an aarch64 cross-hart wake gap (tolerated as the single
    // failure `B/client reported at all`) lands on the first blocking accept
    // that a call still in flight has to wake. See `phase_b`.
    post_to_ep(inherited_endpoint_handle(), TAG_CLIENT_TIGHT, if leaked { 1 } else { 0 });
    post_to_ep(inherited_endpoint_handle(),
        TAG_CLIENT_GOT,
        match got {
            Some(w) => w as u32,
            None => u32::MAX,
        },
    );

    // Root is alive and accepts whatever it is handed. A fast call names an
    // endpoint capability, and the fork grant gives a child its parent's
    // endpoints only. This grandchild must hold nothing on root's endpoint.
    // If it does, the lookup returns a handle, the call is accepted, and
    // the verdict is 1.
    let ancestor_accepted = {
        let h = root_endpoint_handle();
        h != 0 && call_ep(h, [0xDEAD_BEEFu64, 0, 0, 0]).is_some()
    };
    post_to_ep(inherited_endpoint_handle(),
        TAG_CLIENT_ANCESTOR_CALL,
        if ancestor_accepted { 1 } else { 0 },
    );

    sys::exit(0);
}

fn phase_b() {
    sys::println(b"[IPCTEST] B: server impersonation");

    // Hold the heartbeat before the server exists. The client is forked
    // inside `phase_b_server`, so this task no longer chooses when
    // `B_CLIENT_DELAY` starts. `hb_hold` can take four heartbeat periods
    // (2 s). Taking it first keeps it off the 50 / 200 / 400 ms margins,
    // which are timed from the server's start. A hold that ate into those
    // margins could push the sweep past the legitimate reply: every impostor
    // answer refused on a freed slot, green, and it would prove nothing.
    let held = hb_hold();
    expect_true(b"B/heartbeat call held for the sweep", held.is_some(), 0);
    let held_slot = held.as_ref().map(|r| r.slot as usize);

    let sp = spawn(ROLE_B_SERVER, 0);
    if sp < 0 {
        expect_pos(b"B/fork-server", sp);
        return;
    }
    // The server posts only after it has created its endpoint and forked
    // the client. That post is the signal that both sides exist and the
    // sweep window has started.
    match wait_tag(TAG_S2_TID, WAIT_MS) {
        Some(_) => {}
        None => {
            expect_true(b"B/server announced its TID", false, -1);
            return;
        }
    }

    // This task is neither server nor client of the exchange in flight.
    // Every reply below must be refused.
    sys::sleep(B_IMPOSTOR_DELAY);
    let mut accepted = 0u32;
    let mut not_fail_fast = 0u32;
    let mut slot = 0usize;
    while slot < sys::ipc::HANDLE_LOG_SLOTS {
        // A raw index is generation 0. It is still a well-formed handle, so
        // the sweep hits the ownership check, and the generation check once
        // a slot has been recycled. The held heartbeat is this task's own
        // exchange, not an impostor target.
        if held_slot != Some(slot) {
            if reply_word(slot as u64, [POISON, 0, 0, 0]) >= 0 {
                accepted = accepted.saturating_add(1);
            }
            // The combined call must refuse the reply the same way and then
            // accept nothing: -3, at once. A kernel that continued into the
            // accept would block here. The heartbeat is held, so the only
            // call that might arrive is the legitimate server's post. Taking
            // that post counts here and the server's report never arrives.
            // Otherwise the phase sits until the scenario's deadline.
            if !matches!(sys::ipc::reply_accept(slot as u64, [POISON, 0, 0, 0]), Err(sys::call_error::IpcError::NotHolder)) {
                not_fail_fast = not_fail_fast.saturating_add(1);
            }
        }
        slot += 1;
    }
    expect_eq(b"B/impostor replies refused", accepted as isize, 0);
    expect_eq(b"B/impostor reply+accept refused, nothing accepted", not_fail_fast as isize, 0);
    // Release the heartbeat. Its handle is still live: the sweep skipped
    // that slot.
    if let Some(req) = held {
        expect_eq(b"B/held heartbeat released", reply_word(req.handle, [0, 0, 0, 0]), 0);
    }

    // A refused return code does not prove the payload stayed out.
    //
    // Wait for the client's word before the tightness probe. The sweep does
    // not pump. The first blocked accept after it that an in-flight call
    // must wake is the one the aarch64 cross-hart wake gap hits. Waiting
    // for GOT first keeps that accept on `B/client reported at all`, which
    // the gate already tolerates, rather than on the tightness probe.
    match wait_tag(TAG_CLIENT_GOT, WAIT_MS) {
        Some(w) if w as u64 == GOOD2 => {
            expect_true(b"B/client got the real reply", true, w as isize)
        }
        Some(w) if w as u64 == POISON => {
            expect_true(b"B/client got the real reply (POISONED)", false, w as isize)
        }
        Some(w) => expect_true(b"B/client got the real reply", false, w as isize),
        None => expect_true(b"B/client reported at all", false, -1),
    }

    // The child's table must hold exactly the one capability the relation
    // grants.
    match wait_tag(TAG_CLIENT_TIGHT, WAIT_MS) {
        Some(v) => expect_eq(b"B/fork grant is tight (nothing at an untouched slot)", v as isize, 0),
        None => expect_true(b"B/client reported the tightness probe", false, -1),
    }
    match wait_tag(TAG_S2_RC, WAIT_MS) {
        Some(rc) => expect_eq(b"B/legit server replied ok", rc as isize, 0),
        None => expect_true(b"B/legit server reported at all", false, -1),
    }

    // A call from this grandchild straight to root must be refused. Root is
    // alive and answers what it accepts, so an extra capability would show
    // up as a completed call. See the probe in `phase_b_client`.
    match wait_tag(TAG_CLIENT_ANCESTOR_CALL, WAIT_MS) {
        Some(v) => expect_eq(
            b"B/grandchild's raw-TID call to its grandparent is refused",
            v as isize,
            0,
        ),
        None => expect_true(b"B/client reported the ancestor-call probe", false, -1),
    }
}

// `SYS_IPC_REPLY_ACCEPT` answers -2 for a stale handle, apart from the -3
// phase B sees, and accepts nothing either way. An old handle is not enough
// to reach -2: `fast_ipc_reply` checks state and ownership before the
// generation, so a handle to a freed slot is only refused. This task must
// be serving that slot again under a newer generation. Heartbeat calls come
// one at a time and `alloc_slot` takes the lowest free slot, so with no
// other exchange in flight two consecutive calls land on one slot. The free
// between them advances the generation.

/// Tries at getting two consecutive heartbeat calls on one slot.
const G_TRIES: u32 = 4;

fn phase_g_stale_reply_accept() {
    sys::println(b"[IPCTEST] G: reply+accept on a stale handle");
    let mut tries = 0u32;
    while tries < G_TRIES {
        tries += 1;
        let first = match hb_hold() {
            Some(r) => r,
            None => break,
        };
        expect_eq(b"G/first heartbeat released", reply_word(first.handle, [0, 0, 0, 0]), 0);
        let second = match hb_hold() {
            Some(r) => r,
            None => break,
        };
        if second.slot != first.slot {
            // Another exchange took the lowest free slot. Let this call go
            // and try again.
            reply_word(second.handle, [0, 0, 0, 0]);
            continue;
        }
        // `first.handle` names a slot this task serves, under the generation
        // of an exchange that is already over.
        let code = match sys::ipc::reply_accept(first.handle, [POISON, 0, 0, 0]) {
            Ok(Some(_)) => 0,
            Ok(None) => -1,
            Err(e) => e.word(),
        };
        expect_eq(b"G/stale handle answers Over, nothing accepted", code, -(sys::Status::Over as isize));
        // The live exchange's own handle still delivers. A reply that ignored
        // the generation would have landed POISON, and this reply would fail.
        expect_eq(b"G/live exchange still answers", reply_word(second.handle, [0, 0, 0, 0]), 0);
        return;
    }
    expect_true(b"G/two heartbeat calls on one slot", false, tries as isize);
}

// The stranger sweep reuses the parent's own capability handles, read from
// these statics. A forked child holds its inherited descriptors and its
// row's capabilities. A parent handle on a runtime object is stale there
// (`foreign_fork`), so each one must fail with `CapStale`.

/// The parent's typed handles, shared with the forked stranger through memory.
/// `OWNED_SHM` is held and never mapped. A mapped `Cap<Shm>` is a descriptor
/// and a fork child inherits it, the way a POSIX pipe is inherited. An
/// unmapped one is a runtime object and stays stale in the child.
static mut OWNED_SHM: azos_abi::cap::HandleWord = 0;
static mut OWNED_PORT: azos_abi::cap::HandleWord = 0;
static mut OWNED_RING: azos_abi::cap::HandleWord = 0;

const SHM_MAGIC: u64 = 0x0066_1234_5678_9ABC;

fn phase_c_cycle() {
    sys::println(b"[IPCTEST] C: typed shm map/write/release cycle");

    let cap = sys::call_error::word_of(sys::mem::create(2, sys::SHM_RW));
    expect_pos(b"C/shm_create_typed 2 pages RW", cap);
    if cap <= 0 {
        return;
    }
    let cap = cap as azos_abi::cap::HandleWord;

    let va = sys::call_error::word_of(sys::mem::map(cap));
    expect_pos(b"C/shm_map_typed (creator)", va);
    if va <= 0 {
        return;
    }

    // A store fault here kills the task and the run ends with no verdict.
    // Log the address first, so the log says which line faulted.
    let mut l = Line::new();
    l.s(b"[IPCTEST] C: writing shm va=").i(va);
    l.flush();
    let p = va as *mut u64;
    let read_back = unsafe {
        core::ptr::write_volatile(p, SHM_MAGIC);
        core::ptr::read_volatile(p)
    };
    expect_true(
        b"C/shm page is readable+writable",
        read_back == SHM_MAGIC,
        (read_back & 0xFFFF) as isize,
    );

    // One mapping per (task, region). A second map of a region this task
    // already maps answers Busy.
    expect_eq(b"C/second shm_map_typed -EBUSY", sys::call_error::word_of(sys::mem::map(cap)), E_EBUSY);

    // Release unmaps this task, drops every reference it holds (the create
    // and the map), which frees the region, and deletes the capability
    // slot. A copy shared from it would stay with its holder.
    expect_eq(b"C/shm_release_typed", sys::call_error::word_of(sys::mem::release(cap)), 0);

    // The slot is gone, so the same handle now names an empty slot.
    expect_eq(b"C/shm_map_typed after release [stale]", sys::call_error::word_of(sys::mem::map(cap)), E_ECAPSTALE);
}

/// Map/release cycles of a 256 KiB region, more than the shm/MMIO window
/// holds if a release never returns its addresses. The window was one cursor
/// for the whole board, and nothing lowered it: about 2,000 cycles used it
/// up and later shm and MMIO maps failed. Every cycle must map at the first
/// cycle's address.
const WINDOW_CYCLES: usize = 2100;
const WINDOW_REGION_PAGES: u64 = (window::WINDOW_REGION_BYTES / sys::PAGE_SIZE) as u64;
const _: () = assert!(WINDOW_REGION_PAGES >= 1);

fn phase_c_window_reuse() {
    sys::println(b"[IPCTEST] C: shm window addresses reused across map/release cycles");
    let mut first: isize = 0;
    for cycle in 0..WINDOW_CYCLES {
        let cap = sys::call_error::word_of(sys::mem::create(WINDOW_REGION_PAGES, sys::SHM_RW));
        let (va, released) = if cap > 0 {
            (sys::call_error::word_of(sys::mem::map(cap as azos_abi::cap::HandleWord)), sys::call_error::word_of(sys::mem::release(cap as azos_abi::cap::HandleWord)))
        } else {
            (cap, 0)
        };
        if cycle == 0 {
            first = va;
        }
        if cap <= 0 || va <= 0 || va != first || released != 0 {
            let mut l = Line::new();
            l.s(b"[IPCTEST] C: window cycle ").i(cycle as isize);
            l.s(b" cap=").i(cap).s(b" va=").i(va);
            l.s(b" first=").i(first).s(b" release=").i(released);
            l.flush();
            expect_true(b"C/window addresses reused every cycle", false, va);
            return;
        }
    }
    expect_true(b"C/window addresses reused every cycle", true, first);
}

fn phase_c_guesser() -> ! {
    // The parent's exact handles. This task holds only its descriptors and
    // its row's capabilities, so each one is stale here.
    let (shm, port, ring) = unsafe { (OWNED_SHM, OWNED_PORT, OWNED_RING) };
    let mut shm_hits = 0u32;
    let mut port_hits = 0u32;
    let mut ring_hits = 0u32;

    if sys::call_error::word_of(sys::mem::map(shm)) != E_ECAPSTALE {
        shm_hits = shm_hits.saturating_add(1);
    }
    if sys::call_error::word_of(sys::mem::release(shm)) != E_ECAPSTALE {
        shm_hits = shm_hits.saturating_add(1);
    }

    if ring_enter_word(ring) != E_ECAPSTALE {
        ring_hits = ring_hits.saturating_add(1);
    }
    if sys::call_error::word_of(sys::caps::close(ring)) != E_ECAPSTALE {
        ring_hits = ring_hits.saturating_add(1);
    }

    // Poll, bind, destroy, and last a blocking wait. A wait that resolved
    // would block on an empty port and this child would never report. The
    // right `CapStale` returns at once.
    // SAFETY: the parent's word, not zero; this task does not hold it, so it is
    // never closed here.
    let port = core::mem::ManuallyDrop::new(unsafe { sys::Cap::<sys::targets::Port>::from_raw_unchecked(port) });
    let stale: Result<(), PortError> = Err(PortError::Cap(CapError::Stale));
    if sys::port::poll(port.as_ref()).map(|_| ()) != stale {
        port_hits = port_hits.saturating_add(1);
    }
    if sys::port::bind(port.as_ref(), sys::port::Source::Timer { deadline_ns: 0 }, 0xBAD) != stale {
        port_hits = port_hits.saturating_add(1);
    }
    if sys::port::destroy(port.as_ref()) != stale {
        port_hits = port_hits.saturating_add(1);
    }
    if sys::port::wait(port.as_ref(), u64::MAX).map(|_| ()) != stale {
        port_hits = port_hits.saturating_add(1);
    }

    post(TAG_GUESS_SHM, shm_hits);
    post(TAG_GUESS_PORT, port_hits);
    post(TAG_GUESS_RING, ring_hits);
    sys::exit(0);
}

/// The ring page, and seccomp per entry.
///
/// Create's out-word is the ring page's address in this task. The ring must
/// run an entry written there and complete it there: a NOP tagged with a
/// value only this task wrote comes back in the CQE at that address. The
/// page is mapped writable and readable, and it is the kernel's page.
///
/// IPCTEST's seccomp row does not list `NODE_RECV`, and this task holds no
/// socket. A receive through the ring must complete refused by the profile:
/// `Refused` with the refusal flag, while the submit itself answers 1.
/// `CapPerms` (-201) would mean the profile was never asked per entry and
/// only the capability stopped it. Canary for the scenario: list `NODE_RECV` in the row's ops,
/// and this line reads -201.
fn phase_c_ring(ring: &sys::ring::Ring) {
    let va = ring.page() as usize;
    let aligned = va != 0 && va % 4096 == 0;
    expect_true(b"C/owner ioring_create_typed wrote a page address", aligned, va as isize);
    if !aligned {
        return;
    }
    expect_eq(b"C/owner ring page reads a fresh cq_tail", ring.ready() as isize, 0);

    ring.nop(0x1C7E_57AA);
    expect_eq(b"C/owner ioring_submit_typed NOP", answer(&sys::ring::enter(ring), |n| *n as isize), 1);
    let (tag, result, flags) = take_cqe(ring);
    expect_true(b"C/owner NOP completion at the page address", tag == 0x1C7E_57AA, tag as isize);
    expect_eq(b"C/owner NOP result", result, 0);
    expect_eq(b"C/owner NOP not refused", flags, 0);

    // Options off in this kernel (Kconfig `IORING_SQPOLL`, `IORING_REGBUFS`): their opcodes are unknown ones.
    // A kernel built with one of them on answers otherwise, and this row is not for it.
    for (op, name) in [
        (azos_abi::io_ring::OP_SQPOLL_START, &b"C/owner sqpoll off [UNSUPPORTED]"[..]),
        (azos_abi::io_ring::OP_BUF_UNREGISTER, &b"C/owner regbufs off [UNSUPPORTED]"[..]),
    ] {
        ring.push_raw(op, 0, [0, 0, 0], 0, 0x0FF);
        expect_eq(b"C/owner ioring_submit_typed option entry", answer(&sys::ring::enter(ring), |n| *n as isize), 1);
        let (_, result, flags) = take_cqe(ring);
        expect_eq(name, result, -(sys::Status::Unsupported as isize));
        expect_eq(b"C/owner option entry carries CQE_F_REFUSED", flags & 1, 1);
    }

    ring.push_raw(sys::ring::OP_NET_RECV, 0, [1, 0, 16], 0, 0x5E45);
    expect_eq(b"C/owner ioring_submit_typed recv", answer(&sys::ring::enter(ring), |n| *n as isize), 1);
    let (tag, result, flags) = take_cqe(ring);
    expect_true(b"C/owner recv completion tag", tag == 0x5E45, tag as isize);
    expect_eq(b"C/owner recv entry refused by seccomp -EPERM", result, E_EPERM);
    expect_eq(b"C/owner recv entry carries CQE_F_REFUSED", flags & 1, 1);
}

/// Oldest completion as `(tag, result, flags)`. Bit 0 refused, bit 1 queued,
/// bit 2 durable. All zeros when the queue is empty.
fn take_cqe(ring: &sys::ring::Ring) -> (u64, isize, isize) {
    match ring.pop() {
        Some(c) => (
            c.tag(),
            match c.result() {
                Ok(n) => n as isize,
                Err(e) => -(e.code() as isize),
            },
            c.refused() as isize | (c.queued() as isize) << 1 | (c.durable() as isize) << 2,
        ),
        None => (0, 0, 0),
    }
}

fn phase_c_gates() {
    sys::println(b"[IPCTEST] C: cross-task ownership gates (typed)");

    // Owner half first. Without it, a kernel that denies everybody still
    // passes, which only checks the refusal and never the success path.
    let shm = sys::call_error::word_of(sys::mem::create(1, sys::SHM_RW));
    // The stranger's target: held, never mapped. See `OWNED_SHM`.
    let unmapped = sys::call_error::word_of(sys::mem::create(1, sys::SHM_RW));
    let port = sys::port::create();
    let ring = sys::ring::setup();
    expect_pos(b"C/owner shm_create_typed", shm);
    expect_pos(b"C/owner shm_create_typed (unmapped)", unmapped);
    expect_pos(b"C/owner port_create_typed", answer(&port, |p| p.raw() as isize));
    expect_pos(b"C/owner ioring_create_typed", answer(&ring, |r| r.cap().raw() as isize));
    let (Ok(port), Ok(ring)) = (port, ring) else { return };
    if shm <= 0 || unmapped <= 0 {
        return;
    }
    let shm = shm as azos_abi::cap::HandleWord;
    unsafe {
        OWNED_SHM = unmapped as azos_abi::cap::HandleWord;
        OWNED_PORT = port.raw();
        OWNED_RING = ring.cap().raw();
    }
    // The owner's handles reach their objects. The map returns a VA, the
    // empty port polls Again, a far-future timer binds and unbind-by-key
    // finds it, and the ring runs what was written on its page. Each answer
    // means the object responded. The stranger gets `CapStale`.
    expect_pos(b"C/owner shm_map_typed", sys::call_error::word_of(sys::mem::map(shm)));
    expect_eq(b"C/owner port_poll_typed -EAGAIN", poll_word(&port), E_EAGAIN);
    expect_eq(
        b"C/owner port_bind_timer(far future)",
        answer(&sys::port::bind(port.as_ref(), sys::port::Source::Timer { deadline_ns: u64::MAX - 1 }, 0xC0DE), |_| 0),
        0,
    );
    expect_eq(
        b"C/owner port_unbind_typed(timer)",
        answer(&sys::port::unbind(port.as_ref(), sys::port::Kind::Timer, 0xC0DE), |_| 0),
        0,
    );
    phase_c_ring(&ring);

    let gp = spawn(ROLE_C_GUESSER, 0);
    if gp < 0 {
        expect_pos(b"C/fork-guesser", gp);
        return;
    }
    match wait_tag(TAG_GUESS_SHM, WAIT_MS) {
        Some(n) => expect_eq(b"C/stranger resolved no shm cap", n as isize, 0),
        None => expect_true(b"C/guesser reported shm", false, -1),
    }
    match wait_tag(TAG_GUESS_PORT, WAIT_MS) {
        Some(n) => expect_eq(b"C/stranger resolved no port cap", n as isize, 0),
        None => expect_true(b"C/guesser reported port", false, -1),
    }
    match wait_tag(TAG_GUESS_RING, WAIT_MS) {
        Some(n) => expect_eq(b"C/stranger resolved no io_ring cap", n as isize, 0),
        None => expect_true(b"C/guesser reported ring", false, -1),
    }

    // The owner's objects still work after the sweep, then go back. The
    // pools are 16 deep and phase D creates a lot of tasks.
    expect_eq(b"C/owner port_poll_typed still resolves", poll_word(&port), E_EAGAIN);
    expect_eq(b"C/owner port_destroy_typed", answer(&sys::port::destroy(port.as_ref()), |_| 0), 0);
    expect_eq(b"C/owner shm_release_typed", sys::call_error::word_of(sys::mem::release(shm)), 0);
    expect_eq(
        b"C/owner ioring_destroy_typed",
        match sys::ring::destroy(ring) {
            Ok(()) => 0,
            Err((e, _)) => e.word(),
        },
        0,
    );
}

// Retired untyped IPC numbers (105/503/506/511 and the rest) are pinned in
// `abitest`. Its audit-mode profile lets a raw probe reach the dispatcher.
// IPCTEST's enforcing profile answers `-1` before the dispatcher, so a probe
// here cannot tell a retired number from a reassigned one.

/// Short-lived tasks before the typed-cap probe. TIDs climb from 1 and the
/// kernel has already used a couple of dozen by the time userspace runs, so
/// this clears `MAX_TASKS` (64). The probe still reports the TID it got.
const D_SPAWNS: u32 = 90;
const D_SPAWN_GAP: u64 = 2;
/// How long phase D waits to reap each child. An exit notice is kept until
/// the parent reaps it, like a Linux zombie, and it holds a task slot the
/// whole time. 90 unreaped children would leave the rest of the run unable
/// to fork. Reaping does not reuse the TIDs.
const D_REAP_MS: u32 = 2_000;
/// The pool can still be full for a moment. A refused fork is retried, up
/// to this many times.
const D_MAX_REFUSALS: u32 = 40;

const D_BIT_PORT_CREATE: u32 = 1;
const D_BIT_PORT_POLL_EMPTY: u32 = 2;
const D_BIT_PORT_DESTROY: u32 = 4;
const D_BIT_SHM_CREATE: u32 = 8;
const D_BIT_SHM_ACQUIRE: u32 = 16;
const D_MASK_ALL: u32 =
    D_BIT_PORT_CREATE | D_BIT_PORT_POLL_EMPTY | D_BIT_PORT_DESTROY | D_BIT_SHM_CREATE | D_BIT_SHM_ACQUIRE;

fn phase_d_probe() -> ! {
    post(TAG_T_TID, self_tid() as u32);

    let mut mask = 0u32;

    if let Ok(cap) = sys::port::create() {
        mask |= D_BIT_PORT_CREATE;
        // Nothing is bound, so the queue is empty and poll must answer Again,
        // not a cap error. Both are negative. The check is that the cap
        // resolved far enough to reach the queue. A dead cap table cannot.
        if poll_word(&cap) < 0 {
            mask |= D_BIT_PORT_POLL_EMPTY;
        }
        if sys::port::destroy(cap.as_ref()).is_ok() {
            mask |= D_BIT_PORT_DESTROY;
        }
    }

    let shm = sys::call_error::word_of(sys::mem::create(1, sys::SHM_RW));
    if shm > 0 {
        mask |= D_BIT_SHM_CREATE;
        if sys::mem::acquire(shm as azos_abi::cap::HandleWord).is_ok_and(|r| r == sys::mem::Region { pages: 1, writable: true }) {
            mask |= D_BIT_SHM_ACQUIRE;
        }
        // One release drops the acquire's reference and the create's.
        sys::call_error::word_of(sys::mem::release(shm as azos_abi::cap::HandleWord));
    }

    post(TAG_T_MASK, mask);
    sys::exit(0);
}

fn phase_d() {
    sys::println(b"[IPCTEST] D: typed cap past task 64");

    let mut created = 0u32;
    let mut refused = 0u32;
    while created < D_SPAWNS && refused < D_MAX_REFUSALS {
        let p = spawn(ROLE_D_EXIT, 0);
        if p < 0 {
            refused = refused.saturating_add(1);
            sys::sleep(5);
            continue;
        }
        created = created.saturating_add(1);
        let _ = reap_within(p as u32, D_REAP_MS);
        sys::sleep(D_SPAWN_GAP);
    }
    let mut l = Line::new();
    l.s(b"[IPCTEST] D: spawned ").i(created as isize)
        .s(b" task(s), fork refused ").i(refused as isize).s(b" time(s)");
    l.flush();

    let p = spawn(ROLE_D_PROBE, 0);
    if p < 0 {
        expect_pos(b"D/fork-probe", p);
        return;
    }

    let tid = match wait_tag(TAG_T_TID, WAIT_MS) {
        Some(t) => t,
        None => {
            expect_true(b"D/probe announced its TID", false, -1);
            return;
        }
    };
    // If this fails, the phase proved nothing. Report the TID, not a green
    // mask.
    expect_true(b"D/probe TID > MAX_TASKS(64)", tid > 64, tid as isize);

    match wait_tag(TAG_T_MASK, WAIT_MS) {
        Some(m) => expect_eq(b"D/typed caps work at high TID", m as isize, D_MASK_ALL as isize),
        None => expect_true(b"D/probe reported its mask", false, -1),
    }
    let _ = reap_within(p as u32, D_REAP_MS);
}

// Phase B shows an exchange can finish and that an impostor cannot answer
// it. The server there replies a constant, so it would also pass if the
// kernel told the server nothing but "someone called". `SYS_IPC_ACCEPT`
// used to return only the slot after reading `(slot, caller_tid, words)`.
//
// The client builds its request from its own TID. The server answers a
// value computed from all four request words, and checks that the kernel
// names its own endpoint as the one the call came through. The parent knows the client's
// TID and computes the same function. A server that never saw the request
// cannot produce that answer, and neither can a delivery of stale or zeroed
// registers.
//
// `fast_ipc_accept_req` preloads a sentinel in `a1` and reports
// `delivered = false` when the kernel did not write it back. A red phase E
// then says which failure it is:
//   * `E/server received the request payload` fails: the trap handler in
//     `kernel/src/main.rs` still calls `syscall_dispatch` instead of
//     `syscall_dispatch_out`, so the kernel-side delivery is inert;
//   * that check passes but `E/server saw the exact request words` fails:
//     the words that arrived are wrong;
//   * nothing reports: the forked child got a TID and never ran.
// Without the sentinel the first two are one assertion.

/// Top bits of request word 0, so a stray word is not taken for a request.
const E_REQ_TAG: u64 = 0x00E0_0000;
/// Top bits of the reply, for the same reason.
const E_REPLY_TAG: u64 = 0x0070_0000;
/// What the server answers when the kernel handed it no payload. It matches
/// no legal reply, so the client reports "undelivered" instead of a wrong value.
const E_UNDELIVERED: u64 = 0x0071_0000;

const E_SAW_DELIVERED: u32 = 1;
const E_SAW_WORDS: u32 = 2;
const E_SAW_ENDPOINT: u32 = 4;
/// Set when accept itself succeeded, delivered or not. Without it,
/// `mask == 0` would mean both "accept returned None" and "accepted, but
/// the kernel wrote no payload", and the verdict lines would print `rc=0`
/// for either. `mask == 0` means no accept. `mask == 8` means accepted and
/// undelivered.
const E_SAW_ACCEPTED: u32 = 8;

/// Phase E's interface: one op, three arguments. `words = 4` because the
/// call is the register-only fast path. The header and the three arguments
/// are the four request registers. The reply is the status and one return.
#[azos_interface(id = 0x4950_4345, level = 1, words = 4)]
pub trait FastEcho {
    fn echo(&mut self, a: u64, b: u64, c: u64) -> u64;
}

/// Fast-path transport. The request registers are the first four words, and
/// the reply comes back as four words. No capability rides along.
struct FastEp(azos_abi::cap::HandleWord);

impl Transport for FastEp {
    fn call(&self, msg: &mut MsgDesc) -> idl::Result {
        let w = [msg.words[0], msg.words[1], msg.words[2], msg.words[3]];
        match call_ep_status(self.0, w) {
            Ok(r) => {
                *msg = MsgDesc::default();
                msg.words[..4].copy_from_slice(&r);
                msg.n_words = 4;
                Ok(())
            }
            Err(rc) => Err(IdlError::Transport(rc)),
        }
    }
}

/// Arguments a client with TID `tid` sends. A pure function of the TID, so
/// the parent can rebuild the request without another channel.
fn e_args(tid: u32) -> [u64; 3] {
    let t = tid as u64;
    [
        E_REQ_TAG | (t & 0xFFFF),
        t.wrapping_mul(7).wrapping_add(0x1003),
        t.wrapping_mul(11).wrapping_add(0x2005),
    ]
}

/// The server's transform. It uses all three arguments, so a server that
/// received only the first cannot produce it.
///
/// Masked to 20 bits and tagged. The result comes back in a reply word and
/// then through the 32-bit mailbox.
fn e_reply(w: &[u64; 3]) -> u64 {
    E_REPLY_TAG | ((w[0] ^ w[1] ^ w[2]) & 0x000F_FFFF)
}

/// What the phase's server dispatches into. It records what the kernel
/// delivered, in the bits `TAG_E_SRV_SAW` carries.
struct EchoServer {
    mask: u32,
}

impl FastEcho for EchoServer {
    fn echo(&mut self, a: u64, b: u64, c: u64) -> u64 {
        // The three follow from the client's own tid, which `b` gives back.
        if [a, b, c] == e_args((b.wrapping_sub(0x1003) / 7) as u32) {
            self.mask |= E_SAW_WORDS;
        }
        e_reply(&[a, b, c])
    }
}

fn phase_e_server() -> ! {
    let me = self_tid();
    let mut l = Line::new();
    l.s(b"[IPCTEST] E: server tid=").i(me);
    l.flush();

    // Same shape as phase B: this task owns the endpoint and forks the
    // client, or the inherited capability does not reach it.
    let ep = sys::ipc::create_endpoint();
    note_own_endpoint(answer(&ep, |e| e.raw() as isize));
    if ep.is_err() {
        post(TAG_E_SRV_TID, me as u32);
        post(TAG_E_SRV_SAW, 0);
        sys::exit(0);
    }
    // `me` as `arg`, same as `phase_b_server`. The client is root's
    // grandchild and cannot post to root directly.
    let cp = spawn(ROLE_E_CLIENT, me as u32);
    post(TAG_E_SRV_TID, me as u32);
    if cp < 0 {
        post(TAG_E_SRV_SAW, 0);
        sys::exit(0);
    }

    // The client's `TAG_E_CLI_TID`, posted before its real call. See
    // `relay_one` in `phase_b_server` for why this relay cannot wait.
    relay_one();

    match sys::ipc::accept() {
        Some(req) => {
            let mut mask = E_SAW_ACCEPTED;
            // Undelivered: the registers hold nothing to decode. Refuse in the
            // interface's own terms. The client sees `Malformed`.
            let mut reply = [IdlError::Malformed.status(), 0, 0, 0];
            if req.delivered {
                mask |= E_SAW_DELIVERED;
                let own = ep.as_ref().map_or(0, |e| sys::caps::describe(e.raw()).map_or(0, |i| i.endpoint));
                if own != 0 && req.endpoint == own {
                    mask |= E_SAW_ENDPOINT;
                }
                let mut m = MsgDesc::default();
                m.words[..4].copy_from_slice(&req.words);
                m.n_words = 4;
                let mut rep = MsgDesc::default();
                let mut srv = EchoServer { mask: 0 };
                let _ = FastEchoIdl::dispatch(&mut srv, &m, &mut rep);
                reply.copy_from_slice(&rep.words[..4]);
                mask |= srv.mask;
            }
            let mut l = Line::new();
            l.s(b"[IPCTEST] E: server slot=").i(req.slot as isize)
                .s(b" endpoint=").i(req.endpoint as isize)
                .s(b" delivered=").i(req.delivered as isize)
                .s(b" w1=").i(req.words[1] as isize);
            l.flush();
            post(TAG_E_SRV_SAW, mask);

            reply_word(req.handle, reply);
        }
        // No accept: nothing was claimed, so there is nothing to reply to
        // and no slot is leaked. The client stays blocked on its own slot
        // until its bounded retry gives up, which is why this phase runs
        // before A and does not share tasks with it.
        None => post(TAG_E_SRV_SAW, 0),
    }

    // The client's `TAG_E_CLI_GOT`, sent only after the call above was
    // answered.
    relay_one();

    sys::exit(0);
}

fn phase_e_client(_immediate_parent: u32) -> ! {
    let me = self_tid() as u32;
    // To `phase_e_server`, not root. This task is a grandchild and holds
    // only its parent's endpoint. The server relays the post.
    post_to_ep(inherited_endpoint_handle(), TAG_E_CLI_TID, me);
    // This task is `phase_e_server`'s child. See `inherited_endpoint_handle`
    // for why the handle is looked up.
    let [a, b, c] = e_args(me);
    let got = FastEchoClient::new(FastEp(inherited_endpoint_handle())).echo(a, b, c);
    post_to_ep(inherited_endpoint_handle(),
        TAG_E_CLI_GOT,
        match got {
            Ok(w) => w as u32,
            // The call itself failed. No answer at all.
            Err(IdlError::Transport(_)) => u32::MAX,
            // Answered, but the server refused: the request was not delivered.
            Err(_) => E_UNDELIVERED as u32,
        },
    );
    sys::exit(0);
}

fn phase_e() {
    sys::println(b"[IPCTEST] E: fast-IPC request delivery (echo transform)");

    let sp = spawn(ROLE_E_SERVER, 0);
    if sp < 0 {
        expect_pos(b"E/fork-server", sp);
        return;
    }
    // The server forks the client itself (see phase B). This only waits
    // for the server's own announcement.
    match wait_tag(TAG_E_SRV_TID, WAIT_MS) {
        Some(_) => {}
        None => {
            expect_true(b"E/server announced its TID", false, -1);
            return;
        }
    }
    let ctid = match wait_tag(TAG_E_CLI_TID, WAIT_MS) {
        Some(t) => t,
        None => {
            // The child got a positive TID and never ran.
            expect_true(b"E/client announced its TID", false, -1);
            return;
        }
    };

    match wait_tag(TAG_E_SRV_SAW, WAIT_MS) {
        Some(mask) => {
            expect_true(
                b"E/server accepted the call",
                mask & E_SAW_ACCEPTED != 0,
                mask as isize,
            );
            expect_true(
                b"E/server received the request payload",
                mask & E_SAW_DELIVERED != 0,
                mask as isize,
            );
            expect_true(
                b"E/server saw its endpoint named",
                mask & E_SAW_ENDPOINT != 0,
                mask as isize,
            );
            expect_true(
                b"E/server saw the exact request words",
                mask & E_SAW_WORDS != 0,
                mask as isize,
            );
        }
        None => expect_true(b"E/server reported at all", false, -1),
    }

    // The request reaching the server is half of the exchange. The parent
    // recomputes the answer from the client's TID alone, so this passes only
    // when the reply is a function of the request.
    let want = e_reply(&e_args(ctid)) as isize;
    match wait_tag(TAG_E_CLI_GOT, WAIT_MS) {
        Some(w) if w as u64 == E_UNDELIVERED => expect_true(
            b"E/client got the transformed reply (UNDELIVERED)",
            false,
            w as isize,
        ),
        Some(w) => expect_eq(b"E/client got the transformed reply", w as isize, want),
        None => expect_true(b"E/client reported at all", false, -1),
    }
}

// Same shape as phase E: root forks the server, the server creates an
// endpoint and forks the client, the client reaches the server through the
// inherited endpoint and posts through `relay_one`. What moves is a
// `Cap<Shm>`. The MemObj goes to the server (references, ownership, charge)
// and the client's mapping goes with it. Phase R shares instead.

/// Word 0 of the client's call, so the server can tell it from a mailbox post.
const H_REQ_TAG: u64 = 0x0048_0000;
/// Client writes this at offset 0 before the call. The server must read it back.
const H_WORD_CLIENT: u64 = 0x4B45_524E_4F53_4331;
/// Server writes this at offset 8 before it replies.
const H_WORD_SERVER: u64 = 0x4B45_524E_4F53_5331;

// Server verdict bits (`TAG_H_SRV_SAW`).
const H_SRV_ACCEPTED: u32 = 1;
const H_SRV_CAP_ARRIVED: u32 = 2;
const H_SRV_MAPPED: u32 = 4;
const H_SRV_SAW_CLIENT: u32 = 8;
// Client verdict bits (`TAG_H_CLI`).
const H_CLI_CREATED: u32 = 1;
const H_CLI_MAPPED: u32 = 2;
const H_CLI_ANSWERED: u32 = 4;
const H_CLI_MAPPING_GONE: u32 = 8;
const H_CLI_HANDLE_STALE: u32 = 16;

fn phase_h_server() -> ! {
    let me = self_tid();
    let ep = sys::ipc::create_endpoint();
    note_own_endpoint(answer(&ep, |e| e.raw() as isize));
    if ep.is_err() {
        post(TAG_H_SRV_TID, me as u32);
        post(TAG_H_SRV_SAW, 0);
        sys::exit(0);
    }
    let cp = spawn(ROLE_H_CLIENT, me as u32);
    post(TAG_H_SRV_TID, me as u32);
    if cp < 0 {
        post(TAG_H_SRV_SAW, 0);
        sys::exit(0);
    }

    let mut mask = 0u32;
    if let Some(req) = sys::ipc::accept() {
        mask |= H_SRV_ACCEPTED;
        if req.delivered && req.words[0] == H_REQ_TAG && req.moved_cap != 0 {
            mask |= H_SRV_CAP_ARRIVED;
            let va = sys::call_error::word_of(sys::mem::map(req.moved_cap));
            let mut l = Line::new();
            l.s(b"[IPCTEST] H: server mapped the moved Cap<Shm> rc=").i(va);
            l.flush();
            if va > 0 {
                mask |= H_SRV_MAPPED;
                let base = va as usize as *mut u64;
                // SAFETY: `va` is this task's mapping of a one-page RW region.
                unsafe {
                    if core::ptr::read_volatile(base) == H_WORD_CLIENT {
                        mask |= H_SRV_SAW_CLIENT;
                    }
                    core::ptr::write_volatile(base.add(1), H_WORD_SERVER);
                }
            }
        }
        post(TAG_H_SRV_SAW, mask);
        reply_word(req.handle, [H_REQ_TAG + 1, 0, 0, 0]);
    } else {
        post(TAG_H_SRV_SAW, 0);
    }
    // The client's verdict. It is posted only after the exchange above.
    relay_one();
    sys::exit(0);
}

fn phase_h_client(_immediate_parent: u32) -> ! {
    let mut mask = 0u32;
    let cap = sys::call_error::word_of(sys::mem::create(1, sys::SHM_RW));
    if cap > 0 {
        mask |= H_CLI_CREATED;
        let cap = cap as azos_abi::cap::HandleWord;
        let va = sys::call_error::word_of(sys::mem::map(cap));
        if va > 0 {
            mask |= H_CLI_MAPPED;
            let base = va as usize as *mut u64;
            // SAFETY: `va` is this task's mapping of a one-page RW region.
            unsafe { core::ptr::write_volatile(base, H_WORD_CLIENT) };
            // SAFETY: `cap > 0`, a `Cap<Shm>` this task just created.
            let moving = unsafe { sys::Cap::<sys::targets::Shm>::from_raw_unchecked(cap) };
            let got = match ep_ref(inherited_endpoint_handle()) {
                Some(ep) => match sys::ipc::call_moving(ep, [H_REQ_TAG, 0, 0, 0], moving) {
                    Ok(w) => Some(w[0]),
                    Err((_, back)) => {
                        // Not moved. The word stays this task's; the stale check below needs it.
                        let _ = back.into_raw();
                        None
                    }
                },
                None => {
                    let _ = moving.into_raw();
                    None
                }
            };
            if got == Some(H_REQ_TAG + 1) {
                mask |= H_CLI_ANSWERED;
            }
            // A move takes the sender's mapping with it. The kernel no longer
            // records one at `va`, so a word there is not an shm word and is
            // not readable: Fault. A touch would fault and kill this task,
            // and the verdict below would never be posted.
            if sys::call_error::word_of(sys::futex::wake(va as usize, 1)) == E_EFAULT {
                mask |= H_CLI_MAPPING_GONE;
            }
            // Moved, not copied. The handle this task used is gone.
            if sys::call_error::word_of(sys::mem::map(cap)) == E_ECAPSTALE {
                mask |= H_CLI_HANDLE_STALE;
            }
        }
    }
    post_to_ep(inherited_endpoint_handle(), TAG_H_CLI, mask);
    sys::exit(0);
}

fn phase_h() {
    sys::println(b"[IPCTEST] H: one Cap<Shm> region mapped in two tasks (moved capability)");

    let sp = spawn(ROLE_H_SERVER, 0);
    if sp < 0 {
        expect_pos(b"H/fork-server", sp);
        return;
    }
    if wait_tag(TAG_H_SRV_TID, WAIT_MS).is_none() {
        expect_true(b"H/server announced its TID", false, -1);
        return;
    }
    match wait_tag(TAG_H_SRV_SAW, WAIT_MS) {
        Some(m) => {
            expect_true(b"H/server accepted the call", m & H_SRV_ACCEPTED != 0, m as isize);
            expect_true(b"H/the Cap<Shm> arrived with the call", m & H_SRV_CAP_ARRIVED != 0, m as isize);
            expect_true(b"H/server mapped the moved Cap<Shm>", m & H_SRV_MAPPED != 0, m as isize);
            expect_true(b"H/server reads the client's write", m & H_SRV_SAW_CLIENT != 0, m as isize);
        }
        None => expect_true(b"H/server reported at all", false, -1),
    }
    match wait_tag(TAG_H_CLI, WAIT_MS) {
        Some(m) => {
            expect_true(b"H/client created and mapped the region",
                m & (H_CLI_CREATED | H_CLI_MAPPED) == H_CLI_CREATED | H_CLI_MAPPED, m as isize);
            expect_true(b"H/client's moving call was answered", m & H_CLI_ANSWERED != 0, m as isize);
            expect_true(b"H/the MOVE took the client's mapping with it", m & H_CLI_MAPPING_GONE != 0, m as isize);
            expect_true(b"H/the moved handle is stale in the mover", m & H_CLI_HANDLE_STALE != 0, m as isize);
        }
        None => expect_true(b"H/client reported at all", false, -1),
    }
}

// `SYS_FUTEX_WAIT`/`WAKE` key a shm word by (region, offset), so two tasks
// that map it at different addresses meet on it. The client creates a
// region, writes 0 at the first word, and shares the `Cap<Shm>` (DUP: a
// MOVE would take the client's mapping, which is phase H). The server maps
// it, raises the second word, and sleeps on the first for 10 s. After it
// has read the word it was woken for, it raises a third. That handshake
// keeps the client from exiting before the read. Delete is not revoke, so
// the server's copy would outlive the exit anyway. The client waits until
// it sees the second word, then 300 ms more (long enough for the server to
// be asleep, short of the server's deadline), stores 1, and wakes. The wake
// must find one sleeper, and the server must return woken (0) with the
// store visible.
//
// Canary (by hand): key the native calls by process (`futex_word` in
// `vdso_notify.rs` skipping `memobj_resolve_mapped`): the wake finds nobody,
// the wait ends `-110` after 10 s, and `R/server woken` fails.

const R_REQ_TAG: u64 = 0x0052_0000;
const R_ACCEPTED: u32 = 1;
const R_MAPPED: u32 = 2;
const R_WOKEN: u32 = 4;
const R_SAW_STORE: u32 = 8;
const R_WAKER_FOUND_ONE: u32 = 16;
/// The wait's return code sits in bits 16 and up, biased by 16 so Again and
/// the other negatives stay positive. Printed when the check fails.
const R_RC_SHIFT: u32 = 16;
/// How long the server sleeps on the word: the canary's failure bound.
const R_WAIT_NS: u64 = 10_000_000_000;

/// The page `sys::mem::map` gave this task at an address.
struct Page(usize);

impl Page {
    fn word(&self, i: usize) -> &core::sync::atomic::AtomicU32 {
        assert!(i < sys::PAGE_SIZE / 4);
        // SAFETY: a word of a page this task mapped, shared as atomics only. The address is given to nothing else while the
        // task maps nothing more, so once a revoke took the page a use ends the task with a fault.
        unsafe { &*(self.0 as *const core::sync::atomic::AtomicU32).add(i) }
    }
}

fn ms_deadline(ms: u32) -> isize {
    (sys::uptime() as isize) + ms as isize * ticks_per_ms()
}

fn phase_r_server() -> ! {
    let ep = sys::ipc::create_endpoint();
    note_own_endpoint(answer(&ep, |e| e.raw() as isize));
    if ep.is_err() {
        post(TAG_R, 0);
        sys::exit(0);
    }
    let me = self_tid() as u32;
    let cp = spawn(ROLE_R_CLIENT, me);
    if cp < 0 {
        post(TAG_R, 0);
        sys::exit(0);
    }
    let mut mask = 0u32;
    let mut rc: isize = -100;
    let mut req = MsgDesc::default();
    if let Ok(Some(call)) = sys::ipc::accept_msg_taking(&mut req, 1) {
        mask |= R_ACCEPTED;
        let va = if req.words[0] == R_REQ_TAG && req.n_caps == 1 {
            sys::call_error::word_of(sys::mem::map(req.caps[0].handle_word().unwrap_or(0)))
        } else {
            -1
        };
        // Answer first. The client waits on the clock for the second word.
        let mut rep = MsgDesc { version: sys::ipc_msg_abi::MSG_VERSION, n_words: 1, ..MsgDesc::default() };
        rep.words[0] = R_REQ_TAG + 1;
        let _ = sys::ipc::reply_msg(call, &mut rep);
        if va > 0 {
            mask |= R_MAPPED;
            let addr = va as usize;
            let page = Page(addr);
            let (w, flag, done): (&AtomicU32, &AtomicU32, &AtomicU32) = (page.word(0), page.word(1), page.word(2));
            flag.store(1, Ordering::Release);
            rc = sys::call_error::word_of(sys::futex::wait(addr, 0, R_WAIT_NS));
            if rc == 0 {
                mask |= R_WOKEN;
            }
            if w.load(Ordering::Acquire) == 1 {
                mask |= R_SAW_STORE;
            }
            // Done with the region. The client may exit. Its exit leaves this
            // task's share, and this mapping, on their own.
            done.store(1, Ordering::Release);
        }
    }
    let status = reap_within(cp as u32, WAIT_MS).unwrap_or(-1);
    if status == 0 {
        mask |= R_WAKER_FOUND_ONE;
    }
    let mut l = Line::new();
    l.s(b"[IPCTEST] R: server mask=").i(mask as isize).s(b" wait rc=").i(rc)
        .s(b" waker status=").i(status as isize);
    l.flush();
    post(TAG_R, mask | (((rc + 16) as u32 & 0xFF) << R_RC_SHIFT));
    sys::exit(0);
}

fn phase_r_client() -> ! {
    let cap = sys::call_error::word_of(sys::mem::create(1, sys::SHM_RW));
    if cap <= 0 {
        sys::exit(3);
    }
    let va = sys::call_error::word_of(sys::mem::map(cap as azos_abi::cap::HandleWord));
    if va <= 0 {
        sys::exit(3);
    }
    let addr = va as usize;
    // The region is zeroed, so the first word already holds 0.
    let page = Page(addr);
    let (w, flag, done): (&AtomicU32, &AtomicU32, &AtomicU32) = (page.word(0), page.word(1), page.word(2));
    let mut msg = MsgDesc { version: sys::ipc_msg_abi::MSG_VERSION, n_words: 1, n_caps: 1, ..MsgDesc::default() };
    msg.words[0] = R_REQ_TAG;
    msg.caps[0] = sys::CapDesc { handle: cap as u64, mode: sys::ipc_msg_abi::CAP_MODE_DUP | sys::ipc_msg_abi::CAP_MODE_SAME_RIGHTS, _pad: 0, rights: 0, _pad2: 0, expiry_ns: 0 };
    if let Some(ep) = ep_ref(inherited_endpoint_handle()) {
        let _ = sys::ipc::call_msg(ep, &mut msg);
    }
    // Shared, not moved. This task's mapping stays.
    let deadline = ms_deadline(WAIT_MS);
    while flag.load(Ordering::Acquire) == 0 && (sys::uptime() as isize) < deadline {
        sys::sleep(2);
    }
    sys::sleep(300);
    w.store(1, Ordering::Release);
    // The sleeper is on the same word through another mapping of the region.
    let woke = sys::call_error::word_of(sys::futex::wake(addr, 1));
    // Stay until the server has read the word. The handshake orders the wake
    // and the read, whatever exit does to the share.
    let deadline = ms_deadline(WAIT_MS);
    while done.load(Ordering::Acquire) == 0 && (sys::uptime() as isize) < deadline {
        sys::sleep(2);
    }
    sys::exit(if woke == 1 { 0 } else { 5 });
}

fn phase_r() {
    sys::println(b"[IPCTEST] R: futex word of a shared region, wait and wake across address spaces");
    // Negative checks in this task, before the two-task run.
    let cap = sys::call_error::word_of(sys::mem::create(1, sys::SHM_RW));
    let va = sys::call_error::word_of(sys::mem::map(cap as azos_abi::cap::HandleWord));
    expect_pos(b"R/shm map for the ABI checks", va);
    if va > 0 {
        let a = va as usize;
        expect_eq(b"R/futex wait (misaligned) [EINVAL]", sys::call_error::word_of(sys::futex::wait(a + 1, 0, 1_000_000)), -(sys::Status::Invalid as isize));
        expect_eq(b"R/futex wake (misaligned) [EINVAL]", sys::call_error::word_of(sys::futex::wake(a + 1, 1)), -(sys::Status::Invalid as isize));
        expect_eq(b"R/futex wake (unmapped) [EFAULT]", sys::call_error::word_of(sys::futex::wake(0x1000, 1)), -(sys::Status::Fault as isize));
        expect_eq(b"R/futex wait on a word that differs [EAGAIN]", sys::call_error::word_of(sys::futex::wait(a, 7, 1_000_000)), -(sys::Status::Again as isize));
        expect_eq(b"R/futex wait times out [ETIMEDOUT]", sys::call_error::word_of(sys::futex::wait(a, 0, 2_000_000)), -(sys::Status::TimedOut as isize));
        expect_eq(b"R/futex wake with no sleeper wakes 0", sys::call_error::word_of(sys::futex::wake(a, 1)), 0);
    }
    // A capability entry born expired (`expiry_ns` already past) is refused
    // before the endpoint is resolved or anything moves. A later deadline is
    // not. The call then fails on the endpoint, which this task does not hold.
    if cap > 0 {
        let mut m = MsgDesc { version: sys::ipc_msg_abi::MSG_VERSION, n_words: 1, n_caps: 1, ..MsgDesc::default() };
        m.caps[0] = sys::CapDesc { handle: cap as u64, mode: sys::ipc_msg_abi::CAP_MODE_DUP | sys::ipc_msg_abi::CAP_MODE_SAME_RIGHTS, _pad: 0, rights: 0, _pad2: 0, expiry_ns: 1 };
        // SAFETY: not zero; a well-formed endpoint word that names nothing held.
        let unheld = unsafe {
            sys::CapRef::<sys::targets::Endpoint>::from_raw_unchecked(
                azos_abi::cap::CapHandle::pack_checked(sys::ty::ENDPOINT, 2000, 5).expect("a slot that fits").to_word(),
            )
        };
        expect_eq(b"R/cap entry born expired [EDEADLINE]", answer(&sys::ipc::call_msg(unheld, &mut m), |_| 0), -(sys::Status::Deadline as isize));
        m.caps[0].expiry_ns = 0;
        expect_true(
            b"R/cap entry with no deadline is not refused as expired",
            answer(&sys::ipc::call_msg(unheld, &mut m), |_| 0) != -(sys::Status::Deadline as isize),
            0,
        );
    }
    let _ = sys::mem::release(cap as azos_abi::cap::HandleWord);

    if spawn(ROLE_R_SERVER, 0) < 0 {
        expect_true(b"R/fork the server", false, -1);
        return;
    }
    // The server's wait is up to 10 s. The verdict comes after that.
    match wait_tag(TAG_R, WAIT_MS + 15_000) {
        Some(v) => {
            let m = v & 0xFFFF;
            let rc = ((v >> R_RC_SHIFT) & 0xFF) as isize - 16;
            expect_true(b"R/server got the shared Cap<Shm> and mapped it",
                m & (R_ACCEPTED | R_MAPPED) == R_ACCEPTED | R_MAPPED, m as isize);
            expect_true(b"R/server woken", m & R_WOKEN != 0, rc);
            expect_true(b"R/the sleeper saw the waker's store", m & R_SAW_STORE != 0, m as isize);
            expect_true(b"R/the waker found exactly one sleeper", m & R_WAKER_FOUND_ONE != 0, m as isize);
            if m & (R_WOKEN | R_SAW_STORE | R_WAKER_FOUND_ONE) == R_WOKEN | R_SAW_STORE | R_WAKER_FOUND_ONE {
                sys::println(b"[IPCTEST] R: PASS a wake through one mapping woke the sleeper on another");
            }
        }
        None => expect_true(b"R/server reported at all", false, -1),
    }
}

// Phase Q: a ring is run by its owner only. The client shares its `Cap<IoRing>` (`READ | WRITE`,
// DUP) with another process, which enters it. The ring's entries would run with the client's
// authority, so the enter must be refused `CapPerms` and run nothing: the entry the client had
// queued is still there afterwards and completes at the client's own enter.
//
// Canary (by hand): drop the owner test of `claim_ring_ref` (`io_ring/claim.rs`): the server's
// enter answers 1 and the client finds its entry already run.

const Q_REQ_TAG: u64 = 0x0051_0000;
/// The client found the entry untouched and ran it itself.
const Q_CLIENT_OK: i32 = 0;

fn phase_q_server() -> ! {
    let ep = sys::ipc::create_endpoint();
    note_own_endpoint(answer(&ep, |e| e.raw() as isize));
    let cp = if ep.is_ok() { spawn(ROLE_Q_CLIENT, self_tid() as u32) } else { -1 };
    if cp < 0 {
        post(TAG_Q, 0);
        sys::exit(0);
    }
    let mut entered: isize = 0;
    let mut req = MsgDesc::default();
    if let Ok(Some(call)) = sys::ipc::accept_msg_taking(&mut req, 1) {
        if req.words[0] == Q_REQ_TAG && req.n_caps == 1 {
            entered = ring_enter_word(req.caps[0].handle_word().unwrap_or(0));
        }
        let mut rep = MsgDesc { version: sys::ipc_msg_abi::MSG_VERSION, n_words: 1, ..MsgDesc::default() };
        rep.words[0] = Q_REQ_TAG + 1;
        let _ = sys::ipc::reply_msg(call, &mut rep);
    }
    let status = reap_within(cp as u32, WAIT_MS).unwrap_or(0x7F);
    // The refusal is negative: its code in the low half, the client's exit status above it.
    post(TAG_Q, (-entered) as u32 & 0xFFFF | (status as u32 & 0xFF) << 16);
    sys::exit(0);
}

fn phase_q_client() -> ! {
    let Ok(ring) = sys::ring::setup() else { sys::exit(3) };
    ring.nop(0x51);
    let mut msg = MsgDesc { version: sys::ipc_msg_abi::MSG_VERSION, n_words: 1, n_caps: 1, ..MsgDesc::default() };
    msg.words[0] = Q_REQ_TAG;
    msg.caps[0] = sys::CapDesc { handle: ring.cap().raw() as u64, mode: sys::ipc_msg_abi::CAP_MODE_DUP | sys::ipc_msg_abi::CAP_MODE_SAME_RIGHTS, _pad: 0, rights: 0, _pad2: 0, expiry_ns: 0 };
    let Some(ep) = ep_ref(inherited_endpoint_handle()) else { sys::exit(4) };
    if sys::ipc::call_msg(ep, &mut msg).is_err() {
        sys::exit(5);
    }
    if ring.ready() != 0 {
        sys::exit(6);
    }
    let own = sys::ring::enter(&ring) == Ok(1) && ring.pop().is_some_and(|c| c.tag() == 0x51 && !c.refused());
    sys::exit(if own { Q_CLIENT_OK } else { 7 });
}

fn phase_q() {
    sys::println(b"[IPCTEST] Q: a ring lent to another process does not run on its owner's authority");
    if spawn(ROLE_Q_SERVER, 0) < 0 {
        expect_true(b"Q/fork the server", false, -1);
        return;
    }
    match wait_tag(TAG_Q, WAIT_MS) {
        Some(v) => {
            expect_eq(b"Q/enter of a borrowed ring refused [CAP_PERMS]", -((v & 0xFFFF) as isize), -(sys::Status::CapPerms as isize));
            expect_eq(b"Q/the owner's entry ran at the owner's enter only", (v >> 16) as isize, Q_CLIENT_OK as isize);
        }
        None => expect_true(b"Q/server reported at all", false, -1),
    }
}

// Phase S: a restricted ring. After it, an entry on the ring page reaches the one handle the ring was given and no
// other this program holds, and no opcode it gave up.

fn phase_s() {
    use sys::ring;
    sys::println(b"[IPCTEST] S: a restricted ring reaches one handle and no other");
    let (Ok(mut r), Ok(mine), Ok(other)) = (ring::setup(), sys::mem::create(1, sys::SHM_RW), sys::mem::create(1, sys::SHM_RW)) else {
        expect_true(b"S/a ring and two regions", false, -1);
        return;
    };
    // The word is 0, so a wait that expects 1 completes 1 at once.
    let wait = |r: &ring::Ring, shm: &sys::Cap<sys::targets::Shm>| {
        r.wait_word(shm.as_ref(), 0, 1, 0x53);
        let _ = ring::enter(r);
        take_cqe(r).1
    };
    let timer = |r: &ring::Ring| {
        r.timer(0, 0x54);
        let _ = ring::enter(r);
        take_cqe(r).1
    };
    expect_eq(b"S/any handle before", wait(&r, &other), 1);
    let ops = !(1 << ring::OP_TIMER);
    let (own, foreign) = ([mine.raw()], [other.raw()]);
    expect_eq(b"S/restrict", answer(&ring::restrict_to(&mut r, ops, &own), |()| 0), 0);
    expect_eq(b"S/the listed handle", wait(&r, &mine), 1);
    expect_eq(b"S/a handle off the list [REFUSED]", wait(&r, &other), E_EPERM);
    expect_eq(b"S/an opcode given up [REFUSED]", timer(&r), E_EPERM);
    expect_eq(b"S/a second list [REFUSED]", answer(&ring::restrict_to(&mut r, u64::MAX, &foreign), |()| 0), E_EPERM);
    expect_eq(b"S/a wider mask", answer(&ring::restrict(&r, u64::MAX), |()| 0), 0);
    expect_eq(b"S/and it gave nothing back [REFUSED]", timer(&r), E_EPERM);
}

// Phase T: one enter arms a wait for each of three children, which end in the opposite order. Every completion arrives
// with no other enter: the exit path wakes the io_ring worker, which posts it.

const T_CHILDREN: usize = 3;
const T_CODE: i32 = 40;

fn phase_t_child(i: u32) -> ! {
    sys::sleep((T_CHILDREN as u64 - i as u64) * 150);
    sys::exit(T_CODE + i as i32)
}

fn phase_t() {
    sys::println(b"[IPCTEST] T: one enter waits for three children");
    let mut kids = [0usize; T_CHILDREN];
    for (i, k) in kids.iter_mut().enumerate() {
        let pid = spawn(ROLE_T_CHILD, i as u32);
        *k = azos_abi::cap::HandleWord::try_from(azos_lx_sys::domain_child_cap(pid as u32)).unwrap_or(0);
    }
    let Ok(ring) = sys::ring::setup() else {
        expect_true(b"T/a ring", false, -1);
        return;
    };
    for (i, k) in kids.iter().enumerate() {
        if let Some(d) = sys::CapRef::<sys::targets::Domain>::from_raw(*k) {
            ring.wait_child(d, i as u64);
        }
    }
    expect_eq(b"T/three waits armed", answer(&sys::ring::enter(&ring), |n| *n as isize), 0);
    let deadline = ms_deadline(WAIT_MS);
    let (mut order, mut right, mut got) = (0u32, 0u32, 0usize);
    while got < T_CHILDREN && (sys::uptime() as isize) < deadline {
        let Some(c) = ring.pop() else {
            sys::sleep(5);
            if !azos_limits::IORING_WORKER {
                let _ = sys::ring::enter(&ring);
            }
            continue;
        };
        got += 1;
        order = order * 10 + c.tag() as u32;
        right += u32::from(c.exit_note().is_some_and(|n| n.code() == T_CODE + c.tag() as i32));
    }
    expect_eq(b"T/each with its own exit code", right as isize, T_CHILDREN as isize);
    expect_eq(b"T/in the order they ended", order as isize, 210);
    for k in kids {
        let _ = sys::caps::close(k);
    }
}

/// Reap forked child `cp`, polling the clock. Its exit status, or `None`
/// past `ms`. Fork gave no waitable handle, and a task id names nothing to
/// wait on, so this uses the handle `DOMAIN_CHILD_CAP` gives the parent.
/// A build without that op reaps whichever child ends until `cp` does. This
/// test has one child at a time.
fn reap_within(cp: u32, ms: u32) -> Option<i32> {
    let dom = azos_abi::cap::HandleWord::try_from(azos_lx_sys::domain_child_cap(cp)).ok().and_then(sys::CapRef::<sys::targets::Domain>::from_raw);
    let deadline = ms_deadline(ms);
    let mut st = None;
    while st.is_none() && (sys::uptime() as isize) < deadline {
        st = match dom {
            Some(d) => sys::domain::wait(d, 0).ok().map(|n| n.code()),
            None => sys::domain::reap_any(0).ok().filter(|(t, _)| t.raw() == cp).map(|(_, n)| n.code()),
        };
        if st.is_none() {
            sys::sleep(5);
        }
    }
    if let Some(d) = dom {
        let _ = sys::caps::close(d.raw());
    }
    st
}

// `SYS_PORT_WAIT` with a deadline, plus the io_ring and timer sources of
// `PORT_BIND`. The server forks the client and relays its verdict to root.
// The client creates a port and binds a far timer. Re-armed 100 ms ahead,
// that timer must be the next event, and not before its deadline. A wait
// with nothing armed must answer 0 at its deadline. An io_ring completion
// must be an event. The ring source is removed by its key.
//
// Canary (`--features portwait-timer-canary`, kernel): a timer bind answers 0
// and arms nothing, and the timer check reads `FAIL  P/the timer source fired`
// after the 5 s outer deadline.

const TAG_P_SRV_TID: u8 = 28;
const TAG_P_CLI: u8 = 30;
const TAG_Q: u8 = 31;

const P_KEY_TIMER: u64 = 0x71AE_0002;
const P_KEY_RING: u64 = 0x2146_0003;
const P_KEY_PERIODIC: u64 = 0x71AE_0004;
const P_PERIOD_NS: u64 = 2_000_000;
const P_PERIODS: u32 = 6;
/// Outer deadline for the waits that only the kernel can end (the timer).
/// A source that never fires stops here, with a FAIL line, not a hang.
const P_OUTER_NS: u64 = 5_000_000_000;

const P_CLI_SETUP: u32 = 1;
const P_CLI_TIMER: u32 = 4;
const P_CLI_TIMEOUT: u32 = 8;
const P_CLI_RING: u32 = 16;
const P_CLI_UNBIND: u32 = 32;
const P_CLI_PERIODIC: u32 = 64;

/// Owns the endpoint its forked client posts to, and relays that post to root.
fn phase_p_server() -> ! {
    let me = self_tid();
    let ep = sys::ipc::create_endpoint();
    note_own_endpoint(answer(&ep, |e| e.raw() as isize));
    if ep.is_err() {
        post(TAG_P_SRV_TID, me as u32);
        sys::exit(0);
    }
    let cp = spawn(ROLE_P_CLIENT, me as u32);
    post(TAG_P_SRV_TID, me as u32);
    if cp < 0 {
        sys::exit(0);
    }
    // The client's verdict, posted after its waits finish.
    relay_one();
    sys::exit(0);
}

fn phase_p_client(_immediate_parent: u32) -> ! {
    let mut mask = 0u32;
    let now = sys::vdso_now_ns();
    if let (Ok(port), true) = (sys::port::create(), now > 0) {
        let timer = |deadline_ns| sys::port::Source::Timer { deadline_ns };
        let b_timer = answer(&sys::port::bind(port.as_ref(), timer(now.saturating_add(60_000_000_000)), P_KEY_TIMER), |_| 0);
        let mut l = Line::new();
        l.s(b"[IPCTEST] P: bind timer rc=").i(b_timer);
        l.flush();
        if b_timer == 0 {
            mask |= P_CLI_SETUP;

            // Re-arm the timer 100 ms ahead, by its key. It must be the next
            // event, and not before its deadline.
            let deadline = sys::vdso_now_ns().saturating_add(100_000_000);
            let b = answer(&sys::port::bind(port.as_ref(), timer(deadline), P_KEY_TIMER), |_| 0);
            let (rc, key, ty) = wait_word(&port, deadline.saturating_add(P_OUTER_NS));
            let t2 = sys::vdso_now_ns();
            let mut l = Line::new();
            l.s(b"[IPCTEST] P: timer wait bind=").i(b).s(b" rc=").i(rc).s(b" type=").i(ty as isize)
                .s(b" key_ok=").i((key == P_KEY_TIMER) as isize)
                .s(b" late_us=").i((t2 as i64 - deadline as i64) as isize / 1_000);
            l.flush();
            if b == 0 && rc == EVENT_BYTES && key == P_KEY_TIMER
                && ty == sys::PORT_EVENT_TIMER && t2 >= deadline
            {
                mask |= P_CLI_TIMER;
            }

            // Nothing armed and nothing sent. The wait answers 0 at the deadline.
            let deadline = sys::vdso_now_ns().saturating_add(50_000_000);
            let (rc, _, _) = wait_word(&port, deadline);
            let t3 = sys::vdso_now_ns();
            let mut l = Line::new();
            l.s(b"[IPCTEST] P: timeout wait rc=").i(rc)
                .s(b" late_us=").i((t3 as i64 - deadline as i64) as isize / 1_000);
            l.flush();
            if rc == 0 && t3 >= deadline {
                mask |= P_CLI_TIMEOUT;
            }

            // A periodic timer: one wait per event, the code of each counting the periods it stands for,
            // so no period is lost and none comes before its deadline.
            let start = sys::vdso_now_ns();
            let periodic = sys::port::Source::TimerOn {
                deadline_ns: start.saturating_add(P_PERIOD_NS),
                interval_ns: P_PERIOD_NS,
                clock: azos_abi::time::ClockId::MONO,
                cancel_on_step: false,
            };
            let b = answer(&sys::port::bind(port.as_ref(), periodic, P_KEY_PERIODIC), |_| 0);
            let (mut events, mut periods, mut good) = (0u32, 0u32, b == 0);
            while good && periods < P_PERIODS {
                match sys::port::wait(port.as_ref(), start.saturating_add(P_OUTER_NS)) {
                    Ok(Some(ev)) if ev.key == P_KEY_PERIODIC && ev.source_type == sys::PORT_EVENT_TIMER && ev.code >= 1 => {
                        events += 1;
                        periods += ev.code as u32;
                    }
                    _ => good = false,
                }
            }
            let elapsed = sys::vdso_now_ns().saturating_sub(start);
            let gone = sys::port::unbind(port.as_ref(), sys::port::Kind::Timer, P_KEY_PERIODIC).is_ok();
            let mut l = Line::new();
            l.s(b"[IPCTEST] P: periodic bind=").i(b).s(b" events=").i(events as isize).s(b" periods=").i(periods as isize)
                .s(b" elapsed_us=").i((elapsed / 1_000) as isize).s(b" unbound=").i(gone as isize);
            l.flush();
            if good && gone && events >= 1 && events <= periods && elapsed >= u64::from(P_PERIODS) * P_PERIOD_NS {
                mask |= P_CLI_PERIODIC;
            }

            // An io_ring completion, polled with a deadline already past.
            if let Ok(ring) = sys::ring::setup() {
                let b = answer(&sys::port::bind(port.as_ref(), sys::port::Source::Ring(ring.cap()), P_KEY_RING), |_| 0);
                ring.nop(0x9);
                let sub = answer(&sys::ring::enter(&ring), |n| *n as isize);
                let (rc, key, ty) = wait_word(&port, 0);
                let mut l = Line::new();
                l.s(b"[IPCTEST] P: ring bind=").i(b).s(b" submit=").i(sub).s(b" poll rc=").i(rc)
                    .s(b" type=").i(ty as isize).s(b" key_ok=").i((key == P_KEY_RING) as isize);
                l.flush();
                if b == 0 && sub == 1 && rc == EVENT_BYTES
                    && key == P_KEY_RING && ty == sys::PORT_EVENT_RING
                {
                    mask |= P_CLI_RING;
                }

                // Remove the ring by its key. A second remove finds nothing.
                if sys::port::unbind(port.as_ref(), sys::port::Kind::Ring, P_KEY_RING).is_ok()
                    && sys::port::unbind(port.as_ref(), sys::port::Kind::Ring, P_KEY_RING) == Err(PortError::NoSource)
                {
                    mask |= P_CLI_UNBIND;
                }
            }
        }
    }
    post_to_ep(inherited_endpoint_handle(), TAG_P_CLI, mask);
    sys::exit(0);
}

fn phase_p() {
    sys::println(b"[IPCTEST] P: multi-source port wait (timer, io_ring, deadline)");
    runner::phase_p(|| spawn(ROLE_P_SERVER, 0), report, phase_p_events);
}

fn phase_p_events() {
    if wait_tag(TAG_P_SRV_TID, WAIT_MS).is_none() {
        expect_true(b"P/server announced its TID", false, -1);
        return;
    }
    match wait_tag(TAG_P_CLI, WAIT_MS) {
        Some(m) => {
            expect_true(b"P/client bound a timer", m & P_CLI_SETUP != 0, m as isize);
            expect_true(b"P/the timer source fired", m & P_CLI_TIMER != 0, m as isize);
            expect_true(b"P/an empty wait answered 0 at its deadline", m & P_CLI_TIMEOUT != 0, m as isize);
            expect_true(b"P/an io_ring completion is an event", m & P_CLI_RING != 0, m as isize);
            expect_true(b"P/a source is removed by its key", m & P_CLI_UNBIND != 0, m as isize);
            expect_true(b"P/a periodic timer counts its periods", m & P_CLI_PERIODIC != 0, m as isize);
        }
        None => expect_true(b"P/client reported at all", false, -1),
    }
}

/// Trap entry registered so this program may fork. It is not a foreign
/// runtime: it never resumes into another program, so no trap is reflected
/// here.
extern "C" fn fork_gate() -> ! {
    sys::exit(1)
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    sys::println(b"[IPCTEST] Starting - ring-3 IPC probe");
    // The phases' peers are copies of this process. Without the foreign-ABI family the call would end it here, unreported.
    if !azos_limits::PERSONALITY_FOREIGN || azos_lx_sys::foreign_entry(fork_gate as *const () as usize as u64) != 0 {
        sys::println(b"[IPCTEST] FAILED: the fork gate (a foreign entry) was refused");
        sys::exit(1);
    }

    // The parent's TID is where every child posts. Set it before the first
    // `fork()`, so a child that runs before the parent's next instruction
    // still has it.
    let me = self_tid();
    if me <= 0 {
        let mut l = Line::new();
        l.s(b"[IPCTEST]  FAIL  getpid rc=").i(me);
        l.flush();
        sys::println(b"[IPCTEST] FAILED: 1 check(s)");
        sys::exit(1);
    }
    unsafe { PARENT_TID = me as u32 };
    unsafe { ROW_EP_COUNT = count_endpoints() };
    // Root's mailbox endpoint. Created before the first fork, so every
    // direct child inherits a capability to it.
    let root_ep = sys::ipc::create_endpoint();
    let root_ep_word = answer(&root_ep, |e| e.raw() as isize);
    expect_pos(b"0/root endpoint created", root_ep_word);
    note_own_endpoint(root_ep_word);
    unsafe { ROOT_EP_INDEX = OWN_EP_INDEX };


    // The heartbeat, first, so every blocking accept below has a bound.
    let hb = spawn(ROLE_HEARTBEAT, 0);
    expect_pos(b"0/heartbeat child forked", hb);

    // Phase A runs last. A lost wake there hangs the caller, and a hang ends
    // the run: anything after it would print no verdict. The phases that
    // finish go first, so a wedged fast-IPC path costs one phase, not the
    // rest.
    fork_reg_canary();
    phase_b();
    phase_g_stale_reply_accept();
    phase_c_cycle();
    phase_c_window_reuse();
    phase_c_gates();
    phase_d();
    phase_e();
    phase_h();
    phase_r();
    phase_p();
    phase_q();
    phase_s();
    phase_t();
    revoke::phase();
    phase_k_killed_waits();
    group::phase();
    phase_a_race();

    let failed = RESULTS.failures();
    let total = RESULTS.checks();
    let mut l = Line::new();
    l.s(b"[IPCTEST] ").i(total as isize).s(b" check(s) run");
    l.flush();
    let status = RESULTS.exit_status();
    if status == 0 {
        sys::println(b"[IPCTEST] ALL PASSED");
    } else {
        let mut l = Line::new();
        l.s(b"[IPCTEST] FAILED: ").i(failed as isize).s(b" check(s)");
        l.flush();
    }
    sys::exit(status);
}

// Releases (ports, shared memory, fast-IPC slots, sockets, descriptors) run
// from the exit hook. A forced kill that leaves its target blocked releases
// nothing. The kill used to wake only `Timer` waits; notify, port, fast-IPC
// accept, and sleep went back to sleep. Each child below blocks where
// nothing else will wake it, and must be reaped with the forced stop's exit
// within `K_REAP_MS`.
//
// One line for the gate: `[IPCTEST] killed waits: notify=402653191 ...`
// (the word of `Stopped { forced: true, reason: TEST }`). -1 means the kill
// never ended that child.
//
// Canaries (the unfixed kernel read -1 for the waits it did not wake):
// `kill-wake-timer-only-canary` -> port=-1 accept=-1;
// `kill-reblock-canary` -> all four -1.

/// How long a killed child may take to be reaped.
const K_REAP_MS: u32 = 3_000;
/// How long the parent waits for the child to reach its wait, before the kill.
const K_SETTLE_MS: u64 = 50;
/// Exit code when the wait returned before the kill. The child never
/// blocked, so that line proves nothing.
const K_NOT_BLOCKED: i32 = 0x33;

/// Fork a child that runs `block`, force-kill it, and return the status it
/// is reaped with. -1 still blocked, -2 no fork, -3 the kill was refused.
fn k_kill_blocked(block: fn()) -> isize {
    let pid = azos_lx_sys::foreign_fork();
    if pid == 0 {
        block();
        sys::exit(K_NOT_BLOCKED);
    }
    if pid <= 0 {
        return -2;
    }
    sys::sleep(K_SETTLE_MS);
    // A forked child has no handle from its spawn. The parent is given one.
    let dom = azos_lx_sys::domain_child_cap(pid as u32);
    if dom < 0 || sys::domain::stop(dom as azos_abi::cap::HandleWord, sys::domain::Stop::force(sys::StopReason::TEST)).is_err() {
        return -3;
    }
    let _ = sys::caps::close(dom as azos_abi::cap::HandleWord);
    match reap_within(pid as u32, K_REAP_MS) {
        Some(st) => st as isize,
        None => -1,
    }
}

fn k_block_notify() {
    let cap = sys::call_error::word_of(sys::mem::create(1, sys::SHM_RW));
    let va = if cap >= 0 { sys::call_error::word_of(sys::mem::map(cap as azos_abi::cap::HandleWord)) } else { -1 };
    if va > 0 {
        let _ = sys::futex::wait(va as usize, 0, sys::WAIT_FOREVER);
    }
}

fn k_block_port() {
    if let Ok(p) = sys::port::create() {
        let _ = sys::port::wait(p.as_ref(), u64::MAX);
    }
}

fn k_block_accept() {
    let _ = sys::ipc::accept();
}

fn k_block_sleep() {
    sys::sleep(30_000);
}

fn phase_k_killed_waits() {
    let want = azos_abi::exit_note::ExitNote::Stopped { forced: true, reason: sys::StopReason::TEST }.code() as isize;
    let notify = k_kill_blocked(k_block_notify);
    let port = k_kill_blocked(k_block_port);
    let accept = k_kill_blocked(k_block_accept);
    let sleep = k_kill_blocked(k_block_sleep);
    let mut l = Line::new();
    l.s(b"[IPCTEST] killed waits: notify=").i(notify).s(b" port=").i(port)
        .s(b" accept=").i(accept).s(b" sleep=").i(sleep);
    l.flush();
    expect_eq(b"K/a forced kill ends a futex wait with no deadline", notify, want);
    expect_eq(b"K/a forced kill ends a port wait with no deadline", port, want);
    expect_eq(b"K/a forced kill ends an idle fast-IPC accept", accept, want);
    expect_eq(b"K/a forced kill ends a sleep", sleep, want);
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    sys::println(b"[IPCTEST] FAIL panic");
    sys::exit(101);
}
