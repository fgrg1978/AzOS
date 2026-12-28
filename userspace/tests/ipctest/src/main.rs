// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Ring-3 IPC probe. Its peers are this image started again (`peers`), each holding only what it is lent.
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

// `ring_enter_word` picks its trap instruction per ISA. An ISA with none stops the
// build here, instead of dropping the trap.
#[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64")))]
compile_error!("ipctest: no syscall instruction for this ISA (riscv64, aarch64, x86_64)");

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use azos_abi::cap::CapError;
use sys::call_error::PortError;
use azos_libsys as sys;
use azos_idl::{self as idl, azos_interface, IdlError, MsgDesc, Transport};

mod group;
mod peers;
mod revoke;
mod runner;
mod window;
mod write_notice;
use peers::{arg, client, peer, root_endpoint, server, start, start_or_fail, Child};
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
/// it with `-1`. In the descriptor form: a child holds only badged copies of an
/// endpoint, and the kernel refuses a badged call in the register form, which
/// carries no badge.
fn call_ep_status(ep: azos_abi::cap::HandleWord, words: [u64; 4]) -> Result<[u64; 4], isize> {
    let Some(ep) = ep_ref(ep) else { return Err(sys::call_error::IpcError::Refused.word()) };
    let mut m = MsgDesc { version: azos_abi::ipc_msg::MSG_VERSION, n_words: 4, ..MsgDesc::default() };
    m.words[..4].copy_from_slice(&words);
    sys::ipc::call_msg(ep, &mut m).map_err(|e| e.word())?;
    Ok([m.words[0], m.words[1], m.words[2], m.words[3]])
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

// Children report with a fast call on root's endpoint, which each is lent
// a call right on at its start (`peers`).
//
// A post is `[MBOX_MAGIC | tag, value, 0, 0]`. `pump()` accepts one, files
// it, and replies 0. Phase A's server loop files the same posts, so a
// verdict and a phase-A call share one accept path.
//
// Accept blocks until some task calls this one. A child that dies without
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
/// Answered heartbeat calls between two lines. Root's accepts are bounded only by these calls: when the lines stop
/// while root is silent, root takes no call at all.
const HB_SAY_EVERY: u32 = 20;

const MBOX_LEN: usize = 48;

/// Top of a mailbox post's word 0, above any phase-A request
/// (`REQ_MAGIC` = 0x0011_xxxx) or reply (`REPLY_MAGIC` = 0x0022_xxxx).
/// One accept path tells a verdict from a protocol call by looking. The tag
/// sits in the low bits.
const MBOX_MAGIC: u64 = 0x00AB_0000;
const MBOX_TAG_MASK: u64 = 0x0000_FFFF;

const TAG_S2_TID: u8 = 3;
const TAG_S2_RC: u8 = 4;
const TAG_CLIENT_GOT: u8 = 5;
/// Phase B tightness: the endpoint capabilities the client held.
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
/// 1 if `phase_b_client`'s call to an endpoint of root it was not lent was
/// accepted, 0 if refused.
const TAG_CLIENT_UNLENT_CALL: u8 = 24;
const TAG_H_SRV_TID: u8 = 25;
const TAG_H_SRV_SAW: u8 = 26;
const TAG_H_CLI: u8 = 27;
const TAG_R: u8 = 28;
const TAG_L: u8 = 29;
/// Phase B: the server holds the client's call. Root answers this post after its sweep.
const TAG_S2_HOLDS: u8 = 11;
const TAG_R_SRV: u8 = 32;
const TAG_Q_SRV: u8 = 33;
const TAG_L_SRV: u8 = 34;
/// Phase T children post at `TAG_T_BASE` + their index and end when root answers.
const TAG_T_BASE: u8 = 39;
/// Phase K children post at `TAG_K_BASE` + their wait, right before it.
const TAG_K_BASE: u8 = 35;
/// Phase W: the borrower's server call, its bits, its unmap and the lender's revoke, in uptime milliseconds.
const TAG_W_SRV: u8 = 42;
const TAG_W: u8 = 43;
const TAG_W_UNMAP: u8 = 44;
const TAG_W_START: u8 = 45;
const TAG_W_END: u8 = 46;
/// Heartbeat posts use the mailbox path. Filed like any other post, never awaited.
const TAG_HEARTBEAT: u8 = 2;

static MBOX: [AtomicU32; MBOX_LEN] = [const { AtomicU32::new(0) }; MBOX_LEN];
static MSEEN: [AtomicBool; MBOX_LEN] = [const { AtomicBool::new(false) }; MBOX_LEN];

fn mbox_set(tag: usize, v: u32) {
    if let (Some(word), Some(seen)) = (MBOX.get(tag), MSEEN.get(tag)) {
        word.store(v, Ordering::Relaxed);
        seen.store(true, Ordering::Relaxed);
    }
}

fn mbox_get(tag: usize) -> Option<u32> {
    MSEEN.get(tag)?.load(Ordering::Relaxed).then(|| MBOX[tag].load(Ordering::Relaxed))
}

/// File `word0` when it is a mailbox post, and the capability `moved` with it. Shared by `pump` and phase A's
/// server loop, so a verdict on either path is recorded once.
fn file_if_mailbox(word0: u64, word1: u64, moved: azos_abi::cap::HandleWord) -> bool {
    if word0 & !MBOX_TAG_MASK == MBOX_MAGIC {
        peers::keep_moved(moved);
        mbox_set((word0 & MBOX_TAG_MASK) as usize, word1 as u32);
        true
    } else {
        false
    }
}

/// Post one verdict to root and wait until it is filed. Retry a refusal:
/// a dropped verdict looks like a timeout, which looks like a hang.
fn post(tag: u8, v: u32) {
    let words = [MBOX_MAGIC | tag as u64, v as u64, 0, 0];
    let mut tries = 0u32;
    while call_ep(root_endpoint(), words).is_none() && tries < peers::POST_TRIES {
        sys::sleep(2);
        tries = tries.saturating_add(1);
    }
}

/// One request, not a drain. Accept blocks when the queue is empty, and only
/// a call to this task wakes it. Draining until empty therefore never returns once
/// it is: the last post was filed, the next accept blocked with every
/// child gone, and `wait_tag` never read its deadline.
fn pump() {
    if let Some(req) = sys::ipc::accept() {
        file_if_mailbox(req.words[0], req.words[1], req.moved_cap);
        reply_word(req.handle, [0, 0, 0, 0]);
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
    let srv = root_endpoint();
    let words = [MBOX_MAGIC | TAG_HEARTBEAT as u64, 0, 0, 0];
    let mut refused = 0u32;
    let mut answered = 0u32;
    loop {
        match call_ep(srv, words) {
            Some(_) => {
                refused = 0;
                answered = answered.wrapping_add(1);
                if answered % HB_SAY_EVERY == 0 {
                    let mut l = Line::new();
                    l.s(b"[IPCTEST] heartbeat: root took ").i(answered as isize).s(b" calls");
                    l.flush();
                }
                sys::sleep(HB_PERIOD_MS);
            }
            None => {
                refused = refused.saturating_add(1);
                if refused >= HB_GIVE_UP {
                    sys::println(b"[IPCTEST] heartbeat: root refuses every call, the heartbeat ends");
                    sys::exit(0);
                }
                sys::sleep(HB_RETRY_MS);
            }
        }
    }
}

/// Accept the next post of `tag` and hold it, unreplied. `None` if none
/// arrives within `ms`. Posts that arrive first are filed and answered.
///
/// The poster stays blocked in its call until root answers it.
fn hold(tag: u8, ms: u32) -> Option<sys::ipc::Request> {
    let deadline = ms_deadline(ms);
    while (sys::uptime() as isize) < deadline {
        if let Some(req) = sys::ipc::accept() {
            if req.words[0] == (MBOX_MAGIC | tag as u64) {
                return Some(req);
            }
            file_if_mailbox(req.words[0], req.words[1], req.moved_cap);
            reply_word(req.handle, [0, 0, 0, 0]);
        }
    }
    None
}

/// The heartbeat's next call, held. One heartbeat call at a time, so while
/// it is held no other exists.
fn hb_hold() -> Option<sys::ipc::Request> {
    hold(TAG_HEARTBEAT, 4 * HB_PERIOD_MS as u32)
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
/// this task, and the heartbeat calls every `HB_PERIOD_MS`, so the deadline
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

// The role a child takes, its first argument.
const ROLE_A_CLIENT: u32 = 1;
const ROLE_B_SERVER: u32 = 2;
const ROLE_B_CLIENT: u32 = 3;
const ROLE_C_GUESSER: u32 = 4;
const ROLE_D_EXIT: u32 = 5;
const ROLE_D_PROBE: u32 = 6;
const ROLE_E_SERVER: u32 = 8;
const ROLE_E_CLIENT: u32 = 9;
const ROLE_HEARTBEAT: u32 = 10;
const ROLE_H_SERVER: u32 = 11;
const ROLE_H_CLIENT: u32 = 12;
const ROLE_R_SERVER: u32 = 13;
const ROLE_R_CLIENT: u32 = 14;
const ROLE_P_CLIENT: u32 = 16;
const ROLE_Q_SERVER: u32 = 17;
const ROLE_Q_CLIENT: u32 = 18;
const ROLE_T_CHILD: u32 = 19;
const ROLE_L_BORROWER: u32 = 20;
const ROLE_L_LENDER: u32 = 21;
/// The waits of phase K, one role each.
const ROLE_K_BASE: u32 = 22;
const ROLE_W_UNMAPS: u32 = ROLE_K_BASE + K_WAITS.len() as u32;
const ROLE_W_KEEPS: u32 = ROLE_W_UNMAPS + 1;
const ROLE_W_LENDER: u32 = ROLE_W_UNMAPS + 2;

/// A child's entry: run `role` and exit.
fn run_role(role: u32) -> ! {
    // Log before any other work: a child that dies before its first useful
    // instruction looks like one that was never scheduled. Skip
    // `ROLE_D_EXIT`: phase D spawns ninety of them.
    if role != ROLE_D_EXIT {
        let mut l = Line::new();
        l.s(b"[IPCTEST] child role=").i(role as isize).s(b" tid=").i(self_tid());
        l.flush();
    }
    match role {
        ROLE_A_CLIENT => phase_a_client(arg(0) as u32),
        ROLE_B_SERVER => phase_b_server(),
        ROLE_B_CLIENT => phase_b_client(arg(0)),
        ROLE_C_GUESSER => phase_c_guesser(arg(0), arg(1), arg(2)),
        ROLE_D_EXIT => sys::exit(0),
        ROLE_D_PROBE => phase_d_probe(),
        ROLE_E_SERVER => phase_e_server(),
        ROLE_E_CLIENT => phase_e_client(),
        ROLE_HEARTBEAT => heartbeat_main(),
        ROLE_H_SERVER => phase_h_server(),
        ROLE_H_CLIENT => phase_h_client(),
        ROLE_R_SERVER => phase_r_server(),
        ROLE_R_CLIENT => phase_r_client(),
        ROLE_P_CLIENT => phase_p_client(),
        ROLE_Q_SERVER => phase_q_server(),
        ROLE_Q_CLIENT => phase_q_client(),
        ROLE_T_CHILD => phase_t_child(arg(0) as u32),
        ROLE_L_BORROWER => revoke::borrower(),
        ROLE_L_LENDER => revoke::lender(),
        ROLE_W_UNMAPS => write_notice::unmapper(),
        ROLE_W_KEEPS => write_notice::keeper(),
        ROLE_W_LENDER => write_notice::lender(),
        _ => match K_WAITS.get(role.wrapping_sub(ROLE_K_BASE) as usize) {
            Some(wait) => phase_k_child(role - ROLE_K_BASE, *wait),
            None => sys::exit(EXIT_NO_ROLE),
        },
    }
}

/// A child whose first argument names no role.
const EXIT_NO_ROLE: i32 = 0x70;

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
    let srv = root_endpoint();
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

    let mut kids: [Option<Child>; RT_CHILDREN as usize] = [const { None }; RT_CHILDREN as usize];
    let mut started = 0u32;
    for (i, kid) in kids.iter_mut().enumerate() {
        *kid = start_or_fail(b"A/start a client", ROLE_A_CLIENT, &[i]);
        started += u32::from(kid.is_some());
    }
    expect_eq(b"A/started all clients", started as isize, RT_CHILDREN as isize);
    if started != RT_CHILDREN {
        return;
    }

    // Tight loop. A client call is answered `REPLY_MAGIC + slot` and counted.
    // A verdict is a mailbox post: filed, not counted.
    let total = started.saturating_mul(RT_ITERS);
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
                if file_if_mailbox(req.words[0], req.words[1], req.moved_cap) {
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
    while i < started {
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
    for kid in kids.into_iter().flatten() {
        kid.expect_done(b"A/child ended on its own");
    }
}

const GOOD2: u64 = 0x0033_0001;
const POISON: u64 = 0x0044_0BAD;
const REQ2: u64 = 0x0055_0002;

fn count_endpoints() -> u32 {
    (0..azos_limits::IPC_ENDPOINTS as u32).filter(|&i| sys::call_error::word_of(sys::caps::find::<sys::targets::Endpoint>(i)) > 0).count() as u32
}

/// What a client holds: its call right on root's mailbox and the one on its server.
const CLIENT_ENDPOINTS: u32 = 2;

fn phase_b_server() -> ! {
    let _ep = peers::open_server(TAG_S2_TID);
    sys::println(b"[IPCTEST] B/server: root took its endpoint");
    match peers::next_call() {
        Some(req) => {
            sys::println(b"[IPCTEST] B/server: took the client's call");
            // Root answers this post after its sweep, so the client's call is
            // in service here for the whole of it.
            post(TAG_S2_HOLDS, u32::from(req.words[0] == REQ2));
            let rc = reply_word(req.handle, [GOOD2, 0, 0, 0]);
            post(TAG_S2_RC, if rc == 0 { 0 } else { 1 });
        }
        None => post(TAG_S2_RC, 2),
    }
    sys::exit(0);
}

fn phase_b_client(unlent: azos_abi::cap::HandleWord) -> ! {
    let ep = peer();
    sys::println(b"[IPCTEST] B/client: root gave its peer");
    let held = count_endpoints();
    let got = call_ep(ep.raw(), [REQ2, 0, 0, 0]);
    sys::println(b"[IPCTEST] B/client: its call came back");
    post(TAG_CLIENT_TIGHT, held);
    post(TAG_CLIENT_GOT, got.map_or(u32::MAX, |w| w as u32));
    // Root serves this endpoint too and answers whatever it accepts. The word
    // is root's own handle: were it good here, the call would complete.
    let accepted = unlent != 0 && call_ep(unlent, [0xDEAD_BEEFu64, 0, 0, 0]).is_some();
    post(TAG_CLIENT_UNLENT_CALL, u32::from(accepted));
    sys::exit(0);
}

fn phase_b() {
    sys::println(b"[IPCTEST] B: server impersonation");
    let Some((srv, call)) = server(b"B/start the server", ROLE_B_SERVER, TAG_S2_TID) else { return };
    let unlent = sys::ipc::create_endpoint();
    let word = answer(&unlent, |e| e.raw() as isize);
    expect_pos(b"B/an endpoint nobody is lent", word);
    let Some(cli) = client(b"B/start the client", ROLE_B_CLIENT, &[word.max(0) as usize], call) else { return };
    sys::println(b"[IPCTEST] B: the client has its peer; root waits for the server's post");

    // The two calls root serves itself, held for the sweep: an answer on
    // either would be a real one.
    let serving = hold(TAG_S2_HOLDS, WAIT_MS);
    expect_true(b"B/the client's call is in service for the sweep", serving.as_ref().is_some_and(|r| r.words[1] == 1), -1);
    let held = hb_hold();
    expect_true(b"B/heartbeat call held for the sweep", held.is_some(), 0);
    let own = [&serving, &held].map(|r| r.as_ref().map(|r| r.slot));

    // This task is neither server nor client of the exchange in service.
    // Every reply below must be refused.
    let mut accepted = 0u32;
    let mut not_fail_fast = 0u32;
    for slot in (0..sys::ipc::HANDLE_LOG_SLOTS).filter(|s| !own.contains(&Some(*s))) {
        // A raw index is generation 0. It is still a well-formed handle, so
        // the sweep hits the ownership check, and the generation check once
        // a slot has been recycled.
        if reply_word(slot as u64, [POISON, 0, 0, 0]) >= 0 {
            accepted = accepted.saturating_add(1);
        }
        // The combined call must refuse the reply the same way and then
        // accept nothing: -3, at once. A kernel that continued into the
        // accept would block here, with every caller held.
        if !matches!(sys::ipc::reply_accept(slot as u64, [POISON, 0, 0, 0]), Err(sys::call_error::IpcError::NotHolder)) {
            not_fail_fast = not_fail_fast.saturating_add(1);
        }
    }
    expect_eq(b"B/impostor replies refused", accepted as isize, 0);
    expect_eq(b"B/impostor reply+accept refused, nothing accepted", not_fail_fast as isize, 0);
    // Both handles are still live: the sweep skipped their slots.
    if let Some(req) = held {
        expect_eq(b"B/held heartbeat released", reply_word(req.handle, [0, 0, 0, 0]), 0);
    }
    if let Some(req) = serving {
        expect_eq(b"B/the server's post released", reply_word(req.handle, [0, 0, 0, 0]), 0);
    }

    // A refused return code does not prove the payload stayed out.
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
    match wait_tag(TAG_CLIENT_TIGHT, WAIT_MS) {
        Some(v) => expect_eq(b"B/a child holds the endpoints it was given and no other", v as isize, CLIENT_ENDPOINTS as isize),
        None => expect_true(b"B/client reported the tightness probe", false, -1),
    }
    match wait_tag(TAG_S2_RC, WAIT_MS) {
        Some(rc) => expect_eq(b"B/legit server replied ok", rc as isize, 0),
        None => expect_true(b"B/legit server reported at all", false, -1),
    }
    match wait_tag(TAG_CLIENT_UNLENT_CALL, WAIT_MS) {
        Some(v) => expect_eq(b"B/a call by its parent's handle word is refused", v as isize, 0),
        None => expect_true(b"B/client reported the call by a word", false, -1),
    }
    srv.expect_done(b"B/server ended on its own");
    cli.expect_done(b"B/client ended on its own");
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
    expect_eq(b"C/shm_release_typed", release_word(cap), 0);

    // The slot is gone, so the same handle now names an empty slot.
    expect_eq(b"C/shm_map_typed after release [stale]", sys::call_error::word_of(sys::mem::map(cap)), E_ECAPSTALE);
}

/// Give back the region the word `cap` names, and what the call answered.
fn release_word(cap: azos_abi::cap::HandleWord) -> isize {
    sys::Cap::from_raw(cap).map_or(-(sys::Status::Invalid as isize), |c| sys::call_error::word_of(sys::mem::release(c)))
}

/// Map/release cycles of a 256 KiB region, more than the program's map area
/// holds if a release never returns its addresses: 2,100 of them walk 525 MiB.
/// A released range waits in the quarantine (Kconfig `MM_VA_QUARANTINE_MIB`, at
/// most 64 MiB, 256 cycles) and then serves again, so the next map lands beside
/// it and not on it. The second half of the run must take no address outside
/// what the first half used: the window is reused and never runs out.
const WINDOW_CYCLES: usize = 2100;
const _: () = assert!(window::WINDOW_REGION_BYTES >= azos_abi::vdso::VDSO_PAGE_SIZE_MAX);

fn phase_c_window_reuse() {
    sys::println(b"[IPCTEST] C: shm window addresses reused across map/release cycles");
    let span = window::WINDOW_REGION_BYTES as isize;
    let pages = (window::WINDOW_REGION_BYTES / sys::page_size()) as u64;
    let mut seen = [(isize::MAX, 0isize); 2];
    for cycle in 0..WINDOW_CYCLES {
        let cap = sys::call_error::word_of(sys::mem::create(pages, sys::SHM_RW));
        let (va, released) = if cap > 0 {
            (sys::call_error::word_of(sys::mem::map(cap as azos_abi::cap::HandleWord)), release_word(cap as azos_abi::cap::HandleWord))
        } else {
            (cap, 0)
        };
        let half = &mut seen[cycle * 2 / WINDOW_CYCLES];
        if va > 0 {
            *half = (half.0.min(va), half.1.max(va + span));
        }
        if cap <= 0 || va <= 0 || released != 0 {
            let mut l = Line::new();
            l.s(b"[IPCTEST] C: window cycle ").i(cycle as isize);
            l.s(b" cap=").i(cap).s(b" va=").i(va).s(b" release=").i(released);
            l.flush();
            expect_true(b"C/window addresses reused every cycle", false, va);
            return;
        }
    }
    let [first, second] = seen;
    let kept = second.0 >= first.0 && second.1 <= first.1;
    if !kept {
        let mut l = Line::new();
        l.s(b"[IPCTEST] C: window first half ").i(first.0).s(b"..").i(first.1);
        l.s(b" second half ").i(second.0).s(b"..").i(second.1);
        l.flush();
    }
    expect_true(b"C/window addresses reused every cycle", kept, first.1 - first.0);
}

/// The parent's exact handle words, told and not lent: each must be stale here.
fn phase_c_guesser(shm: azos_abi::cap::HandleWord, port: azos_abi::cap::HandleWord, ring: azos_abi::cap::HandleWord) -> ! {
    let mut shm_hits = 0u32;
    let mut port_hits = 0u32;
    let mut ring_hits = 0u32;

    if sys::call_error::word_of(sys::mem::map(shm)) != E_ECAPSTALE {
        shm_hits = shm_hits.saturating_add(1);
    }
    if release_word(shm) != E_ECAPSTALE {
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
    // The stranger's target: held, never mapped.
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

    let words = [unmapped as usize, port.raw(), ring.cap().raw()];
    let Some(guesser) = start_or_fail(b"C/start the stranger", ROLE_C_GUESSER, &words) else { return };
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
    guesser.expect_done(b"C/stranger ended on its own");

    // The owner's objects still work after the sweep, then go back. The
    // pools are 16 deep and phase D creates a lot of tasks.
    expect_eq(b"C/owner port_poll_typed still resolves", poll_word(&port), E_EAGAIN);
    expect_eq(b"C/owner port_destroy_typed", answer(&sys::port::destroy(port.as_ref()), |_| 0), 0);
    expect_eq(b"C/owner shm_release_typed", release_word(shm), 0);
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
/// to start one. Reaping does not reuse the TIDs.
const D_REAP_MS: u32 = 2_000;
/// The pool can still be full for a moment. A refused spawn is retried, up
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
        release_word(shm as azos_abi::cap::HandleWord);
    }

    post(TAG_T_MASK, mask);
    sys::exit(0);
}

fn phase_d() {
    sys::println(b"[IPCTEST] D: typed cap past task 64");

    let mut created = 0u32;
    let mut refused = 0u32;
    let mut ended = 0u32;
    while created < D_SPAWNS && refused < D_MAX_REFUSALS {
        let Ok(p) = start(ROLE_D_EXIT, &[]) else {
            refused = refused.saturating_add(1);
            sys::sleep(5);
            continue;
        };
        created = created.saturating_add(1);
        ended += u32::from(p.end(D_REAP_MS) == Some(0));
        sys::sleep(D_SPAWN_GAP);
    }
    let mut l = Line::new();
    l.s(b"[IPCTEST] D: spawned ").i(created as isize)
        .s(b" task(s), refused ").i(refused as isize).s(b" time(s)");
    l.flush();
    expect_eq(b"D/every child was started and reaped", ended as isize, D_SPAWNS as isize);

    let Some(probe) = start_or_fail(b"D/start the probe", ROLE_D_PROBE, &[]) else { return };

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
    probe.expect_done(b"D/probe ended on its own");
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
//   * nothing reports: the child was started and never ran.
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

/// Phase E's interface: one op, three arguments. `words = 4`: the header and
/// the three arguments are the four request words, as the register form would
/// carry them. The reply is the status and one return.
#[azos_interface(id = 0x4950_4345, level = 1, words = 4)]
pub trait FastEcho {
    fn echo(&mut self, a: u64, b: u64, c: u64) -> u64;
}

/// Four-word transport ([`call_ep_status`]). The reply comes back as four
/// words. No capability rides along.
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

    let ep = peers::open_server(TAG_E_SRV_TID);

    match peers::next_call() {
        Some(req) => {
            let mut mask = E_SAW_ACCEPTED;
            // Undelivered: the registers hold nothing to decode. Refuse in the
            // interface's own terms. The client sees `Malformed`.
            let mut reply = [IdlError::Malformed.status(), 0, 0, 0];
            if req.delivered {
                mask |= E_SAW_DELIVERED;
                let own = sys::caps::describe(ep.raw()).map_or(0, |i| i.endpoint);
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

    sys::exit(0);
}

fn phase_e_client() -> ! {
    let me = self_tid() as u32;
    let ep = peer();
    post(TAG_E_CLI_TID, me);
    let [a, b, c] = e_args(me);
    let got = FastEchoClient::new(FastEp(ep.raw())).echo(a, b, c);
    post(TAG_E_CLI_GOT,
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

    let Some((srv, call)) = server(b"E/start the server", ROLE_E_SERVER, TAG_E_SRV_TID) else { return };
    let Some(cli) = client(b"E/start the client", ROLE_E_CLIENT, &[], call) else { return };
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
    srv.expect_done(b"E/server ended on its own");
    cli.expect_done(b"E/client ended on its own");
}

// Same shape as phase E. What moves with the client's call is a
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
    let _ep = peers::open_server(TAG_H_SRV_TID);
    let mut mask = 0u32;
    if let Some(req) = peers::next_call() {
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
    sys::exit(0);
}

fn phase_h_client() -> ! {
    let srv = peer();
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
            let got = match sys::ipc::call_moving(srv.as_ref(), [H_REQ_TAG, 0, 0, 0], moving) {
                Ok(w) => Some(w[0]),
                Err((_, back)) => {
                    // Not moved. The word stays this task's; the stale check below needs it.
                    let _ = back.into_raw();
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
    post(TAG_H_CLI, mask);
    sys::exit(0);
}

fn phase_h() {
    sys::println(b"[IPCTEST] H: one Cap<Shm> region mapped in two tasks (moved capability)");

    let Some((srv, call)) = server(b"H/start the server", ROLE_H_SERVER, TAG_H_SRV_TID) else { return };
    let Some(cli) = client(b"H/start the client", ROLE_H_CLIENT, &[], call) else { return };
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
    srv.expect_done(b"H/server ended on its own");
    cli.expect_done(b"H/client ended on its own");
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
/// The wait's return code sits in bits 16 and up, biased by 16 so Again and
/// the other negatives stay positive. Printed when the check fails.
const R_RC_SHIFT: u32 = 16;
/// How long the server sleeps on the word: the canary's failure bound.
const R_WAIT_NS: u64 = 10_000_000_000;

/// The page `sys::mem::map` gave this task at an address.
struct Page(usize);

impl Page {
    fn word(&self, i: usize) -> &core::sync::atomic::AtomicU32 {
        assert!(i < sys::page_size() / 4);
        // SAFETY: a word of a page this task mapped, shared as atomics only. The address is given to nothing else while the
        // task maps nothing more, so once a revoke took the page a use ends the task with a fault.
        unsafe { &*(self.0 as *const core::sync::atomic::AtomicU32).add(i) }
    }
}

fn ms_deadline(ms: u32) -> isize {
    (sys::uptime() as isize) + ms as isize * ticks_per_ms()
}

fn phase_r_server() -> ! {
    let _ep = peers::open_server(TAG_R_SRV);
    let mut mask = 0u32;
    let mut rc: isize = -100;
    let mut req = MsgDesc::default();
    if let Some(call) = peers::next_msg(&mut req, 1) {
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
    let mut l = Line::new();
    l.s(b"[IPCTEST] R: server mask=").i(mask as isize).s(b" wait rc=").i(rc);
    l.flush();
    post(TAG_R, mask | (((rc + 16) as u32 & 0xFF) << R_RC_SHIFT));
    sys::exit(0);
}

/// Exits 0 when its wake found exactly one sleeper.
fn phase_r_client() -> ! {
    let srv = peer();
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
    let _ = sys::ipc::call_msg(srv.as_ref(), &mut msg);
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
    release_word(cap as azos_abi::cap::HandleWord);

    let Some((srv, call)) = server(b"R/start the server", ROLE_R_SERVER, TAG_R_SRV) else { return };
    let Some(cli) = client(b"R/start the client", ROLE_R_CLIENT, &[], call) else { return };
    // The server's wait is up to 10 s. The verdict comes after that.
    match wait_tag(TAG_R, WAIT_MS + 15_000) {
        Some(v) => {
            let m = v & 0xFFFF;
            let rc = ((v >> R_RC_SHIFT) & 0xFF) as isize - 16;
            expect_true(b"R/server got the shared Cap<Shm> and mapped it",
                m & (R_ACCEPTED | R_MAPPED) == R_ACCEPTED | R_MAPPED, m as isize);
            expect_true(b"R/server woken", m & R_WOKEN != 0, rc);
            expect_true(b"R/the sleeper saw the waker's store", m & R_SAW_STORE != 0, m as isize);
            let waker = cli.end(WAIT_MS);
            expect_eq(b"R/the waker found exactly one sleeper", waker.map_or(-1, |c| c as isize), 0);
            if m & (R_WOKEN | R_SAW_STORE) == R_WOKEN | R_SAW_STORE && waker == Some(0) {
                sys::println(b"[IPCTEST] R: PASS a wake through one mapping woke the sleeper on another");
            }
        }
        None => expect_true(b"R/server reported at all", false, -1),
    }
    srv.expect_done(b"R/server ended on its own");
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
    let _ep = peers::open_server(TAG_Q_SRV);
    let mut entered: isize = 0;
    let mut req = MsgDesc::default();
    if let Some(call) = peers::next_msg(&mut req, 1) {
        if req.words[0] == Q_REQ_TAG && req.n_caps == 1 {
            entered = ring_enter_word(req.caps[0].handle_word().unwrap_or(0));
        }
        let mut rep = MsgDesc { version: sys::ipc_msg_abi::MSG_VERSION, n_words: 1, ..MsgDesc::default() };
        rep.words[0] = Q_REQ_TAG + 1;
        let _ = sys::ipc::reply_msg(call, &mut rep);
    }
    post(TAG_Q, (-entered) as u32);
    sys::exit(0);
}

fn phase_q_client() -> ! {
    let Ok(ring) = sys::ring::setup() else { sys::exit(3) };
    ring.nop(0x51);
    let mut msg = MsgDesc { version: sys::ipc_msg_abi::MSG_VERSION, n_words: 1, n_caps: 1, ..MsgDesc::default() };
    msg.words[0] = Q_REQ_TAG;
    msg.caps[0] = sys::CapDesc { handle: ring.cap().raw() as u64, mode: sys::ipc_msg_abi::CAP_MODE_DUP | sys::ipc_msg_abi::CAP_MODE_SAME_RIGHTS, _pad: 0, rights: 0, _pad2: 0, expiry_ns: 0 };
    if sys::ipc::call_msg(peer().as_ref(), &mut msg).is_err() {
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
    let Some((srv, call)) = server(b"Q/start the server", ROLE_Q_SERVER, TAG_Q_SRV) else { return };
    let Some(cli) = client(b"Q/start the client", ROLE_Q_CLIENT, &[], call) else { return };
    match wait_tag(TAG_Q, WAIT_MS) {
        Some(v) => expect_eq(b"Q/enter of a borrowed ring refused [CAP_PERMS]", -(v as i32 as isize), -(sys::Status::CapPerms as isize)),
        None => expect_true(b"Q/server reported at all", false, -1),
    }
    expect_eq(b"Q/the owner's entry ran at the owner's enter only", cli.end(WAIT_MS).map_or(-1, |c| c as isize), Q_CLIENT_OK as isize);
    srv.expect_done(b"Q/server ended on its own");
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

// Phase T: one enter arms a wait for each of three children, which end when root answers them, last to first, each once
// the one before has completed. Every completion arrives with no other enter: the exit path wakes the io_ring worker, which posts it.

const T_CHILDREN: usize = 3;
const T_CODE: i32 = 40;

fn phase_t_child(i: u32) -> ! {
    post(TAG_T_BASE + i as u8, 1);
    sys::exit(T_CODE + i as i32)
}

/// The calls of the children waiting to be told to end, by child. Other posts are filed.
fn t_held() -> [Option<u64>; T_CHILDREN] {
    let mut held = [None; T_CHILDREN];
    let deadline = ms_deadline(WAIT_MS);
    while held.contains(&None) && (sys::uptime() as isize) < deadline {
        let Some(req) = sys::ipc::accept() else { continue };
        let child = (req.words[0] ^ MBOX_MAGIC).wrapping_sub(TAG_T_BASE as u64) as usize;
        match held.get_mut(child) {
            Some(h) => *h = Some(req.handle),
            None => {
                file_if_mailbox(req.words[0], req.words[1], req.moved_cap);
                reply_word(req.handle, [0, 0, 0, 0]);
            }
        }
    }
    held
}

fn phase_t() {
    sys::println(b"[IPCTEST] T: one enter waits for three children");
    let kids: [Option<Child>; T_CHILDREN] = core::array::from_fn(|i| start_or_fail(b"T/start a child", ROLE_T_CHILD, &[i]));
    let held = t_held();
    expect_true(b"T/three children wait to be told", !held.contains(&None), 0);
    let Ok(ring) = sys::ring::setup() else {
        expect_true(b"T/a ring", false, -1);
        return;
    };
    for (i, k) in kids.iter().enumerate().filter_map(|(i, k)| Some((i, k.as_ref()?))) {
        ring.wait_child(k.task(), i as u64);
    }
    expect_eq(b"T/three waits armed", answer(&sys::ring::enter(&ring), |n| *n as isize), 0);
    let (mut order, mut right) = (0u32, 0u32);
    for call in held.into_iter().rev().flatten() {
        reply_word(call, [0, 0, 0, 0]);
        let deadline = ms_deadline(WAIT_MS);
        while (sys::uptime() as isize) < deadline {
            let Some(c) = ring.pop() else {
                sys::sleep(5);
                if !azos_limits::IORING_WORKER {
                    let _ = sys::ring::enter(&ring);
                }
                continue;
            };
            order = order * 10 + c.tag() as u32;
            right += u32::from(c.exit_note().is_some_and(|n| n.code() == T_CODE + c.tag() as i32));
            break;
        }
    }
    expect_eq(b"T/each with its own exit code", right as isize, T_CHILDREN as isize);
    expect_eq(b"T/in the order they ended", order as isize, 210);
}

// `SYS_PORT_WAIT` with a deadline, plus the io_ring and timer sources of
// `PORT_BIND`. A child creates a port and binds a far timer. Re-armed 100 ms ahead,
// that timer must be the next event, and not before its deadline. A wait
// with nothing armed must answer 0 at its deadline. An io_ring completion
// must be an event. The ring source is removed by its key.
//
// Canary (`--features portwait-timer-canary`, kernel): a timer bind answers 0
// and arms nothing, and the timer check reads `FAIL  P/the timer source fired`
// after the 5 s outer deadline.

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

// covers: SYS_PORT_WAIT good
// covers: PORT_BIND good
// covers: PORT_SRC_TIMER good
// covers: PORT_SRC_RING good
fn phase_p_client() -> ! {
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
    post(TAG_P_CLI, mask);
    sys::exit(0);
}

fn phase_p() {
    sys::println(b"[IPCTEST] P: multi-source port wait (timer, io_ring, deadline)");
    let mut child = None;
    let begin = || match start(ROLE_P_CLIENT, &[]) {
        Ok(c) => {
            child = Some(c);
            0
        }
        Err(e) => e,
    };
    runner::phase_p(begin, report, phase_p_events);
    if let Some(child) = child {
        child.expect_done(b"P/client ended on its own");
    }
}

fn phase_p_events() {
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

#[no_mangle]
pub extern "C" fn _start(_a0: usize, a1: sys::StartupWord) -> ! {
    sys::startup_init(a1);
    if let Some(role) = peers::role() {
        run_role(role);
    }
    sys::println(b"[IPCTEST] Starting - ring-3 IPC probe");
    expect_pos(b"0/root mailbox found", peers::open_mailbox());

    // The heartbeat, first, so every blocking accept below has a bound.
    let heartbeat = start_or_fail(b"0/start the heartbeat", ROLE_HEARTBEAT, &[]);
    expect_true(b"0/heartbeat child started", heartbeat.is_some(), 0);

    // Phase A runs last. A lost wake there hangs the caller, and a hang ends
    // the run: anything after it would print no verdict. The phases that
    // finish go first, so a wedged fast-IPC path costs one phase, not the
    // rest.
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
    write_notice::phase();
    phase_k_killed_waits();
    group::phase();
    phase_a_race();
    drop(heartbeat);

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
// Each child posts right before its wait, so the stop never meets one that
// is still starting: that one would end on its way to user mode and prove
// nothing about the wait.
//
// Canaries (the unfixed kernel read -1 for the waits it did not wake):
// `kill-wake-timer-only-canary` -> port=-1 accept=-1;
// `kill-reblock-canary` -> all four -1.

/// How long a killed child may take to be reaped.
const K_REAP_MS: u32 = 3_000;
/// How long the parent gives the child to block after its post.
const K_SETTLE_MS: u64 = 50;
/// Exit code when the wait returned before the kill. The child never
/// blocked, so that line proves nothing.
const K_NOT_BLOCKED: i32 = 0x33;

/// The waits, by role.
const K_WAITS: [fn(); 4] = [k_block_notify, k_block_port, k_block_accept, k_block_sleep];

fn phase_k_child(i: u32, wait: fn()) -> ! {
    post(TAG_K_BASE + i as u8, 1);
    wait();
    sys::exit(K_NOT_BLOCKED)
}

const K_NO_CHILD: isize = -2;
const K_STOP_REFUSED: isize = -3;

/// Start the child of wait `i`, force-kill it, and return the status it is
/// reaped with: -1 still blocked, else [`K_NO_CHILD`] or [`K_STOP_REFUSED`].
fn k_kill_blocked(i: u32) -> isize {
    let Ok(child) = start(ROLE_K_BASE + i, &[]) else { return K_NO_CHILD };
    if wait_tag(TAG_K_BASE + i as u8, WAIT_MS).is_none() {
        return K_NO_CHILD;
    }
    sys::sleep(K_SETTLE_MS);
    if !child.stop() {
        return K_STOP_REFUSED;
    }
    child.end(K_REAP_MS).map_or(-1, |st| st as isize)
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

// covers: SYS_FUTEX_WAIT death
// covers: SYS_PORT_WAIT death
// covers: SYS_IPC_ACCEPT death
fn phase_k_killed_waits() {
    let want = azos_abi::exit_note::ExitNote::Stopped { forced: true, reason: sys::StopReason::TEST }.code() as isize;
    let [notify, port, accept, sleep] = core::array::from_fn::<_, { K_WAITS.len() }, _>(|i| k_kill_blocked(i as u32));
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
