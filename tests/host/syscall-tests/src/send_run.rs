// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// A socket send is one call: a datagram goes whole or is refused, a stream takes the buffer in 4 KiB steps and answers the count taken.

use super::harness::serial;
use crate::file_ops::IO_BOUNCE;
use azos_abi::error::Status;
use azos_arch_api::PagePerms;
use std::sync::Mutex;

const SLOT: usize = 53;
const BASE: usize = 0x0800_0000;
const PAGE: usize = 4096;
const FD: u64 = 5;
const THREE: usize = 3 * IO_BOUNCE + 17;

/// The stack under a stream send: takes what its window admits, one answer per step.
struct Stack {
    window: usize,
    /// Every step: the bytes it was given that the stack took, and whether it was the call's first.
    steps: Vec<(Vec<u8>, bool)>,
    after_step: Option<fn(usize)>,
}

static ST: Mutex<Stack> = Mutex::new(Stack { window: usize::MAX, steps: Vec::new(), after_step: None });

fn st() -> std::sync::MutexGuard<'static, Stack> {
    ST.lock().unwrap_or_else(|e| e.into_inner())
}

fn push(data: &[u8], first: bool) -> i64 {
    let (n, index, after) = {
        let mut s = st();
        let n = data.len().min(s.window);
        s.window -= n;
        s.steps.push((data[..n].to_vec(), first));
        (n, s.steps.len() - 1, s.after_step)
    };
    if let Some(f) = after { f(index); }
    n as i64
}

fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 7 + 3) as u8).collect()
}

struct Scene {
    tid: u32,
}

impl Drop for Scene {
    fn drop(&mut self) {
        azos_net::socket::socket_release_all(self.tid);
        azos_caps::cap::degraded_set(false);
        azos_sched::shim_set_task_killed(false);
        st().after_step = None;
    }
}

/// A ring-3 caller with `pages` mapped from `BASE`, the first bytes of them `data`.
fn scene(tid: u32, pages: usize, data: &[u8]) -> Scene {
    ipc_task_pool::shim_bind(tid, SLOT);
    azos_caps::cap_store::reset(tid);
    let pt = azos_mm::pmm::alloc_page().expect("arena exhausted").as_usize();
    for i in 0..pages {
        let p = azos_mm::pmm::alloc_page().expect("arena exhausted").as_usize();
        azos_mm::vmm::map(pt, BASE + i * PAGE, p, PagePerms::USER_RW).expect("map");
    }
    azos_sched::set_current_user_pt(pt);
    azos_sched::set_current_task_tid(tid);
    azos_sched::UserSlice::new(BASE as u64, data.len()).write_from(data).expect("user pages");
    *st() = Stack { window: usize::MAX, steps: Vec::new(), after_step: None };
    Scene { tid }
}

fn sent() -> Vec<u8> {
    st().steps.iter().flat_map(|s| s.0.clone()).collect()
}

fn run(total: usize, held: &mut dyn FnMut() -> bool) -> i64 {
    super::send_stream(FD, BASE as u64, total, held, &mut push)
}

#[test]
fn stream_send_takes_steps() {
    let _g = serial();
    let _s = scene(6701, 4, &pattern(THREE));
    assert_eq!(run(THREE, &mut || true), THREE as i64);
    let sizes: Vec<usize> = st().steps.iter().map(|s| s.0.len()).collect();
    assert_eq!(sizes, vec![IO_BOUNCE, IO_BOUNCE, IO_BOUNCE, 17]);
    assert_eq!(sent(), pattern(THREE));
    let firsts: Vec<bool> = st().steps.iter().map(|s| s.1).collect();
    assert_eq!(firsts, vec![true, false, false, false], "the peer is resolved once per call");
}

#[test]
fn window_ends_the_call() {
    let _g = serial();
    let _s = scene(6702, 4, &pattern(THREE));
    st().window = IO_BOUNCE + 904;
    assert_eq!(run(THREE, &mut || true), (IO_BOUNCE + 904) as i64, "the answer is the count the stack took");
    assert_eq!(sent(), pattern(THREE)[..IO_BOUNCE + 904]);
    assert_eq!(st().steps.len(), 2, "a short step ends the call");
}

#[test]
fn closed_window_answers_zero() {
    let _g = serial();
    let _s = scene(6703, 1, &pattern(100));
    st().window = 0;
    assert_eq!(run(100, &mut || true), 0);
}

#[test]
fn revoked_cap_ends_send() {
    let _g = serial();
    let _s = scene(6704, 4, &pattern(THREE));
    let mut asked = 0;
    let got = run(THREE, &mut || { asked += 1; asked < 2 });
    assert_eq!(got, 2 * IO_BOUNCE as i64, "the capability was asked again before each later step");
    assert_eq!(asked, 2);
}

#[test]
fn contained_send_stops() {
    let _g = serial();
    let _s = scene(6705, 4, &pattern(THREE));
    st().after_step = Some(|i| azos_caps::cap::degraded_set(i == 0));
    assert_eq!(run(THREE, &mut || true), IO_BOUNCE as i64, "containment armed between steps ended the send");
}

#[test]
fn stop_request_ends_send() {
    let _g = serial();
    let _s = scene(6706, 4, &pattern(THREE));
    st().after_step = Some(|i| if i == 1 { azos_sched::shim_set_task_killed(true) });
    assert_eq!(run(THREE, &mut || true), 2 * IO_BOUNCE as i64);
}

#[test]
fn send_yields_between_steps() {
    let _g = serial();
    let _s = scene(6707, 4, &pattern(THREE));
    azos_sched::shim_arm_yield();
    st().after_step = Some(|i| azos_sync::preempt::RESCHED.set(i == 0));
    assert_eq!(run(2 * IO_BOUNCE, &mut || true), 2 * IO_BOUNCE as i64);
    assert_eq!(azos_sched::shim_yields(), Some(1));
}

#[test]
fn fault_counts_prefix() {
    let _g = serial();
    let _s = scene(6708, 2, &pattern(2 * PAGE));
    assert_eq!(run(THREE, &mut || true), 2 * PAGE as i64, "the bytes before the unmapped page were sent");
    assert_eq!(sent(), pattern(2 * PAGE));
}

#[test]
fn first_fault_is_refused() {
    let _g = serial();
    let _s = scene(6709, 0, &[]);
    assert_eq!(run(100, &mut || true), azos_abi::error::Status::Fault.to_syscall_ret());
    assert!(st().steps.is_empty());
}

/// A UDP socket the caller owns, connected to its own address: a datagram sent on it comes back through loopback.
fn loopback(tid: u32, port: u16) -> (i32, [u8; 4]) {
    let me = [10, 0, 2, 15];
    azos_net::shim_fwd::arm(azos_net::shim_fwd::Fwd { ip: me, mask: [255, 255, 255, 0], ..Default::default() });
    let fd = azos_net::socket_create_owned(azos_abi::net::SocketKind::UDP4, tid);
    assert!(fd >= 0);
    assert_eq!(azos_net::socket_bind(fd, &azos_net::SockAddr::v4([0; 4], port)), 0);
    assert_eq!(azos_net::socket::socket_connect(fd, &azos_net::SockAddr::v4(me, port), 0), 0);
    (fd, me)
}

const FITS: usize = azos_net::ip::ETH_MTU - azos_net::ip::IP_HDR_MIN - 8;

#[test]
fn datagram_fits_whole() {
    let _g = serial();
    let s = scene(6710, 2, &pattern(FITS + 1));
    let (fd, _) = loopback(s.tid, 7781);
    let mut got = vec![0u8; FITS + 1];
    assert_eq!(super::sys_send_syscall(fd as u64, BASE as u64, FITS as u64, 0), FITS as i64);
    assert_eq!(azos_net::socket_recv(fd, &mut got), FITS as i32, "the datagram was cut on the way");
    assert_eq!(got[..FITS], pattern(FITS)[..]);
}

#[test]
fn long_datagram_refused() {
    let _g = serial();
    let s = scene(6711, 2, &pattern(FITS + 1));
    let (fd, _) = loopback(s.tid, 7782);
    let mut got = vec![0u8; FITS + 1];
    let refused = Status::MessageTooLong.to_syscall_ret();
    assert_eq!(super::sys_send_syscall(fd as u64, BASE as u64, (FITS + 1) as u64, 0), refused);
    assert_eq!(azos_net::socket_recv(fd, &mut got), -(Status::Again as i32), "a refused datagram reached the wire");
}

#[test]
fn sendto_whole_or_refused() {
    let _g = serial();
    let s = scene(6712, 2, &pattern(FITS + 1));
    let (fd, me) = loopback(s.tid, 7783);
    let addr = azos_abi::net::SockAddr::v4(me, 7783).to_bytes();
    let at = (BASE + PAGE + 64) as u64;
    azos_sched::UserSlice::new(at, addr.len()).write_from(&addr).expect("user pages");
    let mut got = vec![0u8; FITS + 1];
    let refused = Status::MessageTooLong.to_syscall_ret();
    assert_eq!(super::sys_sendto_syscall(fd as u64, BASE as u64, (FITS + 1) as u64, at), refused);
    assert_eq!(super::sys_sendto_syscall(fd as u64, BASE as u64, FITS as u64, at), FITS as i64);
    assert_eq!(azos_net::socket_recv(fd, &mut got), FITS as i32);
}

#[test]
fn empty_datagram_is_sent() {
    let _g = serial();
    let s = scene(6713, 1, &[]);
    let (fd, _) = loopback(s.tid, 7784);
    let mut got = [0u8; 8];
    assert_eq!(super::sys_send_syscall(fd as u64, 0, 0, 0), 0);
    assert_eq!(azos_net::socket_recv(fd, &mut got), 0, "an empty datagram is a message");
}

#[test]
fn cap_held_follows_the_cap() {
    use azos_abi::cap::CapPerms;
    use azos_caps::cap::targets::Socket;
    let _g = serial();
    let s = scene(6714, 1, &[]);
    let (fd, _) = loopback(s.tid, 7785);
    use super::harness::UserHandle;
    let raw = azos_caps::cap_store::grant::<Socket>(s.tid, CapPerms::WRITE, fd as u32).expect("a slot").raw().user_word(s.tid);
    let op = azos_abi::invoke::NODE_SEND;
    assert!(super::socket_cap_held(raw, fd as u64, CapPerms::WRITE, op));
    assert!(!super::socket_cap_held(raw, fd as u64 + 1, CapPerms::WRITE, op), "the handle names another socket");
    assert!(!super::socket_cap_held(raw, fd as u64, CapPerms::READ, op), "the handle holds no READ");
    assert_eq!(super::sys_close_typed(raw), 0);
    assert!(!super::socket_cap_held(raw, fd as u64, CapPerms::WRITE, op), "a closed handle still stood");
}

/// A kernel task sends its own memory in the same steps, and nothing from below the floor.
///
/// Mutant: `kernel-send-raw`.
#[test]
fn kernel_send_asks_floor() {
    let _g = serial();
    let _s = scene(6715, 0, &[]);
    azos_sched::set_current_user_pt(0);
    let own = pattern(THREE);
    let send = || super::send_stream(FD, own.as_ptr() as u64, own.len(), &mut || true, &mut push);
    assert_eq!(send(), THREE as i64);
    assert_eq!(sent(), own);
    azos_sched::shim_set_kernel_floor(usize::MAX);
    st().steps.clear();
    assert_eq!(send(), Status::Fault.to_syscall_ret());
    assert!(st().steps.is_empty(), "bytes below the floor reached the stack");
}

static FREE_IN_STEP: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static BILLED_IN_STEP: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// A step's bytes are in a frame of the page allocator, on the Domain's ledger while the call holds it and given back at its end:
/// none of them are on the calling task's stack.
///
/// Mutant: the bounce back on the stack (`[0u8; IO_BOUNCE]`). Canary `io-bounce-unbilled-canary`.
#[test]
fn a_send_s_bytes_are_in_a_billed_page_not_on_the_stack() {
    use azos_sched::domain::{self, KmemClass};
    use std::sync::atomic::Ordering::Relaxed;
    let _g = serial();
    let s = scene(6716, 2, &pattern(IO_BOUNCE + 17));
    let owner = domain::create().unwrap();
    azos_sched::shim_bind_domain(s.tid, owner);
    let before = azos_mm::pmm::free_pages();
    st().after_step = Some(|_| {
        FREE_IN_STEP.store(azos_mm::pmm::free_pages(), Relaxed);
        let key = azos_sched::scheduler::current_domain().unwrap();
        BILLED_IN_STEP.store(domain::kmem_used_limit(key, KmemClass::Bounce).2, Relaxed);
    });
    assert_eq!(run(IO_BOUNCE + 17, &mut || true), (IO_BOUNCE + 17) as i64);
    assert_eq!(sent(), pattern(IO_BOUNCE + 17));
    assert_eq!(FREE_IN_STEP.load(Relaxed), before - 1, "the step's bytes were not in a frame of their own");
    assert_eq!(BILLED_IN_STEP.load(Relaxed), azos_arch::PAGE_SIZE as u64, "the frame was on no ledger");
    assert_eq!(azos_mm::pmm::free_pages(), before, "the frame did not go back");
    assert_eq!(domain::kmem_used_limit(owner, KmemClass::Bounce).2, 0);
    azos_sched::shim_unbind_domain(s.tid);
    assert!(domain::leave(owner));
}

/// No frame for the bounce is `NoMemory` before the receive takes anything off the socket: the datagram is still there after.
#[test]
fn a_receive_without_a_frame_consumes_nothing() {
    let _g = serial();
    let s = scene(6717, 2, &pattern(64));
    let (fd, _) = loopback(s.tid, 7786);
    assert_eq!(super::sys_send_syscall(fd as u64, BASE as u64, 64, 0), 64);
    let at = (BASE + PAGE) as u64;
    let mut held = Vec::new();
    while let Ok(p) = azos_mm::pmm::alloc_page() {
        held.push(p);
    }
    azos_net::shim_arm_net_poll(true);
    let starved = super::sys_recv_syscall(fd as u64, at, 64, 0);
    for p in held {
        azos_mm::pmm::free_page(p);
    }
    let served = super::sys_recv_syscall(fd as u64, at, 64, 0);
    azos_net::shim_arm_net_poll(false);
    assert_eq!(starved, Status::NoMemory.to_syscall_ret());
    assert_eq!(served, 64, "the refused receive lost the datagram");
    let mut got = [0u8; 64];
    azos_sched::UserSlice::<u8>::new(at, 64).read_into(&mut got).expect("user pages");
    assert_eq!(got[..], pattern(64)[..]);
}
