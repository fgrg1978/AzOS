// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// A user copy says why it failed: a bad address is `Fault`, a good one with no frame, no quota or a page taken back is not.

use super::harness::serial;
use azos_abi::error::Status;
use azos_arch::mmu::PAGE_SIZE;
use azos_sched::{UserError, UserPtr, UserSlice};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering::SeqCst};

const ANON: u64 = u64::MAX;
const RW: u64 = 3;
const BRK: u64 = 0x10_0000;
const NOWHERE: u64 = 0x7000_0000;

pub(super) fn space() -> usize {
    let old = azos_sched::current_user_pt();
    if old != 0 {
        azos_sched::shim_forget_space(old);
    }
    let pt = azos_mm::pmm::alloc_page().expect("arena exhausted").as_usize();
    azos_sched::shim_forget_space(pt);
    azos_sched::set_current_user_pt(pt);
    azos_sched::set_current_task_tid(1);
    azos_sched::shim_set_page_limit(0);
    azos_sched::shim_set_mem_locked(false);
    azos_sched::shim_set_sched_class(3);
    azos_sched::shim_set_brk(BRK);
    pt
}

/// `pages` reserved, none touched: the first address.
pub(super) fn reserve(pages: usize) -> usize {
    let base = sys_mmap(0, (pages * PAGE_SIZE) as u64, RW, 0, ANON, 0);
    assert!(base > 0, "mmap failed: {base}");
    base as usize
}

pub(super) fn done(pt: usize) {
    azos_sched::shim_forget_space(pt);
    azos_sched::set_current_user_pt(0);
}

/// Mutant: `copy-all-fault`.
#[test]
fn no_frame_is_no_fault() {
    let _g = serial();
    let (pt, base) = (space(), reserve(2));
    let at = base as u64;
    let mut held = Vec::new();
    while let Ok(p) = azos_mm::pmm::alloc_page() {
        held.push(p);
    }
    let mut b = [0u8; 8];
    let copies = [
        UserSlice::<u8>::new(at, 8).read_into(&mut b),
        UserSlice::<u8>::new(at, 8).write_from(&[1; 8]),
        UserSlice::<u8>::new(at, 8).prepare_write(),
        UserPtr::<u32>::new(at).cas(0, 1).map(|_| ()),
        crate::vdso_notify::futex_settle(at),
    ];
    let calls = [crate::vdso_notify::futex_precheck(at, 0).unwrap_err(), console_write_user(at, 8)];
    let mut paths = crate::name_lease::NameAndPath::empty();
    let names = (paths.copy(at), paths.copy_as(at, |_| -99));
    let (desc, version) = (azos_abi::ipc_msg::MsgDesc::default(), azos_abi::ipc_msg::MSG_VERSION);
    let after = crate::ipc_handlers::write_back_desc(at, &desc, version);
    let bad = (UserSlice::<u8>::new(NOWHERE, 8).read_into(&mut b), console_write_user(NOWHERE, 8));
    for p in held {
        azos_mm::pmm::free_page(p);
    }
    assert_eq!(copies, [Err(UserError::NoMemory); 5]);
    assert_eq!(calls, [Status::NoMemory.to_syscall_ret(); 2]);
    assert_eq!(after, Err(Status::Fault.to_syscall_ret()), "after the effect, never an answer that asks for the call again");
    assert_eq!(names, (Err(Status::NoMemory.to_syscall_ret()), Err(-99)), "a personality picks its own answer for the copy");
    assert_eq!(bad, (Err(UserError::Fault), Status::Fault.to_syscall_ret()), "a bad address is one with no memory left too");
    assert_eq!(UserSlice::<u8>::new(at, 8).write_from(&[1; 8]), Ok(()), "the same address once there is a frame");
    done(pt);
}

/// A Domain at its kernel-memory limit still writes a short console line: the bytes go through the stack, with no frame and no
/// charge. A longer write that gets no bounce page takes its short part.
///
/// Mutant: the short write asks for a bounce page too. Canary `console-short-bounced-canary`.
#[test]
fn a_short_console_write_needs_no_kernel_memory() {
    use azos_sched::domain::{self, KmemClass};
    let _g = serial();
    let (pt, base) = (space(), reserve(1));
    let at = base as u64;
    assert_eq!(UserSlice::<u8>::new(at, 600).write_from(&[b'x'; 600]), Ok(()));
    let owner = domain::create().expect("a Domain");
    azos_sched::shim_bind_domain(1, owner);
    domain::set_kmem_limit_kib(owner, 1);
    syscall_test_drivers::shim_fwd::arm(syscall_test_drivers::shim_fwd::Fwd::default());
    let (short, long) = (console_write_user(at, 40), console_write_user(at, 600));
    let log = syscall_test_drivers::shim_fwd::disarm().map(|f| f.log).unwrap_or_default();
    let billed = domain::kmem_used_limit(owner, KmemClass::Bounce).2;
    azos_sched::shim_unbind_domain(1);
    assert!(domain::leave(owner));
    done(pt);
    assert_eq!(short, 40, "a short line at the limit was refused");
    assert_eq!(long, crate::io_bounce::CONSOLE_SHORT as i64, "a long write with no page took nothing");
    let line = |n: usize| format!("console_write_ring3 {:?}", &[b'x'; 600][..n]);
    assert_eq!(log, [line(40), line(crate::io_bounce::CONSOLE_SHORT)], "the bytes that reached the console");
    assert_eq!(billed, 0);
}

/// A ring whose owner is gone or in no Domain gets no bounce page: a page on no ledger would be kernel memory nobody pays for. The
/// same owner in a Domain gets one, on that Domain's ledger.
///
/// Mutant: `for_ring` charges `domain::NONE`, which every ledger lets through. Canary `io-bounce-ownerless-canary`.
#[test]
fn a_ring_owner_in_no_domain_gets_no_bounce_page() {
    use azos_sched::domain::{self, KmemClass};
    const OWNER: u32 = 0x7c23_0001;
    let _g = serial();
    azos_sched::shim_unbind_domain(OWNER);
    let ownerless = crate::io_bounce::IoBounce::for_ring(OWNER).err();
    let owner = domain::create().expect("a Domain");
    azos_sched::shim_bind_domain(OWNER, owner);
    let page = crate::io_bounce::IoBounce::for_ring(OWNER);
    let (served, billed) = (page.is_ok(), domain::kmem_used_limit(owner, KmemClass::Bounce).2);
    drop(page);
    azos_sched::shim_unbind_domain(OWNER);
    assert!(domain::leave(owner));
    assert_eq!(ownerless, Some(Status::Denied), "an owner in no Domain got a page");
    assert!(served, "an owner in a Domain got no page");
    assert_eq!(billed, PAGE_SIZE as u64, "the page was not on the owner's ledger");
}

/// As the second page comes in the first one goes, and it goes again each time it comes back.
fn lose_the_first() {
    if (1..64).contains(&EVICTIONS.fetch_add(1, SeqCst)) {
        azos_mm::vmm::unmap(azos_sched::current_user_pt(), EVICT.load(SeqCst));
    }
}

/// A datagram that was taken off its socket and cannot be copied out is a `Fault`: any answer that asks for the call again would find
/// nothing to read. The task has a stop pending, which ends the copy. The console's input goes by the same rule.
#[test]
fn taken_bytes_answer_fault() {
    let _g = serial();
    let _w = super::socket_window::Window::open();
    let me = [10, 0, 2, 15];
    let (pt, base) = (space(), reserve(6));
    let made = |port| {
        let fd = azos_net::socket_create_owned(azos_abi::net::SocketKind::UDP4, 1);
        assert_eq!(azos_net::socket_bind(fd, &azos_net::socket::SockAddr::v4([0; 4], port)), 0);
        fd
    };
    let (fd, from) = (made(7831), made(7832));
    let lost = |first: usize, call: &dyn Fn() -> i64| {
        assert_eq!(azos_net::socket::socket_sendto(from, b"data", &azos_net::socket::SockAddr::v4(me, 7831)), 4);
        EVICT.store(first, SeqCst);
        EVICTIONS.store(0, SeqCst);
        super::name_lease_tests::stopping(true);
        azos_mm::pager::shim_set_published_hook(Some(lose_the_first));
        let r = call();
        azos_mm::pager::shim_set_published_hook(None);
        super::name_lease_tests::stopping(false);
        assert_eq!(EVICTIONS.load(SeqCst), 3, "both pages were ready before the datagram was taken, and the copy lost the first");
        assert_eq!(azos_net::socket_recv(fd, &mut [0; 8]), -(Status::Again as i32), "it is taken");
        r
    };
    let fault = Status::Fault.to_syscall_ret();
    let next_page = PAGE_SIZE as u64 + 8;
    let (a, b) = (base, base + 2 * PAGE_SIZE);
    assert_eq!(lost(a, &|| super::sys_recv_syscall(fd as u64, a as u64 + PAGE_SIZE as u64 - 8, 16, 0)), fault);
    assert_eq!(lost(b, &|| super::sys_recvfrom_syscall(fd as u64, b as u64, 8, b as u64 + next_page)), fault);
    done(pt);

    let console = include_str!("../../../../crates/core/syscall/src/ushell.rs");
    let taken = console.split_once("uart::rx_read(").expect("the console is read").1;
    assert!(taken.split_once("break").unwrap().1.starts_with(" crate::handlers::after_effect(written)"));
}

static EVICT: AtomicUsize = AtomicUsize::new(0);
static EVICTIONS: AtomicU32 = AtomicU32::new(0);

fn take_the_leaf_once() {
    if EVICTIONS.fetch_add(1, SeqCst) == 0 {
        azos_mm::vmm::unmap(azos_sched::current_user_pt(), EVICT.load(SeqCst));
    }
}

/// The page goes as soon as its fault has brought it in, as one the reclaimer takes does. Ring 3 would fault again.
///
/// Mutant: `copy-lost-page-faults`.
#[test]
fn lost_page_is_no_fault() {
    let _g = serial();
    let (pt, base) = (space(), reserve(1));
    EVICT.store(base, SeqCst);
    EVICTIONS.store(0, SeqCst);
    azos_mm::pager::shim_set_published_hook(Some(take_the_leaf_once));
    let r = UserPtr::<u32>::new(base as u64).write(&7);
    azos_mm::pager::shim_set_published_hook(None);
    assert_eq!((r, EVICTIONS.load(SeqCst)), (Ok(()), 2), "brought in twice, written once");
    assert_eq!(UserPtr::<u32>::new(base as u64).read(), Ok(7));
    done(pt);
}

fn take_the_leaf_often() {
    if EVICTIONS.fetch_add(1, SeqCst) < 64 {
        azos_mm::vmm::unmap(azos_sched::current_user_pt(), EVICT.load(SeqCst));
    }
}

/// A page the reclaimer keeps taking back holds the copy only until the task is told to stop. A page that stays in is copied all the same.
///
/// Mutant: `copy-retry-ignores-stop`.
#[test]
fn a_stop_ends_the_retry() {
    let _g = serial();
    let (pt, base) = (space(), reserve(1));
    EVICT.store(base, SeqCst);
    EVICTIONS.store(0, SeqCst);
    super::name_lease_tests::stopping(true);
    azos_mm::pager::shim_set_published_hook(Some(take_the_leaf_often));
    let r = UserPtr::<u32>::new(base as u64).write(&7);
    azos_mm::pager::shim_set_published_hook(None);
    let kept = UserPtr::<u32>::new(base as u64).write(&8);
    super::name_lease_tests::stopping(false);
    assert_eq!((r, EVICTIONS.load(SeqCst)), (Err(UserError::Interrupted), 1), "brought in once, then the stop");
    assert_eq!(kept, Ok(()), "a stop pending is no reason to refuse a page that stays");
    assert_eq!(UserError::Interrupted.to_syscall_ret(), Status::Interrupted.to_syscall_ret());
    done(pt);
}

/// A reader gets what the writer declared and zero past it, never the bytes beyond.
///
/// Mutants: `prefix-reads-past-len`, `prefix-tail-not-zero`.
#[test]
fn prefix_stops_at_length() {
    let _g = serial();
    let (pt, base) = (space(), reserve(1));
    assert_eq!(UserSlice::<u8>::new(base as u64, 16).write_from(&[0x5a; 16]), Ok(()));
    let mut want = [0u8; 16];
    want[..5].fill(0x5a);
    assert_eq!(UserPtr::<[u8; 16]>::new(base as u64).read_prefix(5), Ok(want));
    assert_eq!(UserPtr::<[u8; 16]>::new(base as u64).read_prefix(64), Ok([0x5a; 16]), "at most the value");
    done(pt);
}

/// A length past the value writes the value and nothing after it.
///
/// Mutant: `kernel-end-unclamped`.
#[test]
fn prefix_writes_only_value() {
    let _g = serial();
    let (pt, base) = (space(), reserve(1));
    let more = [[0x5a; 16]; 4];
    assert_eq!(UserPtr::<[u8; 16]>::new(base as u64).write_prefix(&more[0], 64), Ok(()));
    let mut there = [0xff; 64];
    assert_eq!(UserSlice::<u8>::new(base as u64, 64).read_into(&mut there), Ok(()));
    assert_eq!((&there[..16], &there[16..]), (&[0x5a; 16][..], &[0; 48][..]));
    done(pt);
}

/// An image's bytes cross pages and reach a page no program could write.
#[test]
fn image_bytes_reach_text() {
    let _g = serial();
    let (pt, base) = (space(), reserve(1));
    let va = base + 0x20_0000;
    for (i, perms) in [azos_arch_api::PagePerms::USER_RX, azos_arch_api::PagePerms::USER_RW].into_iter().enumerate() {
        let f = azos_mm::pmm::alloc_page().expect("arena").as_usize();
        azos_mm::vmm::map(pt, va + i * PAGE_SIZE, f, perms).expect("map");
    }
    let (at, bytes) = (va + PAGE_SIZE - 5, *b"across a page");
    let mut back = [0u8; 13];
    assert_eq!(azos_mm::uaccess::fill_segment(pt, at, &bytes), Some(()));
    assert_eq!(azos_mm::uaccess::image_read(pt, at, &mut back), Ok(()));
    assert_eq!(back, bytes);
    assert_eq!(UserSlice::<u8>::new(at as u64, 13).write_from(&bytes), Err(UserError::Fault), "the program may not");
    assert_eq!(azos_mm::uaccess::fill_segment(pt, va + 2 * PAGE_SIZE - 4, &bytes), None, "past the image");
    done(pt);
}
