// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Threads, the stacks they run on, and anonymous pages with an owner.

use super::rings_ports_calls::{calls, closed, kernel, word};
use super::*;
use azos_abi::cap::{targets, CapError};
use azos_abi::error::Status;
use azos_abi::syscall_nr::{SYS_MO_UNMAP, SYS_THREAD_CREATE};

extern "C" fn no_entry(_: u64, _: u64, _: u64) -> ! {
    unreachable!()
}

/// A stack is one thread's until the kernel clears its word, which only a `start` names; a refused start leaves it free.
/// Mutants `stack-started-twice`, `stack-kept-after-refusal`, `create-names-its-word`.
#[test]
fn stack_starts_one_thread() {
    use azos_abi::call_error::ThreadError;
    use core::sync::atomic::{AtomicU32, Ordering};
    static STACK: thread::Stack<4096> = thread::Stack::new();
    let h = word::<targets::Thread>(5);
    kernel(&[-1, h as isize, h as isize, h as isize]);
    assert_eq!(thread::start(no_entry, &STACK, 7).err(), Some(ThreadError::Refused));
    assert!(STACK.is_free(), "a refused start keeps the stack");
    let _first = thread::start(no_entry, &STACK, 7).expect("started");
    assert!(!STACK.is_free());
    assert_eq!(thread::start(no_entry, &STACK, 8).err(), Some(ThreadError::Again));
    let c = calls();
    assert_eq!(c.len(), 2, "the second start reached the kernel");
    let ended = c[1].1[3] as *const AtomicU32;
    assert_eq!(c[1].1[1], ended as u64, "the word is past the top of the frames");
    // SAFETY: the word of the static above. The kernel clears it as the thread ends.
    unsafe { &*ended }.store(0, Ordering::Release);
    assert!(STACK.is_free() && thread::start(no_entry, &STACK, 9).is_ok());
    calls();
    static FULL: thread::Stack<4096> = thread::Stack::new();
    kernel(&[-(Status::TableFull as isize), h as isize]);
    assert_eq!(thread::start(no_entry, &FULL, 7).err(), Some(ThreadError::Cap(CapError::NoSpace)));
    assert!(FULL.is_free(), "a thread refused for want of a handle keeps the stack");
    calls();
    let own = Box::leak(Box::new(thread::Stack::<4096>::new()));
    assert!(thread::create(no_entry, own, 7).is_ok());
    assert_eq!(calls()[0].1[3], 0, "a stack given up for good has no word to clear");
}

/// Pages go back once, whole or cut, and lend a slice only while all of them take loads and stores.
/// Mutants `pages-kept-on-drop`, `pages-cut-overlaps`, `pages-lent-after-protect`, `pages-protect-past-end`.
#[test]
fn pages_go_back_once() {
    use azos_abi::call_error::MemError;
    use core::sync::atomic::{AtomicU8, Ordering};
    const AT: usize = 0x4000_0000;
    let page = page_size();
    let gone = |at: usize, bytes: usize| (SYS_MO_UNMAP, [0, at as u64, bytes as u64, 0, 0, 0]);
    kernel(&[AT as isize, 0, 0, 0]);
    let mut low = mem::pages(3 * page, mem::Prot::READ_WRITE).expect("mapped");
    for off in [0, 1, page + 1, 3 * page, usize::MAX] {
        assert!(low.split_off(off).is_none(), "{off:#x}");
    }
    let mut middle = low.split_off(page).expect("a page boundary");
    let high = middle.split_off(page).expect("a page boundary");
    assert_eq!((low.bytes(), middle.base(), middle.bytes(), high.base(), high.bytes()), (page, AT + page, page, AT + 2 * page, page));
    calls();
    assert_eq!(mem::unmap_pages(middle), Ok(()));
    drop(high);
    drop(low);
    assert_eq!(calls(), [gone(AT + page, page), gone(AT + 2 * page, page), gone(AT, page)]);

    let mut room = vec![0u8; 3 * page];
    let base = room.as_mut_ptr().wrapping_add(room.as_ptr().align_offset(page));
    kernel(&[base as isize, 0, 0, base as isize, 0]);
    let mut pages = mem::pages(2 * page, mem::Prot::READ_WRITE).expect("mapped");
    pages.slice().expect("open")[2 * page - 1] = 7;
    assert_eq!(pages.shared().and_then(|m| m.cells::<AtomicU8>(2 * page - 1, 1)).map(|c| c[0].load(Ordering::Relaxed)), Some(7));
    calls();
    for (off, len) in [(page, page + 1), (usize::MAX, 2)] {
        assert_eq!(mem::protect_pages(&mut pages, off, len, mem::Prot::READ), Err(MemError::Invalid));
    }
    assert!(calls().is_empty(), "refused before the trap");
    assert_eq!(mem::protect_pages(&mut pages, page, page, mem::Prot::READ), Ok(()));
    assert!(pages.slice().is_none(), "a page that takes no store was lent");
    drop(pages);
    assert!(mem::pages(page, mem::Prot::READ).expect("mapped").slice().is_none());
    assert_eq!(room[2 * page - 1 + (base as usize - room.as_ptr() as usize)], 7);
}

/// Pages of a file lend no slice, and two values side by side go back in one call. Mutants `pages-of-a-file-lent`, `pages-join-apart`,
/// `pages-join-short`, `pages-join-lent`.
#[test]
fn joined_pages_go_back() {
    const AT: usize = 0x4000_0000;
    let page = page_size();
    let gone = |at: usize, bytes: usize| (SYS_MO_UNMAP, [0, at as u64, bytes as u64, 0, 0, 0]);
    let file = word::<targets::File>(4);
    kernel(&[AT as isize, (AT + page) as isize, (AT + 3 * page) as isize, 0, 0]);
    let mut maps = [0, 1, 2].map(|p| mem::map_file(file, p * page as u64, page, mem::Prot::READ_WRITE).expect("mapped")).into_iter();
    let (mut low, high, far) = (maps.next().expect("low"), maps.next().expect("high"), maps.next().expect("far"));
    let asked: Vec<_> = calls().iter().map(|c| c.1[2..].to_vec()).collect();
    let words = |off: usize| vec![page as u64, off as u64, mem::Prot::READ_WRITE.bits(), mem::MapFlags::SHARED.bits()];
    assert_eq!(asked, [words(0), words(page), words(2 * page)]);
    assert!(low.slice().is_none(), "bytes others store to were lent");
    assert!(low.join(high).is_ok());
    let far = low.join(far).expect_err("a page between them");
    assert_eq!((low.bytes(), far.bytes()), (2 * page, page));
    drop(low);
    drop(far);
    assert_eq!(calls(), [gone(AT, 2 * page), gone(AT + 3 * page, page)]);

    kernel(&[AT as isize, (AT + page) as isize, 0]);
    let mut low = mem::pages(page, mem::Prot::READ_WRITE).expect("mapped");
    assert!(low.join(mem::pages(page, mem::Prot::READ_WRITE).expect("mapped")).is_ok());
    assert!(low.slice().is_none(), "one slice over two mappings");
}

/// The call's word, typed `Cap<Thread>`, closed once on drop. Mutant `thread-starts-at-base`. A failed create is its family's error and holds nothing.
#[test]
fn a_thread_create_holds_the_threads_handle() {
    use azos_abi::call_error::ThreadError;
    let h = word::<targets::Thread>(4);
    kernel(&[h as isize, -(Status::Again as isize), -(Status::TableFull as isize), -1]);
    let stack = || Box::leak(Box::new(thread::Stack::<4096>::new()));
    let own = stack();
    let top = &raw mut *own as u64 + 4096;
    assert_eq!(top % 16, 0);
    let t = thread::create(no_entry, own, 7).expect("started");
    assert_eq!(t.raw(), h);
    assert_eq!(thread::create(no_entry, stack(), 7).err(), Some(ThreadError::Again));
    assert_eq!(
        // SAFETY: the fake kernel starts no thread.
        unsafe { thread::create_with_tls(no_entry, 0x1000, 7, core::ptr::null_mut(), 0x50) }.err(),
        Some(ThreadError::Cap(CapError::NoSpace))
    );
    assert_eq!(thread::create(no_entry, stack(), 7).err(), Some(ThreadError::Refused));
    let c = calls();
    let entry: super::ThreadEntry = no_entry;
    assert_eq!(c[0], (SYS_THREAD_CREATE, [entry as usize as u64, top, 7, 0, 0, 0]), "the top of the stack it was given");
    assert_eq!(c[2].1[4], 0x50, "the thread pointer");
    assert!(closed().is_empty());
    drop(t);
    assert_eq!(closed(), vec![h], "closed once");
}
