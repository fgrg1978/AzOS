// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// The native futex calls' edge (`vdso_notify::sys_futex_wait` / `_wake`):
// which key a word gets and what is refused before the table is asked. The
// table (`futex_table.rs`) is proved by its own tests; the cross-address-space
// meeting of a shm word is proved in ring 3 (IPCTEST phase R), because it
// needs two page tables and a real region mapped in both.
//
// The caller is a kernel task (`user_pt == 0`): the shim's `copy_from_user`
// then reads the host address itself, so a host `AtomicU32` is a readable
// "user word". An unreadable word needs a page table this crate does not
// build; ring 3 covers it (`R/futex wake (unmapped) [Fault]`).

use super::harness::serial;
use azos_sched::futex::{shim_set_wake_answer, shim_take_calls, Call, Key};
use core::sync::atomic::AtomicU32;

const TID: u32 = 0x6B00_0001;

fn caller() {
    azos_sched::set_current_task_tid(TID);
    azos_sched::set_current_proc_tid(0);
    azos_sched::set_current_user_pt(0);
    shim_take_calls();
}

/// A word the shim can read, 4-aligned (an `AtomicU32` is).
fn word(v: u32) -> &'static AtomicU32 {
    Box::leak(Box::new(AtomicU32::new(v)))
}

#[test]
fn a_misaligned_word_is_einval_before_the_table_is_asked() {
    let _g = serial();
    caller();
    let w = word(1);
    let a = w as *const AtomicU32 as u64;
    assert_eq!(crate::vdso_notify::sys_futex_wait(a + 1, 1, 0), -(azos_abi::error::Status::Invalid as i64));
    assert_eq!(crate::vdso_notify::sys_futex_wake(a + 2, 1), -(azos_abi::error::Status::Invalid as i64));
    assert!(shim_take_calls().is_empty(), "a misaligned word reached the futex table");
}

/// A word in no shm region the caller maps is keyed by the PROCESS: the
/// threads of one process meet on it, nobody else does.
#[test]
fn a_word_outside_every_region_is_keyed_by_the_process() {
    let _g = serial();
    caller();
    azos_sched::set_current_proc_tid(0x6B00_00FF);
    let w = word(5);
    let a = w as *const AtomicU32 as u64;
    shim_set_wake_answer(3);
    assert_eq!(crate::vdso_notify::sys_futex_wake(a, 2), 3, "the wake answers how many the table woke");
    assert_eq!(crate::vdso_notify::sys_futex_wait(a, 5, 0), 0);
    let key = Key::Private { domain: 0x6B00_00FF, addr: a };
    assert_eq!(
        shim_take_calls(),
        vec![
            Call { is_wait: false, key, arg: 2, deadline: None },
            Call { is_wait: true, key, arg: 5, deadline: None },
        ]
    );
    shim_set_wake_answer(0);
}

/// `expected` is the word's value as the sleeper last saw it; one that differs
/// is `Again` and nothing blocks (answered by the wait's first read, before
/// the table is asked). A timeout of 0 is no timeout; any other is a deadline
/// in the future.
#[test]
fn a_wait_on_a_word_that_differs_is_eagain_and_a_timeout_makes_a_deadline() {
    let _g = serial();
    caller();
    let w = word(9);
    let a = w as *const AtomicU32 as u64;
    assert_eq!(crate::vdso_notify::sys_futex_wait(a, 8, 0), -(azos_abi::error::Status::Again as i64));
    assert!(shim_take_calls().is_empty(), "a word that differs reached the futex table");
    assert_eq!(crate::vdso_notify::sys_futex_wait(a, 9, 0), 0);
    assert_eq!(crate::vdso_notify::sys_futex_wait(a, 9, 1_000_000), 0);
    let calls = shim_take_calls();
    assert_eq!(calls[0].deadline, None, "timeout 0 is no deadline");
    assert!(calls[1].deadline.is_some(), "a timeout made no deadline");
}

/// `expected` is the low 32 bits of `a1`; the high 32 bits are the operation
/// (`FUTEX_OP_*`): 0 is the plain wait, an unknown one is `Unsupported` before
/// the word is read.
///
/// **Canary.** `futex-unknown-op-invalid-canary`: the unknown one is `Invalid`.
#[test]
fn expected_is_the_low_32_bits_and_the_high_ones_are_the_operation() {
    let _g = serial();
    caller();
    let w = word(7);
    let a = w as *const AtomicU32 as u64;
    assert_eq!(crate::vdso_notify::sys_futex_wait(a, 7, 0), 0);
    assert_eq!(shim_take_calls()[0].arg, 7);
    assert_eq!(crate::vdso_notify::sys_futex_wait(a, (9u64 << 32) | 7, 0), -(azos_abi::error::Status::Unsupported as i64));
    assert_eq!(crate::vdso_notify::sys_futex_wake(a, 9u64 << 32), -(azos_abi::error::Status::Unsupported as i64));
    assert!(shim_take_calls().is_empty(), "an unknown operation reached the table");
}

/// The point of the whole surface: a word of a shm region is keyed by (region,
/// offset), not by an address and not by the process, so two tasks that map
/// the region at DIFFERENT addresses meet on one key. A wait reads the word
/// once through the user's mapping (a word that differs is answered there,
/// before the table), then decides on the kernel's view of the page (the
/// region's), from the look that gives the key.
#[test]
fn a_word_of_a_mapped_region_has_the_same_key_for_every_mapper() {
    use azos_ipc::memobj::{
        memobj_acquire_ref, memobj_create_ref, memobj_note_mapping_ref, memobj_page_phys_ref, memobj_release_all,
        MapAccess, MemPerms,
    };
    const OTHER: u32 = 0x6B00_0002;
    const VA_A: usize = 0x4000_0000;
    const VA_B: usize = 0x5000_0000;
    let _g = serial();
    caller();
    let r = memobj_create_ref(TID, 1, MemPerms::ReadWrite).expect("create a region");
    assert!(memobj_acquire_ref(OTHER, r).is_ok(), "the second task takes a reference");
    assert_eq!(memobj_note_mapping_ref(TID, r, azos_sched::shim_space(0x1000), VA_A, 1, MapAccess::RW), Ok(true));
    assert_eq!(memobj_note_mapping_ref(OTHER, r, azos_sched::shim_space(0x1000), VA_B, 1, MapAccess::RW), Ok(true));
    let key = Key::Shared { obj: r, offset: 8 };

    azos_sched::set_current_task_tid(TID);
    azos_sched::set_current_proc_tid(0);
    assert_eq!(crate::vdso_notify::sys_futex_wake((VA_A + 8) as u64, 1), 0);
    azos_sched::set_current_task_tid(OTHER);
    // The second mapper's page table maps its address to the region's frame.
    let pt = azos_mm::pmm::alloc_page().expect("a page-table root").as_usize();
    let frame = memobj_page_phys_ref(r, 0).expect("live").expect("a frame");
    azos_mm::vmm::map(pt, VA_B, frame, azos_arch_api::PagePerms::USER_RW).expect("map");
    azos_sched::set_current_user_pt(pt);
    // The (zeroed) word: 0 holds (the look under the table decides, through
    // the region), 1 differs (answered by the first read: no table call).
    assert_eq!(crate::vdso_notify::sys_futex_wait((VA_B + 8) as u64, 0, 0), 0);
    assert_eq!(crate::vdso_notify::sys_futex_wait((VA_B + 8) as u64, 1, 0), -(azos_abi::error::Status::Again as i64));
    azos_mm::vmm::unmap(pt, VA_B);
    azos_sched::set_current_user_pt(0);
    // A mapped word is never private: no key names the process or an address.
    assert_eq!(
        shim_take_calls(),
        vec![Call { is_wait: false, key, arg: 1, deadline: None }, Call { is_wait: true, key, arg: 0, deadline: None }],
        "the two mappers, at different addresses, did not meet on one key"
    );
    memobj_release_all(TID);
    memobj_release_all(OTHER);
}

/// A native PI call names its words: the native names, or with
/// `FUTEX_PI_FOREIGN` the ones threads gave themselves; any other flag is
/// refused before the table. A word of a shm region is refused too: a name
/// means a thread only in the process that wrote it, and another process
/// maps the region.
///
/// **Canary.** `pi-native-shared-canary`: the region's word reaches the PI
/// table, keyed like a word of the process.
#[test]
fn a_native_pi_call_names_its_words_and_refuses_a_shared_word() {
    use azos_abi::syscall_nr::{FUTEX_OP_PI_LOCK, FUTEX_OP_PI_TRYLOCK, FUTEX_OP_PI_UNLOCK, FUTEX_PI_FOREIGN};
    use azos_ipc::memobj::{memobj_create_ref, memobj_note_mapping_ref, memobj_release_all, MapAccess, MemPerms};
    use azos_sync::pi_futex::{shim_take_pi_calls, Names};
    const VA: usize = 0x4000_0000;
    let invalid = -(azos_abi::error::Status::Invalid as i64);
    let _g = serial();
    caller();
    shim_take_pi_calls();
    let w = word(0);
    let a = w as *const AtomicU32 as u64;
    let _ = crate::vdso_notify::sys_futex_wait(a, FUTEX_OP_PI_LOCK << 32, 0);
    let _ = crate::vdso_notify::sys_futex_wait(a, FUTEX_OP_PI_TRYLOCK << 32 | u64::from(FUTEX_PI_FOREIGN), 0);
    let _ = crate::vdso_notify::sys_futex_wake(a, FUTEX_OP_PI_UNLOCK << 32 | u64::from(FUTEX_PI_FOREIGN));
    assert_eq!(shim_take_pi_calls(), vec![(a, Names::Native), (a, Names::Foreign), (a, Names::Foreign)]);
    assert_eq!(crate::vdso_notify::sys_futex_wait(a, FUTEX_OP_PI_LOCK << 32 | 2, 0), invalid, "an unknown flag");
    assert_eq!(crate::vdso_notify::sys_futex_wake(a, FUTEX_OP_PI_UNLOCK << 32 | 4), invalid, "an unknown flag");

    let r = memobj_create_ref(TID, 1, MemPerms::ReadWrite).expect("create a region");
    assert_eq!(memobj_note_mapping_ref(TID, r, azos_sched::shim_space(0x1000), VA, 1, MapAccess::RW), Ok(true));
    let shared = (VA + 8) as u64;
    assert_eq!(crate::vdso_notify::sys_futex_wait(shared, FUTEX_OP_PI_LOCK << 32, 0), invalid, "a shm word");
    assert_eq!(crate::vdso_notify::sys_futex_wake(shared, FUTEX_OP_PI_UNLOCK << 32), invalid, "a shm word");
    assert!(shim_take_pi_calls().is_empty(), "a shm word reached the PI table");
    assert!(shim_take_calls().is_empty());
    memobj_release_all(TID);
}

/// `FUTEX_OP_PI_NAME` names the calling thread, with nothing else: a nonzero
/// address or a name past the owner field is `Invalid`.
///
/// **Canary.** `pi-name-unset-canary`: the call answers 0 and names nobody.
#[test]
fn pi_name_names_the_calling_thread() {
    use azos_abi::syscall_nr::FUTEX_OP_PI_NAME;
    use azos_sync::pi_names::shim_take_named;
    let invalid = -(azos_abi::error::Status::Invalid as i64);
    let _g = serial();
    caller();
    // The caller has a scheduler slot (its TID, in the shim).
    azos_sched::shim_bind_domain(TID, 1);
    shim_take_named();
    assert_eq!(crate::vdso_notify::sys_futex_wake(0, FUTEX_OP_PI_NAME << 32 | 501), 0);
    assert_eq!(crate::vdso_notify::sys_futex_wake(0, FUTEX_OP_PI_NAME << 32), 0, "0 drops the name");
    assert_eq!(crate::vdso_notify::sys_futex_wake(0x1000, FUTEX_OP_PI_NAME << 32 | 501), invalid);
    assert_eq!(crate::vdso_notify::sys_futex_wake(0, FUTEX_OP_PI_NAME << 32 | 0x4000_0000), invalid);
    let me = azos_sched::current_task_slot().expect("a slot").0 as u32;
    assert_eq!(shim_take_named(), vec![(me, 501), (me, 0)]);
    assert!(shim_take_calls().is_empty());
    azos_sched::shim_unbind_domain(TID);
}
