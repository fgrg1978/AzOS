// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `make sdk` publishes Kconfig as `AZOS_<SYMBOL>` for this build.

const fn num(s: &str) -> usize {
    let b = s.as_bytes();
    assert!(!b.is_empty(), "empty number");
    let mut v = 0usize;
    let mut i = 0;
    while i < b.len() {
        assert!(b[i] >= b'0' && b[i] <= b'9', "not a decimal number");
        v = v * 10 + (b[i] - b'0') as usize;
        i += 1;
    }
    v
}

const fn flag(s: &str) -> bool {
    let b = s.as_bytes();
    assert!(b.len() == 1 && (b[0] == b'0' || b[0] == b'1'), "not a 0/1 flag");
    b[0] == b'1'
}

pub use azos_abi::vdso::PAGE_FLOOR as PAGE_SIZE;

pub const USER_ALLOC_QUARANTINE_KB: usize = num(env!("AZOS_USER_ALLOC_QUARANTINE_KB"));
pub const USER_ALLOC_QUARANTINE_SLOTS: usize = num(env!("AZOS_USER_ALLOC_QUARANTINE_SLOTS"));
pub const USER_ALLOC_BLOCK_KB: usize = num(env!("AZOS_USER_ALLOC_BLOCK_KB"));
pub const USER_ALLOC_THREAD_CACHE_KB: usize = num(env!("AZOS_USER_ALLOC_THREAD_CACHE_KB"));
pub const USER_ALLOC_MAX_MAPS: usize = num(env!("AZOS_USER_ALLOC_MAX_MAPS"));
pub const USER_ALLOC_RANDOMIZE: bool = flag(env!("AZOS_USER_ALLOC_RANDOMIZE"));
pub const USER_ALLOC_SEED_REQUIRED: bool = flag(env!("AZOS_USER_ALLOC_SEED_REQUIRED"));
pub const USER_ALLOC_POISON_FREED: bool = flag(env!("AZOS_USER_ALLOC_POISON_FREED"));
pub const ENTROPY_UNSEEDED_FAIL_CLOSED: bool = flag(env!("AZOS_ENTROPY_UNSEEDED_FAIL_CLOSED"));
pub const ENTROPY_UNSEEDED_WAIT_MS: usize = num(env!("AZOS_ENTROPY_UNSEEDED_WAIT_MS"));
/// Largest stack an image may ask for, in KiB: how far below its entry stack pointer the main thread's stack can reach.
pub const USER_STACK_MAX_KB: usize = num(env!("AZOS_USER_STACK_MAX_KB"));
/// Default stack, in KiB, when `std` starts a thread with no `stack_size`.
pub const SDK_THREAD_STACK_KB: usize = num(env!("AZOS_SDK_THREAD_STACK_KB"));
