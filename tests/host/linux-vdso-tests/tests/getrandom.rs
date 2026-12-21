// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use azos_abi::vdso::VDSO_RNG_READY;
use azos_linux_abi::{errno::{EINVAL, ENOSYS}, random::{GRND_INSECURE, GRND_NONBLOCK, GRND_RANDOM}};
use azos_linux_vdso::{chacha20_block, getrandom, ready_generation, VgetrandomState};
use std::{mem::size_of, ptr, sync::atomic::{AtomicU32, AtomicU64, Ordering}};

const SIZE: usize = size_of::<VgetrandomState>();
const FALLBACK: isize = -ENOSYS as isize;
const GEN: u64 = 0x100000001;

fn seed() -> VgetrandomState {
    VgetrandomState::seeded(&std::array::from_fn(|i| i as u8), GEN)
}

fn draw(state: &mut VgetrandomState, out: &mut [u8], flags: u32, status: impl FnMut() -> Option<u64>) -> isize {
    // SAFETY: the two exclusive borrows cover the entire state and output.
    unsafe { getrandom(out.as_mut_ptr(), out.len(), flags, state, SIZE, status) }
}

fn assert_wiped(state: &VgetrandomState) {
    const { assert!(SIZE == 32 + 32 + 3 * 8) }; // No padding bytes.
    // SAFETY: no active draw; the state consists entirely of initialized fields.
    let bytes = unsafe { std::slice::from_raw_parts(ptr::from_ref(state).cast::<u8>(), SIZE) };
    assert!(bytes.iter().all(|&b| b == 0));
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn rfc8439_block() {
    let nonce = [0, 0, 0, 9, 0, 0, 0, 0x4a, 0, 0, 0, 0];
    let block = chacha20_block(&std::array::from_fn(|i| i as u8), 1, &nonce);
    assert_eq!(hex(&block), "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e\
         d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e");
}

#[test]
fn rekeys_across_split_draws() {
    let mut state = seed();
    let mut out = [0; 96];
    let (a, b) = out.split_at_mut(7);
    assert_eq!(draw(&mut state, a, 0, || Some(GEN)), 7);
    assert_eq!(draw(&mut state, b, 0, || Some(GEN)), 89);
    // OpenSSL enc -chacha20, 64 zero bytes, zero IV, first half as next key.
    assert_eq!(hex(&out), "2b23cce7a26023ab3f0eef693ac87f64258235eab1f7a32dc22762a0485b410c\
         2d41a59c90e41a8e7a4dccaa1c46069983b1a333ce25719ec3437768ab57fa42\
         5fd844af20c38ddcd79cb934b6ac59c970ec0eea9efc46491e2da0e663d74bb5");
}

struct Page {
    generation: AtomicU64,
    flags: AtomicU32,
}

#[test]
fn changed_page_refuses_cached_bytes() {
    let page = Page { generation: AtomicU64::new(GEN), flags: AtomicU32::new(0) };
    let status = || ready_generation(&page.flags, &page.generation);
    let mut out = [0xa5; 1];
    let mut state = seed();
    assert_eq!(status(), None);
    page.flags.store(VDSO_RNG_READY, Ordering::Release);
    assert_eq!(draw(&mut state, &mut out, 0, status), 1);
    page.generation.fetch_add(1, Ordering::Release);
    out.fill(0xa5);
    assert_eq!(draw(&mut state, &mut out, 0, status), FALLBACK);
    assert_eq!(out, [0xa5]);
    assert_wiped(&state);
    assert_eq!(draw(&mut state, &mut out, 0, || Some(GEN)), FALLBACK);
}

#[test]
fn stale_seed_refused_before_refill() {
    let mut state = seed();
    assert_eq!(draw(&mut state, &mut [0; 1], 0, || Some(GEN + 1)), FALLBACK);
    assert_wiped(&state);
}

#[test]
fn restore_during_draw_erases_output() {
    let mut state = seed();
    let mut out = [0xa5; 70];
    let mut epochs = [GEN, GEN + 1].into_iter();
    assert_eq!(draw(&mut state, &mut out, 0, || epochs.next()), FALLBACK);
    assert_eq!(out, [0; 70]);
    assert_wiped(&state);
}

#[test]
fn zero_length_and_flags() {
    let mut state = seed();
    for flags in [0, GRND_NONBLOCK, GRND_RANDOM, GRND_INSECURE, GRND_NONBLOCK | GRND_RANDOM, GRND_NONBLOCK | GRND_INSECURE] {
        assert_eq!(draw(&mut state, &mut [], flags, || Some(GEN)), 0);
        assert_eq!(draw(&mut state, &mut [0; 1], flags, || Some(GEN)), 1);
        assert_eq!(draw(&mut state, &mut [], flags, || None), FALLBACK);
        assert_wiped(&state);
        state = seed();
    }
    for flags in [GRND_INSECURE | GRND_RANDOM, 8] {
        assert_eq!(draw(&mut state, &mut [], flags, || Some(GEN)), -EINVAL as isize);
    }
    assert_eq!(draw(&mut state, &mut [0; 1], GRND_INSECURE, || None), FALLBACK);
}

#[test]
fn opaque_storage_and_signal_reentry() {
    let mut state = seed();
    let p = ptr::from_mut(&mut state);
    let status = || Some(GEN);
    // SAFETY: invalid layouts are rejected before dereference. The nested draw
    // uses the same raw state pointer and a separate (empty) output.
    unsafe {
        for size in [SIZE - 1, SIZE + 1, usize::MAX] {
            assert_eq!(getrandom(ptr::null_mut(), 0, 0, p, size, status), FALLBACK);
        }
        let misaligned = p.cast::<u8>().add(1).cast();
        assert_eq!(getrandom(ptr::null_mut(), 0, 0, misaligned, SIZE, status), -EINVAL as isize);
        assert_eq!(getrandom(ptr::null_mut(), 0, 0, ptr::null_mut(), SIZE, status), FALLBACK);
        let mut out = [0; 1];
        assert_eq!(getrandom(out.as_mut_ptr(), 1, 0, p, SIZE, || {
            assert_eq!(getrandom(ptr::null_mut(), 0, 0, p, SIZE, status), FALLBACK);
            status()
        }), 1);
        assert_eq!(getrandom(ptr::null_mut(), 0, 0, p, SIZE, status), 0);
    }
}
