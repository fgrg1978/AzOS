// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! P-256 ECDH known answer (RFC 5903 section 8.1), the refusals of `azos_ecdh::agree`, and the copies of the secret it erases.
//! Canary: `--features canary-no-stack-scrub` turns `no_secret_bytes_survive_agree` red.

mod common;
use azos_ecdh::{agree, Agreement, Refused, STACK_SCRUB_BYTES};
use common::{hex, unhex};

#[path = "common/stack_probe.rs"]
mod stack_probe;
use stack_probe::{below, depth, paint, sp, window_top, GAP, WINDOW};

const I: &str = "c88f01f510d9ac3f70a292daa2316de544e9aab8afe84049c62a9c57862d1433";
const GIX: &str = "dad0b65394221cf9b051e1feca5787d098dfe637fc90b9ef945d0c3772581180";
const GIY: &str = "5271a0461cdb8252d61f1c456fa3e59ab1f45b33accf5f58389e0577b8990bb3";
const GRX: &str = "d12dfb5289c8d4f81208b70270398c342296970a0bccb74c736fc7554494bf63";
const GRY: &str = "56fbf3ca366cc23e8157854c13c58d6aac23f046ada30f8353e74f33039872ab";
const SHARED: &str = "d6840f6b42f6edafd13116e0e12565202fef8e9ece7dce03812464d04b9442de";

fn arr<const N: usize>(s: &str) -> [u8; N] {
    unhex(s).try_into().unwrap()
}

fn peer(x: &str, y: &str) -> [u8; 65] {
    arr(&["04", x, y].concat())
}

fn refused(scalar: &[u8; 32], peer: &[u8; 65]) -> Option<Refused> {
    agree(scalar, peer, &mut Agreement::new()).err()
}

#[test]
fn rfc5903_p256_agreement() {
    let mut a = Agreement::new();
    agree(&arr(I), &peer(GRX, GRY), &mut a).unwrap();
    assert_eq!(hex(&a.public_x), GIX);
    assert_eq!(hex(&a.public_y), GIY);
    assert_eq!(hex(&a.peer_x), GRX);
    assert_eq!(hex(a.shared_x()), SHARED);
}

#[test]
fn scalar_out_of_range_refused() {
    let p = peer(GRX, GRY);
    assert_eq!(refused(&[0; 32], &p), Some(Refused::Scalar));
    assert_eq!(refused(&[0xff; 32], &p), Some(Refused::Scalar));
}

#[test]
fn bad_peer_point_refused() {
    let mut off = peer(GRX, GRY);
    off[64] ^= 1;
    assert_eq!(refused(&arr(I), &off), Some(Refused::Peer));
    let mut tagged = peer(GRX, GRY);
    tagged[0] = 0x02;
    assert_eq!(refused(&arr(I), &tagged), Some(Refused::Peer));
    assert_eq!(refused(&arr(I), &[0; 65]), Some(Refused::Peer));
}

/// An agreement refused into a value that held an earlier one leaves nothing of it.
#[test]
fn a_refusal_leaves_no_earlier_secret() {
    let mut a = Agreement::new();
    agree(&arr(I), &peer(GRX, GRY), &mut a).unwrap();
    let mut off = peer(GRX, GRY);
    off[64] ^= 1;
    assert_eq!(agree(&arr(I), &off, &mut a), Err(Refused::Peer));
    assert_eq!((a.shared_x(), &a.public_x, &a.peer_x), (&[0; 32], &[0; 32], &[0; 32]));
}

/// Dropping an agreement zeroes its secret where it lay.
#[test]
fn a_dropped_agreement_leaves_no_secret() {
    let mut slot = core::mem::MaybeUninit::new(Agreement::new());
    // SAFETY: `slot` was initialised just above and is dropped once, below.
    agree(&arr(I), &peer(GRX, GRY), unsafe { slot.assume_init_mut() }).unwrap();
    // SAFETY: the value is initialised; it is not used as an `Agreement` after this.
    unsafe { slot.assume_init_drop() };
    let shared: [u8; 32] = arr(SHARED);
    // SAFETY: `Agreement` is four byte arrays: its memory stays readable bytes after its drop, and `slot` is live.
    let bytes = unsafe { core::slice::from_raw_parts(slot.as_ptr().cast::<u8>(), core::mem::size_of::<Agreement>()) };
    assert!(!bytes.windows(32).any(|w| w == shared), "the shared x survived the drop");
}

/// Any 8 bytes of `secret`, in its order or reversed (the limbs of p256's field and scalar types), in the window below the caller.
#[inline(never)]
fn left_on_stack(secret: &[u8; 32]) -> bool {
    let top = window_top(sp());
    // SAFETY: below the stack pointer, inside the thread's stack mapping (as in `stack_probe::paint`).
    let window = unsafe { core::slice::from_raw_parts((top - WINDOW) as *const u8, WINDOW) };
    let mut reversed = *secret;
    reversed.reverse();
    [secret, &reversed].iter().any(|s| s.chunks_exact(8).any(|c| window.windows(8).any(|w| w == c)))
}

#[test]
#[cfg_attr(debug_assertions, ignore = "an unoptimised build's frames are not the kernel's; the gate runs --release")]
fn the_scrub_covers_agree() {
    let (scalar, p) = (arr(I), peer(GRX, GRY));
    let mut a = Agreement::new();
    paint();
    below(|| agree(&scalar, &p, &mut a)).unwrap();
    let d = depth();
    assert!(d + GAP <= STACK_SCRUB_BYTES + 1024 + 320, "agree reached {d} bytes below the caller, past its {STACK_SCRUB_BYTES}-byte scrub");
}

#[test]
#[cfg_attr(debug_assertions, ignore = "an unoptimised build's frames are not the kernel's; the gate runs --release")]
fn no_secret_bytes_survive_agree() {
    let (scalar, p, shared) = (arr(I), peer(GRX, GRY), arr(SHARED));
    let mut a = Agreement::new();
    paint();
    below(|| agree(&scalar, &p, &mut a)).unwrap();
    assert!(!left_on_stack(&shared), "a copy of the shared x stayed on the stack");
    assert!(!left_on_stack(&scalar), "a copy of the scalar stayed on the stack");
    assert_eq!(a.shared_x(), &shared);
}
