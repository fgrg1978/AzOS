// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The generator's key must not outlive a draw on the stack either: the block's working words, a spilled key
//! word, the expanded subkey; and the draw clears the words an earlier call left in the stack below it.
//! Canaries: `--features canary-block-state-kept` (built at opt-level s) turns
//! `block_leaves_keyless_stack` red; `--features canary-no-stack-scrub` turns
//! `stack_scrub_clears_call_residue` and the two `..._clears_stale_words_on_the_stack` tests red.

#[path = "common/stack_probe.rs"]
mod stack_probe;

use azos_crng::chacha::block;
use azos_crng::{scrub_stack, Slot, Subkey, KEY_BYTES};
use stack_probe::{below, has_run, paint, words};
use std::hint::black_box;

const KEY: [u8; KEY_BYTES] = [0xa7; KEY_BYTES];

#[inline(never)]
fn leave_key_on_the_stack() {
    let k = [0xa7u8; KEY_BYTES];
    black_box(&k);
}

/// Leaves 64 key bytes in each of `levels` nested frames but the first `skip`: words deeper than a draw's own frames.
#[inline(never)]
fn leave_words(skip: usize, levels: usize) {
    let k = [if skip == 0 { 0xa7a7_a7a7u32 } else { 0 }; 16];
    black_box(&k);
    if levels > 0 {
        leave_words(skip.saturating_sub(1), levels - 1);
    }
    black_box(&k);
}

#[test]
fn probe_sees_key_left_behind() {
    paint();
    below(leave_key_on_the_stack);
    assert!(has_run(0xa7, KEY_BYTES) && words(0xa7) >= KEY_BYTES / 4);
    paint();
    assert!(!has_run(0xa7, KEY_BYTES) && words(0xa7) == 0, "a painted window holds no key");
}

/// The block function alone: its initial words hold the key, its permuted words give it back. Neither may
/// stay where the block ran; one word is a leak.
#[test]
#[cfg_attr(azos_unoptimised, ignore = "an unoptimised build's frames are not the kernel's; the gate runs --release")]
fn block_leaves_keyless_stack() {
    paint();
    let out = below(|| block(&KEY, 1, &[7; 12]));
    assert_ne!(out, [0u8; 64]);
    assert_eq!(words(0xa7), 0, "the block's key words are still on the stack");
}

/// A draw on a slot: taking the subkey runs the block on the slot's key, which the slot has since replaced.
/// Nothing expands after it, so nothing overwrites what the draw left.
#[test]
#[cfg_attr(azos_unoptimised, ignore = "an unoptimised build's frames are not the kernel's; the gate runs --release")]
fn draw_leaves_keyless_stack() {
    let slot = Slot::new();
    assert!(slot.install(&KEY, 1));
    paint();
    below(|| drop(slot.subkey(1).unwrap()));
    assert_eq!(words(0xa7), 0, "the slot's old key is still on the stack");
}

/// What an earlier call left below a draw is not the draw's to keep: `Slot::subkey` scrubs past its own frames.
/// The two shallowest frames hold no key: the draw's entry frames lie there, and their unused slots are no
/// callee's to clear.
#[test]
#[cfg_attr(azos_unoptimised, ignore = "an unoptimised build's frames are not the kernel's; the gate runs --release")]
fn draw_clears_stale_stack() {
    let slot = Slot::new();
    assert!(slot.install(&[1; KEY_BYTES], 1));
    paint();
    below(|| leave_words(2, 5));
    assert!(words(0xa7) >= 16, "the probe must see the stale words before the draw");
    paint();
    below(|| {
        leave_words(2, 5);
        drop(slot.subkey(1).unwrap());
    });
    assert_eq!(words(0xa7), 0, "words an earlier call left survived the draw");
}

/// The same for `Subkey::expand` (a stream past 32 bytes): its scrub clears what its blocks did not overwrite.
#[test]
#[cfg_attr(azos_unoptimised, ignore = "an unoptimised build's frames are not the kernel's; the gate runs --release")]
fn expand_clears_stale_stack() {
    paint();
    below(|| {
        leave_words(0, 4);
        Subkey::from_bytes([1; KEY_BYTES]).expand(&mut [0u8; 40]);
    });
    assert_eq!(words(0xa7), 0, "words an earlier call left survived the expansion");
}

/// **Canary** (`canary-no-stack-scrub`): `scrub_stack` zeroes the frames a returned call left.
#[test]
fn stack_scrub_clears_call_residue() {
    paint();
    below(|| {
        leave_key_on_the_stack();
        scrub_stack();
    });
    assert_eq!(words(0xa7), 0, "scrub_stack left the key on the stack");
}

/// **Canary** `opt-level-cfg-always`: the frame tests above are skipped only below opt-level 2, never in an optimised run.
#[test]
fn frame_tests_skip_only_unoptimised() {
    assert_eq!(cfg!(azos_unoptimised), matches!(env!("AZOS_OPT_LEVEL"), "0" | "1"));
}
