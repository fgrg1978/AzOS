// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! HMAC and HKDF leave `key ^ ipad`, `key ^ opad`, the PRK and the T(i) blocks on the stack. `azos_crypto::hkdf` zeros what that call used before returning. Host frames, not a kernel image's, read as raw bytes below the stack pointer. A register copy, or a spill outside the callee frames, is not seen.
//! Canary: `--features canary-no-stack-scrub` (the scrub does nothing) turns `no_key_bytes_survive_*` red.

use azos_crypto::ct::STACK_SCRUB_BYTES;
use azos_crypto::hkdf::{expand, extract, hkdf, hmac_sha256};

#[path = "common/stack_probe.rs"]
mod stack_probe;
use stack_probe::{depth, paint, window_top, words, GAP, WINDOW};

const KEY: [u8; 32] = [0xa7; 32];

#[test]
fn probe_window_clears_red_zone() {
    let stack_pointer = WINDOW * 2;
    assert!(window_top(stack_pointer) < stack_pointer - 128);
}

/// `key ^ ipad`, `key ^ opad`, and the secret itself.
fn patterns(secret: u8) -> [u8; 3] {
    [KEY[0] ^ 0x36, KEY[0] ^ 0x5c, secret]
}

#[test]
#[cfg_attr(debug_assertions, ignore = "an unoptimised build's frames are not the kernel's; the gate runs --release")]
fn the_scrub_covers_each_call() {
    let mut okm = [0u8; 64];
    let calls: [(&str, &dyn Fn(&mut [u8; 64])); 4] = [
        ("hmac_sha256", &|_| { hmac_sha256(&KEY, &[b"msg"]); }),
        ("extract", &|_| { extract(&KEY, b"ikm"); }),
        ("expand", &|o| assert!(expand(&KEY, b"info", o))),
        ("hkdf", &|o| assert!(hkdf(&KEY, b"ikm", b"info", o))),
    ];
    for (name, call) in calls {
        paint();
        call(&mut okm);
        let d = depth();
        // The scrub reaches STACK_SCRUB_BYTES plus its own frame. A deeper call would show below it.
        assert!(
            d + GAP <= STACK_SCRUB_BYTES + 320,
            "{name} reached {d} bytes below the caller, past the {STACK_SCRUB_BYTES}-byte scrub"
        );
    }
}

#[test]
fn no_key_bytes_survive_hmac() {
    paint();
    let _ = hmac_sha256(&KEY, &[b"msg"]);
    for p in patterns(KEY[0]) {
        assert_eq!(words(p), 0, "a word of {p:#04x} (key or padded key) survived hmac_sha256");
    }
}

#[test]
fn no_key_bytes_survive_hkdf() {
    // A PRK of 32 equal bytes: `expand` keys HMAC with it.
    let prk = [0x3cu8; 32];
    let mut okm = [0u8; 255 * 32];
    paint();
    assert!(expand(&prk, b"info", &mut okm));
    for p in [prk[0] ^ 0x36, prk[0] ^ 0x5c, prk[0]] {
        assert_eq!(words(p), 0, "a word of {p:#04x} (PRK or padded PRK) survived expand");
    }
    paint();
    assert!(hkdf(&KEY, b"ikm", b"info", &mut okm[..64]));
    for p in patterns(KEY[0]) {
        assert_eq!(words(p), 0, "a word of {p:#04x} survived hkdf");
    }
}
