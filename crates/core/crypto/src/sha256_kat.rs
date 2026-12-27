// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The self-test a block function passes before `select_hook` or `select_riscv` keeps it.

use super::{sha256, Digest, Sha256, MODE, MODE_GENERIC};
use core::sync::atomic::Ordering;

/// "abc", FIPS 180-4 B.1.
const ABC_DIGEST: Digest = [
    0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
    0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
];

/// Known answers computed off-target (Python hashlib), not from this file: the 56- and 112-byte FIPS 180-4 / NIST CAVP messages, and 1,000 bytes of `(i * 31 + 7) mod 256`. A bug shared by the fast and generic paths still fails.
const KAT_56: &[u8] = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
const KAT_56_DIGEST: Digest = [
    0x24, 0x8d, 0x6a, 0x61, 0xd2, 0x06, 0x38, 0xb8, 0xe5, 0xc0, 0x26, 0x93, 0x0c, 0x3e, 0x60, 0x39,
    0xa3, 0x3c, 0xe4, 0x59, 0x64, 0xff, 0x21, 0x67, 0xf6, 0xec, 0xed, 0xd4, 0x19, 0xdb, 0x06, 0xc1,
];
const KAT_112: &[u8] = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
const KAT_112_DIGEST: Digest = [
    0xcf, 0x5b, 0x16, 0xa7, 0x78, 0xaf, 0x83, 0x80, 0x03, 0x6c, 0xe5, 0x9e, 0x7b, 0x04, 0x92, 0x37,
    0x0b, 0x24, 0x9b, 0x11, 0xe8, 0xf0, 0x7a, 0x51, 0xaf, 0xac, 0x45, 0x03, 0x7a, 0xfe, 0xe9, 0xd1,
];
const KAT_PATTERN_LEN: usize = 1000;
const KAT_PATTERN_DIGEST: Digest = [
    0x50, 0x97, 0xe7, 0xd5, 0x87, 0x35, 0x2f, 0x50, 0x97, 0x06, 0x2a, 0xe6, 0x79, 0xf3, 0x7b, 0xda,
    0x58, 0x02, 0xd9, 0xf8, 0x75, 0xab, 0xa1, 0x4c, 0x8c, 0xb4, 0xd1, 0xa1, 0x88, 0xad, 0xa1, 0x79,
];

/// 8-aligned so offsets 0, 4 and 1 are an 8-aligned, a 4-aligned and an odd start.
#[repr(align(8))]
struct TestMsg([u8; KAT_PATTERN_LEN + 8]);

/// `want` for `msg`, one-shot and in uneven `update` pieces: a partial fill, whole blocks, and a block split across the buffer.
fn known_answer(msg: &[u8], want: &Digest) -> bool {
    if sha256(msg) != *want {
        return false;
    }
    const STEPS: [usize; 5] = [1, 63, 64, 65, 7];
    let mut h = Sha256::new();
    let mut rest = msg;
    let mut i = 0;
    while !rest.is_empty() {
        let k = STEPS[i % STEPS.len()].min(rest.len());
        h.update(&rest[..k]);
        rest = &rest[k..];
        i += 1;
    }
    h.finalize() == *want
}

/// Known answers ("abc", the 56- and 112-byte FIPS messages, 1,000 bytes) at an 8-aligned, a 4-aligned and an odd start, one-shot and streamed.
/// Then the generic code on the padding boundaries (55/56: one or two final blocks; 63/64/65: around a whole block) at those starts.
pub(super) fn self_test() -> bool {
    if sha256(b"abc") != ABC_DIGEST {
        return false;
    }
    let mut msg = TestMsg([0u8; KAT_PATTERN_LEN + 8]);
    let pattern = |b: &mut [u8]| {
        for (i, x) in b.iter_mut().enumerate() {
            *x = (i as u8).wrapping_mul(31).wrapping_add(7);
        }
    };
    for off in [0usize, 4, 1] {
        for (m, want) in [(KAT_56, &KAT_56_DIGEST), (KAT_112, &KAT_112_DIGEST)] {
            msg.0[off..off + m.len()].copy_from_slice(m);
            if !known_answer(&msg.0[off..off + m.len()], want) {
                return false;
            }
        }
        pattern(&mut msg.0[off..off + KAT_PATTERN_LEN]);
        if !known_answer(&msg.0[off..off + KAT_PATTERN_LEN], &KAT_PATTERN_DIGEST) {
            return false;
        }
    }
    pattern(&mut msg.0);
    for len in [0usize, 1, 55, 56, 63, 64, 65, 127, 128, 200] {
        for off in [0usize, 4, 1] {
            let m = &msg.0[off..off + len];
            let fast = sha256(m);
            let mode = MODE.swap(MODE_GENERIC, Ordering::Relaxed);
            let slow = sha256(m);
            MODE.store(mode, Ordering::Relaxed);
            if fast != slow {
                return false;
            }
        }
    }
    true
}
