// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The once-only effect permit is room only: its id and hash have fixed widths and places, and every id but
//! none is refused until a kernel serves one.

use azos_abi::permit::*;

/// The id and the second record fill the 20-byte payload exactly, the id follows the six effect words, and the
/// reserved file version is past every version a writer produces.
#[test]
fn permit_words_are_fixed() {
    assert_eq!((PERMIT_NONE, PERMIT_ID_BYTES, PERMIT_RECORD_OFFSET), (0, 4, 16));
    assert_eq!((INTENT_HASH_BYTES, INTENT_RECORD_HASH_BYTES), (32, 16));
    assert_eq!(PERMIT_RECORD_OFFSET + PERMIT_ID_BYTES, 20);
    assert_eq!(PERMIT_ID_BYTES + INTENT_RECORD_HASH_BYTES, 20);
    assert_eq!((INTENT_RECORD_KIND, EFFECT_RECORD_RESERVED_PERMIT), (0x09, 3));
}

/// Any id but none is refused, whatever its bits, and the refusal names it. A reader never skips the word.
///
/// **Canary.** `permit-served-canary`: every id is served.
#[test]
fn a_permit_id_is_refused() {
    assert!(!permit_served());
    assert_eq!(permit_check(PERMIT_NONE), Ok(()));
    for id in [1u32, 2, 0x80, 0x100, 0x8000_0000, u32::MAX] {
        assert_eq!(permit_check(id), Err(PermitRefused { id }), "id {id:#x}");
    }
}

/// The id is read little-endian from its four bytes, and a single set byte in any place refuses.
///
/// **Canary.** `permit-served-canary`: every id is served.
#[test]
fn the_tail_reads_little_endian() {
    assert_eq!(permit_check_tail([0; PERMIT_ID_BYTES]), Ok(()));
    assert_eq!(permit_check_tail([1, 0, 0, 0]), Err(PermitRefused { id: 1 }));
    assert_eq!(permit_check_tail([0, 0, 0, 0x80]), Err(PermitRefused { id: 0x8000_0000 }));
    for at in 0..PERMIT_ID_BYTES {
        let mut tail = [0u8; PERMIT_ID_BYTES];
        tail[at] = 0x40;
        assert!(permit_check_tail(tail).is_err(), "byte {at}");
    }
}
