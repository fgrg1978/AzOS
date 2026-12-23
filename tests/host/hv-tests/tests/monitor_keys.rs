// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Keystore roots (`keys.rs`): held in donated pages, used by the monitor alone.

mod monitor;
use monitor::{record, state, PES_UP};

use azos_hyp_api::*;
use monitor::boot::*;
use monitor::ops::{self, RAM};
use monitor::{keys, s2};

const PAGE: u64 = RAM + 0x1_0000;
const REQ: u64 = RAM + 0x100;
const ROOT: [u8; KEY_LEN] = [0x5a; KEY_LEN];

#[test]
fn root_derives_and_never_leaves() {
    start();
    for (i, w) in ROOT.chunks(8).enumerate() {
        ops::poke(PAGE + i as u64 * 8, u64::from_le_bytes(w.try_into().unwrap()));
    }
    ask(REQ, b"salt", b"info");
    assert_eq!(keys::root_set(0, PAGE), INVALID, "the kernel can still read that page");
    assert_eq!(keys::derive(0, REQ), Err(DENIED), "no root");
    assert_eq!(s2::guard_pages(PAGE, 1), OK);
    assert_eq!((keys::root_set(0, PAGE), keys::root_set(0, PAGE + 32)), (OK, DENIED), "once a slot");
    assert!(holds(INV_KEY_ROOTS) && host_map(PAGE).is_none());

    let mut want = [0; KEY_LEN];
    assert!(azos_crypto::hkdf::hkdf(b"salt", &ROOT, b"info", &mut want));
    assert_eq!(keys::derive(0, REQ), Ok(want));
    assert_eq!(keys::derive(1, REQ), Err(DENIED));
    assert_eq!(keys::derive(0, PAGE), Err(INVALID), "a request over the root would hand its bytes back as a salt");
    ops::poke(REQ, DERIVE_SALT_MAX as u64 + 1);
    assert_eq!(keys::derive(0, REQ), Err(INVALID), "the lengths are the kernel's");
}
