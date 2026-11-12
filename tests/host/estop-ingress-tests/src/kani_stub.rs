// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The HMAC-SHA256 stand-in of `estop_ingress.rs`'s Kani proofs: a free tag
//! for every call, and what the last call saw, so a proof can tie the step's
//! verdict to the frame's own bytes. It lives here, not in azos_actuation,
//! which forbids unsafe code: the record is a set of statics.

use crate::estop_ingress::{DEVICE_ID_BYTES, KEY_BYTES, RELEASE_LEN, TAG_CONTEXT};

static mut CALLS: u32 = 0;
static mut OUT: [u8; KEY_BYTES] = [0; KEY_BYTES];
static mut SEEN_KEY: [u8; KEY_BYTES] = [0; KEY_BYTES];
static mut SEEN_DEVICE: [u8; DEVICE_ID_BYTES] = [0; DEVICE_ID_BYTES];
static mut SEEN_BODY: [u8; RELEASE_LEN] = [0; RELEASE_LEN];
static mut SEEN_BODY_LEN: usize = 0;
static mut SEEN_SHAPE: bool = false;

/// What the stub saw since [`reset`].
pub struct Seen {
    pub calls: u32,
    /// The call had the tag's shape: a key, the context, a device id, a body.
    pub shape: bool,
    pub key: [u8; KEY_BYTES],
    pub device: [u8; DEVICE_ID_BYTES],
    pub body_len: usize,
    pub body: [u8; RELEASE_LEN],
    /// The tag it answered.
    pub out: [u8; KEY_BYTES],
}

pub fn hmac_stub(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let out: [u8; 32] = kani::any();
    // SAFETY: the proofs run one thread.
    unsafe {
        CALLS += 1;
        OUT = out;
        SEEN_SHAPE = key.len() == KEY_BYTES
            && parts.len() == 3
            && parts[0] == TAG_CONTEXT
            && parts[1].len() == DEVICE_ID_BYTES
            && parts[2].len() <= RELEASE_LEN;
        if SEEN_SHAPE {
            core::ptr::copy_nonoverlapping(key.as_ptr(), core::ptr::addr_of_mut!(SEEN_KEY) as *mut u8, KEY_BYTES);
            core::ptr::copy_nonoverlapping(
                parts[1].as_ptr(),
                core::ptr::addr_of_mut!(SEEN_DEVICE) as *mut u8,
                DEVICE_ID_BYTES,
            );
            SEEN_BODY_LEN = parts[2].len();
            core::ptr::copy_nonoverlapping(
                parts[2].as_ptr(),
                core::ptr::addr_of_mut!(SEEN_BODY) as *mut u8,
                parts[2].len(),
            );
        }
    }
    out
}

pub fn seen() -> Seen {
    // SAFETY: the proofs run one thread.
    unsafe {
        Seen {
            calls: CALLS,
            shape: SEEN_SHAPE,
            key: SEEN_KEY,
            device: SEEN_DEVICE,
            body_len: SEEN_BODY_LEN,
            body: SEEN_BODY,
            out: OUT,
        }
    }
}

pub fn reset() {
    // SAFETY: the proofs run one thread.
    unsafe { CALLS = 0 }
}
