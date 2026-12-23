// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A ring-3 protocol frame, answered by the extension installed with [`set_handler`]. The base names no protocol.

use azos_abi::cap::CapPerms;
use azos_devif::authority::{put_bytes, AUTHORITY_PAYLOAD_BYTES, PUT_BYTES, PUT_WORDS};
use azos_devif::{outcome, Out};
pub use azos_devif::StopTaken;

use crate::caller::Caller;

/// An extension's answer to frame `kind` with `payload` from task `tid`: what a stop did.
pub type FrameHandler = fn(kind: u8, payload: &[u8], tid: u32) -> StopTaken;

azos_common::ro_hook! {
    /// The installed handler; unset: no extension answers, `UNSUPPORTED`.
    static HANDLER: FrameHandler;
}

/// Install the handler (an extension, at boot, once).
pub fn set_handler(h: FrameHandler) {
    HANDLER.set(h);
}

/// Forget the handler: host-test hygiene (the hook is process-wide).
#[cfg(not(target_os = "none"))]
pub fn clear_handler_for_tests() {
    HANDLER.clear_for_tests();
}

/// Staging slots: the tasks that may have a frame half staged at once.
const SLOTS: usize = 4;

/// One task's staged frame; tid 0 is a free slot.
#[derive(Clone, Copy)]
struct Stage {
    tid: u32,
    bytes: [u8; AUTHORITY_PAYLOAD_BYTES],
}

static STAGES: azos_sync::SpinLock<[Stage; SLOTS]> =
    azos_sync::SpinLock::new([Stage { tid: 0, bytes: [0; AUTHORITY_PAYLOAD_BYTES] }; SLOTS]);

/// A task is exiting: its staged bytes go with it.
pub fn release(tid: u32) {
    for s in STAGES.lock().iter_mut().filter(|s| s.tid == tid) {
        s.tid = 0;
    }
}

pub struct Server(pub Caller);

impl Server {
    /// `WRITE`, and not subject to containment: a contained system must still take an e-stop, a degrade, and the operator's release.
    fn writer(&self) -> Result<(), u32> {
        if self.0.holds(CapPerms::WRITE) {
            Ok(())
        } else {
            self.0.deny(CapPerms::WRITE);
            Err(outcome::DENIED)
        }
    }
}

impl azos_devif::Authority for Server {
    fn put(&mut self, offset: u32, words: [u64; PUT_WORDS]) -> Out<()> {
        if let Err(code) = self.writer() {
            return Out::err(code);
        }
        let off = offset as usize;
        if off % PUT_BYTES != 0 || off >= AUTHORITY_PAYLOAD_BYTES {
            return Out::err(outcome::BAD_ARGUMENT);
        }
        let mut stages = STAGES.lock();
        let slot = match stages.iter().position(|s| s.tid == self.0.tid) {
            Some(i) => i,
            None => match stages.iter().position(|s| s.tid == 0) {
                Some(i) => {
                    stages[i] = Stage { tid: self.0.tid, bytes: [0; AUTHORITY_PAYLOAD_BYTES] };
                    i
                }
                None => return Out::err(outcome::NO_RESOURCE),
            },
        };
        let end = (off + PUT_BYTES).min(AUTHORITY_PAYLOAD_BYTES);
        stages[slot].bytes[off..end].copy_from_slice(&put_bytes(&words)[..end - off]);
        Out::ok(())
    }

    fn frame(&mut self, kind: u32, len: u32) -> Out<StopTaken> {
        if let Err(code) = self.writer() {
            return Out::err(code);
        }
        let (Ok(kind), true) = (u8::try_from(kind), len as usize <= AUTHORITY_PAYLOAD_BYTES) else {
            return Out::err(outcome::BAD_ARGUMENT);
        };
        let Some(h) = HANDLER.get() else { return Out::err(outcome::UNSUPPORTED) };
        let mut bytes = [0u8; AUTHORITY_PAYLOAD_BYTES];
        for s in STAGES.lock().iter_mut().filter(|s| s.tid == self.0.tid) {
            bytes = s.bytes;
            s.tid = 0;
        }
        Out::ok(h(kind, &bytes[..len as usize], self.0.tid))
    }
}

pub const ROW: crate::row::Hosted = crate::hosted!(azos_devif::key::AUTHORITY, azos_devif::AuthorityIdl, Server);
