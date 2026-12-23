// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Written by hand. The std build graph cannot include the IDL proc macro,
//! and this client has to match the generated `azos_devif` entropy dispatcher.

use azos_abi::error::Status;
use azos_abi::ipc_msg::{MsgDesc, MSG_VERSION};
use azos_crng::user::Error;

pub const ENTROPY_ID: u32 = 0x454E_5452;
pub const ENTROPY_KEY: u16 = 1;
pub const DRAW_WORDS: usize = 6;
const LEVEL: u64 = 1;
const OP_DRAW: u64 = 1;

/// Code `fill` returns while the pool is unseeded. Same value as `azos_devif::outcome::NOT_READY`.
pub const NOT_READY: u32 = 3;
/// Code `fill` returns when the call never reached the interface. Same value as `azos_devif::outcome::NO_SERVER`.
pub const NO_SERVER: u32 = 9;

/// `call` overwrites the request with the reply.
/// A failure (unseeded pool, missing `READ`, or no server) can leave a prefix of `out` filled.
pub fn fill(call: &mut dyn FnMut(&mut MsgDesc) -> Result<(), Status>, out: &mut [u8]) -> Result<(), u32> {
    let mut done = 0;
    while done < out.len() {
        let want = (out.len() - done).min(DRAW_WORDS * 8);
        let words = want.div_ceil(8);
        let mut m = MsgDesc { version: MSG_VERSION, n_words: 2, ..MsgDesc::default() };
        m.words[0] = (ENTROPY_ID as u64) << 32 | LEVEL << 16 | OP_DRAW;
        m.words[1] = words as u64;
        let result = if call(&mut m).is_err() || m.n_words < 2 || m.words[0] != 0 {
            Err(NO_SERVER)
        } else if m.words[1] != 0 {
            Err(u32::try_from(m.words[1]).unwrap_or(NO_SERVER))
        } else if usize::from(m.n_words) < 2 + words {
            Err(NO_SERVER)
        } else {
            for (i, b) in out[done..done + want].iter_mut().enumerate() {
                *b = m.words[2 + i / 8].to_le_bytes()[i % 8];
            }
            Ok(())
        };
        // Reply words can hold key material.
        // SAFETY: a valid, aligned reference; volatile so it is not elided, including on a refused reply.
        unsafe { core::ptr::write_volatile(&mut m.words, [0; azos_abi::ipc_msg::MSG_WORDS_MAX]) };
        result?;
        done += want;
    }
    Ok(())
}

fn retry_busy<T>(mut draw: impl FnMut() -> Result<T, Error>, mut relax: impl FnMut()) -> Result<T, Error> {
    loop {
        match draw() {
            Err(Error::Busy) => relax(),
            result => return result,
        }
    }
}

/// Two RandomState keys, never fixed and never from a weak startup seed: the draw is strict.
/// An unseeded generator is waited for up to `wait_ns` on the monotonic clock (`None`: no clock, no wait),
/// then refused. A missing grant is refused at once.
pub fn hash_keys(
    wait_ns: u64,
    mut draw: impl FnMut(&mut [u8], bool) -> Result<bool, Error>,
    mut relax: impl FnMut(),
    mut now_ns: impl FnMut() -> Option<u64>,
    note_wait: impl FnOnce(),
) -> Result<(u64, u64), Error> {
    let mut bytes = [0; 16];
    let mut note_wait = Some(note_wait);
    let deadline = now_ns().map(|start| start.saturating_add(wait_ns));
    loop {
        match retry_busy(|| draw(&mut bytes, true), &mut relax) {
            Ok(true) => break,
            Ok(false) => return Err(Error::NotSeeded),
            Err(Error::NotSeeded) if now_ns().zip(deadline).is_some_and(|(now, end)| now < end) => {
                if let Some(note) = note_wait.take() {
                    note();
                }
                relax();
            }
            Err(e) => return Err(e),
        }
    }
    let keys = u128::from_le_bytes(bytes);
    azos_crng::wipe(&mut bytes);
    Ok((keys as u64, (keys >> 64) as u64))
}

#[cfg(target_os = "azos")]
pub fn fill_bytes(out: &mut [u8]) -> Result<(), Error> {
    retry_busy(|| crate::rand::fill(out), crate::time::yield_now)
}

#[cfg(target_os = "azos")]
pub fn hashmap_random_keys() -> Result<(u64, u64), Error> {
    use core::sync::atomic::{AtomicBool, Ordering};
    static NOTED: AtomicBool = AtomicBool::new(false);
    let wait_ms = if crate::config::ENTROPY_UNSEEDED_FAIL_CLOSED { 0 } else { crate::config::ENTROPY_UNSEEDED_WAIT_MS };
    hash_keys(
        wait_ms as u64 * 1_000_000,
        crate::rand::draw,
        crate::time::yield_now,
        || Some(crate::time::now_ns()).filter(|&ns| ns != 0),
        || {
            if !NOTED.swap(true, Ordering::Relaxed) {
                let _ = crate::console::write(crate::start::Role::Log, b"[std] entropy not seeded: HashMap keys wait for the pool\n");
            }
        },
    )
}
