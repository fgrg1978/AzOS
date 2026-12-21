// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::rand::Error;
use azos_linux_abi::{
    errno::{EAGAIN, EINVAL, EPERM},
    random::{getrandom_flags_ok, GRND_INSECURE},
};

pub(super) fn getrandom(
    buf: &mut [u8],
    flags: u32,
    fail_closed: bool,
    fill: impl FnOnce(&mut [u8]) -> Result<(), Error>,
    fill_any: impl FnOnce(&mut [u8]) -> Result<bool, Error>,
) -> Result<usize, i32> {
    if !getrandom_flags_ok(flags) {
        return Err(EINVAL as i32);
    }
    // An empty buffer still has to ask whether the generator can answer.
    let result = if fail_closed || flags & GRND_INSECURE == 0 { fill(buf) } else { fill_any(buf).map(drop) };
    match result {
        Ok(()) => Ok(buf.len()),
        Err(Error::Busy | Error::NotSeeded) => Err(EAGAIN as i32),
        Err(Error::NoKey) => Err(EPERM as i32),
    }
}
