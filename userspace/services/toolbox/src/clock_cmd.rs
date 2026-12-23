// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Text and arguments of `clock step`: the operator moves the wall clock. No system call in this file, so a host test can pull it in with `#[path]` (`tests/host/net-tests`). `main.rs` `clock()` makes the call.

/// `UNIX_SECONDS` of `clock step UNIX_SECONDS`: decimal digits only, no sign, no overflow.
pub fn parse_secs(arg: &[u8]) -> Option<u64> {
    if arg.is_empty() {
        return None;
    }
    arg.iter().try_fold(0u64, |v, &c| {
        c.is_ascii_digit().then_some(())?;
        v.checked_mul(10)?.checked_add((c - b'0') as u64)
    })
}

/// Why the kernel did not step.
pub fn why(code: u32) -> &'static [u8] {
    use azos_devif::outcome;
    match code {
        outcome::DENIED => b"the clock.step endpoint refused (rights or containment)",
        outcome::BAD_ARGUMENT => b"the clock cannot hold that time",
        outcome::NO_SERVER => b"the call did not reach the kernel's clock interface",
        _ => b"the clock interface failed the call",
    }
}
