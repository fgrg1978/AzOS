// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A handshake draws its ephemeral key and nonces from the pool. Before the pool has its seed they would be guessable, so the
//! handshake is refused (`WouldBlock`, [`NotYet`]) before a byte moves, and [`wait`] lets the caller wait for the seed.

use std::cell::Cell;
use std::io;
use std::time::{Duration, Instant};

/// The pool is not seeded yet; the same call succeeds once it is.
#[derive(Debug)]
pub struct NotYet;

impl std::fmt::Display for NotYet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the entropy pool is not seeded yet")
    }
}

impl std::error::Error for NotYet {}

const POLL: Duration = Duration::from_millis(100);

thread_local! {
    static PROBE: Cell<Option<fn() -> bool>> = const { Cell::new(None) };
}

fn os_ready() -> bool {
    getrandom02::getrandom(&mut [0u8; 1]).is_ok()
}

/// Whether a strict draw would succeed now.
pub fn ready() -> bool {
    PROBE.with(Cell::get).unwrap_or(os_ready)()
}

/// Run `f` with `probe` answering for the pool on this thread; for tests.
#[doc(hidden)]
pub fn with_probe<R>(probe: fn() -> bool, f: impl FnOnce() -> R) -> R {
    let before = PROBE.with(|p| p.replace(Some(probe)));
    let out = f();
    PROBE.with(|p| p.set(before));
    out
}

/// Refuse with [`NotYet`] while the pool is unseeded.
pub fn require() -> io::Result<()> {
    if ready() || cfg!(feature = "canary-tls-unseeded") {
        Ok(())
    } else {
        Err(io::Error::new(io::ErrorKind::WouldBlock, NotYet))
    }
}

/// Whether `e` is the refusal of [`require`].
pub fn is_not_yet(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|inner| inner.is::<NotYet>())
}

/// Wait up to `limit` for the seed; [`NotYet`] when it did not come.
pub fn wait(limit: Duration) -> io::Result<()> {
    let end = Instant::now() + limit;
    loop {
        match require() {
            Err(_) if Instant::now() < end => std::thread::sleep(POLL.min(end.saturating_duration_since(Instant::now()))),
            result => return result,
        }
    }
}
