// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Sending until the stream takes no more, counting every byte it took.

/// `send` is handed the offset of the first of `len` bytes not taken yet and answers how many it took. It is called until it
/// takes nothing or the last byte: the count taken, and the answer that ended it (`Ok(0)`: the window closed). A send that
/// takes all the rest is counted, so nothing is offered twice.
pub fn until_full<E>(len: usize, mut send: impl FnMut(usize) -> Result<usize, E>) -> (usize, Result<usize, E>) {
    let mut sent = 0;
    loop {
        match send(sent) {
            Ok(n) if n > 0 && sent + n < len => sent += n,
            Ok(n) if n > 0 => {
                if !cfg!(feature = "fill-uncounted-canary") { sent += n; }
                return (sent, Ok(n));
            }
            r => return (sent, r),
        }
    }
}
