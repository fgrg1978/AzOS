// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One `PT_META` hold per visited entry: scan from the index after the last one, `visit`, drop the lock, repeat.

/// An entry that changes between holds may be skipped. One that is visited stays live for the whole `visit`. `Err` drops the guard.
pub fn resume_walk<G, E>(
    len: usize,
    mut hold: impl FnMut() -> G,
    live: impl Fn(&G, usize) -> bool,
    mut visit: impl FnMut(&G, usize) -> Result<(), E>,
) -> Result<usize, E> {
    let mut n = 0usize;
    let mut from = 0usize;
    while from < len {
        let g = hold();
        let Some(i) = (from..len).find(|&i| live(&g, i)) else {
            break;
        };
        visit(&g, i)?;
        drop(g);
        n += 1;
        from = i + 1;
    }
    Ok(n)
}
