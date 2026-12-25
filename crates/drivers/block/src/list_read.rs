// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

//! Did one long read bring what single-sector reads bring, on a disk others write?

const SECTOR: usize = 512;
const PAGE: usize = 4096;

#[derive(Debug, PartialEq, Eq)]
pub enum Bad {
    /// This sector was the same before and after, and the long read has something else.
    Differs(usize),
    /// Every sector of this page changed between the single reads, so nothing speaks for it.
    PageUnjudged(usize),
}

/// How many sectors were written meanwhile. `before` and `after` are the single reads around the long read `long`.
pub fn judge(before: &[u8], long: &[u8], after: &[u8]) -> Result<usize, Bad> {
    let mut moved = 0;
    for (p, page) in long.chunks(PAGE).enumerate() {
        let mut steady = 0;
        for (k, got) in page.chunks(SECTOR).enumerate() {
            let at = p * PAGE + k * SECTOR;
            let was = &before[at..at + got.len()];
            if was != &after[at..at + got.len()] {
                moved += 1;
            } else if was != got {
                return Err(Bad::Differs(at / SECTOR));
            } else {
                steady += 1;
            }
        }
        if steady == 0 {
            return Err(Bad::PageUnjudged(p));
        }
    }
    Ok(moved)
}
