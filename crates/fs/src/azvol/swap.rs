// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Blocks held for a swap area written raw. Memory only: the stored map and `used_blocks` leave them out, so a power cut frees them.
//! No tree names them, so copy on write, checksums, scrub and check never touch them. A snapshot waits for the release.

use super::dev::{BlockDev, Blocks};
use super::volume::Volume;
use super::Error;

impl<D: BlockDev> Volume<D> {
    /// Hold `blocks` free blocks, all or none, leaving the delete reserve. One hold at a time: [`Error::SwapHeld`].
    /// A sealed volume is refused: a raw block carries no seal.
    pub fn swap_hold(&mut self, blocks: u64) -> Result<(), Error> {
        self.begin()?;
        if self.core.seal.is_some() {
            return Err(Error::Unsupported("sealed volume: a raw swap block carries no seal"));
        }
        if blocks == 0 {
            return Err(Error::TooSmall);
        }
        if !self.swap_held().is_empty() {
            return Err(Error::SwapHeld);
        }
        self.core.hold(blocks)
    }

    /// The held runs `(first block, blocks)`, ascending; empty when nothing is held.
    pub fn swap_held(&self) -> &[(u64, u32)] {
        self.core.bitmap.held()
    }

    /// Free the held blocks at once and let the device discard them. Only once no write to them is in flight.
    pub fn swap_release(&mut self) {
        let runs = self.core.unhold();
        if !runs.is_empty() {
            let _ = self.core.dev.discard_blocks(&runs);
        }
    }
}
