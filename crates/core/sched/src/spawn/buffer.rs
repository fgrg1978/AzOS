// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Kernel scratch space billed to the task preparing the image.

extern crate alloc;

use alloc::vec::Vec;
use crate::domain::{self, BounceCharge};

pub struct SpawnBuffer {
    bytes: Vec<u8>,
    _charge: BounceCharge,
}

impl SpawnBuffer {
    pub fn new(size: usize) -> Option<Self> {
        let owner = crate::scheduler::current_domain().unwrap_or(domain::NONE);
        let charge = BounceCharge::new(owner, size)?;
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(size).ok()?;
        bytes.resize(size, 0);
        Some(Self { bytes, _charge: charge })
    }
}

impl core::ops::Deref for SpawnBuffer {
    type Target = [u8];
    fn deref(&self) -> &[u8] { &self.bytes }
}

impl core::ops::DerefMut for SpawnBuffer {
    fn deref_mut(&mut self) -> &mut [u8] { &mut self.bytes }
}
