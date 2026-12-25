// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `MemObj acpi.answers`: what the kernel asks the firmware through the ACPI service, and what its AML answers. The kernel runs no AML, so the service
//! asks; its row is the authority to answer. One page, written by both: every field is an atomic, and the kernel takes each answer for a
//! yes, a no or nothing, never for an address or a length.

use core::sync::atomic::{AtomicU32, AtomicU8, Ordering};

/// Buses of PCI segment 0.
pub const BUSES: usize = 256;

const YES: u8 = 1;
const NO: u8 = 2;

/// A page of zeros is one with nothing asked.
#[repr(C)]
pub struct Page {
    asked: AtomicU32,
    done: AtomicU32,
    /// By the bus a root bridge starts at.
    errors: [AtomicU8; BUSES],
}

impl Default for Page {
    fn default() -> Self {
        Self::new()
    }
}

impl Page {
    pub const fn new() -> Self {
        Page { asked: AtomicU32::new(0), done: AtomicU32::new(0), errors: [const { AtomicU8::new(0) }; BUSES] }
    }

    /// The kernel: would the firmware let it take the errors PCI Express functions report?
    pub fn ask_errors(&self) {
        self.asked.store(1, Ordering::Release);
    }

    /// The service: is an answer wanted? The firmware is not asked for what nobody would then do.
    pub fn errors_asked(&self) -> bool {
        self.asked.load(Ordering::Acquire) == 1
    }

    /// The service: the root bridge that starts at `bus` gives the errors below it to the kernel, or keeps them.
    pub fn answer_errors(&self, bus: u8, given: bool) {
        self.errors[usize::from(bus)].store(if given { YES } else { NO }, Ordering::Relaxed);
    }

    /// The service: every root bridge was asked.
    pub fn finish(&self) {
        self.done.store(1, Ordering::Release);
    }

    pub fn finished(&self) -> bool {
        self.done.load(Ordering::Acquire) == 1
    }

    /// The answer about `bus`. `None`: no root bridge starts there, or it is no answer.
    pub fn errors_given(&self, bus: u8) -> Option<bool> {
        match self.errors[usize::from(bus)].load(Ordering::Relaxed) {
            YES => Some(true),
            NO => Some(false),
            _ => None,
        }
    }
}

const _: () = assert!(core::mem::size_of::<Page>() <= 4096);
