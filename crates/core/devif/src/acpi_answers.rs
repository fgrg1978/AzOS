// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `MemObj acpi.answers`: what the kernel asks the firmware through the ACPI service, and what its AML answers. The kernel runs no AML, so the service
//! asks; its row is the authority to answer. One page, written by both: every word is an atomic, and the kernel takes each answer for a
//! yes, a no or nothing, never for an address or a length.

use core::sync::atomic::{AtomicU32, Ordering};

/// Buses of PCI segment 0.
pub const BUSES: usize = 256;

const YES: u32 = 1;
const NO: u32 = 2;

const ASKED: usize = 0;
const DONE: usize = 1;
/// By the bus a root bridge starts at.
const ERRORS: usize = 2;
/// Words of the page in use.
pub const WORDS: usize = ERRORS + BUSES;

/// The page, as either side maps it. A page of zeros is one with nothing asked.
#[derive(Clone, Copy)]
pub struct Page<'a>(&'a [AtomicU32; WORDS]);

impl<'a> Page<'a> {
    pub const fn over(words: &'a [AtomicU32; WORDS]) -> Self {
        Page(words)
    }

    /// The kernel: would the firmware let it take the errors PCI Express functions report?
    pub fn ask_errors(&self) {
        self.0[ASKED].store(1, Ordering::Release);
    }

    /// The service: is an answer wanted? The firmware is not asked for what nobody would then do.
    pub fn errors_asked(&self) -> bool {
        self.0[ASKED].load(Ordering::Acquire) == 1
    }

    /// The service: the root bridge that starts at `bus` gives the errors below it to the kernel, or keeps them.
    pub fn answer_errors(&self, bus: u8, given: bool) {
        self.0[ERRORS..][usize::from(bus)].store(if given { YES } else { NO }, Ordering::Relaxed);
    }

    /// The service: every root bridge was asked.
    pub fn finish(&self) {
        self.0[DONE].store(1, Ordering::Release);
    }

    pub fn finished(&self) -> bool {
        self.0[DONE].load(Ordering::Acquire) == 1
    }

    /// The answer about `bus`. `None`: no root bridge starts there, or it is no answer.
    pub fn errors_given(&self, bus: u8) -> Option<bool> {
        match self.0[ERRORS..][usize::from(bus)].load(Ordering::Relaxed) {
            YES => Some(true),
            NO => Some(false),
            _ => None,
        }
    }
}

const _: () = assert!(WORDS * core::mem::size_of::<AtomicU32>() <= 4096);
