// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One [`UsbEvent`] per attach or detach. [`EVENT_DEPTH`] is a power of two.
//! `vid_pid` is `vendor << 16 | product`. `class` is `class << 16 | subclass << 8 | protocol`.

pub const EVENT_DEPTH: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum EventKind {
    Attached = 1,
    Detached = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UsbEvent {
    pub kind: EventKind,
    pub slot: u8,
    pub root_port: u8,
    pub vid_pid: u32,
    pub class: u32,
}
