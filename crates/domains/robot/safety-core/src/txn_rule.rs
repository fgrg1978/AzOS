// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

pub const MAX_TXN_RESTARTS: u32 = 8;

#[derive(Clone, Copy, Debug)]
pub struct Fault {
    pub recoverable: bool,
    pub armed_tid: u32,
    pub current_tid: u32,
    pub streak: u32,
}

pub fn may_roll_back(f: Fault) -> bool {
    f.recoverable && f.armed_tid != 0 && f.current_tid == f.armed_tid && f.streak < MAX_TXN_RESTARTS
}
