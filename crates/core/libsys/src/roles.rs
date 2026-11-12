// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What the spawner lent this process, by role: a program asks for `In`,
//! `Out`, `Log`, the console or `Grant(n)` by name, never by a number. The
//! startup block was read once, before `main`; a lookup is at most eight
//! compares and no trap.

use crate::pipe;
pub use azos_abi::ushell::{Role, Shape};

/// What a lent role carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lent {
    /// The console ([`Role::Console`]): no handle, the row's console.
    Console,
    /// A pipe end, adopted into the token [`crate::pipe`]'s calls take.
    Pipe(u32),
    /// A capability handle in this process's table.
    Handle(u32),
}

/// One lent role: what it carries and the shape of what flows through it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lend {
    pub what: Lent,
    pub shape: Shape,
}

/// What the spawner lent as `role`; `None` when nothing was.
pub fn role(role: Role) -> Option<Lend> {
    let e = crate::startup_role(role)?;
    let what = match e.handle {
        0 => Lent::Console,
        h if pipe::is_token(h) => Lent::Pipe(h),
        h => Lent::Handle(h),
    };
    Some(Lend { what, shape: Shape::from_word(e.shape).unwrap_or_default() })
}
