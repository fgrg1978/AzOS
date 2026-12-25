// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What becomes of a module host whose text was hashed before it may run.

/// Whether the relocated text is the one the module's signature binds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Match,
    Tampered,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Admit,
    Refuse,
    Terminate,
}

pub const TAMPER_EXIT_STATUS: i32 = 128 + 31;

/// Changed text ends the task: an error code would leave a compromised host running.
pub fn outcome(v: Verdict) -> Outcome {
    match v {
        Verdict::Match => Outcome::Admit,
        // Host canary, never in a real build: an error code.
        Verdict::Tampered if cfg!(feature = "module-tamper-eperm-canary") => Outcome::Refuse,
        Verdict::Tampered => Outcome::Terminate,
    }
}
