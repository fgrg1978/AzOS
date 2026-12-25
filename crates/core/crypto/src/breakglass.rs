// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! When the break-glass listener may open after refused certificates, and what a person at the machine does to clear the
//! cap (Documentation/security.md, "Break-glass repair"). No I/O: the counter and the record are the caller's.

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Failures past which only a person at the machine opens it again.
    pub hard_cap: u32,
    /// After the first failure; it doubles with each one.
    pub delay_s: u32,
    pub delay_max_s: u32,
    /// Wrong codes in a row on the trusted keyboard before it is shut for `code_lock_s`.
    pub code_tries: u32,
    pub code_lock_s: u32,
}

/// Persisted. `failed` only rises; `settled` is its value at the last success or [`Attempts::clear`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Attempts {
    pub failed: u32,
    pub settled: u32,
    /// The button cleared the cap and was not seen up since: a stuck one clears it once.
    pub button_spent: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Listener {
    AfterSeconds(u32),
    Capped,
}

#[derive(Clone, Copy, Debug)]
pub enum AtMachine {
    /// [`CodeTries::entered`] took the code of the device's label.
    Code(CodeTaken),
    /// The board's button. `whole_boot`: held from the kernel's first read of it to the last one before safe mode.
    Button { whole_boot: bool, screen: bool },
}

#[derive(Clone, Copy, Debug)]
pub struct CodeTaken(());

/// Wrong codes in a row, a count only the trusted keyboard moves: no login spends these tries or is locked by them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CodeTries {
    wrong: u32,
    shut_until_s: u64,
}

impl CodeTries {
    /// `now_s` is the uptime. A code not typed on a trusted keyboard, behind the secure-attention key, is not looked at.
    #[must_use]
    pub fn entered(&mut self, now_s: u64, trusted: bool, right: bool, l: &Limits) -> Option<CodeTaken> {
        if !trusted || now_s < self.shut_until_s {
            return None;
        }
        if right {
            *self = Self::default();
            return Some(CodeTaken(()));
        }
        self.wrong += 1;
        if self.wrong >= l.code_tries {
            *self = CodeTries { wrong: 0, shut_until_s: now_s + u64::from(l.code_lock_s) };
        }
        None
    }
}

impl Attempts {
    /// Failures since the last success or clear. A `settled` above `failed` was not written by this code: `None`.
    fn standing(self) -> Option<u32> {
        self.failed.checked_sub(self.settled)
    }

    #[must_use]
    pub fn listener(self, l: &Limits) -> Listener {
        match self.standing() {
            Some(0) => Listener::AfterSeconds(0),
            Some(n) if n < l.hard_cap => {
                let delay = u64::from(l.delay_s) << (n - 1).min(31);
                Listener::AfterSeconds(delay.min(u64::from(l.delay_max_s)) as u32)
            }
            _ => Listener::Capped,
        }
    }

    pub fn fail(&mut self) {
        self.failed = self.failed.saturating_add(1);
    }

    pub fn succeed(&mut self) {
        self.settled = self.failed;
    }

    pub fn button_up(&mut self) {
        self.button_spent = false;
    }

    /// The one way out of the cap. `false`, and nothing changes, when `what` does not clear it.
    #[must_use]
    pub fn clear(&mut self, what: AtMachine) -> bool {
        match what {
            AtMachine::Code(CodeTaken(())) => {}
            AtMachine::Button { whole_boot: true, screen: false } if !self.button_spent => self.button_spent = true,
            AtMachine::Button { .. } => return false,
        }
        self.settled = self.failed;
        true
    }
}
