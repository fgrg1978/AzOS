// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A hardware error as an ISA reports it, and what every ISA does about it. The ISA decodes; [`HwError::action`] decides, once.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    /// The hardware put it right.
    Corrected,
    /// Bad data was found and marked; nothing has used it.
    Deferred,
    /// The interrupted code was about to use bad data. Only it is lost.
    Recoverable,
    /// The state of the machine is not known.
    Fatal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Context {
    User,
    Kernel,
    /// The kernel's copy out of a user's frame, already given up ([`HwError::give_up_copy`]).
    UserCopy,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BadAddr {
    Unknown,
    /// An address of the task that was running.
    User(u64),
    /// An address of the kernel's, in its map of RAM. Never leaves the kernel either.
    Kernel(u64),
    /// Of the machine. Never leaves the kernel, in a record or on the console.
    Phys(u64),
}

/// One report. A source with several (machine-check banks) makes one of each, and the worst decides last: a [`Action::Resume`]
/// first, so that its frame is known before the task ends or the machine halts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HwError {
    pub severity: Severity,
    pub context: Context,
    /// Where the bad memory is, when the report says. Without it the frame stays in service.
    pub addr: BadAddr,
    /// The ISA's syndrome word, for the console.
    pub syndrome: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Resume,
    /// End the task that was running, and it alone.
    EndTask,
    Halt,
}

impl HwError {
    /// A task cannot stop the machine by consuming an error: without an address its own end is enough. The kernel cannot go on
    /// from one, whatever the severity says of the hardware.
    pub const fn action(&self) -> Action {
        match (self.severity, self.context) {
            (Severity::Corrected | Severity::Deferred, _) | (Severity::Recoverable, Context::UserCopy) => Action::Resume,
            (Severity::Recoverable, Context::User) => Action::EndTask,
            (Severity::Recoverable, Context::Kernel) | (Severity::Fatal, _) => Action::Halt,
        }
    }

    /// The report once the copy that met it is given up. `None` where that is not enough: a report without an address may be
    /// about another access than the one it interrupted.
    pub const fn give_up_copy(self) -> Option<HwError> {
        match (self.severity, self.context, self.addr) {
            (Severity::Recoverable, Context::Kernel, BadAddr::Kernel(_)) => Some(HwError { context: Context::UserCopy, ..self }),
            _ => None,
        }
    }
}
