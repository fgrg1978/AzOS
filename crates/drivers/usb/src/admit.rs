// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A device names its own class. Class is not a reason to hand that device a driver.

use crate::class::cdc::{CLASS_COMM, CLASS_DATA};
use azos_decision::numbers::UsbWhy;
use azos_decision::Verdict;

/// How many rows fit. The topology sets the cap.
pub const MAX_ROWS: usize = azos_limits::TOPOLOGY_MAX_USB_RULES as usize;

/// One `[usb.NAME]` row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Row {
    pub port: Option<u8>,
    pub vid: Option<u16>,
    pub pid: Option<u16>,
    pub class: Option<u8>,
    pub allow: bool,
    pub on: On,
    /// A disk it admits is driven as Bulk-Only, whatever else the device offers.
    pub bulk_only: bool,
}

/// The controller a row is about.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum On {
    /// It names none: any controller, or the first one if it names a port.
    #[default]
    Any,
    /// The one these rows are read for.
    This,
    /// Another. It matches nothing, but it is a row: the default for no rows at all does not hold.
    Other,
}

/// Why an interface was admitted or refused, and what became of a device that can type ([`crate::confirm`]). The record has [`UsbWhy`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Reason {
    Row = UsbWhy::Row as u8,
    RowRefuses = UsbWhy::RowRefuses as u8,
    /// The table has rows, and none of them matched.
    NoRow = UsbWhy::NoRowMatches as u8,
    NoRows = UsbWhy::NoRows as u8,
    OpenWithoutRows = UsbWhy::OpenWithoutRows as u8,
    /// Too many failures: the port is ignored for a while. The record's class triple is the route.
    PortIgnored = UsbWhy::PortIgnored as u8,
    /// The code is on the trusted screen.
    AwaitingConfirm = UsbWhy::AwaitingConfirm as u8,
    Confirmed = UsbWhy::Confirmed as u8,
    /// Too many wrong codes, no code in time, or too soon after a refusal.
    ConfirmRefused = UsbWhy::ConfirmRefused as u8,
    FirstAtBoot = UsbWhy::FirstAtBoot as u8,
    /// No trusted screen can show a code.
    CannotAsk = UsbWhy::CannotAsk as u8,
    /// A signed row names the device: it may type without a code.
    NamedByRow = UsbWhy::NamedByRow as u8,
    /// Let in from an accepted keyboard.
    Vouched = UsbWhy::Vouched as u8,
    /// Trusted before a reset of the controller, and never unplugged.
    KeptOverReset = UsbWhy::KeptOverReset as u8,
    /// No row admits it, and an administrator is asked ([`crate::usbcore::Standing`]).
    AwaitingApproval = UsbWhy::AwaitingApproval as u8,
    Approved = UsbWhy::Approved as u8,
    ApprovalRefused = UsbWhy::ApprovalRefused as u8,
    /// Approved, and then it could not be read again, or did not read or start as the device that was asked about.
    Changed = UsbWhy::Changed as u8,
    /// No row admits it, and the machine has no other keyboard: it is asked for a code instead.
    OnlyKeyboard = UsbWhy::OnlyKeyboard as u8,
    /// An approved device left or was reset, perhaps before it was let in.
    ApprovalEnded = UsbWhy::ApprovalEnded as u8,
    /// It came while the machine was contained, and is no keyboard.
    Contained = UsbWhy::Contained as u8,
}

impl Reason {
    const fn why(self) -> UsbWhy {
        match self {
            Reason::Row => UsbWhy::Row,
            Reason::RowRefuses => UsbWhy::RowRefuses,
            Reason::NoRow => UsbWhy::NoRowMatches,
            Reason::NoRows => UsbWhy::NoRows,
            Reason::OpenWithoutRows => UsbWhy::OpenWithoutRows,
            Reason::PortIgnored => UsbWhy::PortIgnored,
            Reason::AwaitingConfirm => UsbWhy::AwaitingConfirm,
            Reason::Confirmed => UsbWhy::Confirmed,
            Reason::ConfirmRefused => UsbWhy::ConfirmRefused,
            Reason::FirstAtBoot => UsbWhy::FirstAtBoot,
            Reason::CannotAsk => UsbWhy::CannotAsk,
            Reason::NamedByRow => UsbWhy::NamedByRow,
            Reason::Vouched => UsbWhy::Vouched,
            Reason::KeptOverReset => UsbWhy::KeptOverReset,
            Reason::AwaitingApproval => UsbWhy::AwaitingApproval,
            Reason::Approved => UsbWhy::Approved,
            Reason::ApprovalRefused => UsbWhy::ApprovalRefused,
            Reason::Changed => UsbWhy::Changed,
            Reason::OnlyKeyboard => UsbWhy::OnlyKeyboard,
            Reason::ApprovalEnded => UsbWhy::ApprovalEnded,
            Reason::Contained => UsbWhy::Contained,
        }
    }

    pub const fn admitted(self) -> bool {
        matches!(
            self,
            Reason::Row
                | Reason::OpenWithoutRows
                | Reason::Confirmed
                | Reason::FirstAtBoot
                | Reason::NamedByRow
                | Reason::Vouched
                | Reason::KeptOverReset
                | Reason::Approved
                | Reason::OnlyKeyboard
        )
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Admission {
    rows: [Row; MAX_ROWS],
    len: usize,
    open_without_rows: bool,
    /// More rows were offered than fit, so nothing is admitted.
    overflow: bool,
    /// See [`Admission::beyond_first`].
    beyond_first: bool,
}

impl Admission {
    pub const fn build() -> Self {
        Self::with_default(azos_limits::USB_ADMIT_WITHOUT_ROWS)
    }

    pub const fn with_default(open_without_rows: bool) -> Self {
        Self {
            rows: [Row { port: None, vid: None, pid: None, class: None, allow: false, on: On::Any, bulk_only: false }; MAX_ROWS],
            len: 0,
            open_without_rows,
            overflow: false,
            beyond_first: false,
        }
    }

    /// The rows as a controller other than the first reads them. A row that names a port and no controller names one of the first: what it allows there it allows nowhere else, and what it denies there it denies at that port of every controller.
    pub fn beyond_first(mut self) -> Self {
        self.beyond_first = true;
        self
    }

    /// Next row, in file order. One row past the cap makes the whole set refuse every device.
    pub fn push(&mut self, row: Row) {
        if self.len == MAX_ROWS {
            self.overflow = true;
            return;
        }
        self.rows[self.len] = row;
        self.len += 1;
    }

    pub fn rows(&self) -> &[Row] {
        &self.rows[..self.len]
    }

    fn matching(&self, port: u8, vid: u16, pid: u16, class: u8) -> Option<&Row> {
        self.rows().iter().find(|r| {
            let first_only = self.beyond_first && r.allow && r.on == On::Any;
            r.on != On::Other && r.port.is_none_or(|n| n == port && !first_only) && r.vid.is_none_or(|v| v == vid) && r.pid.is_none_or(|p| p == pid) && r.class.is_none_or(|c| c == class)
        })
    }

    /// The row that admits this interface names its vendor, its product and its class: the administrator's word for that device.
    pub fn names(&self, port: u8, vid: u16, pid: u16, class: u8) -> bool {
        !self.overflow && self.matching(port, vid, pid, class).is_some_and(|r| r.allow && r.vid.is_some() && r.pid.is_some() && r.class.is_some())
    }

    /// A row lets in a device that can type: an input device or, with `serial`, one that becomes the console.
    pub fn admits_typing(&self, serial: bool) -> bool {
        let types = |class: u8| class == 3 || serial && matches!(class, CLASS_COMM | CLASS_DATA);
        !self.overflow && self.rows().iter().any(|r| r.allow && r.on != On::Other && r.class.is_none_or(types))
    }

    /// [`Row::bulk_only`] of the row that admits this interface.
    pub fn bulk_only(&self, port: u8, vid: u16, pid: u16, class: u8) -> bool {
        !self.overflow && self.matching(port, vid, pid, class).is_some_and(|r| r.bulk_only)
    }

    /// No row says anything about this interface, so a person may. Never when rows were lost: one of them may refuse it.
    pub fn asks(&self, port: u8, vid: u16, pid: u16, class: u8) -> bool {
        !self.overflow && matches!(self.decide(port, vid, pid, class), Reason::NoRow | Reason::NoRows)
    }

    pub fn decide(&self, port: u8, vid: u16, pid: u16, class: u8) -> Reason {
        #[cfg(feature = "canary-admit-all")]
        let _ = (port, vid, pid, class, self.open_without_rows);
        #[cfg(feature = "canary-admit-all")]
        return Reason::Row;
        #[cfg(not(feature = "canary-admit-all"))]
        {
            if self.overflow {
                return Reason::NoRow;
            }
            if self.len == 0 {
                return if self.open_without_rows { Reason::OpenWithoutRows } else { Reason::NoRows };
            }
            match self.matching(port, vid, pid, class) {
                Some(r) if r.allow => Reason::Row,
                Some(_) => Reason::RowRefuses,
                None => Reason::NoRow,
            }
        }
    }
}

/// `triple` packs the interface class, subclass, and protocol. Receipt id, or 0 when nothing was stored.
pub fn record(controller: u8, root_port: u8, vid_pid: u32, triple: u32, reason: Reason) -> u64 {
    record_by(controller, root_port, vid_pid, triple, reason, 0)
}

/// [`record`] with who decided: the account's `[login.NAME]` row from 1. 0: nobody, or the user the device made.
pub fn record_by(controller: u8, root_port: u8, vid_pid: u32, triple: u32, reason: Reason, by: u32) -> u64 {
    let verdict = if reason.admitted() { Verdict::Admit } else { Verdict::Refuse };
    azos_decision::numbers::record_usb(verdict, (controller as u32) << 8 | root_port as u32, vid_pid, triple, reason.why(), by)
}
