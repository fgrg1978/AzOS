// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A device names its own class. Class is not a reason to hand that device a driver.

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
}

/// Why an interface was admitted or refused. The record has [`UsbWhy`].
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
        }
    }

    pub const fn admitted(self) -> bool {
        matches!(self, Reason::Row | Reason::OpenWithoutRows)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Admission {
    rows: [Row; MAX_ROWS],
    len: usize,
    open_without_rows: bool,
    /// More rows were offered than fit, so nothing is admitted.
    overflow: bool,
}

impl Admission {
    pub const fn build() -> Self {
        Self::with_default(azos_limits::USB_ADMIT_WITHOUT_ROWS)
    }

    pub const fn with_default(open_without_rows: bool) -> Self {
        Self {
            rows: [Row { port: None, vid: None, pid: None, class: None, allow: false }; MAX_ROWS],
            len: 0,
            open_without_rows,
            overflow: false,
        }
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
            for r in self.rows() {
                if r.port.is_none_or(|n| n == port) && r.vid.is_none_or(|v| v == vid) && r.pid.is_none_or(|p| p == pid) && r.class.is_none_or(|c| c == class) {
                    return if r.allow { Reason::Row } else { Reason::RowRefuses };
                }
            }
            Reason::NoRow
        }
    }
}

/// `triple` packs the interface class, subclass, and protocol. Receipt id, or 0 when nothing was stored.
pub fn record(root_port: u8, vid_pid: u32, triple: u32, reason: Reason) -> u64 {
    let verdict = if reason.admitted() { Verdict::Admit } else { Verdict::Refuse };
    azos_decision::numbers::record_usb(verdict, root_port as u32, vid_pid, triple, reason.why())
}
