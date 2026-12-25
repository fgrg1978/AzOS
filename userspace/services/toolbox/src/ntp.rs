// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Text for `ntp`: where the SNTP client and the clock discipline stand.
//!
//! No system call in this file, so a host test can pull it in with `#[path]`
//! (`tests/host/net-tests`). `main.rs` `ntp()` does the two reads
//! (`Net::ntp_status`, `Clock::status`).

use super::host::write_v4;
use azos_devif::clock::{SOURCE_GNSS, SOURCE_NTP, SOURCE_PTP, STATE_SYNCED};
use azos_devif::{ClockStatus, NtpStatus};
use core::fmt::{self, Write};

/// Client lines always. Clock lines only when a discipline status was passed in.
pub fn write_report(w: &mut dyn Write, ntp: &NtpStatus, clock: Option<&ClockStatus>) -> fmt::Result {
    w.write_str("server ")?;
    if ntp.server == 0 {
        w.write_str("none (no lease names one and NTP_SERVER is empty or did not resolve)")?;
    } else {
        write_v4(w, &ntp.server.to_be_bytes())?;
    }
    w.write_char('\n')?;
    if ntp.synced != 0 {
        writeln!(
            w,
            "client synced: last reply {} s after the Unix epoch, {} s ago; {} exchanges, {} given up",
            ntp.last_unix_sec,
            ntp.age_ms / 1000,
            ntp.exchanges,
            ntp.failures
        )?;
    } else {
        writeln!(w, "client not synced: {} exchanges, {} given up", ntp.exchanges, ntp.failures)?;
    }
    if let Some(c) = clock {
        let source = match c.source {
            SOURCE_NTP => "ntp",
            SOURCE_PTP => "ptp",
            SOURCE_GNSS => "gnss",
            _ => "none",
        };
        writeln!(
            w,
            "clock {}: source {}, frequency {:+} ppb, phase {:+} ns, {} steps, {} samples refused",
            if c.state == STATE_SYNCED { "synced" } else { "unset" },
            source,
            c.freq_ppb,
            c.phase_ns,
            c.steps,
            c.rejected
        )?;
    }
    Ok(())
}
