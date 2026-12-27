// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Resending from the send ring after an ACK, and the count of segments resent.

use core::sync::atomic::{AtomicU64, Ordering};

use super::{
    next_hole, sack_next_seg, sack_pipe, send_segment_with_window, IpAddr, Recovery, Ref, Resend, RECOVERY_RETX_BURST,
    TCP, TCP_ACK, TCP_MSS,
};
use crate::seq::seq_lt;

/// Segments resent: by the retransmission timer, a duplicate ACK or SACK recovery.
pub(super) static RETRANSMITS: AtomicU64 = AtomicU64::new(0);

pub fn retransmits() -> u64 { RETRANSMITS.load(Ordering::Relaxed) }

/// Resend what `process_ack` chose, one segment per lock hold, from the send ring, skipping SACKed bytes, never past the peer's window. `rtx_next` is how far this recovery has resent. A retransmission ends the RTT sample (Karn).
pub(super) fn retransmit(r: Ref, mac: &[u8; 6], ip: &IpAddr, resend: Resend) {
    let max = match resend {
        Resend::None       => return,
        Resend::One { .. } => 1,
        Resend::Window | Resend::SackEntry | Resend::Sack | Resend::SackLost => RECOVERY_RETX_BURST,
    };
    let mut buf = [0u8; TCP_MSS];
    for i in 0..max {
        let (seq, len, ack, rip, lp, rp, win, opts, before, after) = {
            let mut t = TCP.lock();
            let Some(c) = t.conn(r) else { return };
            let from = if seq_lt(c.rtx_next, c.snd_una) { c.snd_una } else { c.rtx_next };
            // `rescue`: NextSeg rule (4), which moves RescueRxt and not HighRxt.
            let (s, mut len, rescue) = match resend {
                Resend::None => return,
                Resend::One { limit } => match next_hole(c, from, limit) {
                    Some((s, len)) => (s, len, false),
                    None => return,
                },
                Resend::Window => match next_hole(c, from, c.recover) {
                    Some((s, len)) => (s, len, false),
                    None => return,
                },
                // (4.3): the first segment presumed dropped, whatever `pipe` says. SND.UNA is never SACKed.
                Resend::SackEntry if i == 0 => {
                    if c.recovery != Recovery::Sack { return; }
                    match next_hole(c, c.snd_una, c.seq) {
                        Some((s, len)) => (s, len, false),
                        None => return,
                    }
                }
                // (C): SetPipe() again per segment. Each one moves HighRxt, and another ACK may have moved the scoreboard.
                Resend::SackEntry | Resend::Sack | Resend::SackLost => {
                    if c.recovery != Recovery::Sack { return; }
                    let smss = c.smss();
                    if c.cwnd.saturating_sub(sack_pipe(c, smss)) < smss { return; }
                    match sack_next_seg(c, smss, resend != Resend::SackLost) {
                        Some(seg) => seg,
                        None => return,
                    }
                }
            };
            let wnd_end = c.snd_una.wrapping_add(c.remote_window);
            if !seq_lt(s, wnd_end) {
                return;
            }
            len = len.min(wnd_end.wrapping_sub(s) as usize);
            // After a timeout, SND.UNA through this segment counts against the one-segment window as it reopens.
            if resend == Resend::Window
                && s.wrapping_sub(c.snd_una).saturating_add(len as u32) > c.cwnd
            {
                return;
            }
            c.tx_read(s.wrapping_sub(c.snd_una) as usize, &mut buf[..len]);
            let before = (c.rtx_next, c.rescue);
            if rescue {
                // Rule (4): RescueRxt = RecoveryPoint. HighRxt must not move.
                c.rescue = c.recover;
            } else {
                // (C.2) HighRxt is the last byte of this segment. For (4.3) RescueRxt is too.
                c.rtx_next = s.wrapping_add(len as u32);
                if resend == Resend::SackEntry && i == 0 {
                    c.rescue = c.rtx_next;
                }
            }
            c.rtt_on = false;
            let opts = c.seg_opts(azos_time::now(), false);
            (s, len, c.ack, c.remote_ip, c.local_port, c.remote_port, c.advertise(), opts, before, (c.rtx_next, c.rescue))
        };
        // Live window, as in `send_data`. Not-ECT: a retransmission is never marked (RFC 3168 §6.1.5).
        let sent = send_segment_with_window(mac, ip, &rip, lp, rp, TCP_ACK | opts.flags, seq, ack,
                                            &buf[..len], win, opts.get(), 0);
        if sent == 0 {
            RETRANSMITS.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        // Not sent: these bytes are still owed, so the next ACK in recovery resends them instead of waiting out the timer.
        #[cfg(not(feature = "tcp-resend-refused-canary"))]
        if let Some(c) = TCP.lock().conn(r) {
            if (c.rtx_next, c.rescue) == after {
                (c.rtx_next, c.rescue) = before;
            }
        }
        #[cfg(feature = "tcp-resend-refused-canary")]
        let _ = (before, after);
        return;
    }
}
