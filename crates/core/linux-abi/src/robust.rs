// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Walk of the untrusted list from `set_robust_list` (Linux `exit_robust_list`, `kernel/futex/core.c`). No allocation.
//! The head is 24 bytes: `next`, a signed `futex_offset`, `list_op_pending`. The lock word sits at `entry + futex_offset`. Pointer bit 0 means PI.
//! Owner TID is the low 30 bits. Death sets `FUTEX_OWNER_DIED`, keeps `FUTEX_WAITERS` (a waiter is asleep, or about to sleep), and wakes one waiter (`EOWNERDEAD`).

/// `sizeof(struct robust_list_head)` on a 64-bit ISA. `set_robust_list` accepts only this length (`-EINVAL` otherwise).
pub const HEAD_LEN: u64 = 24;
pub const FUTEX_TID_MASK: u32 = 0x3FFF_FFFF;
pub const FUTEX_OWNER_DIED: u32 = 0x4000_0000;
pub const FUTEX_WAITERS: u32 = 0x8000_0000;

pub trait RobustMem {
    /// Word at `addr`, or `None` when the thread cannot read it.
    fn read_u64(&mut self, addr: u64) -> Option<u64>;
    /// 4-aligned word at `addr`, or `None` when it cannot be read.
    fn read_u32(&mut self, addr: u64) -> Option<u32>;
    /// Swap `old` for `new` at a 4-aligned `addr`. `Ok(())` on success, `Err(Some(current))` if the word changed, `Err(None)` if it cannot be written.
    fn cas_u32(&mut self, addr: u64, old: u32, new: u32) -> Result<(), Option<u32>>;
    fn wake_one(&mut self, addr: u64);
    /// Pointer bit 0 marks this thread. `Some(woke)` when Kconfig `FUTEX_PI` is on: write `FUTEX_OWNER_DIED` and hand the word to the top waiter, or leave both to that waiter when the word cannot be written. `None` leaves the word to this walk. With PI off, nobody sleeps on it.
    fn pi_owner_died(&mut self, _addr: u64) -> Option<bool> {
        None
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Walked {
    pub entries: u32,
    pub owner_died: u32,
    pub woken: u32,
}

/// Linux `handle_futex_death`. `pending` is an in-flight `list_op_pending`: a word left at 0 still wakes one waiter, because an unlock may already have handed over the lock.
fn word_death(mem: &mut impl RobustMem, uaddr: u64, tid: u32, pi: bool, pending: bool, w: &mut Walked) {
    if uaddr & 3 != 0 {
        return;
    }
    let seen = mem.read_u32(uaddr);
    // Whose an unreadable PI word is, the kernel's own state tells.
    if pi && seen.is_none_or(|v| v & FUTEX_TID_MASK == tid) {
        if let Some(woke) = mem.pi_owner_died(uaddr) {
            w.owner_died += 1;
            w.woken += woke as u32;
            return;
        }
    }
    let Some(mut uval) = seen else { return };
    loop {
        if pending && !pi && uval == 0 {
            mem.wake_one(uaddr);
            w.woken += 1;
            return;
        }
        if uval & FUTEX_TID_MASK != tid {
            return;
        }
        let new = (uval & FUTEX_WAITERS) | FUTEX_OWNER_DIED;
        match mem.cas_u32(uaddr, uval, new) {
            Ok(()) => break,
            // `FUTEX_WAITERS` landed under us. Retry on the word that is there now, as Linux does.
            Err(Some(now)) => uval = now,
            Err(None) => return,
        }
    }
    w.owner_died += 1;
    // PI waiters are `pi_owner_died`'s job. With PI off, nobody sleeps on the word.
    if !pi && uval & FUTEX_WAITERS != 0 {
        mem.wake_one(uaddr);
        w.woken += 1;
    }
}

fn fetch_entry(mem: &mut impl RobustMem, addr: u64) -> Option<(u64, bool)> {
    let v = mem.read_u64(addr)?;
    Some((v & !1, v & 1 != 0))
}

/// Linux `exit_robust_list` for `tid`. At most `limit` entries, plus the pending one, and both count. A `head` of 0 means nothing was registered.
pub fn exit_robust_list(mem: &mut impl RobustMem, head: u64, tid: u32, limit: u32) -> Walked {
    let mut w = Walked::default();
    if head == 0 || tid == 0 || tid > FUTEX_TID_MASK {
        return w;
    }
    let Some((mut entry, mut pi)) = fetch_entry(mem, head) else { return w };
    let Some(off) = mem.read_u64(head.wrapping_add(8)) else { return w };
    let Some((pending, pending_pi)) = fetch_entry(mem, head.wrapping_add(16)) else { return w };
    let mut left = limit;
    while entry != head && left > 0 {
        let next = fetch_entry(mem, entry);
        if entry != pending {
            w.entries += 1;
            word_death(mem, entry.wrapping_add(off), tid, pi, false, &mut w);
        }
        // An unreadable `next` ends the walk. The pending word stays unvisited, as in Linux.
        let Some((n, npi)) = next else { return w };
        entry = n;
        pi = npi;
        left -= 1;
    }
    if pending != 0 {
        w.entries += 1;
        word_death(mem, pending.wrapping_add(off), tid, pending_pi, true, &mut w);
    }
    w
}
