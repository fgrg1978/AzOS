// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Verdict of a module against the build-time digest table, and who holds which one-shot token. No kernel call. The token table is sized by Kconfig `MODULE_TOKENS`. `module_ops` keeps the tokens under its own spin lock.

/// What the digest table (`MODULE_SHA256`, generated into the kernel image
/// by `tools/build/module_hashes.py`) says about a module the server hands in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The name has a row and the bytes hash to that row's digest.
    Listed,
    /// The name has a row, but the bytes are not the ones the build hashed.
    DigestNotInTable,
    /// No row has this name: a module outside the table. There is no second
    /// list, key or manifest that could admit it; the only way in is a kernel
    /// rebuilt with the module in the table.
    NoEntry,
}

/// The verdict on module `name` whose file bytes hash to `digest`. The name
/// must equal a row's name exactly (no prefix, no case folding), and the
/// digest is compared only with that row's: a module outside the table cannot
/// borrow the digest of a listed one.
pub fn verdict(table: &[(&str, [u8; 32])], name: &[u8], digest: &[u8; 32]) -> Verdict {
    match table.iter().find(|(n, _)| n.as_bytes() == name) {
        Some((_, d)) if d == digest => Verdict::Listed,
        Some(_) => Verdict::DigestNotInTable,
        // Host canary, never in a real build: a name with no row is admitted,
        // which is what a second root of trust would make true.
        None if cfg!(feature = "module-unlisted-canary") => Verdict::Listed,
        None => Verdict::NoEntry,
    }
}

/// Index of the row named `name` (the position `verdict` judged).
pub fn row_of(table: &[(&str, [u8; 32])], name: &[u8]) -> Option<usize> {
    table.iter().position(|(n, _)| n.as_bytes() == name)
}

/// Whom a token is bound to: the Domain whose authority the op spends, in the address space the module goes to. A Domain has a second
/// space during a driver swap, and what the old server verified is not its successor's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Holder {
    /// The process, by its first thread. It ends what the process holds
    /// ([`Tokens::release`]) and gives no right: an exec changes the space and
    /// a swap the Domain, and neither changes this.
    pub process: u32,
    /// The Domain's key, its generation included; never 0.
    pub domain: u32,
    /// The address space's key, its generation included.
    pub space: usize,
}

/// The holder a task is. `None` for one in no Domain or with no address space of its own: it holds no token.
/// Canary `module-receipt-by-tid-canary`: the task itself, so another thread of the same host cannot finish a load.
pub fn holder(tid: u32, process: u32, domain: u32, space: Option<usize>) -> Option<Holder> {
    if cfg!(feature = "module-receipt-by-tid-canary") {
        return Some(Holder { process, domain: tid, space: 0 });
    }
    space.filter(|_| domain != 0).map(|space| Holder { process, domain, space })
}

/// Run `act` on `table` as the caller `who` names. `who` is asked under the
/// table's lock: a driver swap moves the caller to another Domain and then
/// takes the same lock to clear what the old one held, so nothing is stored for
/// a Domain already left. `None` when `who` names no holder.
/// Canary `module-holder-early-canary`: `who` is asked before the lock.
pub fn as_caller<T, R>(table: &azos_sync::SpinLock<T>, who: impl FnOnce() -> Option<Holder>, act: impl FnOnce(&mut T, Holder) -> R) -> Option<R> {
    if cfg!(feature = "module-holder-early-canary") {
        let who = who()?;
        return Some(act(&mut table.lock(), who));
    }
    let mut table = table.lock();
    let who = who()?;
    Some(act(&mut table, who))
}

/// One live token: who holds it, its nonce, how many pages it allows to become
/// executable, the digest-table row of the module it verified (what
/// `DOMAIN_MODULE_MAP_X` compares the relocated text with), and for a native
/// module its signed record `B`, kept here so the two never part.
#[derive(Clone, Copy)]
struct Slot<B: Copy> {
    who: Holder,
    nonce: u32,
    max_pages: usize,
    row: usize,
    bound: Option<B>,
}

impl<B: Copy> Slot<B> {
    fn held_by(&self, who: Holder) -> bool {
        (self.who.domain == who.domain || cfg!(feature = "module-receipt-cross-domain-canary"))
            && (self.who.space == who.space || cfg!(feature = "module-receipt-any-space-canary"))
    }
}

/// `N` token slots.
pub struct Tokens<B: Copy, const N: usize> {
    slots: [Option<Slot<B>>; N],
}

impl<B: Copy, const N: usize> Tokens<B, N> {
    pub const fn new() -> Self {
        Self { slots: [None; N] }
    }

    /// Grant `who` a token, in the slot of its process's previous one or in a free
    /// slot. `None` when every slot is another holder's: a live token is never
    /// taken from it. Returns the slot index (0-based).
    /// Canary `module-receipt-evict-canary`: one is evicted, chosen by the nonce.
    pub fn grant(&mut self, who: Holder, nonce: u32, max_pages: usize, row: usize, bound: Option<B>) -> Option<usize> {
        let evict = cfg!(feature = "module-receipt-evict-canary").then_some((nonce >> 1) as usize % N);
        let i = self.slots.iter().position(|s| s.is_some_and(|s| s.who.process == who.process))
            .or_else(|| self.slots.iter().position(Option::is_none))
            .or(evict)?;
        self.slots[i] = Some(Slot { who, nonce, max_pages, row, bound });
        Some(i)
    }

    /// Consume the token in 1-based `slot` if it is `who`'s and its nonce is
    /// `nonce`: one attempt per verification, whatever the caller does next.
    /// Returns the pages it allows, the module's table row and its record.
    pub fn take(&mut self, slot: usize, who: Holder, nonce: u32) -> Option<(usize, usize, Option<B>)> {
        let at = self.slots.get_mut(slot.checked_sub(1)?)?;
        let s = at.filter(|s| s.held_by(who) && s.nonce == nonce)?;
        *at = None;
        Some((s.max_pages, s.row, s.bound))
    }

    /// `process` is running another image: what the old one verified is not
    /// this one's, and its slot is free.
    pub fn execed(&mut self, process: u32) -> usize {
        if cfg!(feature = "module-token-exec-canary") {
            return 0;
        }
        self.drop_of(process)
    }

    /// `process` is ending, or left its Domain: an unused token goes with it.
    /// Returns how many were dropped.
    pub fn release(&mut self, process: u32) -> usize {
        if cfg!(feature = "module-token-leak-canary") {
            return 0;
        }
        self.drop_of(process)
    }

    fn drop_of(&mut self, process: u32) -> usize {
        let mut n = 0;
        for s in self.slots.iter_mut().filter(|s| s.is_some_and(|s| s.who.process == process)) {
            *s = None;
            n += 1;
        }
        n
    }

    /// Does `who` hold a live token?
    pub fn holds(&self, who: Holder) -> bool {
        self.slots.iter().flatten().any(|s| s.held_by(who))
    }
}
