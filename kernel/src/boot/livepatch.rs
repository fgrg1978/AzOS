// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Signed livepatch (`LIVEPATCH`): pool bodies stay RX and only grow; each entry becomes one branch.
//! A failed redirect unwinds; an entry the unwind cannot put back keeps the patch's claim and bodies (`UndoStuck`). A QSBR miss is recorded, not undone; no CPU stops and nothing reverts.

use super::isa;
use azos_decision::{Rule, Verdict};
use azos_records::kprintln;
use azos_mm::text_poke::{self, patch, patch::Reason, patch::Redirect};
use azos_sync::SpinLock;

/// Is the livepatch built in?
const ENABLED: bool = azos_limits::LIVEPATCH;
/// Applied-patch slots (none without the feature).
const SLOTS: usize = if ENABLED { azos_limits::LIVEPATCH_MAX_PATCHES } else { 0 };

const ISA: u8 = if cfg!(target_arch = "riscv64") {
    patch::ISA_RISCV64
} else if cfg!(target_arch = "aarch64") {
    patch::ISA_AARCH64
} else {
    patch::ISA_X86_64
};

// Redirect overwrites one insn, so the entry slot must hold it:
// aarch64 1 nop; riscv64 a 4-aligned c.nop pair within 3 entry nops; x86_64 a 5-byte nopl.
const _: () = assert!(!ENABLED || azos_limits::LIVEPATCH_POOL_KIB != 0, "LIVEPATCH needs LIVEPATCH_POOL_KIB");
const _: () = assert!(
    !ENABLED || azos_limits::BOOT_SLOTS,
    "LIVEPATCH needs an epoch floor that rises: BOOT_SLOTS"
);
const _: () = assert!(
    !ENABLED || azos_limits::LIVEPATCH_ENTRY_NOPS >= if cfg!(target_arch = "aarch64") { 1 } else if cfg!(target_arch = "riscv64") { 3 } else { 5 },
    "LIVEPATCH needs LIVEPATCH_ENTRY_NOPS: 1 on aarch64, 3 on riscv64, 5 on x86_64"
);
const _: () = assert!(!ENABLED || azos_sync::qsbr::ON, "LIVEPATCH needs RCU_QSBR for its grace period");

struct State {
    /// Bytes of the pool handed out.
    used: u64,
    /// The entries each patch has claimed, from before its first write.
    slots: [patch::Claim; SLOTS],
}

static STATE: SpinLock<State> = SpinLock::new(State { used: 0, slots: [patch::Claim::EMPTY; SLOTS] });

/// Allowlisted leaf the probe patch replaces: never sleeps, `#[inline(never)]`, unmangled, with an entry slot.
#[no_mangle]
#[inline(never)]
pub(crate) extern "C" fn livepatch_probe_target() -> u32 {
    0x4c50_0001
}

/// Entries a patch may replace: `#[inline(never)]`, non-generic, never sleeps.
/// Not boot, trap, switch, `text_poke`, QSBR, or this file: the inlined closure goes with the entry.
fn is_patchable(va: u64) -> bool {
    [livepatch_probe_target as *const () as usize as u64].contains(&va)
}

/// `row` is `u32::MAX` when no row named the blob.
fn record(row: u32, name: u64, va: u64, reason: Reason) {
    let verdict = if reason.admitted() { Verdict::Admit } else { Verdict::Refuse };
    azos_decision::record(Rule::Livepatch, verdict, row, [name, va, reason.code()]);
    if reason.admitted() {
        kprintln!("[LIVEPATCH] {:016x} {} (row {}, entry {:#x})", name, reason.name(), row, va);
    } else {
        azos_records::kwarn!("[LIVEPATCH] {:016x} refused: {} (row {})", name, reason.name(), row);
    }
}

/// At most 8 bytes of kernel text at `va`, through the RX mapping.
fn read_text(va: u64, n: usize) -> [u8; 8] {
    let mut b = [0u8; 8];
    for (i, o) in b.iter_mut().enumerate().take(n) {
        // SAFETY: `va` is a function entry inside the mapped kernel text
        // (checked against `.azos_patch`), readable; a function is longer than
        // its entry slot.
        *o = unsafe { core::ptr::read_volatile((va as *const u8).add(i)) };
    }
    b
}

/// Replace the entry at `va` (`cur` must be what is there on x86_64).
fn swap_entry(va: u64, cur: Redirect, new: Redirect) -> Result<(), Reason> {
    let r = match (cur, new) {
        (_, Redirect::Word(w)) => text_poke::write_words(&[(va as usize, w)]).map(|_| ()),
        (Redirect::Bytes5(old), Redirect::Bytes5(new)) => text_poke::write_bp5(va as usize, &old, &new),
        // Encoders emit one form per ISA, so a Word is never replaced by bytes.
        (Redirect::Word(_), Redirect::Bytes5(_)) => return Err(Reason::Format),
    };
    r.map_err(|_| Reason::Poke)
}

/// Swap a redirected entry back to the bytes saved before the write.
fn restore_entry(s: &patch::Saved) -> Result<(), Reason> {
    let jmp = patch::redirect(ISA, s.va, s.body)?;
    swap_entry(s.va, jmp, s.restore())
}

/// On a QSBR miss the apply stays, recorded as `GraceMissed`.
fn grace(done: Reason) -> Reason {
    if azos_sync::qsbr::synchronize_rcu_for(Some(azos_limits::LIVEPATCH_GRACE_MS as u64)) {
        done
    } else {
        Reason::GraceMissed
    }
}

/// What an apply learned about the blob, for its record.
struct Seen {
    row: u32,
    va: u64,
}

fn apply_blob(blob: &mut [u8], floor: u32, seen: &mut Seen) -> Result<Reason, Reason> {
    if !ENABLED {
        return Err(Reason::Profile);
    }
    let build_id = isa::build_id().ok_or(Reason::BuildId)?;
    let topo = azos_topology::get().ok_or(Reason::NotAdmitted)?;
    let mut rows = [patch::Row { isa: 0, build_id: [0; 32], build_id_len: 0, sec_epoch: 0, sha256: [0; 32] };
                    azos_limits::TOPOLOGY_MAX_LIVEPATCHES];
    let mut nrows = 0;
    for (r, o) in topo.livepatches().iter().zip(rows.iter_mut()) {
        *o = patch::Row {
            isa: r.isa as u8,
            build_id: r.build_id.bytes,
            build_id_len: r.build_id.len,
            sec_epoch: r.sec_epoch,
            sha256: r.sha256,
        };
        nrows += 1;
    }
    let keys = azos_ota::trusted_keys();
    let (ts, te) = isa::text_range();
    let sites = isa::patch_sites();
    let ctx = patch::Ctx {
        isa: ISA,
        build_id: &build_id,
        floor,
        text: (ts as u64, te as u64),
        rows: &rows[..nrows],
        sha256: &|b| azos_crypto::sha256::sha256(b),
        // No update key: refuse, same as OTA.
        verify: &|s, digest| {
            !azos_crypto::sig::TrustedKeys::is_empty(&keys) && s.verify(&keys, azos_crypto::sig::RsigKind::Livepatch, digest)
        },
        allowed: &is_patchable,
        has_site: &|va| sites.contains(&va),
    };
    let v = patch::verify(blob, &ctx)?;
    seen.row = v.row as u32;
    seen.va = v.funcs[0].old_va;

    if text_poke::alias().is_none() && text_poke::init(ts, te).is_none() {
        return Err(Reason::NoAlias);
    }
    let pool = isa::patch_pool();
    let (pool, elen) = ((pool.0 as u64, pool.1 as u64), patch::entry_len(ISA));

    // Claim pool, slot, and entries before any write. Give pool bytes back only if nothing was written.
    // Held so a second apply cannot sample bytes `write_bp5` must match. A live patch keeps the claim.
    let mut sites = [0u64; patch::MAX_FUNCS];
    for (o, f) in sites.iter_mut().zip(&v.funcs[..v.nfuncs]) {
        *o = patch::site(ISA, f.old_va);
    }
    let (slot, before, at) = {
        let mut st = STATE.lock_irqsave();
        let slot = st.slots.iter().position(|s| s.state == patch::SLOT_FREE).ok_or(Reason::TableFull)?;
        if st.slots.iter().any(|s| s.holds_any(&sites[..v.nfuncs])) {
            return Err(Reason::Entry);
        }
        let at = patch::place(&v, pool, st.used)?;
        let before = st.used;
        st.used = at.end;
        st.slots[slot] = patch::Claim { state: patch::SLOT_BUSY, n: v.nfuncs as u8, sites };
        (slot, before, at)
    };
    let free = |written: bool| {
        let mut st = STATE.lock_irqsave();
        st.slots[slot] = patch::Claim::EMPTY;
        if !written && st.used == at.end {
            st.used = before;
        }
    };

    let mut rec = [patch::Saved::default(); patch::MAX_FUNCS];
    let mut jumps = [Redirect::Word(0); patch::MAX_FUNCS];
    let prep = (|| {
        patch::relocate(blob, &v, &at)?;
        for i in 0..v.nfuncs {
            let f = &v.funcs[i];
            let span = patch::entry_span(ISA, f.old_va);
            let seen = read_text(f.old_va, span);
            if !patch::entry_is_slot(ISA, f.old_va, &seen[..span]) {
                return Err(Reason::Entry);
            }
            let va = patch::site(ISA, f.old_va);
            let mut bytes = [0u8; 5];
            bytes[..elen].copy_from_slice(&seen[span - elen..span]);
            jumps[i] = patch::redirect(ISA, va, at.body_va[i])?;
            rec[i] = patch::Saved { va, body: at.body_va[i], bytes, len: elen as u8 };
        }
        Ok(())
    })();
    if let Err(e) = prep {
        free(false);
        return Err(e);
    }

    let mut written = false;
    for i in 0..v.nfuncs {
        let f = &v.funcs[i];
        let body = &blob[f.body_off..f.body_off + f.body_len];
        if text_poke::write_bytes(at.body_va[i] as usize, body).is_err() {
            free(written);
            return Err(Reason::Poke);
        }
        written = true;
    }
    for i in 0..v.nfuncs {
        let s = &rec[i];
        let cur = if elen == 5 { Redirect::Bytes5([s.bytes[0], s.bytes[1], s.bytes[2], s.bytes[3], s.bytes[4]]) } else { Redirect::Word(0) };
        if let Err(e) = swap_entry(s.va, cur, jumps[i]) {
            // The pool bytes stay either way: `used` is not rewound once a body is written.
            let stuck = patch::unwind(&rec[..i], restore_entry);
            {
                let mut st = STATE.lock_irqsave();
                st.slots[slot] = st.slots[slot].after_unwind(stuck);
            }
            if stuck != 0 {
                azos_records::kerr!("[LIVEPATCH] {} entries still jump to the patch: its code stays in the pool and its entries stay claimed", stuck);
                return Err(Reason::UndoStuck);
            }
            return Err(e);
        }
    }

    let reason = grace(Reason::Applied);
    STATE.lock_irqsave().slots[slot].state = patch::SLOT_LIVE;
    Ok(reason)
}

/// Verify and apply `blob` (relocations are bound in place). `floor` is the OTA `min_sec_epoch`.
fn apply(blob: &mut [u8], floor: u32) {
    let name = u64::from_be_bytes(azos_crypto::sha256::sha256(blob)[..8].try_into().unwrap_or([0; 8]));
    let mut seen = Seen { row: u32::MAX, va: 0 };
    let reason = apply_blob(blob, floor, &mut seen).unwrap_or_else(|reason| reason);
    record(seen.row, name, seen.va, reason);
}

/// After topology, volume, boot record, and the text writer; before any other CPU.
/// A missing blob is only logged. With the feature off, each row of this ISA is recorded as refused.
pub(crate) fn install_livepatch() {
    let Some(topo) = azos_topology::get() else { return };
    let rows = topo.livepatches();
    if rows.iter().all(|r| r.isa as u8 != ISA) {
        return;
    }
    let floor = if ENABLED { azos_ota::ota_floor() } else { None };
    for (i, row) in rows.iter().enumerate().filter(|(_, r)| r.isa as u8 == ISA) {
        let name = u64::from_be_bytes(row.sha256[..8].try_into().unwrap_or([0; 8]));
        if !ENABLED {
            record(i as u32, name, 0, Reason::Profile);
            continue;
        }
        let Some(floor) = floor else {
            record(i as u32, name, 0, Reason::NoFloor);
            continue;
        };
        // 8.3 name from the first 4 hash bytes: one name per blob, fits FAT.
        let mut path = *b"/fat/PATCH/00000000.PCH";
        for (k, b) in row.sha256[..4].iter().enumerate() {
            path[11 + 2 * k] = b"0123456789ABCDEF"[(b >> 4) as usize];
            path[12 + 2 * k] = b"0123456789ABCDEF"[(b & 15) as usize];
        }
        match read_blob(&path) {
            Blob::Absent => kprintln!("[LIVEPATCH] row {}: no blob at {}", i, core::str::from_utf8(&path).unwrap_or("?")),
            Blob::Unreadable => {
                azos_records::kwarn!("[LIVEPATCH] row {}: the blob could not be read", i);
                record(i as u32, name, 0, Reason::Format);
            }
            Blob::TooLarge => record(i as u32, name, 0, Reason::Format),
            Blob::Read(mut v) => {
                apply(&mut v, floor);
            }
        }
    }
}

enum Blob {
    Absent,
    Unreadable,
    TooLarge,
    Read(alloc::vec::Vec<u8>),
}

/// All of `path`, up to `LIVEPATCH_MAX_BLOB_KIB`.
fn read_blob(path: &[u8]) -> Blob {
    let max = azos_limits::LIVEPATCH_MAX_BLOB_KIB * 1024;
    let mut buf = alloc::vec::Vec::new();
    if buf.try_reserve_exact(max).is_err() {
        return Blob::TooLarge;
    }
    buf.resize(max, 0);
    match azos_fs::vfs_read_whole(path, &mut buf, usize::MAX, &mut |_| {}) {
        azos_fs::WholeFile::Absent => Blob::Absent,
        azos_fs::WholeFile::Failed => Blob::Unreadable,
        azos_fs::WholeFile::TooLarge => Blob::TooLarge,
        azos_fs::WholeFile::Read(n) => {
            buf.truncate(n);
            Blob::Read(buf)
        }
    }
}
