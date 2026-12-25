// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `DOMAIN_MODULE_VERIFY`, `DOMAIN_MODULE_MAP_X` and `DOMAIN_MODULE_STARTED`:
//! the kernel half of loading a native driver module (`.az`) into a ring-3
//! host. Kconfig `AZ_MODULES`; without it the three numbers are unassigned.
//!
//! `sys_mmap` refuses `PROT_EXEC` and there is no `mprotect`, so ring 3 can
//! make no memory executable. A module is new code in a running process, and
//! this is the only way in:
//!
//! 1. The host hands the module FILE bytes to VERIFY. The kernel hashes them
//!    and judges the signature: a module key, no other role's, a binding
//!    record that names the file, an epoch at or above the rollback floor. It
//!    grants a one-shot token bound to the caller's Domain and address space,
//!    to the module's length and to its binding record. A refusal is recorded.
//! 2. The host relocates the module in its own memory at a slot of its binding
//!    record, then calls MAP_X with the token and the text range. The range is
//!    frozen read-only and NOT executable (shootdown, reclaimer held off),
//!    hashed through the kernel's alias, and made read-execute only when it
//!    hashes to the signed digest of that slot. On a mismatch it is unmapped,
//!    the refusal is recorded and the host task ENDS
//!    (`module_postreloc::outcome`). No thread runs a byte of it before the
//!    digest has matched, and nothing is writable and executable at once.
//! 3. The host says that the entry returned success, and the module's
//!    rollback floor rises.
//!
//! The kernel does not relocate: that engine parses untrusted input, which
//! stays out of supervisor mode.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use azos_abi::error::Status;
use azos_abi::syscall_nr::{MODULE_MAX_BYTES, MODULE_NAME_MAX};
use azos_azmod::binding;
use azos_crypto::sha256;
use azos_records::kprintln;
use azos_arch::{ArchPlatform, ARCH};

use crate::module_postreloc::{self, Outcome, Verdict as Reloc};
use crate::module_tokens::{self, Holder, Tokens};

/// Live tokens at once, every module host's in one pool (Kconfig
/// `MODULE_TOKENS`). A host verifies and maps one module at a time; the
/// default four lets a few hosts start in parallel. One more is told `Busy`.
const SLOTS: usize = azos_limits::MODULE_TOKENS;

/// What a token carries: the module's binding record and epoch, copied
/// from the bytes VERIFY hashed, never read again from the caller's memory.
type Bound = (binding::Binding, u32);
static TOKENS: azos_sync::SpinLock<Tokens<Bound, SLOTS>> =
    azos_sync::SpinLock::new(Tokens::new());
/// Native modules made executable whose host has not said its entry returned success: two texts per host (the running module's and its replacement's).
static AZ_STARTING: azos_sync::SpinLock<azos_azmod::starting::Starting<{ 2 * SLOTS }>> = azos_sync::SpinLock::new(azos_azmod::starting::Starting::new());
/// Set once a module ran whose rollback floor could not be kept. Never cleared.
static FLOOR_UNKEPT: AtomicBool = AtomicBool::new(false);
/// Kconfig `AZ_MODULE_FLOOR_STRICT`: a module whose floor could not be kept is stopped, not run on.
pub const FLOOR_STRICT: bool = azos_limits::AZ_MODULE_FLOOR_STRICT;
static NONCE: AtomicU32 = AtomicU32::new(0x4c58_0001);
static REFUSALS: AtomicU32 = AtomicU32::new(0);
/// Kconfig `CANARY_RUNTIME` (cargo feature `canary-runtime`): the gate
/// canaries below exist only in a kernel that can arm them; a signed or
/// release kernel has neither the switch nor the branches.
const CANARY_RT: bool = cfg!(feature = "canary-runtime");

#[cfg(feature = "canary-runtime")]
mod canaries {
    use core::sync::atomic::{AtomicU32, Ordering};

    pub const TAMPER: u32 = 1;
    pub const SKIP: u32 = 2;
    pub const COMMIT_FIRST: u32 = 4;
    static ARMED: AtomicU32 = AtomicU32::new(0);

    pub fn arm(bits: u32) {
        ARMED.store(bits, Ordering::Relaxed);
    }

    pub fn on(bit: u32) -> bool {
        ARMED.load(Ordering::Relaxed) & bit != 0
    }
}
#[cfg(not(feature = "canary-runtime"))]
mod canaries {
    pub const TAMPER: u32 = 1;
    pub const SKIP: u32 = 2;
    pub const COMMIT_FIRST: u32 = 4;
    pub fn on(_: u32) -> bool {
        false
    }
}

fn canary(bit: u32) -> bool {
    canaries::on(bit)
}

/// Arm the module loader's gate canaries for this boot (kernel runtime names
/// `module-text-tamper`, `module-text-skip` and `module-text-commit-first`,
/// `kernel/src/canary_rt.rs`).
#[cfg(feature = "canary-runtime")]
pub fn arm_text_canaries(tamper: bool, skip: bool, commit_first: bool) {
    canaries::arm(
        u32::from(tamper) * canaries::TAMPER
            | u32::from(skip) * canaries::SKIP
            | u32::from(commit_first) * canaries::COMMIT_FIRST,
    );
}

/// Task `tid`, the caller, is exiting (the exit hook,
/// `kernel/src/boot/sched/exit.rs`): the starts it never confirmed are
/// recorded, and its address space's unused token goes with the last thread in
/// it. Returns how many tokens were dropped.
pub fn module_tokens_release(tid: u32) -> usize {
    starts_ended(tid);
    // The first thread of a process outlives the others.
    if azos_sched::current_proc_tid() != tid {
        return 0;
    }
    TOKENS.lock().release(tid)
}

/// The starts task `tid` never confirmed are recorded and dropped: its image is gone.
fn starts_ended(tid: u32) {
    crate::exec_grant::record_unconfirmed(tid, || {
        let (name, n, epoch) = AZ_STARTING.lock().release(tid)?;
        azos_records::kwarn!("[AZ] module {} epoch {}: its host ended before it confirmed the start", core::str::from_utf8(&name[..n]).unwrap_or("?"), epoch);
        Some(epoch)
    });
}

/// The process `tid`, the caller and by now its only thread, runs a new image
/// (the exec hook, `kernel/src/boot/sched/task.rs`): the old one's unused token
/// and unconfirmed starts go with it.
pub fn module_host_execed(tid: u32) {
    starts_ended(tid);
    TOKENS.lock().execed(tid);
}

/// The calling task as a module host. Asked through [`module_tokens::as_caller`].
fn caller() -> Option<Holder> {
    let domain = azos_sched::scheduler::current_domain().unwrap_or(azos_sched::domain::NONE);
    module_tokens::holder(azos_sched::current_task_tid(), azos_sched::current_proc_tid(), domain, azos_sched::current_aspace().map(|s| s.key()))
}

/// A driver swap has moved the module host `tid` to another Domain: an unused
/// token is dropped (the host verifies again). Called after the move, so a
/// verify in flight either stored its token before this or stores it for the
/// new Domain.
pub fn module_host_moved(tid: u32) {
    TOKENS.lock().release(tid);
}

/// The token word of a new grant to the caller. Positive, and never 0: slot
/// index + 1 in the high half, nonce (odd) below.
fn grant(max_pages: usize, bound: Bound) -> Result<i64, Status> {
    let nonce = NONCE.fetch_add(0x9e37_79b9, Ordering::Relaxed) | 1;
    let slot = module_tokens::as_caller(&TOKENS, caller, |t, who| t.grant(who, nonce, max_pages, bound))
        .ok_or(Status::Refused)?
        .ok_or(Status::Busy)?;
    Ok(((((slot as u64) + 1) << 32) | u64::from(nonce)) as i64)
}

fn err(e: Status) -> i64 {
    e.to_syscall_ret()
}

/// Does the calling process hold a live module token (one of its threads
/// verified a module and none has mapped it yet)? The gate of the module
/// window's exact placement (`module_window.rs`).
pub fn caller_holds_token() -> bool {
    module_tokens::as_caller(&TOKENS, caller, |t, who| t.holds(who)).unwrap_or(false)
}

/// What the kernel trusts a native module by (Kconfig AZ_MODULES), installed
/// by the boot ([`set_az_trust`]): nothing verifies until it is.
pub struct AzTrust {
    /// `azos_azmod::kernel_verdict` with this device's module keys and the
    /// keys of the other roles (topology, update) a module may never be
    /// signed by: `(head, length, payload digest) -> epoch`.
    pub verdict: fn(&[u8], u64, &sha256::Digest) -> Result<u32, azos_azmod::Refusal>,
    /// The rollback floor of a module name (BOOTMETA's, Kconfig BOOT_SLOTS):
    /// `None` when none can be kept for it, `azos_azmod::FLOOR_UNKNOWN` with no boot record.
    pub floor: fn(&[u8]) -> Option<u32>,
    /// Raise a module name's floor to an epoch that is now running.
    pub raise_floor: fn(&[u8], u32) -> bool,
}

azos_common::ro_hook! {
    static AZ_TRUST: &'static AzTrust;
}

/// Install what native modules are trusted by. Called once at boot.
pub fn set_az_trust(t: &'static AzTrust) {
    AZ_TRUST.set(t);
}

/// `DOMAIN_MODULE_VERIFY`: see `azos_abi::syscall_nr::DOMAIN_MODULE_VERIFY`.
/// The file is an `RSIG` of kind module and its payload; the signature by a
/// module key over the payload is what grants the token ([`AzTrust`]). Nothing
/// of the payload is parsed here; the host parses it after this call.
pub fn sys_module_verify(buf: u64, len: u64, name_ptr: u64, name_len: u64) -> i64 {
    if len == 0 || len > MODULE_MAX_BYTES || name_len == 0 || name_len as usize > MODULE_NAME_MAX {
        return err(Status::Invalid);
    }
    let mut name = [0u8; MODULE_NAME_MAX];
    let name_len = name_len as usize;
    if let Err(e) = azos_sched::UserSlice::<u8>::new(name_ptr, name_len).read_into(&mut name[..name_len]) {
        return e.to_syscall_ret();
    }
    let name = &name[..name_len];
    let tid = azos_sched::current_task_tid();
    if !azos_azmod::is_module_name(name) {
        az_refused(tid, name, azos_azmod::Refusal::Name, &[0; 32]);
        return err(Status::Refused);
    }
    let mut head = [0u8; azos_crypto::sig::RSIG_FILE_MAX];
    let head_len = (len as usize).min(head.len());
    if let Err(e) = azos_sched::UserSlice::<u8>::new(buf, head_len).read_into(&mut head[..head_len]) {
        return e.to_syscall_ret();
    }
    let wire = azos_crypto::sig::Rsig::parse(&head[..head_len]).map_or(len, |r| r.wire_len() as u64);
    let mut h = sha256::Sha256::new();
    let mut chunk = [0u8; 256];
    // The binding record starts the payload: kept from the bytes hashed.
    let mut bind = [0u8; binding::LEN];
    let mut done = wire.min(len);
    while done < len {
        let n = (len - done).min(chunk.len() as u64) as usize;
        if let Err(e) = azos_sched::UserSlice::<u8>::new(buf + done, n).read_into(&mut chunk[..n]) {
            return e.to_syscall_ret();
        }
        h.update(&chunk[..n]);
        let off = (done - wire) as usize;
        if off < bind.len() {
            let k = (bind.len() - off).min(n);
            bind[off..off + k].copy_from_slice(&chunk[..k]);
        }
        done += n as u64;
    }
    let digest = h.finalize();
    let bound = match az_judge(&head[..head_len], len, wire, &digest, &bind, name) {
        Ok(b) => b,
        Err(why) => {
            az_refused(tid, name, why, &digest);
            return err(Status::Refused);
        }
    };
    let max_pages = (len - wire).div_ceil(azos_arch::PAGE_SIZE as u64) as usize;
    let token = match grant(max_pages, bound) {
        Ok(t) => t,
        Err(e) => return err(e),
    };
    kprintln!(
        "[AZ] module verified: tid {} {} sha256 {:02x}{:02x}{:02x}{:02x}... ({} bytes, up to {} pages executable)",
        tid, core::str::from_utf8(name).unwrap_or("?"), digest[0], digest[1], digest[2], digest[3], len, max_pages
    );
    token
}

/// The checks of a `.az` both rings share, on its `RSIG` (`head`), its
/// length, the wire length of its signature, the SHA-256 of its payload and
/// the first bytes of that payload (`bind`): signed by a module key and by no
/// other role's ([`AzTrust`]), a binding record that names the file, an epoch
/// at or above the rollback floor of the signed name.
fn az_judge(
    head: &[u8],
    len: u64,
    wire: u64,
    digest: &sha256::Digest,
    bind: &[u8; binding::LEN],
    name: &[u8],
) -> Result<(binding::Binding, u32), azos_azmod::Refusal> {
    let epoch = AZ_TRUST.get().map_or(Err(azos_azmod::Refusal::BadSignature), |t| (t.verdict)(head, len, digest))?;
    let b = (len - wire.min(len) >= bind.len() as u64).then(|| binding::Binding::decode(bind)).flatten();
    let b = match b {
        None => return Err(azos_azmod::Refusal::Binding),
        Some(b) if name.strip_suffix(azos_azmod::SUFFIX) != Some(b.name()) => return Err(azos_azmod::Refusal::Name),
        Some(b) => b,
    };
    // The floor of the signed name: the file's name only says which one.
    azos_azmod::judge_floor(AZ_TRUST.get().map_or(Some(0), |t| (t.floor)(b.name())), epoch)?;
    Ok((b, epoch))
}

/// A refused `.az`: recorded against `tid` (0: the kernel's own load) with
/// the first bytes of its payload's SHA-256, and said on the console.
fn az_refused(tid: u32, name: &[u8], why: azos_azmod::Refusal, digest: &sha256::Digest) {
    let prior = REFUSALS.fetch_add(1, Ordering::Relaxed);
    crate::exec_grant::record_module_refusal(
        tid,
        crate::exec_grant::Basis::ModuleUnlisted,
        u64::from_be_bytes([digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7]]),
    );
    if prior < 8 {
        azos_records::kwarn!(
            "[AZ] module verify REFUSED: tid {} {} {:?} (refusal {} RECORDED)",
            tid, core::str::from_utf8(name).unwrap_or("?"), why, prior + 1
        );
        if why == azos_azmod::Refusal::FloorUnknown {
            azos_records::kwarn!("[AZ] a module needs a rollback floor to be judged, and there is no boot record: \
                                  no boot volume, or BOOTMETA is lost");
        }
    }
}

/// The verdict `DOMAIN_MODULE_VERIFY` gives a `.az` the kernel loads into
/// ring 0 itself (Kconfig `AZ_MODULES_KERNEL`): the same checks
/// ([`az_judge`]) on the file in kernel memory, recorded the same way, before
/// any byte of the payload is parsed. Its epoch.
pub fn verify_az_kernel(file: &[u8], name: &[u8]) -> Result<u32, azos_azmod::Refusal> {
    let len = file.len() as u64;
    let head = &file[..file.len().min(azos_crypto::sig::RSIG_FILE_MAX)];
    let wire = azos_crypto::sig::Rsig::parse(head).map_or(len, |r| r.wire_len() as u64).min(len);
    let payload = &file[wire as usize..];
    let digest = sha256::sha256(payload);
    let mut bind = [0u8; binding::LEN];
    let n = payload.len().min(bind.len());
    bind[..n].copy_from_slice(&payload[..n]);
    let judged = az_judge(head, len, wire, &digest, &bind, name);
    match judged {
        Ok((_, epoch)) => {
            kprintln!(
                "[AZ] module verified for ring 0: {} sha256 {:02x}{:02x}{:02x}{:02x}... ({} bytes) epoch {}",
                core::str::from_utf8(name).unwrap_or("?"), digest[0], digest[1], digest[2], digest[3], len, epoch
            );
            Ok(epoch)
        }
        Err(why) => {
            az_refused(0, name, why, &digest);
            Err(why)
        }
    }
}

/// Raise the rollback floor of the module `name` to `epoch`, now that its
/// entry returned success (ring 0's host calls it; ring 3's goes through
/// [`sys_module_started`]).
pub fn raise_az_floor(name: &[u8], epoch: u32) -> bool {
    AZ_TRUST.get().map_or(true, |t| (t.raise_floor)(name, epoch))
}

/// A module's rollback floor could not be kept: a refusal record on `tid` (0: the kernel's own load) with the epoch, a console line, and the sticky mark [`az_floor_unkept`].
pub fn note_floor_unkept(tid: u32, name: &[u8], epoch: u32) {
    FLOOR_UNKEPT.store(true, Ordering::Release);
    crate::exec_grant::record_module_refusal(tid, crate::exec_grant::Basis::ModuleFloor, u64::from(epoch));
    azos_records::kwarn!("[AZ] module {} epoch {}: its rollback floor was not kept", core::str::from_utf8(name).unwrap_or("?"), epoch);
}

/// Whether a module has run since boot without its floor kept.
pub fn az_floor_unkept() -> bool {
    FLOOR_UNKEPT.load(Ordering::Acquire)
}

/// `DOMAIN_MODULE_MAP_X`: see `azos_abi::syscall_nr::DOMAIN_MODULE_MAP_X`.
pub fn sys_module_map_x(token: u64, addr: u64, len: u64) -> i64 {
    let tid = azos_sched::current_task_tid();
    let slot = (token >> 32) as usize;
    let nonce = token as u32;
    // One attempt per verification, whatever happens below.
    let Some((max_pages, (bound, epoch))) = module_tokens::as_caller(&TOKENS, caller, |t, who| t.take(slot, who, nonce)).flatten() else {
        return err(Status::Refused);
    };
    let module = core::str::from_utf8(bound.name()).unwrap_or("?");
    let page = azos_arch::PAGE_SIZE as u64;
    if len == 0 || addr % page != 0 {
        return err(Status::Invalid);
    }
    let pages = len.div_ceil(page);
    if pages > max_pages as u64 {
        azos_records::kwarn!("[AZ] module map_x REFUSED: tid {} asked for {} pages, the token allows {}", tid, pages, max_pages);
        crate::exec_grant::record_module_refusal(tid, crate::exec_grant::Basis::ModulePages, addr);
        return err(Status::Invalid);
    }
    let Some(end) = addr.checked_add(pages * page) else { return err(Status::Invalid) };
    if end as usize > crate::handlers::USER_VA_TOP {
        crate::exec_grant::record_module_refusal(tid, crate::exec_grant::Basis::ModuleWindow, addr);
        return err(Status::Invalid);
    }
    // Module text lives in a module window, where every relocation of it
    // was checked to reach.
    if !crate::module_window::contains(addr as usize, end as usize) {
        azos_records::kwarn!("[AZ] module map_x REFUSED: tid {} range {:#x}+{:#x} is outside the module window", tid, addr, len);
        crate::exec_grant::record_module_refusal(tid, crate::exec_grant::Basis::ModuleWindow, addr);
        return err(Status::Invalid);
    }
    // The signed binding record binds the text: the range must be one of its
    // slots' and hash to that slot's digest.
    let Some(slot) = bound.slot_at(addr, pages * page).copied() else {
        refuse_text(tid, module, addr, "the range is not a text placement the module's binding record names");
        return err(Status::Refused);
    };
    let pt = azos_sched::current_user_pt();
    if pt == 0 {
        return err(Status::Refused);
    }
    // No sibling thread maps or unmaps while the range is checked and flipped
    // (`set_user_range_exec` holds the space's records as well).
    // Paused first, so the freeze never waits for a reclaim under the lock.
    let _reclaim_off = azos_sched::current_aspace().and_then(azos_mm::pager::reclaim_pause);
    let _mm = azos_sched::group::mm_lock();
    // Phase one: read-only and not executable. Nothing can write the text or
    // run it from here to the commit, so the digest is taken of bytes that no
    // thread has executed, and the reclaimer cannot take a page meanwhile.
    let frozen = match azos_mm::vmm::freeze_user_range(pt, addr as usize, end as usize) {
        Ok(f) => f,
        Err(_) => {
            azos_records::kwarn!("[AZ] module map_x REFUSED: tid {} range {:#x}+{:#x} is not the caller's own private RW memory", tid, addr, len);
            crate::exec_grant::record_module_refusal(tid, crate::exec_grant::Basis::ModuleMemory, addr);
            return err(Status::Invalid);
        }
    };
    // Read the freeze back through the walk the copy path uses: a page that
    // can still be written or run is refused, whatever the flipper said.
    let mut v = addr as usize;
    while v < end as usize {
        if azos_mm::vmm::user_write_would_be_permitted(pt, v) || azos_mm::vmm::user_exec_is_set(pt, v) {
            azos_records::kerr!("[AZ] module map_x REFUSED: tid {} page {:#x} is not frozen read-only; range unmapped", tid, v);
            frozen.abort(crate::handlers::own_books());
            return err(Status::Invalid);
        }
        v += page as usize;
    }
    // Gate canary (`module-text-commit-first`): execute first, hash after,
    // as a kernel without the two phases would.
    let (frozen, committed) = if CANARY_RT && canary(canaries::COMMIT_FIRST) {
        frozen.commit();
        (None, true)
    } else {
        (Some(frozen), false)
    };
    if frozen.is_some() {
        kprintln!("[AZ] module text frozen read-only, not executable: tid {} {} hashed before it can run", tid, module);
    }
    let outcome = module_postreloc::outcome(text_verdict(pt, &slot, addr as usize, end as usize));
    if outcome != Outcome::Admit {
        refuse_text(tid, module, addr, "the text about to run is not the relocated text the module's signature binds");
        match frozen {
            Some(f) => f.abort(crate::handlers::own_books()),
            None => { azos_mm::vmm::unmap_user_range_and_free_tracking(pt, addr as usize, end as usize, &mut [], crate::handlers::own_books()); }
        }
        if outcome == Outcome::Terminate {
            azos_records::kerr!("[AZ] module map_x TERMINATED the server: tid {} {} (exit {})", tid, module, module_postreloc::TAMPER_EXIT_STATUS);
            drop(_mm);
            drop(_reclaim_off);
            azos_sched::task_exit_with_code(module_postreloc::TAMPER_EXIT_STATUS);
        }
        return err(Status::Refused);
    }
    // Phase two: read-execute.
    if !committed {
        if let Some(f) = frozen {
            f.commit();
        }
    }
    // Read the result back through the walk the copy-to-user path uses, not
    // through the function that wrote it: a page ring 3 can still write is
    // refused here (range unmapped and freed), never returned as success.
    let mut va = addr as usize;
    while va < end as usize {
        if azos_mm::vmm::user_write_would_be_permitted(pt, va) {
            azos_records::kerr!("[AZ] module map_x W^X VIOLATED: tid {} page {:#x} is writable after the flip; range unmapped", tid, va);
            crate::exec_grant::record_module_refusal(tid, crate::exec_grant::Basis::ModuleWx, addr);
            azos_mm::vmm::unmap_user_range_and_free_tracking(pt, addr as usize, end as usize, &mut [], crate::handlers::own_books());
            return err(Status::Invalid);
        }
        va += page as usize;
    }
    sync_icache(pt, addr as usize, end as usize);
    kprintln!("[AZ] module text mapped RX: tid {} {:#x}..{:#x} ({} pages, W^X read back)", tid, addr, end, pages);
    // A native module that is now executable waits for its host to say the
    // entry returned success ([`sys_module_started`]): its floor rises then.
    drop(_mm);
    drop(_reclaim_off);
    if !AZ_STARTING.lock().arm(tid, addr, bound.name(), epoch) {
        note_floor_unkept(tid, bound.name(), epoch);
        if FLOOR_STRICT {
            azos_records::kerr!("[AZ] module map_x ENDED the host: tid {} has no slot to wait for its entry", tid);
            azos_sched::task_exit_with_code(module_postreloc::TAMPER_EXIT_STATUS);
        }
    }
    0
}

/// `DOMAIN_MODULE_STARTED`: the entry of the native module made executable at `addr` returned success, and its name's rollback floor rises to its epoch. `0` when kept;
/// `1` when the store could not keep it and the posture lets the module run (recorded, and [`az_floor_unkept`] set); `Refused` when it could not and the posture
/// stops the module (Kconfig `AZ_MODULE_FLOOR_STRICT`: the host unloads it); `Invalid` when no module of the caller waits at `addr`, or after the first call for it.
pub fn sys_module_started(addr: u64) -> i64 {
    let tid = azos_sched::current_task_tid();
    let Some((name, n, epoch)) = AZ_STARTING.lock().take(tid, addr) else { return err(Status::Invalid) };
    if raise_az_floor(&name[..n], epoch) {
        return 0;
    }
    note_floor_unkept(tid, &name[..n], epoch);
    if FLOOR_STRICT { err(Status::Refused) } else { 1 }
}

/// A MAP_X refused by the binding record: recorded, counted with the
/// verify refusals, and its console line limited the same way.
fn refuse_text(tid: u32, module: &str, addr: u64, why: &str) {
    let prior = REFUSALS.fetch_add(1, Ordering::Relaxed);
    crate::exec_grant::record_module_refusal(tid, crate::exec_grant::Basis::ModulePostReloc, addr);
    if prior < 8 {
        azos_records::kwarn!("[AZ] module map_x REFUSED: tid {} {}: {} (refusal {} RECORDED)", tid, module, why, prior + 1);
    }
}

/// Do the pages of `[start, end)`, read through the kernel's alias of each
/// frame, hash to the digest the binding record names for `slot`? The pages
/// are frozen read-only and not executable, so no store can change them under
/// the hash and none has run.
fn text_verdict(pt: usize, slot: &binding::Slot, start: usize, end: usize) -> Reloc {
    let page = azos_arch::PAGE_SIZE;
    // Gate canary (runtime name `module-text-tamper`): flip one bit of the
    // first frame, as a server writing after relocation would have left it.
    if CANARY_RT && canary(canaries::TAMPER) {
        if let Some(pa) = azos_mm::vmm::translate_user(pt, start, false) {
            let k = azos_mm::addr::phys_to_virt(pa & !(page - 1)) as *mut u8;
            // SAFETY: the first byte of a frame of RAM through the kernel's map.
            unsafe { k.write_volatile(k.read_volatile() ^ 1) };
        }
    }
    let mut h = sha256::Sha256::new();
    let mut va = start;
    while va < end {
        let Some(pa) = azos_mm::vmm::translate_user(pt, va, false) else { return Reloc::Tampered };
        let k = azos_mm::addr::phys_to_virt(pa & !(page - 1));
        // SAFETY: a whole frame of RAM through the kernel's map.
        h.update(unsafe { core::slice::from_raw_parts(k as *const u8, page) });
        va += page;
    }
    // Gate canary (`module-text-skip`): the compare is not made.
    if CANARY_RT && canary(canaries::SKIP) {
        return Reloc::Match;
    }
    if binding::text_matches(slot, &h.finalize()) { Reloc::Match } else { Reloc::Tampered }
}

/// Make the instruction fetch of EVERY hart see the bytes the server wrote
/// through its data mapping: the task may run on any hart next.
fn sync_icache(pt: usize, start: usize, end: usize) {
    // Clean by the kernel's own alias of each frame (a PIPT D-cache: any
    // alias cleans the line) rather than by the user VA, which would put EL1
    // cache maintenance on an EL0 mapping. `icache_needs_dcache_clean` is a
    // per-ISA constant (false on riscv64): the loop folds away there.
    if ARCH.icache_needs_dcache_clean() {
        let page = azos_arch::PAGE_SIZE;
        let mut va = start;
        while va < end {
            if let Some(pa) = azos_mm::vmm::translate_user(pt, va, false) {
                let k = azos_mm::addr::phys_to_virt(pa & !(page - 1));
                // SAFETY: a whole frame of RAM through the kernel's map.
                unsafe { ARCH.dcache_clean(k, page) };
            }
            va += page;
        }
    }
    // riscv64: local `fence.i` + SBI remote fence.i to every hart;
    // aarch64: the broadcast I-cache invalidate.
    azos_mm::shoot::code();
}
