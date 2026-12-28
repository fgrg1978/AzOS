// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a kernel-hosted op knows of its caller: the badge (stamped from the signed topology) and the rights. [`Caller::allows`] applies containment (`WRITE` refused, observation live).

use azos_abi::cap::{CapHandle, CapPerms, CapType, HandleWord};
use azos_ipc::memobj;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

/// Runtime canary `host-right-unread` (set by the kernel at boot): every right is as good as held. Read only in a `canary-runtime` build.
static RIGHT_UNREAD: AtomicBool = AtomicBool::new(false);

/// Arm the runtime canary `host-right-unread`.
pub fn canary_right_unread() {
    RIGHT_UNREAD.store(true, Ordering::Relaxed);
}

#[derive(Clone, Copy, Debug)]
pub struct Caller {
    pub tid: u32,
    /// The badge of the endpoint capability the call went through (0 for an unbadged one: resource 0).
    pub badge: u32,
    pub rights: CapPerms,
    /// The raw handle of that capability in the caller's table (0: none, a caller the kernel builds itself). What an effect's quota is charged to.
    pub ep: azos_abi::cap::HandleWord,
}

impl azos_devhost_api::Who for Caller {
    #[inline]
    fn badge(&self) -> u32 {
        self.badge
    }
}

impl Caller {
    /// May the caller use class `class`? False when the capability lacks it, and for `WRITE` while contained.
    #[inline]
    pub fn allows(&self, class: CapPerms) -> bool {
        if cfg!(feature = "canary-runtime") && RIGHT_UNREAD.load(Ordering::Relaxed) {
            return true;
        }
        self.rights.contains(class) && !(class.contains(CapPerms::WRITE) && azos_caps::cap::degraded_active())
    }

    /// Does the capability carry `class`, whatever containment says? A stop must not be refused here: the halt rule admits it while containment is armed.
    #[inline]
    pub fn holds(&self, class: CapPerms) -> bool {
        self.rights.contains(class)
    }

    /// Does the table also hold `need` on endpoint `key` / `badge`? Containment applies to `WRITE`. A moved generation counts only for `stop_only`.
    #[inline]
    pub fn also_holds(&self, key: u16, badge: u32, need: CapPerms, op: u16, stop_only: bool) -> bool {
        if need.contains(CapPerms::WRITE) && azos_caps::cap::degraded_active() {
            return false;
        }
        self.also_carries(key, badge, need, op, stop_only)
    }

    /// [`also_holds`](Self::also_holds) without containment. The halt rule refuses motion one level down and must let a stop through.
    /// The partner must admit method `op` too, as a call through it would; a stop asks for possession alone.
    #[inline]
    pub fn also_carries(&self, key: u16, badge: u32, need: CapPerms, op: u16, stop_only: bool) -> bool {
        azos_caps::cap_store::read_table(self.tid, |t| {
            t.handles_where(azos_abi::cap::ty::ENDPOINT, |r, b, perms| {
                b == badge && perms.contains(need) && azos_ipc::endpoint::host_key_of_ref(r) == Some(key)
            })
            .any(|h| {
                // Canary `device-gen-partner-unchecked-canary`: any generation.
                stop_only
                    || t.hosted_admits(h, need, op)
                        && (cfg!(feature = "device-gen-partner-unchecked-canary")
                            || t.ext_of(h).is_some_and(|e| !device_moved(key, &e)))
            })
        })
        .unwrap_or(false)
    }

    /// Record a refusal of a right the table lacks on another endpoint.
    #[inline]
    pub fn deny_missing(&self) {
        super::denial::note(
            self.tid,
            azos_abi::cap::ty::ENDPOINT,
            azos_caps::cap::CapError::MissingPerms,
        );
    }

    /// The gate every op makes first: class `class`, else the refusal is recorded and the op answers [`outcome::DENIED`](azos_devif::outcome::DENIED).
    #[inline]
    pub fn gate<T: Default>(&self, class: CapPerms) -> Result<(), azos_devif::Out<T>> {
        if self.allows(class) {
            return Ok(());
        }
        self.deny(class);
        Err(azos_devif::Out::err(azos_devif::outcome::DENIED))
    }

    /// Record a refusal by op class, the same capability-denial record a typed call wrote.
    #[inline]
    pub fn deny(&self, class: CapPerms) {
        let e = if self.rights.contains(class) {
            azos_caps::cap::CapError::Contained
        } else {
            azos_caps::cap::CapError::MissingPerms
        };
        super::denial::note(self.tid, azos_abi::cap::ty::ENDPOINT, e);
    }
}

impl Caller {
    /// Run `f` on the first `bytes` of buffer `raw`, the region-table lock held. The caller can write them meanwhile, hence atomics.
    /// `BAD_ARGUMENT` when it is not a memory object or is short. `DENIED` for a missing right. `UNSUPPORTED` when it is not one piece.
    #[inline]
    pub fn with_buffer(&self, raw: azos_abi::cap::HandleWord, least: usize, bytes: usize, f: impl FnOnce(&[AtomicU8])) -> Result<(), u32> {
        let region = self.shm_region(raw, least)?;
        match memobj::memobj_with_span_ref(region, bytes, |map| map.cells::<AtomicU8>(0, bytes).map(f)) {
            Ok(Some(Some(()))) => Ok(()),
            Ok(_) => Err(azos_devif::outcome::UNSUPPORTED),
            Err(_) => Err(azos_devif::outcome::BAD_ARGUMENT),
        }
    }

    /// Copy `out.len()` bytes at `off` of buffer `raw` out of it. As [`with_buffer`](Self::with_buffer).
    pub fn copy_from_buffer(&self, raw: azos_abi::cap::HandleWord, least: usize, off: usize, out: &mut [u8]) -> Result<(), u32> {
        let end = off.checked_add(out.len()).ok_or(azos_devif::outcome::BAD_ARGUMENT)?;
        self.with_buffer(raw, least.max(end), end, |cells| {
            for (b, cell) in out.iter_mut().zip(&cells[off..]) {
                *b = cell.load(Ordering::Relaxed);
            }
        })
    }

    /// Copy `src` over the start of buffer `raw`. As [`with_buffer`](Self::with_buffer).
    pub fn copy_to_buffer(&self, raw: azos_abi::cap::HandleWord, least: usize, src: &[u8]) -> Result<(), u32> {
        self.with_buffer(raw, least.max(src.len()), src.len(), |cells| {
            for (cell, &b) in cells.iter().zip(src) {
                cell.store(b, Ordering::Relaxed);
            }
        })
    }

    /// Hold on the first `bytes` of buffer `raw`, so `Frame::next` can write them outside the region table's lock. Same refusals as [`with_buffer`](Self::with_buffer).
    #[cfg(feature = "camera")]
    #[inline]
    pub fn pin_buffer(&self, raw: azos_abi::cap::HandleWord, least: usize, bytes: usize) -> Result<Pinned, u32> {
        let region = self.shm_region(raw, least)?;
        let mut addrs = [0usize; memobj::MEMOBJ_RUN_PAGES];
        match memobj::memobj_write_pin(region, bytes, &mut addrs) {
            Ok(Some(pages)) => Ok(Pinned { region, addrs, pages }),
            Ok(None) => Err(azos_devif::outcome::UNSUPPORTED),
            Err(_) => Err(azos_devif::outcome::BAD_ARGUMENT),
        }
    }

    /// The region `raw` names, held `READ` and `WRITE` and at least `least` bytes.
    #[inline]
    fn shm_region(&self, raw: HandleWord, least: usize) -> Result<u32, u32> {
        let named = opened(self.tid, raw).and_then(|h| held(self.tid, h));
        let (ty, rights, region) = named.ok_or(azos_devif::outcome::BAD_ARGUMENT)?;
        if ty != azos_abi::cap::ty::SHM {
            return Err(azos_devif::outcome::BAD_ARGUMENT);
        }
        if !rights.contains(CapPerms::READ.union(CapPerms::WRITE)) {
            super::denial::note(self.tid, ty, azos_caps::cap::CapError::MissingPerms);
            return Err(azos_devif::outcome::DENIED);
        }
        let desc = memobj::memobj_describe_ref(region).map_err(|_| azos_devif::outcome::BAD_ARGUMENT)?;
        if desc.page_count * azos_arch::PAGE_SIZE < least {
            return Err(azos_devif::outcome::BAD_ARGUMENT);
        }
        if !ring_addressable(self.tid, region, desc.page_count, azos_decision::numbers::RingSite::CallBuffer) {
            return Err(azos_devif::outcome::UNSUPPORTED);
        }
        Ok(region)
    }

    /// [`deny`](Self::deny) for the recovery console. Its `[AUTHORITY]` line is printed only when the record was handed to the recorder.
    #[inline]
    pub fn deny_cmd(&self, class: CapPerms, cmd: &str) {
        let e = if self.rights.contains(class) {
            azos_caps::cap::CapError::Contained
        } else {
            azos_caps::cap::CapError::MissingPerms
        };
        if super::denial::recorded(self.tid, azos_abi::cap::ty::ENDPOINT, e) {
            azos_records::kwarn!(
                "[AUTHORITY] {} REFUSED: tid {} (ring 3) lacks the endpoint right {} (recorded)",
                cmd, self.tid, if class.contains(CapPerms::WRITE) { "WRITE" } else { "READ" });
        }
    }
}

/// Hold on a caller's buffer: the pages stay, whatever the caller does, until this drops.
#[cfg(feature = "camera")]
pub struct Pinned {
    region: u32,
    addrs: [usize; memobj::MEMOBJ_RUN_PAGES],
    pages: usize,
}

#[cfg(feature = "camera")]
impl Pinned {
    /// Write `src` over the start of the buffer, page by page, with no lock held.
    #[inline]
    pub fn write(&self, src: &[u8]) {
        #[cfg(feature = "frame-copy-under-lock-canary")]
        return memobj::__memobj_with_table_locked_for_tests(|| self.copy(src));
        #[cfg(not(feature = "frame-copy-under-lock-canary"))]
        self.copy(src)
    }

    #[inline]
    fn copy(&self, src: &[u8]) {
        #[cfg(test)]
        COPY_WITH_TABLE_FREE.store(memobj::__memobj_table_unlocked_for_tests(), core::sync::atomic::Ordering::SeqCst);
        let page = azos_arch::PAGE_SIZE;
        for (k, addr) in self.addrs[..self.pages].iter().enumerate() {
            let off = k * page;
            let n = page.min(src.len().saturating_sub(off));
            // SAFETY: `addr` is page `k`'s direct-map address of a read-write object
            // nobody shares, held for `self`'s life; `n` fits the page and `src`.
            unsafe { core::ptr::copy_nonoverlapping(src.as_ptr().add(off), *addr as *mut u8, n) }
        }
    }
}

#[cfg(feature = "camera")]
impl Drop for Pinned {
    #[inline]
    fn drop(&mut self) {
        memobj::memobj_frames_unpin(self.region);
    }
}

/// Whether the region table was free during the last copy (host suites).
#[cfg(all(test, feature = "camera"))]
pub static COPY_WITH_TABLE_FREE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// The handle a request carries besides the endpoint it came through. A word that names none is recorded.
#[inline]
pub(crate) fn opened(tid: u32, raw: HandleWord) -> Option<CapHandle> {
    let handle = azos_caps::cap_store::open_handle(tid, raw as u64);
    if handle.is_none() {
        names_nothing(tid, raw as u64);
    }
    handle
}

/// What `handle` holds in `tid`'s table: type, rights, resource. A slot that is gone is recorded.
#[inline]
pub(crate) fn held(tid: u32, handle: CapHandle) -> Option<(CapType, CapPerms, u32)> {
    let named = azos_caps::cap_store::read_table(tid, |t| t.peek_raw(handle)).flatten();
    if named.is_none() {
        names_nothing(tid, handle.to_wire());
    }
    named
}

/// Recorded under the type the word claims, which a sealed word and its handle show alike.
#[cold]
#[inline(never)]
fn names_nothing(tid: u32, word: u64) {
    let claimed = CapHandle::from_wire(word).and_then(|h| CapType::from_raw(h.kind())).unwrap_or(CapType::NULL);
    super::denial::note(tid, claimed, azos_caps::cap::CapError::Stale);
}

/// The caller `tid` is, through the endpoint capability `ep_raw` it holds.
#[inline]
pub fn caller(tid: u32, ep_raw: HandleWord) -> Option<Caller> {
    let h = CapHandle::from_wire((ep_raw) as u64).unwrap_or(azos_abi::cap::CAP_NULL);
    azos_caps::cap_store::read_table(tid, |t| {
        let (_, rights, _) = t.peek_raw(h)?;
        let badge = t.ext_of(h).map_or(0, |e| e.badge);
        Some(Caller { tid, badge, rights, ep: ep_raw })
    })?
}

/// Is the device `ext` names, of interface `key`, past the generation it carries? Without `CAP_SLOT_EXT` every capability reads as generation 0.
/// Canary `device-gen-without-ext-canary`: compared without the stamp.
#[inline]
pub fn device_moved(key: u16, ext: &azos_caps::cap::CapExt) -> bool {
    (azos_caps::cap::SLOT_EXT || cfg!(feature = "device-gen-without-ext-canary"))
        && ext.gen != azos_common::devgen::current(key, ext.badge)
}

/// May a kernel ring end address this region? A swappable object's pages can
/// be out; the refusal is recorded. Canary `swappable-ring-allowed-canary`: let through.
#[inline]
pub fn ring_addressable(tid: u32, region: u32, pages: usize, site: azos_decision::numbers::RingSite) -> bool {
    let swappable = memobj::memobj_describe_ref(region).is_ok_and(|d| d.attrs & memobj::ATTR_SWAPPABLE != 0);
    if swappable && !cfg!(feature = "swappable-ring-allowed-canary") {
        azos_decision::record(azos_decision::Rule::SwappableRing, azos_decision::Verdict::Refuse, tid, [u64::from(region), pages as u64, site.code()]);
        return false;
    }
    true
}
