// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a kernel-hosted op knows of its caller.
//!
//! A task that holds a capability to a kernel-hosted endpoint calls it like
//! any endpoint; the dispatcher (`azos_syscall::khost`) admits the call and
//! runs the interface's server on the caller's own stack with a [`Caller`]:
//!
//! * the **badge** of the capability the call went through: the resource it
//!   stands for (a pin, a bus and an address, a wheel pair, a partition: each
//!   interface says), stamped from the signed topology and not the holder's to
//!   change;
//! * its **rights**, the op classes: `READ` observes, `WRITE` acts, `EXEC`
//!   controls. [`Caller::allows`] is the one check an op makes before it
//!   touches anything, and it applies the containment rule (a contained system
//!   refuses the acting class, observation stays live).
//!
//! Every function is `#[inline]`: the servers that call them sit in this
//! crate and in the dispatcher's, and the attribute compiles them with each
//! caller, as one crate did, so no hosted op pays a call or a copy of its
//! `Caller` for the crate boundary.

use azos_abi::cap::{CapHandle, CapPerms};


/// What a kernel-hosted op knows of its caller.
#[derive(Clone, Copy, Debug)]
pub struct Caller {
    /// The calling task.
    pub tid: u32,
    /// The badge of the endpoint capability the call went through (0 for an
    /// unbadged one: resource 0).
    pub badge: u32,
    /// The rights of that capability.
    pub rights: CapPerms,
    /// The raw handle of that capability in the caller's table (0: none, a
    /// caller the kernel builds itself). What an effect's quota is charged to.
    pub ep: u32,
}

impl azos_devhost_api::Who for Caller {
    #[inline]
    fn badge(&self) -> u32 {
        self.badge
    }
}

impl Caller {
    /// May the caller use op class `class` (`READ`, `WRITE` or `EXEC`)?
    /// False when the capability lacks it, and for `WRITE` also while the
    /// system is contained (observation stays live, acting does
    /// not).
    #[inline]
    pub fn allows(&self, class: CapPerms) -> bool {
        self.rights.contains(class) && !(class.contains(CapPerms::WRITE) && azos_caps::cap::degraded_active())
    }

    /// Does the capability carry op class `class`, whatever containment says?
    /// For the ops whose refusal is made one level down: the motor layer's
    /// halt rule admits a stop while containment is armed, so the capability
    /// check in front of it must not refuse the stop first.
    #[inline]
    pub fn holds(&self, class: CapPerms) -> bool {
        self.rights.contains(class)
    }

    /// Does the caller's own table also hold `need` on the kernel-hosted
    /// endpoint `key` that carries `badge` (containment applies to `WRITE`)?
    /// The other wheel of a pair rule. A capability of the device as it was
    /// (its generation moved, `azos_common::devgen`) counts only when
    /// `stop_only`: a stale partner may still go toward rest and nothing else.
    #[inline]
    pub fn also_holds(&self, key: u16, badge: u32, need: CapPerms, stop_only: bool) -> bool {
        if need.contains(CapPerms::WRITE) && azos_caps::cap::degraded_active() {
            return false;
        }
        self.also_carries(key, badge, need, stop_only)
    }

    /// [`also_holds`](Self::also_holds) without the containment step, as
    /// [`holds`](Self::holds) is to [`allows`](Self::allows): the other wheel
    /// of a drivetrain command, whose halt rule refuses motion one level down
    /// and must let a stop through.
    #[inline]
    pub fn also_carries(&self, key: u16, badge: u32, need: CapPerms, stop_only: bool) -> bool {
        azos_caps::cap_store::read_table(self.tid, |t| {
            t.handles_where(azos_abi::cap::ty::ENDPOINT, |r, b, perms| {
                b == badge && perms.contains(need) && azos_ipc::endpoint::host_key_of_ref(r) == Some(key)
            })
            .any(|h| {
                // Canary `device-gen-partner-unchecked-canary`: any generation.
                stop_only
                    || cfg!(feature = "device-gen-partner-unchecked-canary")
                    || t.ext_of(h).is_some_and(|e| !device_moved(key, &e))
            })
        })
        .unwrap_or(false)
    }

    /// Does the caller's own table hold `need` on ANY endpoint of interface
    /// `key`, whatever its badge, ignoring containment? The e-stop's gate.
    #[inline]
    pub fn holds_any(&self, key: u16, need: CapPerms) -> bool {
        azos_caps::cap_store::read_table(self.tid, |t| {
            t.lookup_where(azos_abi::cap::ty::ENDPOINT, |r, _, perms| {
                perms.contains(need) && azos_ipc::endpoint::host_key_of_ref(r) == Some(key)
            })
            .is_some()
        })
        .unwrap_or(false)
    }

    /// Record a refusal for a right the table lacks on ANOTHER endpoint (the
    /// second wheel of a pair rule): the capability used carried the class,
    /// the set the op needs did not.
    #[inline]
    pub fn deny_missing(&self) {
        super::denial::note(
            self.tid,
            azos_abi::cap::ty::ENDPOINT,
            azos_caps::cap::CapError::MissingPerms,
        );
    }

    /// The gate every op of a device interface makes first: the caller may use
    /// op class `class`, else the refusal is recorded and the op answers
    /// [`outcome::DENIED`](azos_devif::outcome::DENIED) with nothing done.
    #[inline]
    pub fn gate<T: Default>(&self, class: CapPerms) -> Result<(), azos_devif::Out<T>> {
        if self.allows(class) {
            return Ok(());
        }
        self.deny(class);
        Err(azos_devif::Out::err(azos_devif::outcome::DENIED))
    }

    /// Record a refusal by op class: the flight recorder's capability-denial
    /// record (the same record a refused typed call wrote), charged to the
    /// caller.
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
    /// Run `f` on the kernel's address of the first `bytes` bytes of the
    /// memory object the caller's capability `raw` names: a buffer the caller
    /// shares for one call (`Cap<KeyBuf>`, `Cap<FrameBuf>`).
    ///
    /// `BAD_ARGUMENT` for a handle that is not a memory object or one smaller
    /// than `least` bytes, `DENIED` (recorded under the object's kind) for a
    /// missing `READ` or `WRITE`, `UNSUPPORTED` for an object the kernel cannot
    /// touch as one piece (read-only, shared with a clone, hidden from the
    /// kernel, or not physically contiguous). `f` runs with the region table's
    /// lock held.
    #[inline]
    pub fn with_buffer(&self, raw: u32, least: usize, bytes: usize, f: impl FnOnce(usize)) -> Result<(), u32> {
        let region = self.shm_region(raw, least)?;
        match azos_ipc::memobj::memobj_with_span_ref(region, bytes, f) {
            Ok(Some(())) => Ok(()),
            Ok(None) => Err(azos_devif::outcome::UNSUPPORTED),
            Err(_) => Err(azos_devif::outcome::BAD_ARGUMENT),
        }
    }

    /// The kernel's hold on the first `bytes` bytes of the caller's buffer
    /// `raw`, which may be of any frames, to write them outside the region
    /// table's lock (`Frame::next`); the same refusals as
    /// [`with_buffer`](Self::with_buffer).
    #[cfg(feature = "use-robot")]
    #[inline]
    pub fn pin_buffer(&self, raw: u32, least: usize, bytes: usize) -> Result<Pinned, u32> {
        let region = self.shm_region(raw, least)?;
        let mut addrs = [0usize; azos_ipc::memobj::MAX_MEMOBJ_PAGES];
        match azos_ipc::memobj::memobj_write_pin(region, bytes, &mut addrs) {
            Ok(Some(pages)) => Ok(Pinned { region, addrs, pages }),
            Ok(None) => Err(azos_devif::outcome::UNSUPPORTED),
            Err(_) => Err(azos_devif::outcome::BAD_ARGUMENT),
        }
    }

    /// The region of the memory object the caller's capability `raw` names, held
    /// with `READ` and `WRITE` and at least `least` bytes long.
    #[inline]
    fn shm_region(&self, raw: u32, least: usize) -> Result<u32, u32> {
        let named = azos_caps::cap_store::read_table(self.tid, |t| t.peek_raw(CapHandle(raw))).flatten();
        let Some((ty, rights, region)) = named else { return Err(azos_devif::outcome::BAD_ARGUMENT) };
        if ty != azos_abi::cap::ty::SHM {
            return Err(azos_devif::outcome::BAD_ARGUMENT);
        }
        if !rights.contains(CapPerms::READ.union(CapPerms::WRITE)) {
            super::denial::note(self.tid, ty, azos_caps::cap::CapError::MissingPerms);
            return Err(azos_devif::outcome::DENIED);
        }
        let desc = azos_ipc::memobj::memobj_describe_ref(region).map_err(|_| azos_devif::outcome::BAD_ARGUMENT)?;
        if desc.page_count * azos_arch::PAGE_SIZE < least {
            return Err(azos_devif::outcome::BAD_ARGUMENT);
        }
        if !ring_addressable(self.tid, region, desc.page_count, 3) {
            return Err(azos_devif::outcome::UNSUPPORTED);
        }
        Ok(region)
    }

    /// [`deny`](Self::deny) for the ops the recovery console also offers: the
    /// console's refusal line, `[AUTHORITY] <cmd> REFUSED`, is printed only
    /// when the record was actually handed to the recorder (a bounded stream).
    #[inline]
    pub fn deny_cmd(&self, class: CapPerms, cmd: &str) {
        let e = if self.rights.contains(class) {
            azos_caps::cap::CapError::Contained
        } else {
            azos_caps::cap::CapError::MissingPerms
        };
        if super::denial::recorded(self.tid, azos_abi::cap::ty::ENDPOINT, e) {
            azos_drv_sys::kwarn!(
                "[AUTHORITY] {} REFUSED: tid {} (ring 3) lacks the endpoint right {} (recorded)",
                cmd, self.tid, if class.contains(CapPerms::WRITE) { "WRITE" } else { "READ" });
        }
    }
}

/// The kernel's hold on a caller's buffer (`Caller::pin_buffer`): the pages
/// stay, whatever the caller does with the object, until this is dropped.
#[cfg(feature = "use-robot")]
pub struct Pinned {
    region: u32,
    addrs: [usize; azos_ipc::memobj::MAX_MEMOBJ_PAGES],
    pages: usize,
}

#[cfg(feature = "use-robot")]
impl Pinned {
    /// Write `src` over the start of the buffer, page by page, with no lock held.
    #[inline]
    pub fn write(&self, src: &[u8]) {
        #[cfg(feature = "frame-copy-under-lock-canary")]
        return azos_ipc::memobj::__memobj_with_table_locked_for_tests(|| self.copy(src));
        #[cfg(not(feature = "frame-copy-under-lock-canary"))]
        self.copy(src)
    }

    #[inline]
    fn copy(&self, src: &[u8]) {
        #[cfg(test)]
        COPY_WITH_TABLE_FREE.store(azos_ipc::memobj::__memobj_table_unlocked_for_tests(), core::sync::atomic::Ordering::SeqCst);
        let page = azos_arch::PAGE_SIZE;
        for (k, addr) in self.addrs[..self.pages].iter().enumerate() {
            let off = k * page;
            let n = page.min(src.len().saturating_sub(off));
            // SAFETY: `addr` is the direct-map address of page `k` of a
            // read-write object nobody shares a frame of, held by the kernel's
            // reference for as long as `self` lives; `n` is within the page and
            // `off + n` within `src`.
            unsafe { core::ptr::copy_nonoverlapping(src.as_ptr().add(off), *addr as *mut u8, n) }
        }
    }
}

#[cfg(feature = "use-robot")]
impl Drop for Pinned {
    #[inline]
    fn drop(&mut self) {
        azos_ipc::memobj::memobj_frames_unpin(self.region);
    }
}

/// Whether the region table was free during the last copy (host suites).
#[cfg(all(test, feature = "use-robot"))]
pub static COPY_WITH_TABLE_FREE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// The caller `tid` is, through the endpoint capability `ep_raw` it holds.
#[inline]
pub fn caller(tid: u32, ep_raw: u32) -> Option<Caller> {
    let h = CapHandle(ep_raw);
    azos_caps::cap_store::read_table(tid, |t| {
        let (_, rights, _) = t.peek_raw(h)?;
        let badge = t.ext_of(h).map_or(0, |e| e.badge);
        Some(Caller { tid, badge, rights, ep: ep_raw })
    })?
}

/// Is the device `ext` names, of interface `key`, past the generation `ext`
/// carries? Only a build with Kconfig CAP_SLOT_EXT has a stamp to compare: a
/// capability reads as generation 0 without it, and comparing that with a
/// bumped device would refuse every capability of the wheel for good.
/// Canary `device-gen-without-ext-canary`: compared without the stamp.
#[inline]
pub fn device_moved(key: u16, ext: &azos_caps::cap::CapExt) -> bool {
    (azos_caps::cap::SLOT_EXT || cfg!(feature = "device-gen-without-ext-canary"))
        && ext.gen != azos_common::devgen::current(key, ext.badge)
}

/// Is the region one a kernel end of a ring may address? A swappable object is
/// not (`azos_mm::memobj`, "Swappable objects"): the refusal is recorded, with
/// `site` saying which attach it was (1 a device or sound queue, 2 a NIC queue,
/// 3 a buffer shared for one call: a key or frame buffer).
///
/// Canary `swappable-ring-allowed-canary`: the object is let through.
#[inline]
pub fn ring_addressable(tid: u32, region: u32, pages: usize, site: u64) -> bool {
    let swappable = azos_ipc::memobj::memobj_describe_ref(region).is_ok_and(|d| d.attrs & azos_ipc::memobj::ATTR_SWAPPABLE != 0);
    if swappable && !cfg!(feature = "swappable-ring-allowed-canary") {
        azos_decision::record(azos_decision::Rule::SwappableRing, azos_decision::Verdict::Refuse, tid, [u64::from(region), pages as u64, site]);
        return false;
    }
    true
}
