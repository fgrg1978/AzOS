// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! An ext4 volume served from ring 3 (`FS_EXT4_RING3`). `EXT4D.ELF` parses the image. The kernel mounts [`EndpointFs`].
//! One call is in flight, and the shared region is used only between a call and its answer. One ext4 row per boot.
//! A client blocks in its own call until the call task answers, and never holds a capability on the server.

use core::sync::atomic::{AtomicUsize, Ordering};

use azos_devif::fs::REGION_GUID_BYTES;
use azos_devif::{IdlError, IdlResult, MsgDesc, Transport};
use azos_drv_api::partition::GuidText;
use azos_records::{kprintln, kwarn};
use azos_fs::endpoint::{EndpointFs, Link, REGION_BYTES};
use azos_ipc::memobj::{memobj_create_kernel, MemPerms, MemSpec};
use azos_syscall::kcall::{self, KernelEndpoint};
use azos_topology::VolumeFormat;

use crate::call_task::CallTask;

const ENDPOINT: &[u8] = b"ext4";
/// How long a client waits for the server: Kconfig `FS_EXT4_RING3_REPLY_MS`.
const REPLY_MS: u64 = azos_limits::FS_EXT4_RING3_REPLY_MS as u64;

/// The region holds what a call moves, and ends with the GUID of the partition to serve.
const REGION_PAGES: usize = (REGION_BYTES + REGION_GUID_BYTES).div_ceil(azos_arch::PAGE_SIZE);
const REGION_LEN: usize = REGION_PAGES * azos_arch::PAGE_SIZE;

static FS: EndpointFs = EndpointFs::new(azos_fs::vfs::FS_TYPE_EXT4);
static LINK: KernelLink = KernelLink;
static REGION: AtomicUsize = AtomicUsize::new(0);
static CALLS: CallTask<1, false, true> = CallTask::new("ext4-call", serve, close_in);

/// Close answer capabilities past the `keep` the request expects, so a server cannot fill the call task's table.
fn close_extra(msg: &mut MsgDesc, keep: usize) {
    let n = (msg.n_caps as usize).min(msg.caps.len());
    for c in &msg.caps[keep.min(n)..n] {
        close_in(azos_sched::current_task_tid(), c.handle_word().unwrap_or(0));
    }
    msg.n_caps = keep.min(n) as u8;
}

/// The open call. It is the only one that lends a capability.
fn lends(req: &MsgDesc) -> bool {
    let w = req.words[0];
    (w >> 32) as u32 == azos_devif::fs::DIR_ID && w as u16 == azos_abi::invoke::NODE_OPENAT
}

/// The directory is the server's for this capability (`DIR_BADGE`). An open file is the capability it lent.
fn serve(node: Option<azos_abi::cap::HandleWord>, msg: &mut MsgDesc) -> IdlResult {
    let opens = lends(msg);
    let res = match node.or_else(|| kcall::endpoint_handle_badged(ENDPOINT, azos_devif::fs::DIR_BADGE)) {
        Some(h) => KernelEndpoint(h).call(msg),
        None => Err(IdlError::Transport(-1)),
    };
    // A lent file is an endpoint capability. Anything else is dropped, so a mount never holds what only the call task can close.
    let lent = opens && res.is_ok() && msg.n_caps > 0 && is_endpoint(&msg.caps[0]);
    close_extra(msg, usize::from(lent));
    if opens && res.is_ok() && !lent {
        return Err(IdlError::Transport(-1));
    }
    res
}

/// Give back capability `h` of task `tid`. In the call task's own table, any kind. From another task, only an endpoint.
fn close_in(tid: u32, h: azos_abi::cap::HandleWord) {
    let h = azos_abi::cap::CapHandle::from_word(h).unwrap_or(azos_abi::cap::CAP_NULL);
    if tid == azos_sched::current_task_tid() {
        let _ = azos_syscall::handlers::sys_close_typed(azos_syscall::caps::seal_handle(tid, h));
    } else {
        let _ = azos_syscall::handlers::close_endpoint_of(tid, h);
    }
}

fn is_endpoint(c: &azos_abi::ipc_msg::CapDesc) -> bool {
    azos_abi::cap::CapType::from_raw(azos_abi::cap::CapHandle::from_word(c.handle_word().unwrap_or(0)).unwrap_or(azos_abi::cap::CAP_NULL).kind()) == Some(azos_abi::cap::ty::ENDPOINT)
}

struct KernelLink;

impl KernelLink {
    /// Copy `len` bytes at `off`. Bytes are taken once: ring 3 may write the region at any time.
    fn copy(&self, off: usize, buf: *mut u8, len: usize, into_region: bool) -> bool {
        let base = REGION.load(Ordering::Acquire);
        if base == 0 || off.checked_add(len).is_none_or(|end| end > REGION_LEN) {
            return false;
        }
        let at = (base + off) as *mut u8;
        // SAFETY: `[off, off + len)` lies inside the kernel-owned region of
        // `REGION_LEN` bytes created once and never freed; `buf` is the
        // caller's slice of `len` bytes; the two do not overlap.
        unsafe {
            if into_region {
                core::ptr::copy_nonoverlapping(buf as *const u8, at, len);
            } else {
                core::ptr::copy_nonoverlapping(at as *const u8, buf, len);
            }
        }
        true
    }
}

impl Link for KernelLink {
    fn call(&self, node: Option<azos_abi::cap::HandleWord>, msg: &mut MsgDesc) -> IdlResult {
        CALLS.call(node, msg, REPLY_MS)
    }

    fn close(&self, node: azos_abi::cap::HandleWord) {
        if !CALLS.close(node) {
            kwarn!("[EXT4] close queue full: a lent capability stays in the call task's table");
        }
    }

    fn epoch(&self) -> u64 {
        // The task serving the endpoint. A restarted server is another task, and what the earlier one lent names nothing in it.
        azos_ipc::endpoint::endpoint_ref_by_name(ENDPOINT)
            .and_then(|r| azos_ipc::endpoint::endpoint_owner_ref(r).ok())
            .filter(|&t| t != azos_ipc::endpoint::UNCLAIMED)
            .map_or(0, u64::from)
    }

    fn put(&self, off: usize, bytes: &[u8]) -> bool {
        self.copy(off, bytes.as_ptr() as *mut u8, bytes.len(), true)
    }

    fn get(&self, off: usize, out: &mut [u8]) -> bool {
        self.copy(off, out.as_mut_ptr(), out.len(), false)
    }
}

/// The server has nothing to serve on this boot: its row is left out and said once, not started to have its grants refused.
/// Canary `canary=ext4-absent-starts`: it starts anyway.
fn server_unneeded(why: core::fmt::Arguments<'_>) {
    let Some(topo) = azos_topology::get() else { return };
    let image = azos_topology::builder::TASK_EXT4D_IMAGE;
    let Some(row) = topo.tasks().iter().position(|r| r.name.as_bytes() == image) else { return };
    if canary!("ext4-absent-starts") {
        return;
    }
    super::launch::mark_unneeded(row);
    kprintln!("[EXT4] {} not needed: {}", image.escape_ascii(), why);
}

/// Create the shared region and publish it before any task is seeded. The server's row is granted it at spawn.
pub(crate) fn install_region() {
    if !azos_topology::get().is_some_and(|t| t.volumes().iter().any(|v| v.format == VolumeFormat::Ext4)) {
        server_unneeded(format_args!("no ext4 volume is declared"));
        return;
    }
    let Some((obj, phys)) = memobj_create_kernel(REGION_PAGES, &MemSpec::contig(MemPerms::ReadWrite, false)) else {
        kwarn!("[EXT4] no memory for the shared region: the ext4 volume is not served");
        return;
    };
    azos_ipc::cap_seed::set_shm_inspect_minter(azos_ipc::kregion::seed_mint_any);
    REGION.store(azos_mm::addr::phys_to_virt(phys) as usize, Ordering::Release);
    azos_ipc::kregion::publish(azos_ipc::kregion::Region::FsShare, obj);
}

/// Mount the first ext4 row. Until its server starts, operations fail the way an unreachable volume does.
pub(crate) fn install_mounts() {
    let Some(topo) = azos_topology::get() else { return };
    let mut rows = topo.volumes().iter().filter(|v| v.format == VolumeFormat::Ext4);
    let Some(row) = rows.next() else { return };
    for extra in rows {
        kwarn!("[EXT4] volume {}: one ext4 volume is served per boot, not mounted", extra.name.as_str());
    }
    let at = row.mount.as_str();
    if REGION.load(Ordering::Acquire) == 0 {
        kwarn!("[EXT4] volume {}: no shared region, not mounted at {}", row.name.as_str(), at);
        return;
    }
    let guid = GuidText(&row.partition);
    if azos_drv_block::registry::find(&row.partition).is_none() {
        server_unneeded(format_args!("volume {}: partition {} is on no disk, or on two, not mounted", row.name.as_str(), guid));
        return;
    }
    if !LINK.put(REGION_LEN - REGION_GUID_BYTES, &row.partition) {
        return;
    }
    FS.attach(&LINK);
    match azos_fs::vfs::vfs_mount_fs(row.mount.as_bytes(), &FS) {
        Ok(()) => kprintln!(
            "[EXT4] volume {} (partition {}) mounted read-only at {}, served by EXT4D.ELF on endpoint.ext4",
            row.name.as_str(),
            guid,
            at
        ),
        Err(()) => kwarn!("[EXT4] volume {}: the mount table is full, not mounted at {}", row.name.as_str(), at),
    }
}

pub(crate) fn start_call_task() {
    if REGION.load(Ordering::Acquire) != 0 {
        CALLS.start();
    }
}
