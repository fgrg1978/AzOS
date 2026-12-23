// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The frame pool's buffers and its producers' wake. A USB camera (`USB_UVC`) and, on a robot, the CSI capture task write into it.

use crate::kprintln;
use azos_cam_ring::{NoRoom, Policy, JPEG_MAX_SIZE};
use azos_ipc::memobj::{memobj_create_kernel, MemPerms, MemSpec, MEMOBJ_RUN_PAGES};
use azos_syscall::frame_host::{self as frames, POOL};

const _: () = assert!(frames::BYTES >= JPEG_MAX_SIZE, "FRAME_BYTES is below a JPEG of the capture path");
#[cfg(feature = "usb-uvc")]
const _: () = assert!(frames::BYTES >= 2 * azos_cam_ring::JPEG_CAP_W * azos_cam_ring::JPEG_CAP_H, "FRAME_BYTES is below a raw frame of the USB camera");

const BUFFER_PAGES: usize = frames::BYTES.div_ceil(azos_arch::PAGE_SIZE);
const _: () = assert!(BUFFER_PAGES <= MEMOBJ_RUN_PAGES, "FRAME_BYTES is more than one memory object holds");
const PER_OBJECT: usize = MEMOBJ_RUN_PAGES / BUFFER_PAGES;
/// Quarter of the memory-object table, and no more objects than buffers. The rest stays with the kernel and with tasks.
const OBJECT_BUDGET: usize = {
    let quarter = azos_mm::memobj::MAX_MEMOBJS / 4;
    if quarter == 0 { 1 } else if quarter > frames::SLOTS { frames::SLOTS } else { quarter }
};

/// On attach, if the pool is empty (`frames::set_lend`), lend up to [`OBJECT_BUDGET`] kernel-owned contiguous objects, packed with as many buffers as fit. A failed lend is retried on a later attach, up to `frames::LEND_TRIES`.
/// Too few buffers for the readers: give the objects back and leave the camera with no readers.
fn lend_buffers() {
    let mut bases = [0usize; frames::SLOTS];
    let mut objects = [0u32; OBJECT_BUDGET];
    let (mut n, mut made) = (0, 0);
    while n < frames::SLOTS && made < OBJECT_BUDGET {
        let here = (frames::SLOTS - n).min(PER_OBJECT);
        let Some((obj, phys)) = memobj_create_kernel(here * BUFFER_PAGES, &MemSpec::contig(MemPerms::ReadWrite, false)) else {
            break;
        };
        objects[made] = obj;
        made += 1;
        let base = azos_mm::addr::phys_to_virt(phys) as usize;
        for k in 0..here {
            bases[n + k] = base + k * BUFFER_PAGES * azos_arch::PAGE_SIZE;
        }
        n += here;
    }
    match POOL.install(&bases[..n]) {
        Ok(used) => kprintln!("[CAM] frame pool: {} buffers of {} B, {}", used, frames::BYTES, match POOL.policy() {
            Policy::OverwriteOldest => "overwrite-oldest",
            Policy::Backpressure => "backpressure",
        }),
        Err(NoRoom) => {
            for obj in &objects[..made] {
                let _ = azos_ipc::memobj::memobj_release_ref(azos_ipc::memobj::MEMOBJ_KERNEL_OWNER, *obj);
            }
            frames::refuse_pool(n);
            azos_records::kerr!("[CAM] no memory for the frame pool ({} of {} buffers): refused, failed lends so far {}", n, frames::SLOTS, frames::lend_failures() + 1);
        }
    }
}

/// A reader attached: start USB streaming, and on the first reader wake the CSI capture task.
fn wake_producers(first: bool) {
    #[cfg(feature = "usb-uvc")]
    crate::boot::usb::uvc_kick();
    #[cfg(feature = "use-robot")]
    super::cam_capture::wake_capture(first);
    #[cfg(not(feature = "use-robot"))]
    let _ = first;
}

/// Before the boot seal, once per image: the pool's hooks are `ro_after_init`.
pub(crate) fn camera_pool_init() {
    frames::set_lend(lend_buffers);
    frames::set_producer_wake(wake_producers);
}
