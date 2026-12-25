// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The frame pool's buffers and its producers' wake. A USB camera (`USB_UVC`) and, on a robot, the CSI capture task write into it.

use crate::kprintln;
use azos_cam_ring::{Policy, JPEG_MAX_SIZE};
use azos_mm::pmm::NewFrames;
use azos_syscall::frame_host::{self as frames, Pool, POOL};

const _: () = assert!(frames::BYTES >= JPEG_MAX_SIZE, "FRAME_BYTES is below a JPEG of the capture path");
#[cfg(feature = "usb-uvc")]
const _: () = assert!(frames::BYTES >= 2 * azos_cam_ring::JPEG_CAP_W * azos_cam_ring::JPEG_CAP_H, "FRAME_BYTES is below a raw frame of the USB camera");

const BUFFER_PAGES: usize = frames::BYTES.div_ceil(azos_arch::PAGE_SIZE);

/// On attach, if the pool is empty (`frames::set_lend`): one run of zeroed frames per buffer, the pool's for good. A failed lend is retried on a later attach, up to `frames::LEND_TRIES`.
/// Too few buffers for the readers: the frames go back and the camera has no readers.
fn lend_buffers() {
    match frames::install_runs(&POOL, || NewFrames::zeroed(BUFFER_PAGES).ok(), |run: NewFrames| run.leak().first_chunk_mut()) {
        Ok(used) => kprintln!("[CAM] frame pool: {} buffers of {} B in {} pages, {}", used, frames::BYTES, used * BUFFER_PAGES, match POOL.policy() {
            Policy::OverwriteOldest => "overwrite-oldest",
            Policy::Backpressure => "backpressure",
        }),
        // Enough buffers and still refused: the pool has its own already.
        Err(n) if n >= Pool::LEAST => {}
        Err(n) => {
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
