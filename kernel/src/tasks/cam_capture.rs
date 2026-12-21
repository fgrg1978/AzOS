// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One task JPEG-encodes each frame a single time. A ring-3 `Frame` reader takes the newest frame it has not seen, and does not wait on capture.
//! With a USB camera (`USB_UVC`) the video class writes the camera's frames into the same pool from the `usb` task (`azos_cam_ring::FrameSink`). This task stays idle.
//! The task does not wait on a reader. Under `FRAME_POOL_OVERWRITE_OLDEST` a slow TCP sender drops only frames it would have skipped.

use crate::kprintln;
use azos_cam_ring::{NoRoom, Policy};
use azos_syscall::frame_host::{self as frames, POOL};
#[cfg(feature = "ktest")]
use azos_syscall::frame_host::LINK;
use azos_drv_sensor::csi::{self, JPEG_MAX_SIZE};
use azos_time::vdso_ns;
use azos_ipc::memobj::{memobj_create_kernel, MemPerms, MemSpec, MAX_MEMOBJ_PAGES};
#[cfg(feature = "ktest")]
use core::sync::atomic::AtomicBool;
use core::sync::atomic::{AtomicU32, Ordering};

/// Has to hold a JPEG, and on USB a YUY2 frame at the JPEG path's capture size.
const _: () = assert!(frames::BYTES >= JPEG_MAX_SIZE, "FRAME_BYTES is below a JPEG of the capture path");
#[cfg(feature = "usb-uvc")]
const _: () = assert!(frames::BYTES >= 2 * csi::JPEG_CAP_W * csi::JPEG_CAP_H, "FRAME_BYTES is below a raw frame of the USB camera");

const BUFFER_PAGES: usize = frames::BYTES.div_ceil(azos_arch::PAGE_SIZE);
const _: () = assert!(BUFFER_PAGES <= MAX_MEMOBJ_PAGES, "FRAME_BYTES is more than one memory object holds");
const PER_OBJECT: usize = MAX_MEMOBJ_PAGES / BUFFER_PAGES;
/// Quarter of the memory-object table. The rest stays with the kernel and with tasks.
const OBJECT_BUDGET: usize = if azos_mm::memobj::MAX_MEMOBJS >= 4 { azos_mm::memobj::MAX_MEMOBJS / 4 } else { 1 };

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
            azos_syscall::frame_host::refuse_pool(n);
            azos_records::kerr!("[CAM] no memory for the frame pool ({} of {} buffers): refused, failed lends so far {}", n, frames::SLOTS, frames::lend_failures() + 1);
        }
    }
}

/// 0 until the capture task runs. An attach wakes it out of an idle block.
static CAPTURE_TID: AtomicU32 = AtomicU32::new(0);

/// First reader: start USB streaming, and wake the capture task if it is parked.
fn wake_producers(first: bool) {
    #[cfg(feature = "usb-uvc")]
    crate::boot::usb::uvc_kick();
    let tid = CAPTURE_TID.load(Ordering::Acquire);
    if first && tid != 0 {
        azos_sched::scheduler::wake_task_by_tid(
            tid, &|r| matches!(r, azos_sched::WaitReason::Timer(_)));
    }
}

#[cfg(feature = "ktest")]
fn camera_consumer_attach() {
    frames::attach(LINK);
}

#[cfg(feature = "ktest")]
fn camera_consumer_detach() {
    POOL.detach(LINK);
}

/// One frame into the ring. `false` means backpressure (`FRAME_POOL_BACKPRESSURE`), the camera is off, or its scratch buffer is busy.
pub(crate) fn camera_capture_once() -> bool {
    // USB frames only. A test pattern must not sit beside them.
    #[cfg(feature = "usb-uvc")]
    if crate::boot::usb::uvc_is_source() {
        return false;
    }
    if !csi::csi_is_ready() || !csi::csi_is_powered() {
        return false;
    }
    let Some(slot) = POOL.claim() else { return false };
    let (n, acq) = csi::csi_capture_jpeg_stamped(&mut slot[..]);
    if n == 0 {
        POOL.abort();
        return false;
    }
    if canary!("frame-blank") {
        slot[..n].fill(0);
    }
    POOL.commit(n, vdso_ns(acq));
    true
}

/// `f` sees the JPEG and its vDSO acquisition stamp while the sender holds a reference. The sender takes the newest frame it has not taken, so a lagging sender skips ahead.
/// `None` means nothing new. This does not wait.
#[cfg(feature = "ktest")]
fn camera_with_frame<R>(f: impl FnOnce(&[u8], u64) -> R) -> Option<R> {
    if canary!("camera-encode-per-consumer") {
        return own_encode(f);
    }
    let frame = POOL.acquire(LINK)?;
    Some(f(frame.bytes(), frame.stamp()))
}

/// Canary `camera-encode-per-consumer`: the consumer captures and encodes a frame of its own.
#[cfg(feature = "ktest")]
#[cold]
fn own_encode<R>(f: impl FnOnce(&[u8], u64) -> R) -> Option<R> {
    static BUSY: AtomicBool = AtomicBool::new(false);
    static mut SCRATCH: [u8; JPEG_MAX_SIZE] = [0; JPEG_MAX_SIZE];
    if BUSY.swap(true, Ordering::Acquire) {
        return None;
    }
    // SAFETY: BUSY gives one consumer at a time the buffer.
    let buf = unsafe { &mut *core::ptr::addr_of_mut!(SCRATCH) };
    let (n, acq) = csi::csi_capture_jpeg_stamped(buf);
    let r = (n != 0).then(|| f(&buf[..n], acq));
    BUSY.store(false, Ordering::Release);
    r
}

pub(crate) fn camera_capture_init() {
    frames::set_lend(lend_buffers);
    frames::set_producer_wake(wake_producers);
    azos_sched::task_create("cam-capture", camera_capture_task, 0, azos_sched::DEFAULT_PRIORITY);
}

/// With a reader attached, one capture every `COMPANION_CAMERA_PERIOD_MS`. Otherwise block until an attach.
fn camera_capture_task(_: usize) {
    use azos_time::{now, TIMER_FREQ};
    CAPTURE_TID.store(azos_sched::current_task_tid(), Ordering::Release);
    kprintln!("[CAM] capture task up");
    loop {
        if POOL.any_attached() {
            camera_capture_once();
            let end = now() + azos_limits::COMPANION_CAMERA_PERIOD_MS as u64 * (TIMER_FREQ / 1000);
            while now() < end {
                azos_sched::task_block(azos_sched::WaitReason::Timer(end));
            }
        } else {
            // Parked until a reader attaches. The frame class's attach is the wake.
            while !POOL.any_attached() {
                azos_sched::task_block(azos_sched::WaitReason::Timer(u64::MAX));
            }
        }
    }
}

// Canary `camera-encode-per-consumer`: the consumer encodes a frame of its own. Two encodes per frame fails the test.
#[cfg(feature = "ktest")]
azos_ktest::ktest! {
    fn camera_one_encode_per_frame() {
        const FRAMES: u32 = 4;
        if !csi::csi_is_ready() {
            csi::csi_init(csi::DEFAULT_WIDTH, csi::DEFAULT_HEIGHT, csi::PixFmt::Gray8);
        }
        if !csi::csi_is_powered() {
            csi::csi_power_on();
        }
        camera_consumer_attach();
        let (e0, p0) = (csi::csi_jpeg_encodes(), POOL.produced());
        let (mut link, mut captured) = (0u32, 0u32);
        for _ in 0..FRAMES {
            captured += camera_capture_once() as u32;
            link += camera_with_frame(|jpeg, _| jpeg.len() > 2 && jpeg[..2] == [0xFF, 0xD8])
                .unwrap_or(false) as u32;
        }
        camera_consumer_detach();
        let held = POOL.references();
        let encodes = csi::csi_jpeg_encodes().wrapping_sub(e0);
        let produced = POOL.produced() - p0;
        kprintln!("# camera: {} frames, {} encodes, link took {}", produced, encodes, link);
        if captured != FRAMES || produced != FRAMES as u64 {
            Err("the producer did not capture every frame")
        } else if link != FRAMES {
            Err("the consumer missed a frame")
        } else if held != 0 {
            Err("a reader still holds a reference after its read")
        } else if encodes as u64 != produced {
            Err("more than one JPEG encode per frame")
        } else {
            Ok(())
        }
    }
}
