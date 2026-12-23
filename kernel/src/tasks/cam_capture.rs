// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The CSI test-pattern capture task: one JPEG encode per frame into the frame pool. A ring-3 `Frame` reader takes the newest frame it has not seen, and does not wait on capture.
//! With a USB camera as the source (`USB_UVC`) this task stays idle. It does not wait on a reader: under `FRAME_POOL_OVERWRITE_OLDEST` a slow TCP sender drops only frames it would have skipped.

use crate::kprintln;
use azos_syscall::frame_host::POOL;
#[cfg(feature = "ktest")]
use azos_syscall::frame_host::{self as frames, LINK};
use azos_drv_sensor::csi;
use azos_time::vdso_ns;
#[cfg(feature = "ktest")]
use core::sync::atomic::AtomicBool;
use core::sync::atomic::{AtomicU32, Ordering};

/// 0 until the capture task runs. An attach wakes it out of an idle block.
static CAPTURE_TID: AtomicU32 = AtomicU32::new(0);

/// The first reader wakes the task if it is parked.
pub(super) fn wake_capture(first: bool) {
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
    static mut SCRATCH: [u8; csi::JPEG_MAX_SIZE] = [0; csi::JPEG_MAX_SIZE];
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

/// After `camera_pool_init`, which installs the wake that unparks this task.
pub(crate) fn camera_capture_init() {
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
