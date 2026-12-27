// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! virtio-snd: a device given up on stops both data queues; the buffers it writes own their pages.

use super::*;

/// The pages the device may write hold no queue state: `link` and `posted` of every queue sit on pages no mapped buffer
/// touches.
///
/// **Canary.** Wrap a buffer in `Line` alone instead of `DmaPages`: it shares a page with a queue.
#[test]
fn buffers_own_their_pages() {
    let r = rig();
    let c = r.dev.ctl.lock();
    let d = r.dev.data.lock();
    let mut bufs = vec![
        (c.req.0.as_ptr() as usize, core::mem::size_of_val(&c.req)),
        (c.resp.0.as_ptr() as usize, core::mem::size_of_val(&c.resp)),
    ];
    for i in 0..DIRS {
        bufs.push((d.xfer[i].0.as_ptr() as usize, core::mem::size_of_val(&d.xfer[i])));
        bufs.push((d.status[i][0].0.as_ptr() as usize, core::mem::size_of_val(&d.status[i])));
    }
    let queues = [&c.vq, &d.vq[PLAY], &d.vq[REC]];
    for (b, len) in bufs {
        assert_eq!(b % azos_arch_api::PAGE_SIZE, 0, "a buffer starts on a page");
        for q in queues {
            let (qa, ql) = (q as *const Virtq as usize, core::mem::size_of::<Virtq>());
            assert!(!crate::virtio::share_a_page(b, len, qa, ql), "buffer {b:#x} shares a page with queue state");
        }
    }
}

/// A foreign control answer while one stream opens is fatal for the whole device: the stream already open takes no more
/// periods, and the one it held comes back cancelled once the reset is confirmed.
///
/// **Canary.** Drop the `quiesce` call in `Device::command`: the capture stream still accepts a period.
#[test]
fn foreign_answer_stops_both_queues() {
    let r = rig();
    RESETS.store(0, Ordering::Relaxed);
    r.open(DIR_CAPTURE).unwrap();
    r.dev.start_stream(DIR_CAPTURE).unwrap();
    assert_eq!(r.dev.submit(DIR_CAPTURE, 0, PERIOD_FRAMES), Submit::Queued);
    r.sim().misdirect = Some(QUEUE_SIZE as u32 - 1);
    assert_eq!(r.open(DIR_PLAYBACK), Err(Error::Fault));
    assert_eq!(r.dev.submit(DIR_CAPTURE, 1, PERIOD_FRAMES), Submit::NotOpen, "no period reaches a device given up on");
    assert!(!r.dev.room(DIR_CAPTURE) && !r.dev.room(DIR_PLAYBACK));
    assert!(RESETS.load(Ordering::Relaxed) >= 1, "the device is reset");
    let done = r.drain_done(DIR_CAPTURE);
    assert_eq!(done.iter().map(|p| (p.index, p.flags)).collect::<Vec<_>>(), [(0, PERIOD_CANCELLED)]);
    assert!(r.dev.faults().1);
}

/// Until the reset is confirmed the device may still write what it was given: its periods are not handed back and the arena
/// of the stream that failed to open stays mapped.
///
/// **Canary.** Treat an unconfirmed reset as confirmed in `quiesce`: the held period comes back at once.
#[test]
fn unconfirmed_reset_keeps_periods() {
    let r = rig();
    r.open(DIR_CAPTURE).unwrap();
    r.dev.start_stream(DIR_CAPTURE).unwrap();
    assert_eq!(r.dev.submit(DIR_CAPTURE, 0, PERIOD_FRAMES), Submit::Queued);
    RESET_STUCK.store(true, Ordering::Relaxed);
    r.sim().misdirect = Some(QUEUE_SIZE as u32 - 1);
    let kept = azos_dma::leaked_bytes();
    let opened = r.open(DIR_PLAYBACK);
    let held = r.drain_done(DIR_CAPTURE);
    let refused = r.dev.submit(DIR_CAPTURE, 1, PERIOD_FRAMES);
    RESET_STUCK.store(false, Ordering::Relaxed);
    assert_eq!(opened, Err(Error::ArenaHeld), "the arena stays with a device not known to be stopped");
    assert!(azos_dma::leaked_bytes() > kept);
    assert!(held.is_empty(), "the period is still the device's");
    assert_eq!(refused, Submit::NotOpen);
    assert_ne!(r.dev.close(DIR_CAPTURE), Err(Error::ArenaHeld), "once the reset is confirmed the arena is let go");
}

/// A foreign control answer stops the control queue with both descriptors outstanding.
#[test]
fn foreign_answer_stops_control_queue() {
    let r = rig();
    r.sim().misdirect = Some(QUEUE_SIZE as u32 - 1);
    assert_eq!(r.open(DIR_PLAYBACK), Err(Error::Fault));
    let c = r.dev.ctl.lock();
    assert!(c.dead, "the control queue is given up on");
    assert_eq!(c.vq.num() - c.vq.free_count(), 2, "both descriptors stay with the device");
}

/// A device that stops answering is given up on within WAIT_MS, and the periods it held come back.
#[test]
fn dead_device_returns_its_periods() {
    let r = rig();
    r.open(DIR_PLAYBACK).unwrap();
    r.dev.start_stream(DIR_PLAYBACK).unwrap();
    r.dev.submit(DIR_PLAYBACK, 0, 64);
    r.dev.submit(DIR_PLAYBACK, 1, 64);
    r.sim().mute = true;
    let t0 = std::time::Instant::now();
    assert_eq!(r.dev.stop(DIR_PLAYBACK), Err(Error::Fault));
    assert!(t0.elapsed() >= std::time::Duration::from_millis(WAIT_MS * 9 / 10), "it waited");
    assert!(t0.elapsed() < std::time::Duration::from_millis(WAIT_MS * 5), "and no longer");
    let done = r.drain_done(DIR_PLAYBACK);
    assert_eq!(done.iter().map(|p| (p.index, p.flags)).collect::<Vec<_>>(), [(0, PERIOD_CANCELLED), (1, PERIOD_CANCELLED)]);
    assert!(r.dev.faults().1);
    assert!(!r.dev.room(DIR_PLAYBACK) && r.dev.caps().is_none());
    let t0 = std::time::Instant::now();
    assert_eq!(r.dev.start_stream(DIR_PLAYBACK), Err(Error::NoDevice));
    assert_eq!(r.open(DIR_CAPTURE), Err(Error::NoDevice));
    assert!(t0.elapsed() < std::time::Duration::from_millis(100), "a dead device is not waited for again");
}
