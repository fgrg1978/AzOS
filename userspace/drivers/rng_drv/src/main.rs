// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Bring-up maps registers and binds the queue and buffer object before enabling IRQ delivery.
//! On timeout the supervisor restarts the driver. Exit resets the device before the DMA pages leave its domain.

#![no_std]
#![no_main]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

use azos_abi::cap::CapPerms;
use azos_drvkit::Window;
use azos_inspect_lib::Inspector;
use azos_libsys as sys;
use azos_virtio_rng::{Layout, Rng, BUF_BYTES, QUEUE_ENTRIES};

const IRQ_KEY: u64 = 0x524e_4744;
/// Maximum time in nanoseconds before giving up on a read.
const ANSWER_NS: u64 = 1_000_000_000;
const IDENTITY: &[u8] = b"virtio:4";

fn fail(why: &[u8]) -> ! {
    let mut line = [0u8; 120];
    let head = b"[rngdrv] FAIL: ";
    let n = head.len() + why.len().min(line.len() - head.len());
    line[..head.len()].copy_from_slice(head);
    line[head.len()..n].copy_from_slice(&why[..n - head.len()]);
    sys::println(&line[..n]);
    sys::exit(1);
}

/// Find the first `virtio:4` bus handle and line in public introspection under `devices/`.
fn find_device() -> Option<(u32, u32)> {
    let m = sys::inspect_map(azos_abi::cap::SHM_INSPECT_PUBLIC).ok()?;
    // SAFETY: the mapping lives as long as the task, read-only, and the kernel
    // writes it only with aligned 64-bit stores.
    let mut tree = unsafe { Inspector::from_mapped(m, None) }.ok()?;
    tree.device(IDENTITY)
}

/// An interrupt posted before the wait is queued. Read the used ring only after delivery.
/// Return `None` on timeout without polling the ring.
fn read(
    rng: &mut Rng<Window, Window>,
    port: &sys::Cap<sys::targets::Port>,
    line: sys::CapRef<'_, sys::targets::Irq>,
    out: &mut [u8; BUF_BYTES],
) -> Option<usize> {
    rng.request(BUF_BYTES).ok()?;
    let deadline = sys::vdso_now_ns().saturating_add(ANSWER_NS);
    loop {
        let Ok(Some(ev)) = sys::port::wait(port.as_ref(), deadline) else {
            return None;
        };
        if ev.source_type != sys::PORT_EVENT_IRQ || ev.key != IRQ_KEY {
            continue;
        }
        // Clear the device cause before the kernel unmasks the line.
        rng.ack_interrupt();
        let _ = sys::device::irq_ack(line);
        if let Some(n) = rng.complete() {
            rng.copy_out(&mut out[..n]);
            return Some(n);
        }
    }
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let Some((handle, irq)) = find_device() else { fail(b"no virtio:4 device in devices/") };
    let (Ok(dev), Ok(line)) = (sys::device::open(handle), sys::device::irq(irq)) else {
        fail(b"the row grants the device or its line not")
    };
    let Some(entropy) = sys::dev::lookup(sys::dev::key::ENTROPY, 0) else { fail(b"no entropy endpoint") };
    let Ok(regs) = sys::device::mmio_map(&dev, CapPerms::RW) else {
        fail(b"the registers did not map");
    };
    let page = sys::PAGE_SIZE as u64;
    let bytes = Layout::of(QUEUE_ENTRIES, page).bytes;
    let pages = bytes.div_ceil(page);
    let Ok(obj) = sys::mem::create(
        pages,
        sys::SHM_RW | azos_abi::syscall_nr::SHM_KIND_CONTIG << azos_abi::syscall_nr::SHM_CREATE_KIND_SHIFT,
    ) else {
        fail(b"no contiguous memory for the queue");
    };
    let Ok(mem) = sys::mem::map(&obj) else {
        fail(b"the queue memory did not map");
    };
    let Ok(dma) = sys::device::dma_map(&dev, &obj, sys::device::DmaDir::Bidirectional) else {
        fail(b"the device may not reach the queue memory (DEVICE_DMA_MAP)")
    };
    // SAFETY: `regs` is the device's register window this task mapped, `mem`
    // the object's mapping of `dma.len()` bytes; the driver stays inside both.
    let (regs, mem) = unsafe { (Window::new(regs.as_ptr() as usize), Window::new(mem.as_ptr() as usize)) };
    let mut rng = match Rng::bring_up(regs, mem, dma.bus(), dma.len(), page) {
        Ok(r) => r,
        Err(_) => fail(b"the device did not come up"),
    };
    let Ok(port) = sys::port::create() else { fail(b"the IRQ port did not open") };
    let Ok(binding) = sys::device::irq_bind(line, port.as_ref(), IRQ_KEY, None) else {
        fail(b"the line did not bind to a port")
    };
    let ack_with = binding.as_ref().map_or(line, |b| b.as_ref());
    sys::println(b"[rngdrv] virtio-rng up: queue in a DMA object, line on a port");
    let period_ns = azos_limits::DRV_VIRTIO_RNG_FEED_S as u64 * 1_000_000_000;
    let mut buf = [0u8; BUF_BYTES];
    let mut feeds = 0u32;
    loop {
        if cfg!(feature = "exit-mid-request") && feeds == 1 {
            let _ = rng.request(BUF_BYTES);
            sys::println(b"[rngdrv] exiting with a request in the device");
            sys::exit(3);
        }
        let Some(n) = read(&mut rng, &port, ack_with, &mut buf) else {
            rng.stop();
            fail(b"no answer from the device")
        };
        let fed = sys::dev::entropy_feed(entropy, &buf[..n]);
        // Clear the returned entropy so the sample does not remain in this stack frame.
        // SAFETY: a valid, aligned `&mut [u8; N]`; volatile so it is not elided.
        unsafe { core::ptr::write_volatile(&mut buf, [0; BUF_BYTES]) };
        if fed.is_err() {
            fail(b"the entropy endpoint refused the feed");
        }
        feeds = feeds.saturating_add(1);
        match feeds {
            1 => sys::println(b"[rngdrv] fed the pool from the device (DMA through the object, interrupt by port)"),
            3 => sys::println(b"[rngdrv] fed the pool 3 times"),
            _ => {}
        }
        let _ = sys::time::sleep_until(sys::vdso_now_ns().saturating_add(period_ns));
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    sys::exit(2);
}
