// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

#![no_std]
#![no_main]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

mod bundles;
mod out;
mod selftest;
mod sysplat;
mod volume;

use infsrv::broker::{Broker, Limits, Records, NO_RECORDS};
use infsrv::config::BLOB_BYTES;
use infsrv::exec::{Exec, RvvVerdict};
use infsrv::load::Arena;
use infsrv::service::{Platform, Service};
use infsrv::verdict::Publisher;
use azos_idl::MsgDesc;
use azos_libsys as sys;
use out::Line;
use sysplat::SysPlatform;

type Svc = Service<'static, SysPlatform>;

/// Static, so the broker tables stay off the stack.
static mut SERVICE: Option<Svc> = None;
static mut RECORDS: Records = NO_RECORDS;

fn serve_endpoint(svc: &mut Svc) -> ! {
    loop {
        let mut req = MsgDesc::default();
        let Ok(Some(call)) = sys::ipc::accept_msg_taking(&mut req, azos_devif::InferIdl::REQ_CAPS_MAX) else {
            sys::yield_now();
            continue;
        };
        let mut rep = MsgDesc::default();
        svc.handle(&req, &mut rep);
        let _ = sys::ipc::reply_msg(call, &mut rep);
    }
}

/// Separate function so this frame is gone before the serve loop, the deepest
/// chain in the program.
#[inline(never)]
fn init() {
    sys::println(b"[infsrv] starting");
    selftest::prepare();

    let hart_has_v = cfg!(target_arch = "riscv64") && sys::vdso_hwcap() & sys::hwcap::HWCAP_RV_V != 0;
    let (exec, rvv) = Exec::probe(hart_has_v);
    let mut l = Line::new(b"[infsrv] backends: cpu-ggml");
    match rvv {
        RvvVerdict::On => l.push(b" + rvv"),
        RvvVerdict::NotThisIsa => l.push(b" (rvv: not this ISA)"),
        RvvVerdict::NoHardware => l.push(b" (rvv: the hart has no V)"),
        RvvVerdict::Mismatch => l.push(b" (rvv: the vector dot product disagrees with the sequential one, NOT USED)"),
    };
    l.print();

    let mut plat = sysplat::platform();
    plat.watch_pressure();

    let mut arena = Arena::new(&mut []);
    // SAFETY: one thread, and `init` runs once: no other reference to `RECORDS` is ever made.
    let mut broker = Broker::new(Limits::from_config(), unsafe { &mut *core::ptr::addr_of_mut!(RECORDS) });
    match plat.make_blobs() {
        Some(blobs) => arena.reset(blobs),
        None => sys::println(b"[infsrv] blob arena: no memory object: no model can be held"),
    }
    bundles::load_all(&mut broker, &mut arena);
    Line::new(b"[infsrv] blob arena: ").num((BLOB_BYTES - arena.free()) as u64).push(b" of ").num(BLOB_BYTES as u64)
        .push(b" bytes used").print();
    // SAFETY: this program has one thread; `SERVICE` is touched here and by
    // `serve_endpoint`, which `_start` calls after this returns.
    let svc = unsafe { (*core::ptr::addr_of_mut!(SERVICE)).insert(Service::new(broker, arena, exec, plat, Some(Publisher::new()))) };
    // Reclaim can take the arena back until the first call.
    svc.plat.blobs_park(false);
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    init();
    sys::println(b"[infsrv] serving the Infer interface on endpoint.infer");
    // SAFETY: as in `init`: one thread, and `SERVICE` is set.
    match unsafe { (*core::ptr::addr_of_mut!(SERVICE)).as_mut() } {
        Some(svc) => serve_endpoint(svc),
        None => sys::exit(2),
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    sys::exit(2);
}
