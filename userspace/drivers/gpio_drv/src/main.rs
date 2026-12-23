// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Ring-3 GPIO host with no hardware. `Gate` is where a clock gate would go.
//! An op is answered only when the badge carries its class (`runtime::classes_of`). Without a granted endpoint the driver never autosuspends.

#![no_std]
#![no_main]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");


use azos_libsys as sys;
use sys::dev::MsgDesc;

type Pm = sys::dev::power::runtime::RuntimePm;

/// Backoff when accept finds no granted endpoint, so the thread wakes once a period.
const ACCEPT_RETRY_MS: u64 = 1_000;

/// The controller the runtime PM core powers down and up.
struct Gate {
    gated: bool,
}

impl sys::dev::power::runtime::PmDevice for Gate {
    fn suspend(&mut self) -> bool {
        self.gated = true;
        sys::println(b"[gpio_drv] pm: suspended");
        true
    }
    fn resume(&mut self) -> bool {
        self.gated = false;
        sys::println(b"[gpio_drv] pm: resumed");
        true
    }
}

struct State {
    pm: Pm,
    gate: Gate,
}

static SHARED: sys::Lock<Option<State>> = sys::Lock::new(None);

fn with<R>(f: impl FnOnce(&mut State) -> R) -> R {
    let r = SHARED.lock().as_mut().map(f);
    r.expect("gpio_drv: state used before it was set up")
}

/// vDSO clock. 0 when the kernel publishes none, so the idle timeout never runs out and the driver never autosuspends.
fn now_ns() -> u64 {
    sys::vdso_now_ns()
}

#[repr(C, align(16))]
struct Stack([u8; 8192]);
static mut CLOCK_STACK: Stack = Stack([0; 8192]);

/// Longest sleep of the idle clock with nothing timed.
const IDLE_PARK_MS: u64 = 1_000;

/// Sleep until the idle clock or a wakelock is due, at most the park.
extern "C" fn clock_thread(_: u64, _: u64, _: u64) -> ! {
    loop {
        let ms = with(|st| {
            st.pm.tick(&mut st.gate, now_ns());
            st.pm.next_deadline_ns().map_or(IDLE_PARK_MS, |d| d.saturating_sub(now_ns()).div_ceil(1_000_000).clamp(1, IDLE_PARK_MS))
        });
        sys::sleep(ms);
    }
}

/// Serve `DevicePower`. Only the thread the program started as may: the kernel stamps the row's endpoint with it and
/// delivers the calls to no other.
fn serve() -> ! {
    loop {
        let mut req = MsgDesc::default();
        let Ok(Some(call)) = sys::ipc::accept_msg(&mut req) else {
            // No endpoint granted (a topology without the row), or a spurious wake.
            sys::sleep(ACCEPT_RETRY_MS);
            continue;
        };
        let mut rep = MsgDesc::default();
        with(|st| {
            let mut srv = sys::dev::power::runtime::PmServer {
                pm: &mut st.pm,
                dev: &mut st.gate,
                now_ns: now_ns(),
                classes: sys::dev::power::runtime::classes_of(&req),
            };
            let _ = sys::dev::power::DevicePowerIdl::dispatch(&mut srv, &req, &mut rep);
        });
        let _ = sys::ipc::reply_msg(call, &mut rep);
    }
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let quota = sys::dev::power::runtime::Quota::new(azos_limits::DEVICE_WAKELOCKS as u32, azos_limits::DEVICE_WAKELOCK_TTL_MAX_MS as u32);
    *SHARED.lock() = Some(State { pm: Pm::new(quota, now_ns()), gate: Gate { gated: false } });
    // The stack is the clock thread's alone, and its top is 16-aligned.
    let top = core::ptr::addr_of_mut!(CLOCK_STACK) as usize + core::mem::size_of::<Stack>();
    if sys::thread::create(clock_thread, top, 0, core::ptr::null_mut()).is_err() {
        sys::println(b"[gpio_drv] no thread for the idle clock; the driver never autosuspends");
    }
    sys::println(b"[gpio_drv] serving DevicePower");
    serve()
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    sys::exit(2);
}
