// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `PRESSD.ELF`: the program a topology's `[pressure_service]` row names. It observes the pressure of the Domains
//! the row lists, asks them to give memory back and ends them when they did not. The kernel hands it each Domain by
//! its place in the list (`CAP_INFO_VICTIM`), only where the row's `victim.<ROW>` grant names it.
//! Exit 0 when the caller is not the service row: a restart would find the same.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

mod policy;
mod service;

use azos_abi::call_error::{DomainError, TableError};
use azos_abi::cap::targets::Domain;
use azos_abi::ushell::StopReason;
use azos_libsys as sys;
use sys::CapRef;

use policy::{Config, MAX_VICTIMS};
use service::{Asked, Params, Service, World};

const NS_PER_MS: u64 = 1_000_000;

fn say(b: &[u8]) {
    let _ = sys::console_write(sys::STDOUT, b);
}

fn now_ms() -> u64 {
    sys::vdso_now_ns() / NS_PER_MS
}

struct Live {
    port: CapRef<'static, sys::targets::Port>,
    held: [Option<CapRef<'static, Domain>>; MAX_VICTIMS],
}

impl World for Live {
    fn find(&mut self, i: usize) -> bool {
        let Ok(domain) = sys::caps::victim(i) else { return false };
        if let Some(old) = self.held[i].replace(domain) {
            let _ = sys::port::unobserve(self.port, old, i as u64);
        }
        let _ = sys::port::bind(self.port, sys::port::Source::Observe(domain), i as u64);
        true
    }

    fn trim(&mut self, i: usize, pages: u32, wait_ms: u32) -> Asked {
        let Some(domain) = self.held[i] else { return Asked::Gone };
        match sys::domain::trim(domain, pages, wait_ms) {
            Err(DomainError::Cap(_)) => Asked::Gone,
            _ => Asked::Done,
        }
    }

    fn end(&mut self, i: usize) -> bool {
        let Some(domain) = self.held[i] else { return false };
        sys::domain::stop(domain, sys::domain::Stop::force(StopReason::RESOURCE)).is_ok()
    }
}

#[sys::main(panic_exit = 70)]
fn run() -> i32 {
    let Ok(wait_ms) = sys::caps::victim_wait_ms() else {
        say(b"pressd: not the topology's pressure service row\n");
        return 0;
    };
    let Ok(port) = sys::port::create() else {
        say(b"pressd: no event port\n");
        return 1;
    };
    let port = port.leak();
    if cfg!(feature = "pressure-freeze-test") {
        say(b"[pressd] parked for last-resort test\n");
        // This port has no sources. The service stays alive and never acts on pressure.
        while sys::port::wait(port, u64::MAX).is_ok() {}
        return 1;
    }
    let mut victims = 0;
    while victims < MAX_VICTIMS && !matches!(sys::caps::victim(victims), Err(TableError::Invalid)) {
        victims += 1;
    }
    let params = Params {
        policy: Config { trim_wait_ms: wait_ms, act_permille: azos_limits::PRESSD_ACT_PERMILLE as u16 },
        trim_pages: azos_limits::PRESSD_TRIM_PAGES as u32,
        probe_ms: azos_limits::PRESSD_PROBE_MS as u64,
    };
    let mut svc = Service::new(params, victims);
    let mut world = Live { port, held: [None; MAX_VICTIMS] };
    svc.refresh(&mut world, now_ms());
    say(b"[pressd] pressure service up\n");
    loop {
        let wake = svc.next_wake_ms(now_ms()).map_or(u64::MAX, |ms| ms.saturating_mul(NS_PER_MS));
        match sys::port::wait(port, wake) {
            Ok(Some(ev)) => {
                if let Some((victim, e)) = service::victim_event(ev.key, &ev) {
                    svc.on_event(&mut world, now_ms(), victim, e);
                }
            }
            Ok(None) => {}
            Err(_) => return 1,
        }
        svc.on_tick(&mut world, now_ms());
    }
}
