// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A system suspend asks the ring-3 drivers to take their devices down, whoever calls it.
//!
//! `ktests`: the kernel's round reaches a server through the real call path. Canary `notice-no-exec-canary`: `not ok`.
//! `round`, armed by `canary=suspend-notice-run`: a kernel task suspends the machine while RNGDRV.ELF drives its device.
//! Its canary, `suspend-notice-skip`: `FAIL`.

#[cfg(feature = "ktest")]
mod ktests {
    use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    use azos_abi::ipc_msg::MsgDesc;
    use azos_abi::syscall_nr::{SYS_IPC_ACCEPT, SYS_IPC_REPLY};
    use azos_caps::cap::CapPerms;
    use azos_devif::power::runtime::{classes_of, PmDevice, PmServer, Quota, RuntimePm};
    use azos_devif::power::DevicePowerIdl;
    use azos_syscall::{suspend_notice, SyscallOut};

    const EP: &[u8] = b"pm-io-ktest";
    const PRIO: u32 = 12;
    /// Two rounds of `state`, `suspend` and `resume`.
    const CALLS: u32 = 6;

    static READY: AtomicBool = AtomicBool::new(false);
    static STUCK: AtomicBool = AtomicBool::new(false);
    static DOWN: AtomicBool = AtomicBool::new(false);
    static VERDICT: AtomicU32 = AtomicU32::new(u32::MAX);

    struct Device;

    impl PmDevice for Device {
        fn suspend(&mut self) -> bool {
            let goes = !STUCK.load(Ordering::Acquire);
            DOWN.store(goes, Ordering::Release);
            goes
        }
        fn resume(&mut self) -> bool {
            DOWN.store(false, Ordering::Release);
            true
        }
    }

    fn now_ns() -> u64 {
        azos_abi::time::ticks_to_ns(azos_time::now(), azos_time::TIMER_FREQ)
    }

    fn driver(_: usize) {
        let me = azos_sched::current_task_tid();
        if azos_ipc::endpoint::endpoint_named_cap(me, CapPerms::READ, EP).is_none() {
            return;
        }
        let mut pm = RuntimePm::new(Quota::new(1, 1000), now_ns());
        READY.store(true, Ordering::Release);
        let mut out = SyscallOut::new();
        let mut served = 0;
        while served < CALLS {
            let mut req = MsgDesc { version: azos_abi::ipc_msg::MSG_VERSION, ..MsgDesc::default() };
            let h = super::super::kcall::dispatch(SYS_IPC_ACCEPT, [&mut req as *mut MsgDesc as u64, 0, 0, 0, 0, 0], &mut out);
            if h < 0 {
                continue;
            }
            let mut rep = MsgDesc::default();
            let mut srv = PmServer { pm: &mut pm, dev: &mut Device, now_ns: now_ns(), classes: classes_of(&req) };
            let _ = DevicePowerIdl::dispatch(&mut srv, &req, &mut rep);
            let _ = super::super::kcall::dispatch(SYS_IPC_REPLY, [h as u64, &rep as *const MsgDesc as u64, 0, 0, 0, 0], &mut out);
            served += 1;
        }
    }

    fn rounds(_: usize) {
        let down = || DOWN.load(Ordering::Acquire);
        let working = (suspend_notice::down().is_ok(), down(), suspend_notice::up(), down());
        STUCK.store(true, Ordering::Release);
        let stuck = (suspend_notice::down().is_err(), suspend_notice::up(), down());
        let verdict = match (working, stuck) {
            ((true, true, 0, false), (true, 0, false)) => 0,
            ((true, true, 0, false), _) => 2,
            _ => 1,
        };
        VERDICT.store(verdict, Ordering::Release);
    }

    azos_ktest::ktest_late! {
        fn suspend_notice_reaches_a_driver() {
            azos_sched::task_create_affinity("notice-drv", driver, 0, PRIO, -1);
            crate::ktest::wait("the driver never claimed its endpoint", || READY.load(Ordering::Acquire))?;
            crate::ktest::probe("notice-round", rounds, 0, PRIO, -1)?;
            match VERDICT.load(Ordering::Acquire) {
                0 => Ok(()),
                1 => Err("the round did not take the device down and bring it back"),
                _ => Err("a device that stays up did not refuse the round"),
            }
        }
    }
}

#[cfg(all(feature = "canary-runtime", feature = "system-suspend"))]
pub(crate) mod round {
    use azos_caps::cap::CapPerms;
    use azos_devif::power::{DevicePowerCall, PM_ACTIVE, PM_STAT_AUTO_SUSPENDS, PM_STAT_RESUMES, PM_STAT_SUSPENDS};
    use azos_sched::scheduler::freezer;
    use azos_syscall::suspend_notice::client;

    use crate::kprintln;

    const DEVICE: &str = "pm-io-rng";
    /// Any line ring 3 may hold: the suspend asks its caller for one, and `waker` stands in for its interrupt.
    const LINE: u32 = 40;
    /// The driver feeds once a second, so its device is active at least that often.
    const ACTIVE_WAIT_MS: u64 = 60_000;
    /// The driver answers nobody while it waits for its device, and an admission refuses a call it could not serve in time.
    const ANSWER_WAIT_MS: u64 = 20_000;
    const ASLEEP_MS: u64 = 500;
    /// The driver can autosuspend between the look at its device and the round, which then finds it down.
    const ROUNDS: u32 = 5;

    fn sleep_ms(ms: u64) {
        let until = azos_time::now() + ms * azos_time::TIMER_FREQ / 1000;
        while azos_time::now() < until {
            azos_sched::task_block(azos_sched::WaitReason::Timer(until));
        }
    }

    /// Look every 10 ms for `ms`; a look that itself waits counts too.
    fn wait(ms: u64, mut ready: impl FnMut() -> bool) -> bool {
        let until = azos_time::now() + ms * azos_time::TIMER_FREQ / 1000;
        loop {
            if ready() {
                return true;
            }
            if azos_time::now() >= until {
                return false;
            }
            sleep_ms(10);
        }
    }

    fn stat(sel: u32) -> Option<u64> {
        client(DEVICE)?.stats(sel).ok().filter(|o| o.is_ok()).map(|o| o.value)
    }

    /// `(suspends, resumes)` the driver made on request, asked until it answers.
    fn asked() -> Option<(u64, u64)> {
        let mut counters = None;
        let answered = wait(ANSWER_WAIT_MS, || {
            counters = read_counters();
            counters.is_some()
        });
        if !answered {
            kprintln!("[NOTICE] the driver's last answer: {:?}", last_answer());
        }
        counters
    }

    fn last_answer() -> Option<impl core::fmt::Debug> {
        Some(client(DEVICE)?.stats(PM_STAT_SUSPENDS))
    }

    /// `None`: a call got no answer, or a suspend landed between the reads.
    fn read_counters() -> Option<(u64, u64)> {
        let (all, auto) = (stat(PM_STAT_SUSPENDS)?, stat(PM_STAT_AUTO_SUSPENDS)?);
        let resumes = stat(PM_STAT_RESUMES)?;
        (stat(PM_STAT_SUSPENDS)? == all).then_some((all.saturating_sub(auto), resumes))
    }

    fn active() -> bool {
        client(DEVICE).is_some_and(|c| matches!(c.state(), Ok(o) if o.is_ok() && o.value == PM_ACTIVE))
    }

    fn waker(caller: usize) {
        if wait(10_000, freezer::pending) {
            kprintln!("[NOTICE] programs frozen");
            sleep_ms(ASLEEP_MS);
            freezer::irq_delivered(caller as u32);
        }
    }

    fn rounds() -> Result<u32, &'static str> {
        let me = azos_sched::current_task_tid();
        let subject = azos_caps::cap_store::domain_key_of(me);
        azos_ipc::irq_bind::irq_grant_cap(me, LINE, CapPerms::READ, &|_| true).ok_or("no interrupt capability for the caller")?;
        for round in 1..=ROUNDS {
            if !wait(ACTIVE_WAIT_MS, active) {
                return Err("RNGDRV.ELF never served an active device");
            }
            let before = asked().ok_or("the driver's counters did not read")?;
            azos_sched::task_create("notice-waker", waker, me as usize, azos_sched::DEFAULT_PRIORITY);
            let reason = azos_drv_power::pm::pm_suspend(me, subject);
            if reason != 0 {
                kprintln!("[NOTICE] suspend refused, reason {}", reason);
                return Err("the suspend was refused");
            }
            let after = asked().ok_or("the driver did not answer after the resume")?;
            if after.0 == before.0 + 1 && after.1 > before.1 {
                return Ok(round);
            }
        }
        Err("the machine slept and nobody asked the driver")
    }

    pub(crate) fn task(_: usize) {
        match rounds() {
            Ok(n) => kprintln!("[NOTICE] PASS the driver took its device down and back (round {})", n),
            Err(why) => kprintln!("[NOTICE] FAIL: {}", why),
        }
    }
}
