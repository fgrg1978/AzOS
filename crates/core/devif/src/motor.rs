// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Badge `motor.0` is the left wheel and `motor.1` the right. A per-wheel op needs `WRITE` on that wheel. `pid_*` and `command` need `WRITE` on both, and containment refuses them. `pid_enabled` needs `READ` on any wheel. A stop is always carried out, and `UNSUPPORTED` says that the wheel is not wired: there is nothing to stop. Any other motion is `REFUSED` while halted. `estop` needs `WRITE` on any wheel and is never refused for containment.
//! `angle` is accumulated encoder ticks. `pid_target` is -100 to 100 percent, or `BAD_ARGUMENT`. `pid_tick` takes `now` on the caller's clock and returns duty `(left, right)`. `pid_reset` clears the integrator and the previous error. `words = 4`, so `speed` and `pid_tick` are one call with no message descriptor. `command` is a percent per wheel, negative backward, -100 to 100, published to the effect loop, which stops the wheels when its watchdog expires. `(0, 0)` is always carried out.

use crate::outcome::Out;
use crate::stop::StopTaken;
use azos_idl::azos_interface;

pub const MOTOR_ID: u32 = 0x4D4F_5452;

pub const WHEELS: u32 = 2;

pub const DIR_FORWARD: u32 = 0;
pub const DIR_BACKWARD: u32 = 1;
/// Brake: both pins high.
pub const DIR_BRAKE: u32 = 2;
/// Coast: both pins low.
pub const DIR_COAST: u32 = 3;

#[azos_interface(id = 0x4D4F_5452, level = 2, words = 4)]
pub trait Motor {
    /// `pct` percent. 0 stops, above 100 is `BAD_ARGUMENT`. `REFUSED` for a nonzero speed while halted.
    #[on_failure(safe_state)]
    #[effect(reversible, physical)]
    #[deadline_ns = 2_000_000]
    #[budget_us = 200]
    fn speed(&mut self, pct: u32) -> Out<()>;
    /// `dir` is [`DIR_FORWARD`]..=[`DIR_COAST`] and `pct` is a percent. Anything else, or `pct` above 100, is `BAD_ARGUMENT`. `REFUSED` for forward or backward while halted.
    #[on_failure(safe_state)]
    #[effect(reversible, physical)]
    #[deadline_ns = 2_000_000]
    #[budget_us = 200]
    fn drive(&mut self, dir: u32, pct: u32) -> Out<()>;
    /// Direction at 50 percent duty. `BAD_ARGUMENT` outside [`DIR_FORWARD`]..=[`DIR_COAST`]. `REFUSED` for forward or backward while halted.
    #[on_failure(safe_state)]
    #[effect(reversible, physical)]
    #[deadline_ns = 2_000_000]
    #[budget_us = 200]
    fn direction(&mut self, dir: u32) -> Out<()>;
    #[idempotent]
    #[on_failure(degrade)]
    #[effect(safe)]
    #[deadline_ns = 1_000_000]
    #[budget_us = 50]
    fn angle(&self) -> Out<i64>;
    #[on_failure(safe_state)]
    #[deadline_ns = 2_000_000]
    #[budget_us = 200]
    fn pid_target(&mut self, left: i32, right: i32) -> Out<()>;
    #[on_failure(safe_state)]
    #[deadline_ns = 5_000_000]
    #[budget_us = 500]
    fn pid_tick(&mut self, ticks_left: i64, ticks_right: i64, now: u64) -> Out<[i32; 2]>;
    #[on_failure(safe_state)]
    #[deadline_ns = 2_000_000]
    #[budget_us = 200]
    fn pid_enable(&mut self, on: bool) -> Out<()>;
    #[idempotent]
    #[on_failure(degrade)]
    #[deadline_ns = 1_000_000]
    #[budget_us = 50]
    fn pid_enabled(&self) -> Out<bool>;
    #[on_failure(safe_state)]
    #[deadline_ns = 2_000_000]
    #[budget_us = 200]
    fn pid_gains(&mut self, kp: i32, ki: i32, kd: i32) -> Out<()>;
    #[on_failure(safe_state)]
    #[deadline_ns = 2_000_000]
    #[budget_us = 200]
    fn pid_reset(&mut self) -> Out<()>;
    /// Latch the e-stop, stop both wheels, disarm the ESCs, and write the durable safety record: [`StopTaken::Stopped`]. A program does not cut the motors of a drone in the air: it lands, and the latch follows once it is disarmed ([`StopTaken::Landing`]). Needs `WRITE` on any wheel. Not refused for containment.
    #[on_failure(escalate)]
    #[effect(safe, physical)]
    #[deadline_ns = 5_000_000]
    #[budget_us = 1_000]
    fn estop(&mut self) -> Out<StopTaken>;
    #[on_failure(safe_state)]
    #[deadline_ns = 2_000_000]
    #[budget_us = 200]
    fn command(&mut self, left: i32, right: i32) -> Out<()>;
    /// Would-be [`Motor::drive`] receipt `[rule << 56 | verdict << 48 | why << 40 | n2, n1]`. `n2` is the low 40 bits. Admission is verdict 0. Halted motion is rule 255, verdict 1. `why` is 0 on admission. `n1` and `n2` are the record's second and third numbers. The record's first number (the effect word) is dropped. Nothing moves and nothing is recorded, and the call takes no `QUOTA`. Needs `WRITE`. `UNSUPPORTED` without Kconfig `EFFECT_SPECULATION`.
    #[idempotent]
    #[on_failure(degrade)]
    #[deadline_ns = 1_000_000]
    #[budget_us = 50]
    fn dry_drive(&self, dir: u32, pct: u32) -> Out<[u64; 2]>;
    /// [`Motor::drive`] held in the caller's Domain until [`Motor::spec_end`], at the gate's admission now. Answers the number held. `REFUSED` or `NO_RESOURCE` returns the Domain id (`VTP_LAST_DECISION`). A stop (brake, coast, duty 0) is issued at once, never held. Needs `WRITE`. `UNSUPPORTED` without Kconfig `EFFECT_SPECULATION`.
    #[on_failure(safe_state)]
    #[deadline_ns = 2_000_000]
    #[budget_us = 200]
    fn hold_drive(&mut self, dir: u32, pct: u32) -> Out<u64>;
    /// `commit` issues held drives in order through the gate as it is now (the first refusal ends the chain). Otherwise they are dropped. The caller must hold `WRITE` on every wheel in the chain now, whoever held the effect, or that step is refused (a `speculative` record, phase 7). A commit takes one `QUOTA` use of its own, besides each `hold_drive`. Returns `[issued << 48 | dropped << 32 | step << 16 | flags, receipt]`, each count 16 bits. `step` is where the chain stopped (`0xFFFF` if none). `flags` bit 0 means the deadline had passed. `receipt` is the Domain id. Needs `WRITE`. `UNSUPPORTED` without Kconfig `EFFECT_SPECULATION`.
    // Sized for up to 32 held drives (Kconfig EFFECT_SPEC_HELD's range), each replayed at the `drive` bound (2 ms, 200 us). The kernel build asserts it.
    #[on_failure(safe_state)]
    #[deadline_ns = 70_000_000]
    #[budget_us = 6_500]
    fn spec_end(&mut self, commit: bool) -> Out<[u64; 2]>;
}
