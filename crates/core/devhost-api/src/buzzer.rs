// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The buzzer as a [`DeviceHost`]: the one chip-logic source
//! (`crates/drivers/buzzer`) behind the host's lock, whichever placement
//! holds it. The kernel host (`azos_devhost::buzzer_host`) is this over the
//! kernel's PWM channel and spin lock; the ring-3 host
//! (`userspace/drivers/buzz_drv`) over the PC speaker or the `Pwm` interface
//! and its program's lock; the contract test (`tests/host/devhost-tests`) runs
//! it under a kernel-shaped and a ring-3-shaped harness.
//!
//! The lock is held across a handful of register writes, never across a wait.

use core::marker::PhantomData;

use azos_abi::ipc_msg::MsgDesc;
use azos_buzzer::{Driver, Player, Pwm};
use azos_hwbus::Device;
use azos_topology::placement::PlaceSpec;

use crate::host::{DeviceHost, HostError, HostLock, Who};

/// What a host holds of the buzzer: the chip logic over its channel, and the
/// host clock (ms) the sound was last advanced to.
pub struct Played<P: Pwm> {
    pub drv: Driver<P>,
    pub last_ms: u64,
}

impl<P: Pwm> Played<P> {
    /// Nothing playing, the clock at 0; the channel untouched until `bind`.
    pub const fn new(pwm: P) -> Self {
        Played { drv: Driver { player: Player::new(), pwm }, last_ms: 0 }
    }
}

/// The buzzer over channel `P`, behind the host's lock `L`.
pub struct BuzzerHost<P: Pwm, L: HostLock<Played<P>>> {
    state: L,
    pwm: PhantomData<fn() -> P>,
}

impl<P: Pwm, L: HostLock<Played<P>>> BuzzerHost<P, L> {
    /// The host over `state`, not yet bound.
    pub const fn new(state: L) -> Self {
        BuzzerHost { state, pwm: PhantomData }
    }

    /// The lock itself: a host that fills its state late (a ring-3 program
    /// picks its channel at start) reaches it here.
    pub fn lock(&self) -> &L {
        &self.state
    }

    /// Run `f` on the buzzer under the host's lock.
    pub fn with<R>(&self, f: impl FnOnce(&mut Played<P>) -> R) -> R {
        self.state.with(f)
    }
}

impl<P: Pwm + Send, L: HostLock<Played<P>>> DeviceHost for BuzzerHost<P, L> {
    /// A task-hosted endpoint (`endpoint.buzzer`), not a kernel-table row.
    const KEY: u16 = 0;
    /// The sound is all it holds, and a host that starts silent rebuilds it.
    const STATELESS: bool = true;
    const DRIVER: &'static str = azos_topology::placement::BUZZER.driver;

    /// Silent before it serves. A row may not say `stateless` of a host that is not.
    fn bind(&self, _: Option<&Device>, place: &PlaceSpec) -> Result<(), HostError> {
        if place.stateless && !Self::STATELESS {
            return Err(HostError::NotBound);
        }
        if cfg!(feature = "bind-keeps-channel-canary") {
            return Ok(());
        }
        self.reset()
    }

    fn quiesce(&self) -> Result<(), HostError> {
        if !cfg!(feature = "quiesce-keeps-sound-canary") {
            self.with(|b| b.drv.player = Player::new());
        }
        Ok(())
    }

    fn reset(&self) -> Result<(), HostError> {
        let stopped = self.with(|b| b.drv.player.stop(&mut b.drv.pwm));
        if stopped || cfg!(feature = "reset-refusal-hidden-canary") { Ok(()) } else { Err(HostError::Device) }
    }

    /// The channel stays as it is: the next host, wherever it runs, silences
    /// it when it binds.
    fn unbind(&self) {}

    fn serve<W: Who>(&self, _: &W, req: &MsgDesc, rep: &mut MsgDesc) {
        self.with(|b| {
            let _ = azos_devif::BuzzerIdl::dispatch(&mut b.drv, req, rep);
        });
    }
}
