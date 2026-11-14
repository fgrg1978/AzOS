// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The buzzer as a [`DeviceHost`]: the one chip-logic source
//! (`crates/drivers/buzzer`) behind the host's lock, whichever placement
//! holds it. The kernel host (`buzzer_host`) is this over the kernel's PWM
//! channel; the contract test (`tests/host/devhost-tests`) runs it under a
//! kernel-shaped and a ring-3-shaped harness.
//!
//! The lock is held across a handful of register writes, never across a wait.

use azos_abi::ipc_msg::MsgDesc;
use azos_buzzer::{Driver, Player, Pwm};
use azos_hwbus::Device;
use azos_sync::SpinLock;
use azos_topology::placement::PlaceSpec;

use crate::caller::Caller;
use crate::host::{DeviceHost, HostError};

/// What a host holds of the buzzer: the chip logic over its channel, and the
/// host clock (ms) the sound was last advanced to.
pub struct Played<P: Pwm> {
    pub drv: Driver<P>,
    pub last_ms: u64,
}

/// The buzzer over channel `P`, behind the host's lock.
pub struct BuzzerHost<P: Pwm> {
    state: SpinLock<Played<P>>,
}

impl<P: Pwm> BuzzerHost<P> {
    /// Nothing playing, not yet bound.
    pub const fn new(pwm: P) -> Self {
        BuzzerHost { state: SpinLock::new(Played { drv: Driver { player: Player::new(), pwm }, last_ms: 0 }) }
    }

    /// Run `f` on the buzzer under the host's lock.
    pub fn with<R>(&self, f: impl FnOnce(&mut Played<P>) -> R) -> R {
        f(&mut self.state.lock())
    }
}

impl<P: Pwm + Send> DeviceHost for BuzzerHost<P> {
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

    fn serve(&self, _: &Caller, req: &MsgDesc, rep: &mut MsgDesc) {
        self.with(|b| {
            let _ = azos_devif::BuzzerIdl::dispatch(&mut b.drv, req, rep);
        });
    }
}
