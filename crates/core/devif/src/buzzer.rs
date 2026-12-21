// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Piezo buzzer on one PWM channel. Task-hosted: it is not in [`crate::IFACES`], and no host key stands for it.
//! Every op answers once the sound has started, never after it ends. A tone returns when the first step is playing. A request replaces whatever is playing.
//! Ops are idempotent (a repeat starts the same sound again), so a caller whose call was lost to a move between hosts can ask once more.

use crate::outcome::Out;
use azos_idl::azos_interface;

/// The interface id (ASCII "BUZZ").
pub const BUZZER_ID: u32 = 0x4255_5A5A;

/// The endpoint a topology row declares for this object.
pub const ENDPOINT: &str = "endpoint.buzzer";

/// Name in the kernel's pool: a topology grant `endpoint.<name>` names `<name>` there,
/// which is how the kernel finds it to mint its own tasks a capability on it.
pub const ENDPOINT_NAME: &str = "buzzer";

#[azos_interface(id = 0x4255_5A5A, level = 1, words = 4)]
pub trait Buzzer {
    /// Play `freq_hz` for `ms` milliseconds (clamped to 20 kHz and 10 s; 0 for
    /// either stops the sound). Answers when the tone has started.
    #[idempotent]
    fn tone(&mut self, freq_hz: u32, ms: u32) -> Out<()>;
    /// Play `freq_hz` until replaced (0 stops).
    #[idempotent]
    fn on(&mut self, freq_hz: u32) -> Out<()>;
    /// Stop whatever is playing.
    #[idempotent]
    fn off(&mut self) -> Out<()>;
    /// A 100 ms acknowledgment beep.
    #[idempotent]
    fn beep(&mut self) -> Out<()>;
    /// Three short alert beeps.
    #[idempotent]
    fn alert(&mut self) -> Out<()>;
    /// The start-up arpeggio.
    #[idempotent]
    fn startup(&mut self) -> Out<()>;
}
