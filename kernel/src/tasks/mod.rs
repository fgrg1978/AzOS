// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Same order as `kernel_main`, before secondaries run.
mod create;
pub(crate) use create::*;
mod system;
pub(crate) use system::*;
mod net_poll;
pub(crate) use net_poll::*;
#[cfg(feature = "net")]
mod net_clients;
#[cfg(feature = "net")]
pub(crate) use net_clients::*;
#[cfg(feature = "use-robot")]
mod sensors;
#[cfg(feature = "use-robot")]
pub(crate) use sensors::*;
mod loader;
pub(crate) use loader::*;
#[cfg(feature = "decisions-console")]
mod decision_console;
#[cfg(feature = "decisions-console")]
pub(crate) use decision_console::*;
mod contain;
pub(crate) use contain::*;
#[cfg(feature = "mm-reclaim")]
mod reclaim;
#[cfg(feature = "mm-reclaim")]
pub(crate) use reclaim::*;
#[cfg(feature = "board-io")]
#[cfg(all(feature = "board-io", not(feature = "ina219-kmodule")))]
mod ina219_host;
#[cfg(feature = "board-io")]
mod buzzer_host;
#[cfg(all(feature = "board-io", not(feature = "ina219-kmodule")))]
pub(crate) use ina219_host::*;
#[cfg(feature = "ina219-kmodule")]
mod ina219_kmod;
#[cfg(feature = "ina219-kmodule")]
pub(crate) use ina219_kmod::*;
#[cfg(feature = "board-io")]
pub(crate) use buzzer_host::*;
// One capture task, and the frame pool it fills.
#[cfg(feature = "use-robot")]
mod cam_capture;
#[cfg(feature = "use-robot")]
pub(crate) use cam_capture::*;
