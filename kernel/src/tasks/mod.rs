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
#[cfg(all(feature = "use-robot", any(feature = "i2c-dw", feature = "spacemit")))]
mod sensors;
#[cfg(all(feature = "use-robot", feature = "usb-cdc"))]
pub(crate) mod gnss;
#[cfg(all(feature = "use-robot", any(feature = "i2c-dw", feature = "spacemit")))]
pub(crate) use sensors::*;
mod loader;
pub(crate) use loader::*;
#[cfg(feature = "decisions-console")]
mod decision_console;
#[cfg(feature = "decisions-console")]
pub(crate) use decision_console::*;
mod capsweep;
pub(crate) use capsweep::*;
mod contain;
pub(crate) use contain::*;
#[cfg(feature = "mm-reclaim")]
mod pressure_observer;
#[cfg(feature = "mm-reclaim")]
mod reclaim;
#[cfg(feature = "mm-reclaim")]
pub(crate) use reclaim::*;
#[cfg(feature = "mm-reclaim")]
pub(crate) use pressure_observer::install as install_pressure_victim_minter;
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
// The frame pool, and on a robot the CSI capture task that fills it.
#[cfg(feature = "camera")]
mod cam_pool;
#[cfg(feature = "camera")]
pub(crate) use cam_pool::*;
#[cfg(feature = "use-robot")]
mod cam_capture;
#[cfg(feature = "use-robot")]
pub(crate) use cam_capture::*;
