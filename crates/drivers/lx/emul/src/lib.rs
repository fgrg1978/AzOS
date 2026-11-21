// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

//! Linux driver compatibility layer (L0), for one cooperative thread and no heap.
//!
//! Containers are fixed-capacity and addressed by generation-checked handles;
//! running out is returned and counted, never a panic. Tasks yield only at a
//! block point ([`sched`]); timers, RCU and interrupts run to completion.
//! [`sched::Env`] owns every subsystem. Misuse that would hang or corrupt is detected and counted.

#![cfg_attr(not(test), no_std)]
#![deny(missing_docs)]

pub mod device;
pub mod errno;
pub mod irq;
pub mod kref;
pub mod lock;
pub mod mem;
pub mod percpu;
pub mod printk;
pub mod rcu;
pub mod sched;
pub mod symbols;
mod switch;
pub mod timer;
pub mod workqueue;

pub use sched::Env;
