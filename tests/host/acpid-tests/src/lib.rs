// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![cfg(test)]
#![allow(dead_code, reason = "the assembler and the service have parts these tests do not call")]

extern crate alloc;

#[path = "../../aml-tests/src/asm.rs"]
mod asm;
#[path = "../../../../userspace/services/acpid/src/events.rs"]
mod events;
#[path = "../../../../userspace/services/acpid/src/firmware.rs"]
mod firmware;
#[path = "../../../../userspace/services/acpid/src/service.rs"]
mod service;

mod errors;
mod interface;
mod machine;
mod reach;
