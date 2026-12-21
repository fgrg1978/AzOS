// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! WRITE on the `time` endpoint lets a task leave the fair class for the real-time band or a deadline reservation (`SYS_SCHEDCTL`). The endpoint serves no operation: a call through it answers `BadInterface`.
//! A fair priority and a QoS hint need nothing. One time authority per kernel, so the endpoint carries no resource (`endpoint = "time"`, `WRITE`).

/// Interface id (ASCII "TIME").
pub const TIME_ID: u32 = 0x5449_4D45;
