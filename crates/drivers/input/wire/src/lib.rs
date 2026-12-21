// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What the kernel's input drivers and framebuffer console share with the terminal server, compiled by both sides so the layout is one contract and not two copies.

#![no_std]

pub mod event;
pub mod screen;
