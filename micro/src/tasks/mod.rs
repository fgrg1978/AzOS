// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Each image is a function in the kernel image. `Kernel::boot` matches a row to it by name.

use azos_micro::kernel::Image;

mod captest;
mod echo;
mod faulter;
mod idle;
mod line;
mod spawnee;

/// Every image, by the name a row spells.
pub static IMAGES: [Image; 5] = [
    Image { name: "IDLE.ELF", entry: idle::main },
    Image { name: "ECHO.ELF", entry: echo::main },
    Image { name: "CAPTEST.ELF", entry: captest::main },
    Image { name: "SPAWNEE.ELF", entry: spawnee::main },
    Image { name: "FAULTER.ELF", entry: faulter::main },
];
