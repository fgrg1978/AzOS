// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Vectors 0..31 are architectural exceptions (SDM Vol. 3A, Table 6-1). One IDT, every CPU.

pub const VECTORS: usize = 256;
pub const FIRST_INTERRUPT: usize = 32;

/// Stored in `TrapFrame::vector` by `syscall_entry`. Outside 0..255, so it cannot collide with an IDT vector.
pub const SYSCALL_VECTOR: u64 = VECTORS as u64;

pub const DE: usize = 0;
pub const DB: usize = 1;
pub const NMI: usize = 2;
pub const BP: usize = 3;
pub const OF: usize = 4;
pub const BR: usize = 5;
pub const UD: usize = 6;
pub const NM: usize = 7;
pub const DF: usize = 8;
pub const TS: usize = 10;
pub const NP: usize = 11;
pub const SS: usize = 12;
pub const GP: usize = 13;
pub const PF: usize = 14;
pub const MF: usize = 16;
pub const AC: usize = 17;
pub const MC: usize = 18;
pub const XM: usize = 19;
pub const VE: usize = 20;
pub const CP: usize = 21;
pub const HV: usize = 28;
pub const VC: usize = 29;
pub const SX: usize = 30;

pub const EXCEPTION_NAMES: [&str; FIRST_INTERRUPT] = [
    "#DE divide error",
    "#DB debug",
    "NMI",
    "#BP breakpoint",
    "#OF overflow",
    "#BR bound range exceeded",
    "#UD invalid opcode",
    "#NM device not available",
    "#DF double fault",
    "coprocessor segment overrun",
    "#TS invalid TSS",
    "#NP segment not present",
    "#SS stack-segment fault",
    "#GP general protection",
    "#PF page fault",
    "reserved (15)",
    "#MF x87 floating-point error",
    "#AC alignment check",
    "#MC machine check",
    "#XM SIMD floating-point exception",
    "#VE virtualization exception",
    "#CP control protection",
    "reserved (22)",
    "reserved (23)",
    "reserved (24)",
    "reserved (25)",
    "reserved (26)",
    "reserved (27)",
    "#HV hypervisor injection",
    "#VC VMM communication",
    "#SX security exception",
    "reserved (31)",
];

pub fn vector_name(vector: usize) -> &'static str {
    EXCEPTION_NAMES.get(vector).copied().unwrap_or("interrupt")
}

/// CPU pushes an error code. Every other stub pushes a dummy 0 so the frame has one shape.
pub const fn has_error_code(vector: usize) -> bool {
    matches!(vector, DF | TS | NP | SS | GP | PF | AC | CP | VC | SX)
}

// #DF, NMI and #MC can arrive on a stack that cannot be trusted, so each gets its own IST.
pub const IST_DOUBLE_FAULT: u8 = 1;
pub const IST_NMI: u8 = 2;
pub const IST_MACHINE_CHECK: u8 = 3;
pub const IST_USED: usize = 3;

pub const fn ist_for(vector: usize) -> u8 {
    match vector {
        DF => IST_DOUBLE_FAULT,
        NMI => IST_NMI,
        MC => IST_MACHINE_CHECK,
        _ => 0,
    }
}

/// DPL 3 for `int3` and `into`. Any other ring-3 `int $n` is a #GP.
pub const fn dpl_for(vector: usize) -> u8 {
    match vector {
        BP | OF => 3,
        _ => 0,
    }
}

/// Descriptor bits 43:40.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateKind {
    /// IF cleared on entry. The entry asm stays masked until the frame is saved.
    Interrupt = 0xE,
    /// IF left as it was.
    Trap = 0xF,
}

pub const fn gate(handler: u64, selector: u16, ist: u8, dpl: u8, kind: GateKind) -> [u64; 2] {
    let attr: u64 = (1 << 7) | (((dpl & 3) as u64) << 5) | (kind as u64);
    let low = (handler & 0xFFFF)
        | ((selector as u64) << 16)
        | (((ist & 7) as u64) << 32)
        | (attr << 40)
        | (((handler >> 16) & 0xFFFF) << 48);
    [low, handler >> 32]
}

pub const fn gate_handler(g: [u64; 2]) -> u64 {
    (g[0] & 0xFFFF) | (((g[0] >> 48) & 0xFFFF) << 16) | (g[1] << 32)
}

pub const fn kernel_gate(vector: usize, handler: u64, kernel_cs: u16) -> [u64; 2] {
    gate(handler, kernel_cs, ist_for(vector), dpl_for(vector), GateKind::Interrupt)
}
