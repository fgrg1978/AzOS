// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Event classes in the runtime mask, and event ids `(class << 8) | n`.

pub const TRACE_CLASS_SCHED: u32 = 0;
pub const TRACE_CLASS_IRQ: u32 = 1;
pub const TRACE_CLASS_SYSCALL: u32 = 2;
pub const TRACE_CLASS_IPC: u32 = 3;
pub const TRACE_CLASS_FAULT: u32 = 4;
pub const TRACE_CLASS_PROC: u32 = 5;
pub const TRACE_CLASS_LAT: u32 = 6;
pub const TRACE_CLASS_PROF: u32 = 7;
pub const TRACE_CLASSES: u32 = 8;
pub const TRACE_MASK_ALL: u32 = (1 << TRACE_CLASSES) - 1;

pub const fn trace_class_name(class: u32) -> &'static str {
    match class {
        TRACE_CLASS_SCHED => "sched",
        TRACE_CLASS_IRQ => "irq",
        TRACE_CLASS_SYSCALL => "syscall",
        TRACE_CLASS_IPC => "ipc",
        TRACE_CLASS_FAULT => "fault",
        TRACE_CLASS_PROC => "proc",
        TRACE_CLASS_LAT => "lat",
        TRACE_CLASS_PROF => "prof",
        _ => "?",
    }
}

pub const fn trace_event_class(event: u16) -> u32 {
    (event >> 8) as u32
}

const fn ev(class: u32, n: u16) -> u16 {
    ((class as u16) << 8) | n
}

pub const TRACE_EV_SCHED_SWITCH: u16 = ev(TRACE_CLASS_SCHED, 1);
pub const TRACE_EV_SCHED_WAKEUP: u16 = ev(TRACE_CLASS_SCHED, 2);
pub const TRACE_EV_IRQ_ENTRY: u16 = ev(TRACE_CLASS_IRQ, 1);
pub const TRACE_EV_IRQ_EXIT: u16 = ev(TRACE_CLASS_IRQ, 2);
pub const TRACE_EV_SYS_ENTER: u16 = ev(TRACE_CLASS_SYSCALL, 1);
pub const TRACE_EV_SYS_EXIT: u16 = ev(TRACE_CLASS_SYSCALL, 2);
pub const TRACE_EV_SYS_DENY: u16 = ev(TRACE_CLASS_SYSCALL, 3);
/// Nothing mints a flow id yet, so the fourth word of the IPC events is this.
pub const TRACE_IPC_FLOW_NONE: u32 = 0;
/// `[caller_tid, server_tid, label, flow]`. `flow` is [`TRACE_IPC_FLOW_NONE`] today.
pub const TRACE_EV_IPC_CALL: u16 = ev(TRACE_CLASS_IPC, 1);
pub const TRACE_EV_IPC_REPLY: u16 = ev(TRACE_CLASS_IPC, 2);
pub const TRACE_EV_PAGE_FAULT: u16 = ev(TRACE_CLASS_FAULT, 1);
pub const TRACE_EV_PROC_SPAWN: u16 = ev(TRACE_CLASS_PROC, 1);
pub const TRACE_EV_PROC_EXIT: u16 = ev(TRACE_CLASS_PROC, 2);
/// `[tid, signo, sender_tid, action]` (0 discarded, 1 handler, 2 terminated).
pub const TRACE_EV_PROC_SIGNAL: u16 = ev(TRACE_CLASS_PROC, 3);
pub const TRACE_EV_LAT_IRQSOFF: u16 = ev(TRACE_CLASS_LAT, 1);
pub const TRACE_EV_LAT_PREEMPTOFF: u16 = ev(TRACE_CLASS_LAT, 2);
/// `[tid, meta, pc low, pc high]`. `meta` bits 0..=7 are the frame count, bit 8 is user mode, bits 9..=11 why the walk stopped.
pub const TRACE_EV_PROF_SAMPLE: u16 = ev(TRACE_CLASS_PROF, 1);
/// `[frame low, frame high, frame low, frame high]`, innermost first. An odd count leaves the last pair zero.
pub const TRACE_EV_PROF_FRAMES: u16 = ev(TRACE_CLASS_PROF, 2);

pub const fn trace_event_name(event: u16) -> &'static str {
    match event {
        TRACE_EV_SCHED_SWITCH => "sched_switch",
        TRACE_EV_SCHED_WAKEUP => "sched_wakeup",
        TRACE_EV_IRQ_ENTRY => "irq_entry",
        TRACE_EV_IRQ_EXIT => "irq_exit",
        TRACE_EV_SYS_ENTER => "sys_enter",
        TRACE_EV_SYS_EXIT => "sys_exit",
        TRACE_EV_SYS_DENY => "sys_deny",
        TRACE_EV_IPC_CALL => "ipc_call",
        TRACE_EV_IPC_REPLY => "ipc_reply",
        TRACE_EV_PAGE_FAULT => "page_fault",
        TRACE_EV_PROC_SPAWN => "proc_spawn",
        TRACE_EV_PROC_EXIT => "proc_exit",
        TRACE_EV_PROC_SIGNAL => "proc_signal",
        TRACE_EV_LAT_IRQSOFF => "lat_irqsoff",
        TRACE_EV_LAT_PREEMPTOFF => "lat_preemptoff",
        TRACE_EV_PROF_SAMPLE => "prof_sample",
        TRACE_EV_PROF_FRAMES => "prof_frames",
        _ => "unknown",
    }
}
