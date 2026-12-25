// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The numbers the ABI reserves for the lines to come and the vDSO layout
//! series: each is named, unique in its space and refused until a kernel
//! serves it. Each test names the canary that turns it red alone.

/// Every MemObj attribute is its own bit inside the eight of `23:16`.
#[test]
fn memobj_attribute_bits_are_unique() {
    use azos_abi::syscall_nr::*;
    let all = [SHM_ATTR_SWAPPABLE, SHM_ATTR_NO_KERNEL_MAP, SHM_ATTR_VOLATILE, SHM_ATTR_SECRET, SHM_ATTR_RETAIN];
    let mut seen = 0u64;
    for a in all {
        assert_eq!(a.count_ones(), 1, "{a:#x}");
        assert!(a < 0x100, "{a:#x}");
        assert_eq!(seen & a, 0, "{a:#x} repeats a bit");
        seen |= a;
    }
    assert_eq!(SHM_ATTR_SECRET, 8);
}

/// The secret attribute is reserved: no creation word may carry it, and the
/// attributes it will refuse to share a word with are named.
///
/// **Canary.** `memobj-secret-known-canary`: the attribute is known.
#[test]
fn secret_attribute_is_not_known() {
    use azos_abi::syscall_nr::*;
    assert_eq!(SHM_ATTR_KNOWN & SHM_ATTR_SECRET, 0);
    assert_eq!(SHM_ATTR_SECRET_EXCLUDES, SHM_ATTR_SWAPPABLE | SHM_ATTR_VOLATILE);
    assert_eq!(SHM_ATTR_SECRET_EXCLUDES & SHM_ATTR_SECRET, 0);
}

/// The block class takes `27:25` of the creation word, a field nothing else
/// of the word uses, and the kernel reads none of it.
///
/// **Canary.** `memobj-class-known-canary`: the field is read.
#[test]
fn block_class_is_not_read() {
    use azos_abi::mobility::MO_CREATE_MASK;
    use azos_abi::syscall_nr::*;
    assert_eq!((SHM_CLASS_SHIFT, SHM_CLASS_MASK), (25, 0x0E00_0000));
    let used = 0x3 | (0xFF << SHM_CREATE_KIND_SHIFT) | (0xFF << SHM_CREATE_ATTR_SHIFT) | SHM_CREATE_CLONE | MO_CREATE_MASK;
    assert_eq!(used & SHM_CLASS_MASK, 0, "the class field overlaps another field");
    assert_eq!([SHM_CLASS_BASE, SHM_CLASS_64K, SHM_CLASS_2M, SHM_CLASS_1G], [0, 1, 2, 3]);
    assert_eq!(shm_class(SHM_CLASS_1G << SHM_CLASS_SHIFT | 1), 3);
    assert_eq!(shm_class(u64::MAX & !SHM_CLASS_MASK), 0);
    assert_eq!(SHM_CLASS_SERVED, 0, "the kernel reads no class bit");
}

/// The tagged-map flag and the affinity selector take numbers no served
/// one has.
#[test]
fn map_sched_words_are_unique() {
    use azos_abi::syscall_nr::*;
    assert_eq!(SHM_MAP_TAGGED, 1 << 9);
    assert_eq!(SHM_MAP_TAGGED & (SHM_MAP_OP_PROTECT | SHM_MAP_PROT_WRITE), 0);
    assert_eq!(SHM_MAP_LOAN & (SHM_MAP_TAGGED | SHM_MAP_OP_PROTECT | SHM_MAP_PROT_WRITE), 0);
    let sel = [SCHEDCTL_CLASS_DL, SCHEDCTL_CLASS_RT, SCHEDCTL_CLASS_FAIR, SCHEDCTL_HINT_QOS, SCHEDCTL_AFFINITY];
    for (i, a) in sel.iter().enumerate() {
        assert!(!sel[..i].contains(a), "selector {a} repeats");
    }
    assert_eq!(SCHEDCTL_AFFINITY, 5);
}

/// The share flag takes the bit after the remove flag, above the source
/// byte, and the kernel reads none of it.
///
/// **Canary.** `port-bind-share-known-canary`: the flag is known.
#[test]
fn share_flag_is_not_known() {
    use azos_abi::syscall_nr::*;
    assert_eq!((PORT_BIND_F_REMOVE, PORT_BIND_F_SHARE), (0x100, 0x200));
    assert_eq!(PORT_BIND_F_SHARE & (PORT_BIND_F_REMOVE | 0xFF), 0);
    assert_eq!(PORT_BIND_F_KNOWN, PORT_BIND_F_REMOVE);
}

/// The reserved event and source numbers follow the served ones, and each
/// event type says whether its code is a status.
#[test]
fn reserved_port_numbers_are_free() {
    use azos_abi::syscall_nr::*;
    assert_eq!((PORT_SRC_OBJECT, PORT_SRC_LAZY + 1, PORT_SRC_MSI), (12, 12, 13));
    let reserved = [PORT_EVENT_PRESSURE_FULL, PORT_EVENT_PRESSURE_CPU];
    assert_eq!(reserved, [13, 14]);
    let served = [
        PORT_EVENT_RING, PORT_EVENT_IRQ, PORT_EVENT_TIMER, PORT_EVENT_NO_SENDERS, PORT_EVENT_SOURCE_GONE,
        PORT_EVENT_PRESSURE, PORT_EVENT_CALL_NOTICE, PORT_EVENT_CALLS, PORT_EVENT_DOORBELL, PORT_EVENT_LAZY,
        PORT_EVENT_OBJECT,
    ];
    for r in reserved {
        assert!(!served.contains(&r), "event {r} is served");
    }
    assert_eq!(PORT_EVENT_LAZY + 1, PORT_EVENT_OBJECT);
    assert_eq!(PORT_EVENT_OVERFLOW, PORT_EVENT_PRESSURE_CPU + 1);
    assert!(!served.contains(&PORT_EVENT_OVERFLOW) && !reserved.contains(&PORT_EVENT_OVERFLOW));
    assert_eq!(PORT_EVENT_IRQ_MOVED, PORT_EVENT_OVERFLOW + 1);
}

/// The code of an event has one meaning per type: a notice carries a status, a
/// source that merges its posts how many, a pressure event per mille. Every
/// number from the first event to the last has one, and no other does.
#[test]
fn event_code_has_one_meaning() {
    use azos_abi::error::Status;
    use azos_abi::syscall_nr::*;
    assert_eq!(PORT_PRESSURE_PERMILLE_MAX, 1000);
    for t in 0..=u8::MAX {
        let want = match t {
            5 | 6 | 8 => Some(PortCode::Status),
            2..=4 | 9..=12 | 15..=18 => Some(PortCode::Count),
            7 | 13 | 14 => Some(PortCode::PerMille),
            19 => Some(PortCode::Millis),
            _ => None,
        };
        assert_eq!(port_event_code(t), want, "type {t}");
    }
    assert_eq!(Status::from_code(CALL_NOTICE_BUDGET.into()), Some(Status::Quota));
    assert_ne!(CALL_NOTICE_BUDGET, Status::TimedOut as u16, "not the lent reservation's end");
}

/// A timer's clock and flag sit above the low byte and clear of every other port bind flag; the cancelled event is a count type.
#[test]
fn timer_bits_are_their_own() {
    use azos_abi::syscall_nr::*;
    assert_eq!(PORT_TIMER_BITS & 0xFF, 0, "the source type's byte");
    assert_eq!(PORT_TIMER_BITS & (PORT_BIND_F_REMOVE | PORT_BIND_F_SHARE | PORT_BIND_F_KNOWN), 0);
    assert_eq!(PORT_TIMER_CLOCK_MASK & PORT_TIMER_F_CANCEL_ON_STEP, 0);
    let word = PORT_SRC_TIMER | (7u64 << PORT_TIMER_CLOCK_SHIFT) | PORT_TIMER_F_CANCEL_ON_STEP;
    assert_eq!(port_timer_clock_kind(word), 7);
    assert_eq!(port_timer_clock_kind(PORT_SRC_TIMER), 0, "MONO is the zero word");
    assert_eq!(PORT_EVENT_TIMER_CANCELLED, PORT_EVENT_FRAME + 1);
    assert_eq!(port_event_code(PORT_EVENT_TIMER_CANCELLED), Some(PortCode::Count));
}

/// The note that asks for wider addresses is one a kernel may ignore, and no
/// other note has its number.
#[test]
fn wide_address_note_is_optional() {
    use azos_abi::*;
    assert_eq!(USER_VA_BITS, 47);
    assert_ne!(WIDE_VA_NOTE_TYPE & NOTE_TYPE_OPTIONAL, 0);
    let number = WIDE_VA_NOTE_TYPE & !NOTE_TYPE_OPTIONAL;
    assert!(![ABI_NOTE_TYPE, ABI_NOTE_TYPE_PRE_V1, SYSIMAGE_NOTE_TYPE].contains(&number));
}

/// The screen and the sound have their role words, after the directory's and
/// below the numbered grants, and no role answers to them.
#[test]
fn screen_sound_are_not_roles() {
    use azos_abi::ushell::*;
    assert_eq!([ROLE_DIR + 1, ROLE_DIR + 2], [ROLE_SCREEN, ROLE_SOUND]);
    for w in ROLE_SCREEN..ROLE_GRANT {
        assert_eq!(Role::from_word(w), None, "word {w}");
    }
}

/// A wait names three registers: a count of events in the fourth is refused.
#[test]
fn port_wait_count_is_refused() {
    use azos_abi::syscall_nr::*;
    let wait = |count: u64| unused_args_zero(SYS_PORT_WAIT, &[0x1400_0401, 4096, 5, count, 0, 0], 64);
    assert!(wait(0));
    for count in [1, 2, 64, u64::MAX] {
        assert!(!wait(count), "count {count}");
    }
}

/// The trim request has its op and its event, the event's code is a wait in milliseconds, and the service's victim lookup has its query number.
///
/// **Mutation.** The event's code means anything but a wait, or the op moves: this goes red.
#[test]
fn trim_has_op_and_event() {
    use azos_abi::invoke::{op, CLASS_ADMIN, DOMAIN_TRIM, TRIM_WAIT_MS_MAX};
    use azos_abi::syscall_nr::*;
    assert_eq!(DOMAIN_TRIM, op(azos_abi::cap::CapKind::Domain, CLASS_ADMIN, 58));
    assert_eq!(CAP_INFO_VICTIM, CAP_INFO_LAUNCH + 1);
    assert_eq!(PORT_EVENT_TRIM, 19);
    assert_eq!(port_event_code(PORT_EVENT_TRIM), Some(PortCode::Millis));
    assert!(TRIM_WAIT_MS_MAX <= u64::from(u16::MAX), "the wait fits the event's code");
}

/// The multishot flag, the completion flags and the provide opcode take
/// numbers nothing else has; no completion flag reaches the buffer index
/// bits, and the ring is minor 4.
///
/// **Canary.** `ring-multishot-flag-known-canary`: the submission flag is known.
#[test]
fn multishot_flag_is_not_known() {
    use azos_abi::io_ring::*;
    assert_eq!((SQE_F_MULTISHOT, CQE_F_MORE, CQE_F_BUFFER, CQE_BUFFER_SHIFT), (1 << 3, 1 << 4, 1 << 5, 16));
    assert_eq!(SQE_F_KNOWN, SQE_F_LINK | SQE_F_FIXED | SQE_F_SLOT, "no reserved submission flag is known");
    let cq = [CQE_F_REFUSED, CQE_F_QUEUED, CQE_F_DURABLE, CQE_F_HANDLE, CQE_F_MORE, CQE_F_BUFFER];
    let mut seen = 0u32;
    for f in cq {
        assert_eq!((f.count_ones(), seen & f), (1, 0), "{f:#x}");
        seen |= f;
    }
    assert!(seen < 1 << CQE_BUFFER_SHIFT);
    assert_eq!(OP_BUF_PROVIDE, OP_DOMAIN_WAIT + 1);
    assert_eq!(sqe_fields(OP_BUF_PROVIDE, false), SQE_FIELDS_ALL);
}

/// `MessageTooLong` is the native status 50, named by its own text; Linux's
/// number for it (90) names no status.
#[test]
fn too_long_is_a_status() {
    use azos_abi::call_error::IpcError;
    use azos_abi::error::Status;
    assert_eq!((Status::MessageTooLong as u16, Status::LAST, Status::MessageTooLong.text()), (50, 60, "message too long"));
    assert_eq!(Status::from_code(90), None, "an errno clone");
    assert_eq!(IpcError::from_word(Status::MessageTooLong.to_syscall_ret() as isize), IpcError::TooLong);
    assert_eq!(IpcError::from_word(-90), IpcError::Other(core::num::NonZeroU16::new(90).unwrap()));
}

/// Every step of the layout series sits behind the one before it, on the
/// data page and on the per-task page, and no step moves a word already
/// published.
#[test]
fn vdso_series_offsets_are_disjoint() {
    use azos_abi::vdso::*;
    let data = [
        (VDSO_CLOCK2_OFFSET, VDSO_CLOCK2_SIZE),
        (VDSO_NCPU_OFFSET, 16),
        (VDSO_ONLINE_MASK_AT, VDSO_ONLINE_MASK_MAX),
    ];
    assert_eq!((VDSO_CLOCK2_OFFSET, VDSO_NCPU_OFFSET, VDSO_ONLINE_MASK_AT, VDSO_DATA_END), (136, 184, 200, 328));
    assert!(VDSO_RNG_FLAGS_OFFSET + 8 <= VDSO_CLOCK2_OFFSET);
    for w in data.windows(2) {
        assert!(w[0].0 + w[0].1 <= w[1].0, "{w:?}");
    }
    let fields = [VDSO_CLOCK2_MONO_BASE, VDSO_CLOCK2_REAL_BASE, VDSO_CLOCK2_RATE_PPB, VDSO_CLOCK2_STEP_GEN];
    assert_eq!(fields.map(|f| f - VDSO_CLOCK2_OFFSET), [8, 16, 24, 32]);
    assert_eq!(VDSO_CLOCK_WORDS_OFFSET, 88, "the first clock block stays");
    assert_eq!([VDSO_ONLINE_MASK_AT_OFFSET, VDSO_ONLINE_MASK_LEN_OFFSET], [188, 192]);
    let task = [
        (VTP_LAST_DECISION, 8),
        (VTP_SENSOR_COUNT, 4),
        (VTP_RUNTIME_NS, 8),
        (VTP_ON_CPU_SINCE, 8),
        (VTP_SYSCALLS, 8),
        (VTP_DOMAIN_LABEL, 8),
        (VTP_USER_VA_TOP, 8),
        (VTP_SENSORS_EXT, VTP_SENSOR_STRIDE),
    ];
    assert_eq!([VTP_LAST_DECISION, VTP_SENSOR_COUNT, VTP_RUNTIME_NS, VTP_ON_CPU_SINCE, VTP_SYSCALLS, VTP_DOMAIN_LABEL, VTP_USER_VA_TOP, VTP_SENSORS_EXT], [704, 712, 720, 728, 736, 744, 752, 768]);
    for w in task.windows(2) {
        assert!(w[0].0 + w[0].1 <= w[1].0, "{w:?}");
    }
    assert_eq!(VTP_SENSOR_COUNT_MAX, 62);
    assert_eq!((VTP_SENSOR_FLAGS, VTP_SENSOR_INSTANCE), (56, 60));
    assert!(VTP_SENSOR_INSTANCE + 4 <= VTP_SENSOR_STRIDE);
    assert!(VTP_SENSOR_ACQ_NS + 8 <= VTP_SENSOR_FLAGS);
}

/// The mask reader takes a page of an older minor, or one whose words would send it outside the page, as having no
/// mask, and reads again when the kernel was writing.
#[test]
fn online_mask_checks_the_page() {
    use azos_abi::vdso::*;
    use std::cell::Cell;
    let word = |at: u32, len: u32, layout: u32| move |off: usize| match off {
        VDSO_LAYOUT_VERSION_OFFSET => layout,
        VDSO_ONLINE_MASK_AT_OFFSET => at,
        VDSO_ONLINE_MASK_LEN_OFFSET => len,
        0..=199 => 0,
        off => off as u32,
    };
    let v = VDSO_LAYOUT_VERSION;
    let mut out = [9u64; 2];
    assert_eq!((online_mask(word(200, 8, v), &mut out), out), (1, [200 | 204 << 32, 0]));
    for (at, len, layout) in [(200, 8, 0x0003_0001), (200, 8, 0x0004_0002), (204, 8, v), (200, 12, v), (200, 136, v), (4088, 8, v)] {
        assert_eq!((online_mask(word(at, len, layout), &mut out), out), (0, [0, 0]), "{at} {len} {layout:#x}");
    }
    let (looks, base) = (Cell::new(0u32), word(200, 8, v));
    let writing = |off: usize| match off {
        VDSO_SEQ_OFFSET => {
            looks.set(looks.get() + 1);
            [1, 2, 4, 4, 4][looks.get() as usize - 1]
        }
        200 => looks.get(),
        204 => 0,
        _ => base(off),
    };
    assert_eq!(online_mask(writing, &mut out), 1);
    assert_eq!((looks.get(), out[0]), (5, 4), "odd, then a change under the read, then a clean pass");
}

/// One constant per minor of each page's series: strictly in step order.
#[test]
fn vdso_minors_are_ordered() {
    use azos_abi::vdso::*;
    let data = [VDSO_LAYOUT_MINOR_RNG, VDSO_LAYOUT_MINOR_PAGE_SIZE, VDSO_LAYOUT_MINOR_CLOCK, VDSO_LAYOUT_MINOR_NCPU];
    let task = [VDSO_TASK_RESERVED_UNUSED, VDSO_TASK_RESERVED_RUNTIME, VDSO_TASK_MINOR_SYSCALLS, VDSO_TASK_MINOR_DOMAIN_LABEL, VDSO_TASK_MINOR_SENSORS, VDSO_TASK_MINOR_VA_TOP];
    assert_eq!((data, task), ([1, 2, 3, 4], [1, 2, 3, 4, 5, 6]));
    for w in [data.as_slice(), task.as_slice()] {
        assert!(w.windows(2).all(|p| p[0] < p[1]));
    }
}

/// A step between the offsets and the counter reads again: the pair comes
/// from one generation, never the old counter with the new offsets.
#[test]
fn read_at_retries_a_step() {
    use azos_abi::time::{ClockOffsets, ClockWords};
    let w = ClockWords::new();
    w.update(|_| ClockOffsets { real: 10, tai: 10, ..ClockOffsets::ZERO });
    let mut calls = 0;
    let (o, at) = w.read_at(|| {
        calls += 1;
        if calls == 1 {
            w.update(|_| ClockOffsets { real: 99, tai: 99, ..ClockOffsets::ZERO });
        }
        calls
    });
    assert_eq!((o.real, at), (99, 2), "the first attempt straddled the step");
    let (o, at) = w.read_at(|| 7);
    assert_eq!((o.real, at), (99, 7));
}

/// One formula on every ISA: base, ticks at the base and 32.32 multiplier; a counter that is the clock passes
/// through, and a counter older than the base reads the base.
#[test]
fn counter_scale_converts() {
    use azos_abi::time::{counter_ticks, ClockWords, CounterWords, COUNTER_MULT_ONE};
    let clock = ClockWords::new();
    let at = |scale: &CounterWords, c: u64| counter_ticks(&clock, scale, || c);
    let one = CounterWords::new(0, 0, COUNTER_MULT_ONE);
    for c in [0, 1, u64::MAX] {
        assert_eq!(at(&one, c), Some(c), "a counter that is the clock");
    }
    // 3 GHz counted from 9000, onto a 1 GHz clock that read 50 there.
    let third = CounterWords::new(9_000, 50, COUNTER_MULT_ONE / 3 + 1);
    assert_eq!(at(&third, 9_000), Some(50));
    assert_eq!(at(&third, 12_000), Some(1_050));
    assert_eq!(at(&third, 8_999), Some(50), "older than the base");
}

/// A page with no scale tells the program to ask the kernel; it is never read as a counter that is the clock.
#[test]
fn no_scale_asks_the_kernel() {
    use azos_abi::time::{counter_ticks, ClockWords, CounterWords};
    assert_eq!(counter_ticks(&ClockWords::new(), &CounterWords::new(0, 0, 0), || 7), None);
}

#[test]
fn counter_rate_from_scale() {
    use azos_abi::time::{counter_hz, COUNTER_MULT_ONE};
    for hz in [4_000_000u64, 10_000_000, 19_200_000, 24_000_000, 1_000_000_000] {
        let mult = ((1_000_000_000u128 << 32) / hz as u128) as u64;
        assert_eq!(counter_hz(1_000_000_000, mult), hz);
    }
    assert_eq!(counter_hz(54_000_000, COUNTER_MULT_ONE), 54_000_000);
    assert_eq!(counter_hz(1_000_000_000, 0), 0);
}

/// A scale rewritten between the scale and the counter is read again: never the old scale on the new counter.
#[test]
fn counter_scale_rewrite_retries() {
    use azos_abi::time::{counter_ticks, ClockWords, CounterWords, COUNTER_MULT_ONE};
    use core::cell::Cell;
    let clock = ClockWords::new();
    let scale = CounterWords::new(0, 0, COUNTER_MULT_ONE);
    let calls = Cell::new(0);
    let ticks = counter_ticks(&clock, &scale, || {
        calls.set(calls.get() + 1);
        if calls.get() == 1 {
            clock.update(|o| {
                scale.set(1_000, 500, 2 * COUNTER_MULT_ONE);
                o
            });
        }
        1_010
    });
    assert_eq!((ticks, calls.get()), (Some(520), 2));
}
