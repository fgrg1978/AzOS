// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The x86_64 port's pure encoders (`arch/x86_64`: trap::gdt, trap::idt,
//! fp, cpu, fork_regs), checked on the host against independent oracles:
//! Linux's GDT constants, the SDM's descriptor layouts, and the vector lists
//! hand-written in `kernel/src/entry/x86_64/asm/trap_entry.S`.

use azos_arch::cpu::{self, PerCpu};
use azos_arch::fork_regs::{gpr, ForkRegs};
use azos_arch::fp;
use azos_arch::trap::{gdt, idt};

#[test]
fn native_spawn_registers() {
    use azos_arch::ARCH;
    use azos_arch_api::ArchPlatform;

    let sp = 0x7fff_ffff_e000;
    let slot = sp + 0x80;
    for (startup, seed_word) in [(sp + 0x10, slot | 1), (0, slot), (sp + 0x10, 0)] {
        let mut frame = ForkRegs::default();
        frame.gpr.fill(u64::MAX);
        ARCH.fork_regs_spawn_start(&mut frame, sp, startup, seed_word);
        assert_eq!(frame.rsp, sp);
        assert_eq!(frame.gpr[gpr::RSI], startup);
        assert_eq!(frame.gpr[gpr::RDX], seed_word);
        assert_eq!(frame.gpr[gpr::RDI], u64::MAX);
    }
}

// ── GDT ────────────────────────────────────────────────────────────────────

/// Linux's `GDT_ENTRY_KERNEL_CS` / `_DS` / `_USER_DS` / `_USER_CS`
/// (arch/x86/kernel/cpu/common.c, `GDT_ENTRY_INIT(DESC_*, 0, 0xfffff)`).
#[test]
fn segments_match_linux_bit_for_bit() {
    assert_eq!(gdt::segment(true, 0), 0x00af_9b00_0000_ffff, "kernel code64");
    assert_eq!(gdt::segment(false, 0), 0x00cf_9300_0000_ffff, "kernel data");
    assert_eq!(gdt::segment(false, 3), 0x00cf_f300_0000_ffff, "user data");
    assert_eq!(gdt::segment(true, 3), 0x00af_fb00_0000_ffff, "user code64");
}

#[test]
fn table_slots_follow_the_selectors() {
    let t = gdt::table(0x1234_5000);
    assert_eq!(t[0], 0, "null");
    assert_eq!(t[(gdt::KERNEL_CS >> 3) as usize], gdt::segment(true, 0));
    assert_eq!(t[(gdt::KERNEL_DS >> 3) as usize], gdt::segment(false, 0));
    assert_eq!(t[(gdt::USER_DS >> 3) as usize], gdt::segment(false, 3));
    assert_eq!(t[(gdt::USER_CS >> 3) as usize], gdt::segment(true, 3));
    let tss = gdt::tss_descriptor(0x1234_5000, (core::mem::size_of::<gdt::Tss>() - 1) as u32);
    assert_eq!(&t[(gdt::TSS_SEL >> 3) as usize..], &tss);
    assert_eq!(gdt::USER_CS & 3, 3);
    assert_eq!(gdt::USER_DS & 3, 3);
}

/// SDM Vol. 3A 8.2.3: limit 15:0, base 23:0, type 9 + P, limit 19:16,
/// base 31:24, then base 63:32 in the high quadword.
#[test]
fn tss_descriptor_splits_the_base() {
    let d = gdt::tss_descriptor(0xffff_8000_1234_5678, 103);
    assert_eq!(d[0], 0x1200_8934_5678_0067);
    assert_eq!(d[1], 0xffff_8000);
}

/// `syscall`: CS = STAR[47:32], SS = +8. `sysretq`: SS = STAR[63:48] + 8,
/// CS = STAR[63:48] + 16, RPL 3.
#[test]
fn star_names_the_table_selectors() {
    let syscall_cs = ((gdt::STAR >> 32) & 0xffff) as u16;
    let sysret_base = ((gdt::STAR >> 48) & 0xffff) as u16;
    assert_eq!(syscall_cs, gdt::KERNEL_CS);
    assert_eq!(syscall_cs + 8, gdt::KERNEL_DS);
    assert_eq!((sysret_base + 8) | 3, gdt::USER_DS);
    assert_eq!((sysret_base + 16) | 3, gdt::USER_CS);
    assert_eq!(gdt::STAR, 0x0013_0008_0000_0000);
}

#[test]
fn tss_layout_is_the_sdms() {
    let bitmap = if gdt::IO_BITMAP_BYTES == 0 { 0 } else { (gdt::IO_BITMAP_BYTES + 1).next_multiple_of(4) };
    assert_eq!(gdt::IO_BITMAP_TSS_BYTES, bitmap);
    assert_eq!(core::mem::size_of::<gdt::Tss>(), 104 + bitmap, "no padding: every byte below the limit is the bitmap's");
    assert_eq!(gdt::TSS_RSP0, 4);
    assert_eq!(gdt::IO_BITMAP_OFFSET, 104, "the bitmap follows the 104-byte hardware TSS");
    let t = gdt::Tss::new();
    let iomap = t.iomap_base;
    // The descriptor's limit is size - 1 (`gdt::table`): a base at the size
    // is past it, so every ring-3 port access faults until a thread's ports
    // are loaded.
    assert_eq!(iomap as usize, core::mem::size_of::<gdt::Tss>());
    assert_eq!(iomap, gdt::IO_BITMAP_OFF);
    let bits = t.io_bitmap;
    assert!(bits.iter().all(|&b| b == 0xFF), "every port refused, and the closing bytes all ones");
}

/// The limit `table` writes covers the bitmap and its closing byte, and no more.
#[test]
fn tss_limit_covers_the_io_bitmap() {
    let t = gdt::table(0x1234_5000);
    let low = t[(gdt::TSS_SEL >> 3) as usize];
    let limit = (low & 0xFFFF) | ((low >> 48) & 0xF) << 16;
    assert_eq!(limit as usize, core::mem::size_of::<gdt::Tss>() - 1);
    assert_eq!(limit as usize, 103 + gdt::IO_BITMAP_TSS_BYTES);
}

// ── I/O permission bitmap (trap::iomap) ────────────────────────────────────

use azos_arch::trap::iomap::{fill, step, Step};

/// Is `port` open in `bitmap` (a clear bit), as the CPU reads it?
fn open(bitmap: &[u8], port: usize) -> bool {
    bitmap.get(port / 8).is_some_and(|b| b & (1 << (port % 8)) == 0)
}

/// Polarity: a clear bit opens a port. The ranges' ports, and only those.
#[test]
fn fill_opens_exactly_the_ranges() {
    let mut bm = [0xFFu8; 128];
    let dirty = fill(&mut bm, 0, &[(0x42, 0x43), (0x61, 0x61)]);
    for p in 0..1024 {
        assert_eq!(open(&bm, p), p == 0x42 || p == 0x43 || p == 0x61, "port {p:#x}");
    }
    assert_eq!(dirty, 0x61 / 8 + 1, "bytes touched: up to the last port's");
}

/// A second set on the same CPU: the first set's ports close again, even
/// where the new set touches fewer bytes.
#[test]
fn fill_closes_the_previous_set() {
    let mut bm = [0xFFu8; 128];
    let d = fill(&mut bm, 0, &[(0x3F8, 0x3FF)]);
    let d = fill(&mut bm, d, &[(0x80, 0x80)]);
    for p in 0..1024 {
        assert_eq!(open(&bm, p), p == 0x80, "port {p:#x}");
    }
    assert_eq!(d, 0x80 / 8 + 1);
    let d = fill(&mut bm, d, &[]);
    assert!(bm.iter().all(|&b| b == 0xFF));
    assert_eq!(d, 0);
}

/// A range past the bitmap writes nothing beyond it: those ports stay past
/// the TSS limit, refused.
#[test]
fn fill_stops_at_the_bitmap() {
    let mut bm = [0xFFu8; 4];
    let d = fill(&mut bm, 0, &[(30, 40)]);
    assert_eq!(d, 4);
    assert_eq!(bm, [0xFF, 0xFF, 0xFF, 0x3F]);
}

#[test]
fn step_table() {
    // Neither side has a port: the switch every port-less task pays.
    assert_eq!(step(0, false, 0), Step::Keep);
    assert_eq!(step(7, false, 0), Step::Keep);
    assert_eq!(step(7, true, 0), Step::Off);
    assert_eq!(step(7, false, 7), Step::On);
    assert_eq!(step(7, true, 7), Step::Keep);
    assert_eq!(step(7, true, 8), Step::Load);
    assert_eq!(step(0, false, 8), Step::Load);
}

/// A model CPU switching between tasks: the bitmap is written only when the
/// incoming set is not the one it holds. Port-less tasks never cause a
/// write, and a port task that comes back to the same CPU costs none.
#[test]
fn switches_write_the_bitmap_only_for_a_new_set() {
    struct Cpu { key: u64, on: bool, dirty: usize, bm: [u8; 128], writes: u32 }
    let mut c = Cpu { key: 0, on: false, dirty: 0, bm: [0xFF; 128], writes: 0 };
    let sets: [(u64, &[(u16, u16)]); 3] = [(0, &[]), (5, &[(0x42, 0x43)]), (6, &[(0x80, 0x80)])];
    let run = |c: &mut Cpu, i: usize| {
        let (key, ranges) = sets[i];
        match step(c.key, c.on, key) {
            Step::Keep => {}
            Step::Off => c.on = false,
            Step::On => c.on = true,
            Step::Load => {
                c.dirty = fill(&mut c.bm, c.dirty, ranges);
                c.key = key;
                c.on = true;
                c.writes += 1;
            }
        }
    };
    for _ in 0..100 {
        run(&mut c, 0);
    }
    assert_eq!((c.writes, c.on), (0, false), "port-less switches write nothing");
    run(&mut c, 1);
    assert_eq!((c.writes, c.on), (1, true));
    for _ in 0..10 {
        run(&mut c, 0);
        assert!(!c.on, "a port-less task sees no port");
        run(&mut c, 1);
    }
    assert_eq!(c.writes, 1, "back and forth with one port task: one bitmap write");
    run(&mut c, 2);
    assert_eq!(c.writes, 2);
    assert!(open(&c.bm, 0x80) && !open(&c.bm, 0x42), "the other task's ports are closed");
}

// ── IDT ────────────────────────────────────────────────────────────────────

/// SDM Vol. 3A 6.14.1: offset 15:0, selector, IST, type/DPL/P, offset
/// 31:16; offset 63:32 in the high quadword.
#[test]
fn gate_packs_and_round_trips() {
    let h = 0xffff_ffff_8123_4567;
    let g = idt::gate(h, 0x08, 1, 0, idt::GateKind::Interrupt);
    assert_eq!(g[0], 0x8123_8e01_0008_4567);
    assert_eq!(g[1], 0xffff_ffff);
    assert_eq!(idt::gate_handler(g), h);
    let t = idt::gate(h, 0x08, 0, 3, idt::GateKind::Trap);
    assert_eq!((t[0] >> 40) & 0xff, 0xef, "P | DPL 3 | trap gate");
}

#[test]
fn kernel_gates_put_df_nmi_mc_on_ist_and_only_int3_and_into_in_ring3_reach() {
    for v in 0..idt::VECTORS {
        let g = idt::kernel_gate(v, 0x1000 + v as u64, gdt::KERNEL_CS);
        let ist = (g[0] >> 32) & 7;
        let dpl = (g[0] >> 45) & 3;
        let kind = (g[0] >> 40) & 0xf;
        assert_eq!(kind, 0xe, "vector {v}: interrupt gate (IF cleared on entry)");
        assert_eq!(ist, match v { 8 => 1, 2 => 2, 18 => 3, 1 => 4, _ => 0 }, "vector {v} IST");
        assert_eq!(dpl, if v == 3 || v == 4 { 3 } else { 0 }, "vector {v} DPL");
        assert_eq!(idt::gate_handler(g), 0x1000 + v as u64);
    }
    assert!(idt::SYSCALL_VECTOR >= idt::VECTORS as u64, "no IDT vector can pose as a syscall");
}

/// The SDM's error-code vectors (Table 6-1, plus #CP 21, #VC 29, #SX 30).
#[test]
fn error_code_vectors_are_the_sdms() {
    let with: Vec<usize> = (0..32).filter(|&v| idt::has_error_code(v)).collect();
    assert_eq!(with, [8, 10, 11, 12, 13, 14, 17, 21, 29, 30]);
    assert_eq!(idt::vector_name(14), "#PF page fault");
    assert_eq!(idt::vector_name(200), "interrupt");
}

/// Evaluate one `.if` condition of trap_entry.S's stub loop for `vec`:
/// a disjunction of `(vec == N)` and `((vec >= A) && (vec <= B))` terms.
fn asm_condition(line: &str, vec: usize) -> bool {
    let body = line.trim().strip_prefix(".if").expect(".if line").trim();
    body.split("||").any(|term| {
        let t: String = term.chars().filter(|c| !c.is_whitespace() && *c != '(' && *c != ')').collect();
        if let Some(n) = t.strip_prefix("vec==") {
            vec == n.parse::<usize>().expect("vector number")
        } else {
            let (lo, hi) = t.split_once("&&").expect("range term");
            let lo = lo.strip_prefix("vec>=").expect(">=").parse::<usize>().unwrap();
            let hi = hi.strip_prefix("vec<=").expect("<=").parse::<usize>().unwrap();
            (lo..=hi).contains(&vec)
        }
    })
}

/// The stub loop in trap_entry.S hard-codes which vectors get a dummy
/// error code and which go to the IST path; both lists must be the idt
/// module's. A wrong list misaligns every frame of that vector.
#[test]
fn asm_stub_lists_match_the_idt_module() {
    let asm = include_str!("../../../../kernel/src/entry/x86_64/asm/trap_entry.S");
    let ifs: Vec<&str> = asm.lines().filter(|l| l.trim_start().starts_with(".if (vec")).collect();
    assert_eq!(ifs.len(), 2, "the error-code and IST conditions");
    for v in 0..idt::VECTORS {
        assert_eq!(asm_condition(ifs[0], v), idt::has_error_code(v), "vector {v}: error code");
        assert_eq!(asm_condition(ifs[1], v) || v == idt::DB || v == idt::MC, idt::ist_for(v) != 0, "vector {v}: IST path");
    }
    let lines: Vec<&str> = asm.lines().map(str::trim).collect();
    let db = lines.iter().position(|l| *l == ".elseif (vec == 1) || (vec == 18)").expect("#DB and #MC have their own entry");
    assert_eq!(lines[db + 1], "jmp off_ist_entry");
}

/// The kind a task that faulted ends with. Every vector is one of these.
#[test]
fn fault_kinds_name_the_cause() {
    use azos_arch_api::FaultKind;
    let named = [
        (idt::DE, FaultKind::Arithmetic), (idt::MF, FaultKind::Arithmetic), (idt::XM, FaultKind::Arithmetic),
        (idt::BP, FaultKind::Debug), (idt::DB, FaultKind::Debug), (idt::AC, FaultKind::Alignment),
        (idt::GP, FaultKind::Access), (idt::SS, FaultKind::Access), (idt::NP, FaultKind::Access),
        (idt::CP, FaultKind::ShadowStack),
    ];
    for v in 0..idt::FIRST_INTERRUPT {
        let want = match v {
            idt::DF | idt::MC => None,
            _ => Some(named.iter().find(|n| n.0 == v).map_or(FaultKind::Instruction, |n| n.1)),
        };
        assert_eq!(idt::fault_kind(v, 0), want, "vector {v}");
    }
    // #CP: 1 a near return, 2 a far one, 3 a missing ENDBR64, 4 and 5 the shadow stack's tokens; bit 15 an enclave's.
    for (code, want) in [(1, FaultKind::ShadowStack), (2, FaultKind::ShadowStack), (3, FaultKind::LandingPad),
                         (4, FaultKind::ShadowStack), (5, FaultKind::ShadowStack), (0x8003, FaultKind::LandingPad)] {
        assert_eq!(idt::fault_kind(idt::CP, code), Some(want), "#CP code {code:#x}");
    }
}

// ── per-CPU area, FP ───────────────────────────────────────────────────────

#[test]
fn percpu_offsets_the_asm_uses() {
    assert_eq!(cpu::PERCPU_CPU_ID, 0, "hart_id is `mov %gs:0`");
    assert_eq!(cpu::PERCPU_TSS_RSP0, core::mem::offset_of!(PerCpu, tss) + 4);
    let offs = [cpu::PERCPU_CPU_ID, cpu::PERCPU_KERNEL_RSP, cpu::PERCPU_USER_RSP, cpu::PERCPU_FP_LIVE];
    for (i, a) in offs.iter().enumerate() {
        for b in &offs[i + 1..] {
            assert_ne!(a, b);
        }
    }
    assert_eq!(core::mem::align_of::<PerCpu>(), 64);
}

#[test]
fn syscall_mask_clears_if_tf_df_ac() {
    for bit in [cpu::RFLAGS_IF, cpu::RFLAGS_TF, cpu::RFLAGS_DF, cpu::RFLAGS_AC, cpu::RFLAGS_NT] {
        assert_ne!(cpu::SYSCALL_RFLAGS_MASK & bit, 0);
    }
    assert!(cpu::is_canonical_user(0x7fff_ffff_f000));
    assert!(!cpu::is_canonical_user(0x8000_0000_0000));
}

#[test]
fn xcr0_takes_the_largest_set_that_fits() {
    let sizes = |m: u64| match m {
        0x3 => 576,
        0x7 => 832,
        0xe7 => 2696,
        _ => usize::MAX,
    };
    let all = fp::XCR0_X87 | fp::XCR0_SSE | fp::XCR0_AVX | fp::XCR0_AVX512;
    assert_eq!(fp::choose_xcr0(all, 2752, sizes), Some((0xe7, 2696)));
    assert_eq!(fp::choose_xcr0(all, 1024, sizes), Some((0x7, 832)), "AVX-512 does not fit: AVX");
    assert_eq!(fp::choose_xcr0(0x3, 1024, sizes), Some((0x3, 576)));
    assert_eq!(fp::choose_xcr0(all, 512, sizes), None);
    assert_eq!(fp::choose_xcr0(0x1, 4096, sizes), None, "no SSE: no x86_64 user state");
}

#[test]
fn xcr0_obeys_kconfig() {
    let sizes = |m: u64| match m {
        0x3 => 576,
        0x7 => 832,
        0xe7 => 2696,
        _ => usize::MAX,
    };
    let cpu = 0xe7;
    let chosen = |allowed: u64| fp::choose_xcr0(cpu & allowed, 2752, sizes).map(|(m, _)| m);
    assert_eq!(chosen(fp::allowed_xcr0(true, true, true)), Some(0xe7));
    assert_eq!(chosen(fp::allowed_xcr0(true, true, false)), Some(0x7), "AVX-512 n: no ZMM");
    assert_eq!(chosen(fp::allowed_xcr0(true, false, true)), Some(0x3), "AVX n: nothing above SSE");
    assert_eq!(fp::allowed_xcr0(false, true, true), 0, "XSAVE n: FXSAVE");
}

#[test]
fn initial_fp_image_is_fninit_and_reset_mxcsr() {
    let r = ForkRegs::<1024>::default();
    assert_eq!(&r.fp[0..2], &0x037fu16.to_le_bytes());
    assert_eq!(&r.fp[24..28], &0x1f80u32.to_le_bytes());
    assert!(r.fp[512..576].iter().all(|&b| b == 0), "XSAVE header: every component in init state");
    assert_eq!(core::mem::offset_of!(ForkRegs<1024>, fp) % 64, 0);
    assert_eq!(core::mem::align_of::<ForkRegs<1024>>(), 64);
}
