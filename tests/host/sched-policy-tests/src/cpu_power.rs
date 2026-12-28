// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which CPU may leave, who takes its work, and a model of the offline sequence. An RT CPU, an isolated CPU, or a pinned task refuses the change. The takeover must not name the CPU going down.

#[expect(dead_code, reason = "The CPU power fixture imports the boot-time checks exercised by the wake suite")]
#[path = "../../../../crates/core/sched/src/hart_set.rs"]
mod hart_set;

use hart_set::{check_offline, check_online, disposition, Disposition, HotplugOp, HotplugReason};

type Set = azos_percpu::CpuSet<2, 128>;
type Machine = hart_set::Machine<2, 128>;

fn set(bits: u64) -> Set {
    Set::from_low(bits)
}
fn online_prefix(alive: u64, n: usize) -> usize {
    hart_set::online_prefix(set(alive), n)
}
fn alive_after(alive: u64, cpu: usize, on: bool) -> u64 {
    hart_set::alive_after(set(alive), cpu, on).low_word()
}
fn takeover_cpu(alive: u64, n: usize, cpu: usize) -> Option<usize> {
    hart_set::takeover_cpu(set(alive), n, cpu)
}

const N: usize = 4;

fn machine(alive: u64) -> Machine {
    Machine { alive: set(alive), num_cpus: N, boot: 0, caller: 0, rt: Set::EMPTY, isolated: Set::EMPTY, stopped: set(!alive & 0b1111), firmware: true, busy: false }
}

#[test]
fn the_top_of_the_prefix_goes_offline() {
    assert_eq!(check_offline(&machine(0b1111), 3, 0), Ok(()));
}

#[test]
fn a_cpu_below_the_top_is_refused_so_the_prefix_stays_whole() {
    // Taking CPU 1 of 0..4 off would leave 2 and 3 above a hole: the scheduler
    // walks `0..online_prefix`, which would become 1 and strand them.
    assert_eq!(check_offline(&machine(0b1111), 1, 0), Err(HotplugReason::NotAtPrefixEdge));
    assert_eq!(check_offline(&machine(0b1111), 2, 0), Err(HotplugReason::NotAtPrefixEdge));
}

#[test]
fn a_stranded_cpu_past_a_hole_may_go_offline() {
    // CPU 2 failed to start at boot; 3 came up and sits past the hole. It
    // holds no work (the prefix is 0..2), so it can leave from any place.
    let m = machine(0b1011);
    assert_eq!(online_prefix(m.alive.low_word(), N), 2);
    assert_eq!(check_offline(&m, 3, 0), Ok(()));
}

#[test]
fn the_boot_cpu_and_the_last_cpu_stay() {
    let mut m = machine(0b0011);
    m.boot = 1;
    m.caller = 0;
    assert_eq!(check_offline(&m, 1, 0), Err(HotplugReason::BootCpu));
    let one = machine(0b0001);
    // The only CPU is also the boot CPU and the caller: the first test that
    // applies answers, but the CPU is kept either way.
    assert!(check_offline(&one, 0, 0).is_err());
    let mut last = machine(0b0010);
    last.boot = 3;
    last.caller = 3;
    assert_eq!(check_offline(&last, 1, 0), Err(HotplugReason::LastCpu));
}

/// The boot CPU's timer feeds the hardware watchdog and is the first of the two that stop a stalled control loop
/// (`actuation/src/watchdog.rs`): no set of CPUs and no caller takes it away.
///
/// Mutant `hotplug-takes-boot-cpu`.
#[test]
fn first_stop_watcher_never_leaves() {
    for n in 2..=N {
        let all = (1u64 << n) - 1;
        for alive in (1..=all).filter(|a| a & 1 != 0) {
            for caller in (0..n).filter(|c| alive >> c & 1 != 0) {
                let m = Machine { num_cpus: n, caller, stopped: set(!alive & all), ..machine(alive) };
                assert_eq!(check_offline(&m, 0, 0), Err(HotplugReason::BootCpu), "{n} CPUs, up {alive:#b}, asked from CPU {caller}");
            }
        }
    }
}

#[test]
fn the_callers_cpu_stays() {
    let mut m = machine(0b1111);
    m.caller = 3;
    assert_eq!(check_offline(&m, 3, 0), Err(HotplugReason::CallerCpu));
}

#[test]
fn rt_cpu_is_refused() {
    let mut m = machine(0b1111);
    m.rt = set(1 << 3);
    assert_eq!(check_offline(&m, 3, 0), Err(HotplugReason::RealTime));
    // The real-time state of another CPU is no obstacle.
    m.rt = set(1 << 1);
    assert_eq!(check_offline(&m, 3, 0), Ok(()));
}

#[test]
fn isolated_cpu_is_refused_before_the_prefix_test() {
    let mut m = machine(0b1111);
    m.isolated = set(1 << 1);
    // CPU 1 is both isolated and below the edge: the operator hears about the
    // isolation, which is the more useful answer.
    assert_eq!(check_offline(&m, 1, 0), Err(HotplugReason::Isolated));
}

#[test]
fn pinned_task_refuses_the_change() {
    let m = machine(0b1111);
    assert_eq!(check_offline(&m, 3, 1), Err(HotplugReason::Pinned));
    assert_eq!(check_offline(&m, 3, 0), Ok(()));
}

#[test]
fn no_firmware_no_change_either_way() {
    let mut m = machine(0b0111);
    m.firmware = false;
    assert_eq!(check_offline(&m, 2, 0), Err(HotplugReason::NoFirmware));
    assert_eq!(check_online(&m, 3), Err(HotplugReason::NoFirmware));
}

#[test]
fn busy_and_range() {
    let mut m = machine(0b1111);
    m.busy = true;
    assert_eq!(check_offline(&m, 3, 0), Err(HotplugReason::Busy));
    assert_eq!(check_online(&m, 3), Err(HotplugReason::Busy));
    m.busy = false;
    assert_eq!(check_offline(&m, N, 0), Err(HotplugReason::NotPossible));
    assert_eq!(check_online(&m, 200), Err(HotplugReason::NotPossible));
}

#[test]
fn online_takes_the_first_cpu_past_the_prefix() {
    let m = machine(0b0011);
    assert_eq!(check_online(&m, 2), Ok(()));
    assert_eq!(check_online(&m, 3), Err(HotplugReason::NotAtPrefixEdge), "would leave a hole at 2");
    // A CPU that never stopped here has no context to resume.
    let mut fresh = m;
    fresh.stopped = Set::EMPTY;
    assert_eq!(check_online(&fresh, 2), Err(HotplugReason::NeverStopped));
    assert_eq!(check_online(&m, 1), Err(HotplugReason::NoChange));
}

#[test]
fn online_after_offline_is_the_inverse() {
    let full = 0b1111u64;
    let off = alive_after(full, 3, false);
    assert_eq!(off, 0b0111);
    assert_eq!(online_prefix(off, N), 3);
    assert_eq!(check_online(&machine(off), 3), Ok(()));
    assert_eq!(alive_after(off, 3, true), full);
}

#[test]
fn takeover_is_the_lowest_other_live_cpu() {
    assert_eq!(takeover_cpu(0b1111, N, 3), Some(0));
    assert_eq!(takeover_cpu(0b1111, N, 0), Some(1));
    assert_eq!(takeover_cpu(0b0100, N, 2), None, "nobody else");
    assert_eq!(takeover_cpu(0b1110, N, 1), Some(2));
}

#[test]
fn the_drain_keeps_idle_and_stops_at_a_pin() {
    assert_eq!(disposition(false, false), Disposition::Move);
    assert_eq!(disposition(true, true), Disposition::KeepIdle, "the idle task is pinned by construction");
    assert_eq!(disposition(false, true), Disposition::Pinned);
}

#[test]
fn the_record_carries_the_op_as_a_number() {
    assert_eq!(HotplugOp::Offline as u64, 0);
    assert_eq!(HotplugOp::Online as u64, 1);
}

#[test]
fn reason_codes_are_stable_and_distinct() {
    for (i, r) in HotplugReason::ALL.iter().enumerate() {
        assert_eq!(r.code(), i as u32 + 1, "{:?}", r);
        assert!(!r.name().is_empty());
        assert_eq!(HotplugReason::of(r.code()), Some(*r));
    }
    assert_eq!(HotplugReason::of(0), None);
}

/// Every reason the kernel sends has its number in `azos_abi::power`, and no number there is unsent.
#[test]
fn hotplug_numbers_match_abi() {
    use azos_abi::power::*;
    use HotplugReason::*;
    let table = [
        (NotPossible, HOTPLUG_REFUSED_NOT_POSSIBLE), (NoChange, HOTPLUG_REFUSED_NO_CHANGE),
        (BootCpu, HOTPLUG_REFUSED_BOOT_CPU), (LastCpu, HOTPLUG_REFUSED_LAST_CPU),
        (CallerCpu, HOTPLUG_REFUSED_CALLER_CPU), (RealTime, HOTPLUG_REFUSED_REAL_TIME),
        (Isolated, HOTPLUG_REFUSED_ISOLATED), (Pinned, HOTPLUG_REFUSED_PINNED),
        (NotAtPrefixEdge, HOTPLUG_REFUSED_NOT_AT_PREFIX_EDGE), (NoFirmware, HOTPLUG_REFUSED_NO_FIRMWARE),
        (Busy, HOTPLUG_REFUSED_BUSY), (Timeout, HOTPLUG_REFUSED_TIMEOUT),
        (FirmwareRefused, HOTPLUG_REFUSED_FIRMWARE_REFUSED), (NeverStopped, HOTPLUG_REFUSED_NEVER_STOPPED),
        (InterruptStays, HOTPLUG_REFUSED_INTERRUPT_STAYS),
    ];
    for (r, abi) in table {
        assert_eq!(r.code(), abi, "{r:?}");
    }
    assert_eq!(table.len(), HotplugReason::ALL.len());
    assert_eq!(HotplugReason::ALL.len() as u32 + 1, HOTPLUG_REFUSED_COUNT);
}

/// The offline sequence as `smp.rs` runs it, on queues of task ids: the
/// prefix shrinks first, then the dying CPU's queue is drained to the
/// takeover CPU (the real code asks `find_best_cpu`, which only looks inside
/// the prefix; the takeover CPU is inside it by construction).
fn offline(queues: &mut Vec<Vec<(u32, bool, bool)>>, alive: &mut u64, cpu: usize) -> Result<usize, HotplugReason> {
    let pinned = queues[cpu].iter().filter(|&&(_, idle, pin)| !idle && pin).count() as u32;
    let m = machine(*alive);
    check_offline(&m, cpu, pinned)?;
    *alive = alive_after(*alive, cpu, false);
    let to = takeover_cpu(*alive, N, cpu).expect("another CPU is live");
    assert!(to < online_prefix(*alive, N), "the takeover CPU is inside the prefix");
    let mut moved = 0;
    let mut keep = Vec::new();
    let drained: Vec<_> = queues[cpu].drain(..).collect();
    for t in drained {
        match disposition(t.1, t.2) {
            Disposition::Move => {
                queues[to].push(t);
                moved += 1;
            }
            Disposition::KeepIdle => keep.push(t),
            Disposition::Pinned => unreachable!("refused above"),
        }
    }
    queues[cpu] = keep;
    Ok(moved)
}

#[test]
fn no_task_lands_on_the_offline_cpu() {
    // (tid, is_idle, pinned)
    let mut q: Vec<Vec<(u32, bool, bool)>> = vec![
        vec![(1, false, false), (100, true, true)],
        vec![(2, false, false), (101, true, true)],
        vec![(3, false, false), (102, true, true)],
        vec![(4, false, false), (5, false, false), (103, true, true)],
    ];
    let mut alive = 0b1111;
    assert_eq!(offline(&mut q, &mut alive, 3), Ok(2));
    assert_eq!(q[3], vec![(103, true, true)], "only the idle task is left on the dead CPU");
    assert_eq!(q[0].len(), 4, "the takeover CPU got both");
    let total: usize = q.iter().map(|v| v.len()).sum();
    assert_eq!(total, 9, "no task lost or duplicated");
}

#[test]
fn a_pinned_task_stops_the_sequence_before_anything_moves() {
    let mut q: Vec<Vec<(u32, bool, bool)>> = vec![
        vec![(100, true, true)], vec![(101, true, true)], vec![(102, true, true)],
        vec![(4, false, true), (5, false, false), (103, true, true)],
    ];
    let before = q.clone();
    let mut alive = 0b1111;
    assert_eq!(offline(&mut q, &mut alive, 3), Err(HotplugReason::Pinned));
    assert_eq!(q, before);
    assert_eq!(alive, 0b1111, "the CPU is still online");
}

#[test]
fn offline_then_online_then_offline_again() {
    let mut q: Vec<Vec<(u32, bool, bool)>> = vec![vec![(100, true, true)], vec![(101, true, true)],
        vec![(102, true, true)], vec![(103, true, true), (7, false, false)]];
    let mut alive = 0b1111;
    assert_eq!(offline(&mut q, &mut alive, 3), Ok(1));
    assert_eq!(offline(&mut q, &mut alive, 2), Ok(0));
    assert_eq!(online_prefix(alive, N), 2);
    assert_eq!(check_online(&machine(alive), 3), Err(HotplugReason::NotAtPrefixEdge));
    assert_eq!(check_online(&machine(alive), 2), Ok(()));
    alive = alive_after(alive, 2, true);
    assert_eq!(check_online(&machine(alive), 3), Ok(()));
}

/// The same decisions with the edge of the prefix past CPU 63. Canary `cpumask-one-word`.
#[test]
fn hotplug_decides_past_a_word() {
    let mut m = machine(0);
    (m.alive, m.num_cpus) = (Set::first_n(100), 128);
    assert_eq!(hart_set::online_prefix(m.alive, 128), 100);
    assert_eq!(check_offline(&m, 99, 0), Ok(()));
    assert_eq!(check_offline(&m, 64, 0), Err(HotplugReason::NotAtPrefixEdge));
    m.isolated = Set::of(99);
    assert_eq!(check_offline(&m, 99, 0), Err(HotplugReason::Isolated));
    m.stopped = Set::of(100);
    assert_eq!(check_online(&m, 100), Ok(()));
    let after = hart_set::alive_after(m.alive, 64, false);
    assert_eq!(hart_set::online_prefix(after, 128), 64);
    assert_eq!(hart_set::stranded(after, 128).weight(), 35);
    assert_eq!(hart_set::takeover_cpu(Set::of(64) | Set::of(127), 128, 64), Some(127));
}

/// A CPU that goes offline hands its timer sleepers over and rings the CPU that takes them, before it stops answering: else a call's
/// deadline waits for the CPU to come back.
///
/// Mutant `offline-timers-unrung`.
#[test]
fn offline_cpu_hands_timers_over() {
    let code = squeezed(include_str!("../../../../crates/core/sched/src/smp.rs"));
    let body = &code[code.find("unsafefnoffline_here(").expect("offline_here")..];
    let at = |s: &str| body.find(s).unwrap_or_else(|| panic!("offline_here lost `{s}`"));
    let (cut, moved) = (at("publish_prefix(after);"), at("crate::scheduler::migrate_timers_off_cpu(cpu,to)!=0{"));
    let rung = moved + body[moved..].find("send_ipi(to);").expect("the takeover CPU is not rung");
    assert!(cut < moved && rung < at("tlb_leave(cpu);"), "in another order");
}

/// A CPU that goes offline hands over the end of a clock ramp too, and rings the CPU that takes it.
///
/// Mutant `offline-ramp-unrung`.
#[test]
fn offline_cpu_hands_ramp_over() {
    let code = squeezed(include_str!("../../../../crates/core/sched/src/smp.rs"));
    let body = &code[code.find("unsafefnoffline_here(").expect("offline_here")..];
    let at = |s: &str| body.find(s).unwrap_or_else(|| panic!("offline_here lost `{s}`"));
    let left = at("ifazos_time::clock_ramp_leaves(cpu,to){useazos_arch::Interrupts;azos_arch::ARCH.send_ipi(to);}");
    assert!(at("publish_prefix(after);") < left && left < at("tlb_leave(cpu);"), "in another order");
}

/// The code without comments and white space.
fn squeezed(src: &str) -> String {
    src.lines().map(|l| l.split("//").next().unwrap()).flat_map(str::chars).filter(|c| !c.is_whitespace()).collect()
}

/// A CPU with an interrupt that would not move is not stopped: the refusal ends the change while the CPU is still in every mask, and a stop
/// the firmware refuses brings the interrupts back. What moves and what is put back is `azos_irq::hotplug`, tested in irq-tests.
///
/// Mutants `offline-ignores-refusal`, `offline-undo-forgets-lines`.
#[test]
fn stuck_interrupt_ends_offline() {
    let code = squeezed(include_str!("../../../../crates/core/sched/src/smp.rs"));
    let body = &code[code.find("unsafefnoffline_here(").expect("offline_here")..code.find("pubfncpu_online(").expect("cpu_online")];
    let at = |s: &str| body.find(s).unwrap_or_else(|| panic!("offline_here lost `{s}`"));
    let asked = at("offline_steps::leave_all(&steps,cpu,to).map_err(");
    let ends = asked + body[asked..].find("why})?;").expect("a step's refusal does not end the change");
    assert!(ends < at("tlb_leave(cpu);"));
    assert!(at("offline_steps::back_all(&steps,cpu,offline_steps::Back::Undone);") > at("stop_current()"));
    assert!(code.contains("leave:interrupts_leave,back:interrupts_return}") && code.contains("offline_steps::register(offline_steps::Rank::Interrupts,&INTERRUPTS_STEP);"));
    assert!(code.contains("offline_steps::Back::Undone=>true,"), "an undo leaves the bound lines where they went");
    let leave = &code[code.find("fninterrupts_leave(").expect("interrupts_leave")..code.find("fninterrupts_return(").expect("interrupts_return")];
    assert!(leave.contains("ifr.is_ok(){returnOk(());}") && leave.ends_with("Err(Why::InterruptStays)}"), "a refusal is answered as a success");
}

/// A CPU gives its cached frames back once nothing can refuse the stop but the firmware, and takes frames again on both ways back.
///
/// Mutants `offline-keeps-frame-cache`, `online-frame-cache-off`.
#[test]
fn stopped_cpu_caches_no_frame() {
    let code = squeezed(include_str!("../../../../crates/core/sched/src/smp.rs"));
    let body = &code[code.find("unsafefnoffline_here(").expect("offline_here")..code.find("pubfncpu_online(").expect("cpu_online")];
    let at = |s: &str| body.find(s).unwrap_or_else(|| panic!("offline_here lost `{s}`"));
    assert!(at("offline_steps::leave_all(&steps,cpu,to)") < at("stop_current()"));
    let resumed = at("offline_steps::back_all(&steps,cpu,offline_steps::Back::Resumed);");
    assert!(at("stop_current()") < resumed && resumed < at("returnOk(());"), "the CPU comes back with its cache off");
    let undone = at("offline_steps::back_all(&steps,cpu,offline_steps::Back::Undone);");
    assert!(resumed < undone && undone < at("Err(Why::FirmwareRefused)"), "a refused stop leaves the cache off");
    for s in [
        "leave:frame_cache_leave,back:frame_cache_return}",
        "offline_steps::register(offline_steps::Rank::FrameCache,&FRAME_CACHE_STEP);",
        "fnframe_cache_leave(_cpu:usize,_to:usize)->Result<(),Why>{azos_mm::pmm::cpu_cache_stop();Ok(())}",
        "ifhow!=offline_steps::Back::Online{azos_mm::pmm::cpu_cache_start();}",
    ] {
        assert!(code.contains(s), "smp.rs lost `{s}`");
    }
}

/// A CPU never stops with a reservation admitted since the request was checked: the stop cuts the prefix and then reads the load under the
/// admission lock, and an admission reads the prefix under that lock before it books.
///
/// Mutants `offline-samples-rt-once`, `admission-books-a-gone-cpu`.
#[test]
fn offline_sees_late_admission() {
    let smp = squeezed(include_str!("../../../../crates/core/sched/src/smp.rs"));
    let body = &smp[smp.find("unsafefnoffline_here(").expect("offline_here")..];
    let at = |s: &str| body.find(s).unwrap_or_else(|| panic!("offline_here lost `{s}`"));
    let looked = at("ifcrate::rt::hart_load(cpu).total_ppm!=0{returnErr(Why::RealTime);}");
    assert!(at("publish_prefix(after);") < looked && looked < at("migrate_off_cpu(cpu)"));
    let admit = squeezed(include_str!("../../../../crates/core/sched/src/rt/admit.rs"));
    assert!(admit.contains("fnovertaken(asked:&Asked,idx:usize,cpu:usize)->Option<&'staticstr>{ifcpu_left(cpu){Some(BUSY_CPU_LEFT)}"));
    for (name, src, booked) in [
        ("fnreserve_asked(", include_str!("../../../../crates/core/sched/src/rt.rs"), "set_of(cpu)[k].store(idx"),
        ("fndeclare_booked(", include_str!("../../../../crates/core/sched/src/rt/declare.rs"), "rt_cpu(cpu).fp_set[k].store(idx"),
    ] {
        let code = squeezed(src);
        let f = &code[code.find(name).expect(name)..];
        let (fit, asked) = (f.find("admit_fit(").expect("no admission"), f.find("ifletSome(why)=overtaken(asked,idx,cpu){").unwrap_or_else(|| panic!("{name} books any CPU")));
        assert!(fit < asked && asked < f.find(booked).expect("no booking"));
    }
}
