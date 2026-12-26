// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel randomness facade (`azos_crypto::rng`): unseeded and seeded draws, per-CPU slots, the reseed schedule,
//! the vDSO publication and the interrupt mask (never taken on the fast path).

use azos_crypto::entropy::SEED_BYTES;
use azos_crypto::rng::{Env, PoolState, Rng, Slot};
use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// The documented schedule (module doc of `azos_crypto::rng`).
const RESEED_MS: u64 = 60_000;
const STALE_RESEED_MS: u64 = 1_000;

thread_local! {
    static CPU: Cell<usize> = const { Cell::new(0) };
    static PUBLISHED: RefCell<Vec<(u64, bool)>> = const { RefCell::new(Vec::new()) };
}

fn cpu() -> usize {
    CPU.with(Cell::get)
}
fn publish(gen: u64, ready: bool) {
    PUBLISHED.with(|p| p.borrow_mut().push((gen, ready)));
}

fn env(cpus: usize) -> &'static Env {
    let slots: &'static [Slot] = Box::leak((0..cpus).map(|_| Slot::new()).collect::<Vec<_>>().into_boxed_slice());
    let tick_ms: &'static AtomicU64 = Box::leak(Box::new(AtomicU64::new(0)));
    Box::leak(Box::new(Env { cpu, tick_ms, publish, slots }))
}

fn set_now(e: &Env, ms: u64) {
    e.tick_ms.store(ms, Ordering::Relaxed);
}

fn seed(rng: &Rng, e: &Env, b: u8) {
    rng.mix(Some(e), &[b; SEED_BYTES], SEED_BYTES);
}

fn draw(rng: &Rng, e: &Env, strict: bool) -> ([u8; 32], bool) {
    let mut o = [0u8; 32];
    let s = rng.draw(Some(e), &mut o, strict);
    (o, s)
}

/// **Canary** (`fill-any-canary-claims-seeded`): an unseeded draw says so and writes, and a strict one writes nothing.
#[test]
fn unseeded_refuses_keys_serves_ids() {
    let (rng, e) = (Rng::new(), env(1));
    let mut k = [0xAAu8; 32];
    assert!(!rng.draw(Some(e), &mut k, true));
    assert_eq!(k, [0xAA; 32], "a strict draw leaves the buffer alone");
    let (a, sa) = draw(&rng, e, false);
    let (b, sb) = draw(&rng, e, false);
    assert!(!sa && !sb);
    assert!(a != [0; 32] && a != b, "an id is never zero or repeated");
    assert!(!rng.seeded());
}

#[test]
fn credit_seeds_and_moves_generation() {
    let (rng, e) = (Rng::new(), env(1));
    rng.mix(Some(e), &[1; SEED_BYTES], SEED_BYTES - 1);
    assert!(!rng.seeded());
    let g0 = rng.generation();
    rng.mix(Some(e), &[2], 1);
    assert!(rng.seeded());
    assert!(rng.generation() > g0, "the seeded transition re-keys every slot");
    let (a, strong) = draw(&rng, e, true);
    assert!(strong && a != [0; 32]);
    assert_eq!(PUBLISHED.with(|p| p.borrow().last().copied()), Some((rng.generation(), true)));
}

/// Input of several holds counts once, whole, and a strict draw between them gets nothing: the credit comes with the last part.
#[test]
fn long_input_credited_once() {
    let (rng, e) = (Rng::new(), env(1));
    rng.mix(Some(e), &[1; 200], 40);
    assert_eq!((rng.credited(Some(e)), rng.seeded()), (40, false));
    rng.mix(Some(e), &[2; 65], usize::MAX);
    assert_eq!((rng.credited(Some(e)), rng.seeded()), (0, true));
    let run = |first: u8| {
        let (rng, e) = (Rng::new(), env(1));
        let mut input = [3; 129];
        input[0] = first;
        rng.mix(Some(e), &input, input.len());
        draw(&rng, e, true).0
    };
    assert_ne!(run(3), run(4), "the first part reached the pool");
}

/// A pool that is to stay unseeded gives no key whatever comes later. One that has a seed says so and keeps it.
/// **Mutants** `rng-closed-pool-seeds`, `rng-seeded-pool-closes`: red.
#[test]
fn closed_pool_makes_no_key() {
    let (rng, e) = (Rng::new(), env(1));
    rng.mix(Some(e), &[1; 40], 40);
    assert!(rng.stay_unseeded(Some(e)));
    for b in 2..5 {
        seed(&rng, e, b);
    }
    assert!(!rng.seeded() && !draw(&rng, e, true).1);
    assert_eq!(draw(&rng, e, true).0, [0; 32], "a key came out of an unseeded pool");
    assert_ne!(draw(&rng, e, false).0, [0; 32], "an id is served as before");

    let (rng, e) = (Rng::new(), env(1));
    seed(&rng, e, 1);
    assert!(!rng.stay_unseeded(Some(e)) && draw(&rng, e, true).1);
    rng.mix(Some(e), &[2; 16], 16);
    assert_eq!(rng.credited(Some(e)), 16, "a seeded pool takes no reseed any more");
}

/// The shortfall an unseeded boot reports: only credited bytes count, and a completed seed starts the count over.
#[test]
fn credited_counts_the_shortfall() {
    let (rng, e) = (Rng::new(), env(1));
    assert_eq!(rng.credited(Some(e)), 0);
    rng.mix(Some(e), &[1; 64], 0);
    assert_eq!(rng.credited(Some(e)), 0, "mixed without credit is not counted");
    rng.mix(Some(e), &[2; 32], 32);
    assert_eq!((rng.credited(Some(e)), rng.seeded()), (32, false));
    rng.mix(Some(e), &[3; 16], 16);
    assert_eq!((rng.credited(Some(e)), rng.seeded()), (0, true));
}

/// An id drawn before the seed is not a prefix of, or related to, what follows the seed: the slots are re-derived.
#[test]
fn seed_rekeys_earlier_draws() {
    let (rng, e) = (Rng::new(), env(1));
    let (pre, _) = draw(&rng, e, false);
    seed(&rng, e, 5);
    let (post, _) = draw(&rng, e, true);
    assert_ne!(pre, post);
}

#[test]
fn cpus_draw_from_own_slots() {
    let (rng, e) = (Rng::new(), env(4));
    seed(&rng, e, 6);
    let mut seen = HashSet::new();
    for round in 0..8 {
        for c in 0..4 {
            CPU.with(|x| x.set(c));
            assert!(seen.insert(draw(&rng, e, true).0), "cpu {c} round {round}");
        }
    }
    CPU.with(|x| x.set(0));
    for c in 0..4 {
        assert!(e.slots[c].is_live(), "slot {c} was keyed");
    }
}

/// An out-of-range CPU number falls back to the boot slot, never to a slot of another CPU.
#[test]
fn unknown_cpu_uses_boot_slot() {
    let (rng, e) = (Rng::new(), env(1));
    seed(&rng, e, 7);
    CPU.with(|x| x.set(9));
    let a = draw(&rng, e, true).0;
    assert_ne!(a, draw(&rng, e, true).0);
    assert!(!e.slots[0].is_live());
    CPU.with(|x| x.set(0));
}

#[test]
fn boot_locked_current_slot_lockfree() {
    use std::sync::Mutex;
    use std::sync::atomic::AtomicUsize;

    static POOL: Mutex<PoolState> = Mutex::new(PoolState::new());
    static ENTRIES: AtomicUsize = AtomicUsize::new(0);
    let rng = Rng::with_pool(|op| {
        let mut pool = POOL.lock().unwrap();
        ENTRIES.fetch_add(1, Ordering::Relaxed);
        op(&mut pool);
    });
    rng.mix(None, &[8; SEED_BYTES], SEED_BYTES);
    assert_eq!(ENTRIES.load(Ordering::Relaxed), 2, "one hold mixes and one makes the first key, both of this lock");
    assert!(rng.draw(None, &mut [0; 32], true));
    assert!(ENTRIES.load(Ordering::Relaxed) > 1, "keying the boot slot bypassed the pool lock");

    let e = env(1);
    draw(&rng, e, true);
    let before = ENTRIES.load(Ordering::Relaxed);
    for _ in 0..100 {
        draw(&rng, e, true);
    }
    assert_eq!(ENTRIES.load(Ordering::Relaxed), before);
}

#[test]
fn reseeds_on_schedule_and_publishes() {
    let (rng, e) = (Rng::new(), env(1));
    set_now(e, 1000);
    seed(&rng, e, 9);
    let g = rng.generation();
    set_now(e, 1000 + RESEED_MS - 1);
    draw(&rng, e, true);
    assert_eq!(rng.generation(), g, "not due yet");
    set_now(e, 1000 + RESEED_MS);
    draw(&rng, e, true);
    assert!(rng.generation() > g);
    assert_eq!(PUBLISHED.with(|p| p.borrow().last().copied()), Some((rng.generation(), true)));
}

/// New credited input is in the output within `STALE_RESEED_MS`, not after the next full interval.
#[test]
fn fresh_input_reaches_output_soon() {
    let (rng, e) = (Rng::new(), env(1));
    set_now(e, 10);
    seed(&rng, e, 3);
    let g = rng.generation();
    rng.mix(Some(e), b"interrupt timing", 0);
    set_now(e, 10 + STALE_RESEED_MS - 1);
    draw(&rng, e, true);
    assert_eq!(rng.generation(), g);
    set_now(e, 10 + STALE_RESEED_MS);
    draw(&rng, e, true);
    assert!(rng.generation() > g);
}

/// A virtual-machine fork (a new generation id) re-keys everything at once.
#[test]
fn vm_generation_change_rekeys() {
    let (rng, e) = (Rng::new(), env(2));
    seed(&rng, e, 4);
    let g = rng.generation();
    let a = draw(&rng, e, true).0;
    rng.vm_generation_changed(Some(e), &[0x55; 16]);
    assert!(rng.generation() > g);
    assert_ne!(draw(&rng, e, true).0, a);
}

thread_local! {
    /// Whether the next hold is followed by a draw on CPU 1, and the generation that draw came from.
    static CPU1_NEXT: Cell<Option<&'static Env>> = const { Cell::new(None) };
    static CPU1_GEN: Cell<u64> = const { Cell::new(0) };
}

static TWO_CPUS: Rng = Rng::with_pool(then_cpu1_draws);

fn then_cpu1_draws(op: &mut dyn FnMut(&mut PoolState)) {
    static POOL: std::sync::Mutex<PoolState> = std::sync::Mutex::new(PoolState::new());
    op(&mut POOL.lock().unwrap());
    if let Some(e) = CPU1_NEXT.take() {
        CPU.set(1);
        assert!(draw(&TWO_CPUS, e, true).1);
        CPU.set(0);
        CPU1_GEN.set(TWO_CPUS.generation());
    }
}

/// The notice lets go of the pool between its mix and its reseed: a CPU that draws there does not use the key the clone has too.
#[test]
fn clone_notice_spares_no_cpu() {
    let e = env(2);
    seed(&TWO_CPUS, e, 4);
    for cpu in [1, 0] {
        CPU.set(cpu);
        draw(&TWO_CPUS, e, true);
    }
    let before = TWO_CPUS.generation();
    CPU1_NEXT.set(Some(e));
    TWO_CPUS.vm_generation_changed(Some(e), &[0x55; 16]);
    assert_eq!(CPU1_GEN.get(), before + 1, "the draw between the holds");
    assert_eq!(TWO_CPUS.generation(), before + 1, "one new generation is enough");
}

/// Two generators fed the same seed give the same stream until something else is mixed in (the draw is a
/// function of the pool, not of the address of anything).
#[test]
fn stream_is_function_of_pool() {
    let run = |extra: Option<&[u8]>| {
        let (rng, e) = (Rng::new(), env(1));
        seed(&rng, e, 1);
        if let Some(x) = extra {
            rng.mix(Some(e), x, 0);
        }
        set_now(e, STALE_RESEED_MS + 1);
        let r = draw(&rng, e, true).0;
            r
    };
    assert_eq!(run(None), run(None));
    assert_ne!(run(None), run(Some(b"more")));
}

/// Many CPUs, no repeat: 4 threads hammer one generator.
#[test]
fn concurrent_cpus_never_repeat_output() {
    let (rng, e) = (Rng::new(), env(4));
    seed(&rng, e, 2);
    let all: Vec<[u8; 32]> = std::thread::scope(|sc| {
        let hs: Vec<_> = (0..4)
            .map(|c| {
                let (rng, e) = (&rng, e);
                sc.spawn(move || {
                    CPU.with(|x| x.set(c));
                    (0..2000).map(|_| draw(rng, e, true).0).collect::<Vec<_>>()
                })
            })
            .collect();
        hs.into_iter().flat_map(|h| h.join().unwrap()).collect()
    });
    assert_eq!(all.iter().collect::<HashSet<_>>().len(), all.len());
}

/// Threads that share a slot (same CPU number, the slow path under the lock) are served too.
#[test]
fn contended_slots_use_locked_path() {
    let (rng, e) = (Rng::new(), env(1));
    seed(&rng, e, 2);
    let all: Vec<[u8; 32]> = std::thread::scope(|sc| {
        let hs: Vec<_> = (0..4)
            .map(|_| {
                let (rng, e) = (&rng, e);
                sc.spawn(move || (0..2000).map(|_| draw(rng, e, true).0).collect::<Vec<_>>())
            })
            .collect();
        hs.into_iter().flat_map(|h| h.join().unwrap()).collect()
    });
    assert_eq!(all.iter().collect::<HashSet<_>>().len(), all.len());
}

#[test]
fn long_requests_served_at_once() {
    let (rng, e) = (Rng::new(), env(1));
    seed(&rng, e, 1);
    let mut big = vec![0u8; 4096];
    assert!(rng.draw(Some(e), &mut big, true));
    assert!(big.chunks(64).collect::<HashSet<_>>().len() > 60, "blocks differ");
}

/// With no environment installed (early boot) the generator still works from its own boot slot.
#[test]
fn boot_slot_serves_before_env() {
    let rng = Rng::new();
    rng.mix(None, &[1; SEED_BYTES], SEED_BYTES);
    let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
    assert!(rng.draw(None, &mut a, true) && rng.draw(None, &mut b, true));
    assert_ne!(a, b);
}

fn twin(extra_draws: usize) -> (Rng, &'static Env) {
    let (rng, e) = (Rng::new(), env(1));
    seed(&rng, e, 1);
    for _ in 0..extra_draws {
        draw(&rng, e, true);
    }
    (rng, e)
}

/// **Canary** (`fill-any-canary-probe-draws`): the empty `fill_any` only answers; the next draw is the one
/// it would have been without it. Also the guard of the empty-buffer early return.
#[test]
fn empty_fill_any_is_noop() {
    let ((a, ea), (b, eb)) = (twin(1), twin(1));
    assert!(a.draw(Some(ea), &mut [], false));
    assert_eq!(draw(&a, ea, true), draw(&b, eb, true));
}

/// Input mixed after the seed reaches the output with no clock at all (early boot, the boot slot).
#[test]
fn late_input_reaches_output_clockless() {
    let run = |extra: Option<&[u8]>| {
        let rng = Rng::new();
        rng.mix(None, &[1; SEED_BYTES], SEED_BYTES);
        let mut o = [0u8; 32];
        assert!(rng.draw(None, &mut o, true));
        if let Some(x) = extra {
            rng.mix(None, x, 0);
        }
        assert!(rng.draw(None, &mut o, true));
        o
    };
    assert_eq!(run(None), run(None));
    assert_ne!(run(None), run(Some(b"more")));
}

/// A clock that reads earlier than the last reseed is a due reseed, once.
#[test]
fn clock_going_back_reseeds() {
    let (rng, e) = (Rng::new(), env(1));
    set_now(e, 100_000);
    seed(&rng, e, 9);
    let g = rng.generation();
    set_now(e, 5);
    draw(&rng, e, true);
    assert_eq!(rng.generation(), g + 1);
    draw(&rng, e, true);
    assert_eq!(rng.generation(), g + 1, "the new reference is the earlier time");
}

/// `seeded` is never visible before the generation that follows it: a CPU that sees a seeded generator and
/// draws strictly is served from a slot keyed after the seed, not from a key made before it.
#[test]
fn seeded_draws_skip_preseed_keys() {
    for round in 0..300 {
        let (rng, e) = (Rng::new(), env(2));
        let keyed = AtomicBool::new(false);
        std::thread::scope(|sc| {
            let cpu1 = sc.spawn(|| {
                CPU.with(|x| x.set(1));
                draw(&rng, e, false);
                keyed.store(true, Ordering::Release);
                while !rng.seeded() {
                    core::hint::spin_loop();
                }
                let gen = rng.generation();
                draw(&rng, e, true);
                (gen, e.slots[1].generation())
            });
            while !keyed.load(Ordering::Acquire) {
                core::hint::spin_loop();
            }
            seed(&rng, e, round as u8);
            let (gen, slot_gen) = cpu1.join().unwrap();
            assert!(gen >= 2, "round {round}: seeded was visible at generation {gen}");
            assert_eq!(slot_gen, Some(gen), "round {round}: served from a slot of another generation");
        });
    }
}

/// Retiring the boot slot wipes its key: the stream does not go on from it.
#[test]
fn retiring_boot_slot_ends_key() {
    let mk = || {
        let rng = Rng::new();
        rng.mix(None, &[1; SEED_BYTES], SEED_BYTES);
        rng.draw(None, &mut [0u8; 32], true);
        rng
    };
    let (a, b) = (mk(), mk());
    b.retire_boot_slot();
    let (mut x, mut y) = ([0u8; 32], [0u8; 32]);
    a.draw(None, &mut x, true);
    b.draw(None, &mut y, true);
    assert_ne!(x, y);
}

/// A CPU's slot owns its cache line.
#[test]
fn slots_share_no_cache_line() {
    assert!(core::mem::align_of::<Slot>() >= 64 && core::mem::size_of::<Slot>() % 64 == 0);
}

/// The 64-bit cell of a target without 64-bit atomics: a reader racing the one writer sees a value that was
/// stored, never the low half of one and the high half of another.
#[test]
fn a_seq_cell_reads_whole() {
    use azos_crypto::atomic64::SeqCell;
    use std::sync::atomic::{AtomicBool, Ordering};

    static CELL: SeqCell = SeqCell::new(0);
    static STOP: AtomicBool = AtomicBool::new(false);
    let writer = std::thread::spawn(|| {
        let mut i = 0u64;
        while !STOP.load(Ordering::Relaxed) {
            i = i.wrapping_add(1) & 0xffff_ffff;
            CELL.store(i << 32 | i, Ordering::Release);
            if i % 8192 == 0 {
                std::thread::yield_now();
            }
        }
    });
    for _ in 0..2_000_000 {
        let v = CELL.load(Ordering::Acquire);
        assert_eq!(v >> 32, v & 0xffff_ffff, "torn read {v:#x}");
    }
    STOP.store(true, Ordering::Relaxed);
    writer.join().unwrap();
}

/// A decision counter hands out every ticket once, even across a carry or wrap.
#[test]
fn seq_cell_wraps_unique_tickets() {
    use azos_crng::atomic64::SeqCell;
    use std::sync::{atomic::Ordering, Barrier};

    const PER_WRITER: u64 = 131_072;
    let start = u64::MAX - PER_WRITER;
    let cell = SeqCell::new(start);
    let barrier = Barrier::new(4);
    let mut tickets = std::thread::scope(|scope| {
        let writers: Vec<_> = (0..4).map(|_| scope.spawn(|| {
            barrier.wait();
            (0..PER_WRITER).map(|_| cell.fetch_add(1, Ordering::Relaxed).wrapping_sub(start)).collect::<Vec<_>>()
        })).collect();
        writers.into_iter().flat_map(|w| w.join().unwrap()).collect::<Vec<_>>()
    });
    tickets.sort_unstable();
    assert!(tickets.into_iter().eq(0..4 * PER_WRITER));
    assert_eq!(cell.load(Ordering::Acquire), start.wrapping_add(4 * PER_WRITER));
}

/// The boot installs `fill_any` as the network stack's source: it fills while unseeded (see
/// `an_unseeded_generator_refuses_keys_and_still_serves_ids`), so no consumer falls back to a clock. An uninstalled
/// source panics the stack on first use. Source check: the boot cannot run on the host.
#[test]
fn boot_installs_the_unfailing_source() {
    const BOOT: &str = include_str!("../../../../kernel/src/boot/entropy.rs");
    let code: Vec<&str> = BOOT.lines().map(|l| l.split("//").next().unwrap_or("").trim()).collect();
    let calls: Vec<&str> = code.iter().copied().filter(|l| l.contains("set_random_source(")).collect();
    assert_eq!(calls.len(), 1, "exactly one install of the stack's source");
    assert_eq!(calls[0], "azos_net::set_random_source(azos_crypto::rng::fill_any);");
}

/// An unseeded boot that keeps networking says once which secret uses wait. Source check: the boot cannot run on the host.
#[test]
fn unseeded_boot_warns_once() {
    const BOOT: &str = include_str!("../../../../kernel/src/boot/entropy.rs");
    let code: Vec<&str> = BOOT.lines().map(|l| l.split("//").next().unwrap_or("").trim()).collect();
    let at = code.iter().position(|l| l.contains("DEGRADED: pool unseeded")).expect("the degraded line");
    let tail = &code[at..at + 6];
    let gate = tail.iter().position(|l| *l == "if network_allowed() {").expect("warning only while networking runs");
    assert!(tail[gate + 1].contains("kwarn!(\"[ENTROPY] WARNING: key generation, TLS, DNS, NTP, NAT and firewall keys wait"));
}

/// The loader's seed outside the device tree reaches the pool once, with the credit the Kconfig choice names, and
/// the off setting mixes nothing. Source check: the boot cannot run on the host.
#[test]
fn boot_takes_seed_under_policy() {
    const BOOT: &str = include_str!("../../../../kernel/src/boot/entropy.rs");
    let code: Vec<&str> = BOOT.lines().map(|l| l.split("//").next().unwrap_or("").trim()).collect();
    let calls = code.iter().filter(|l| **l == "install_boot_seed();").count();
    assert_eq!(calls, 1, "install_entropy takes the loader's seed once");
    let at = code.iter().position(|l| *l == "fn install_boot_seed() {").expect("the function");
    let body = &code[at..at + 20];
    let take = body.iter().position(|l| l.contains("ArchPlatform::boot_seed(")).expect("the arch's seed is read");
    let off = body.iter().position(|l| *l == "if azos_limits::ENTROPY_EFI_SEED_OFF {").expect("off is honoured");
    let credit = body
        .iter()
        .position(|l| *l == "let credited = if azos_limits::ENTROPY_EFI_SEED_CREDIT { n } else { 0 };")
        .expect("credit follows the choice");
    let mix = body.iter().position(|l| l.contains("pool_mix(&seed[..n], credited)")).expect("the pool takes it");
    assert!(take < off && off < credit && credit < mix, "off is checked before anything reaches the pool");
    assert!(body.iter().any(|l| l.contains("secure_zero(&mut seed)")), "the stack copy is wiped");
}
