// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Contiguous-run leaves under the swap rows: a take of a run member and the
// split of a run against the MMU, driven through the arch shim's run model.

use super::*;

/// `(root, va, len, object table held)` of every shootdown the arch shim saw.
static ARCH_SHOTS: std::sync::Mutex<Vec<(usize, usize, usize, bool)>> = std::sync::Mutex::new(Vec::new());

fn note_arch_shot(root: usize, va: usize, len: usize) {
    ARCH_SHOTS.lock().unwrap_or_else(|e| e.into_inner()).push((root, va, len, mo::shim_table_held()));
}

/// The arch shim's contiguous runs, break-before-make answer and shootdown
/// hook, put back when dropped.
struct ContigScene;
impl ContigScene {
    fn new(bbm: bool) -> Self {
        ARCH_SHOTS.lock().unwrap_or_else(|e| e.into_inner()).clear();
        azos_arch::CONTIG_RUN.store(16, Ordering::SeqCst);
        azos_arch::NEEDS_BBM.store(bbm, Ordering::SeqCst);
        *azos_arch::SHOOTDOWN_HOOK.lock().unwrap() = Some(note_arch_shot);
        ContigScene
    }
}
impl Drop for ContigScene {
    fn drop(&mut self) {
        *azos_arch::SHOOTDOWN_HOOK.lock().unwrap() = None;
        azos_arch::NEEDS_BBM.store(false, Ordering::SeqCst);
        azos_arch::CONTIG_RUN.store(0, Ordering::SeqCst);
    }
}

/// A's swappable object of 16 pages, recorded at `va` over a contiguous run
/// of 16 leaves; the frames the run names.
fn object_over_a_run(a: u32, pt: usize, va: usize) -> (u32, Vec<usize>) {
    let cap = handle(sys_shm_create_typed(16, SWAPPABLE, 0));
    let r = resource_of::<Shm>(a, cap);
    let base = azos_mm::pmm::alloc_contiguous_aligned(16, 16 * PAGE_SIZE).expect("a run of frames").as_usize();
    let frames: Vec<usize> = (0..16).map(|k| base + k * PAGE_SIZE).collect();
    azos_mm::vmm::map_contig_range(pt, va, &frames, PagePerms::USER_RW).expect("the run");
    assert_eq!(mo::memobj_note_mapping_ref(a, r, azos_sched::shim_space(pt), va, 16, mo::MapAccess::RW), Ok(true));
    (r, frames)
}

/// **A take of a contiguous run's member splits the run under the table and
/// shoots it down after, where no break-before-make is needed.** The member's
/// leaf goes, the other fifteen still translate their frames, and the one
/// shootdown, of the whole run, comes after the table drops. With
/// break-before-make (aarch64 without FEAT_BBM level 2) the split's broadcast
/// shootdown runs in the hold: the documented exception, with the same leaves.
///
/// **Canary.** `contig-split-shoots-at-once-canary`: the split shoots the run
/// down at once, with the table held.
#[test]
fn run_member_take_splits_run() {
    host_needs!(azos_mm::zpool::ENABLED, "CONFIG_MM_RECLAIM_COMPRESS=y");
    let _g = serial();
    for bbm in [false, true] {
        let a = fresh_tid();
        let _s = Scene::new(&[a]);
        let _h = hooks();
        let _c = ContigScene::new(bbm);
        let pt = ring3(a, SLOT_A);
        let va = 0x4000_0000;
        let (r, frames) = object_over_a_run(a, pt, va);
        let key = mo::memobj_describe_ref(r).unwrap().charge_key;
        let mut ages = Ages::new();
        let mut src = DomainReclaim::new(&[], key, 0, &mut ages);
        let v = Victim::Obj { ident: r, idx: 3 };
        assert!(src.unmap(v));
        assert!(translate(pt, va + 3 * PAGE_SIZE).is_none(), "the member's leaf went");
        for k in (0..16).filter(|&k| k != 3) {
            assert_eq!(translate(pt, va + k * PAGE_SIZE), Some(frames[k]), "member {k} still translates");
        }
        let shots = core::mem::take(&mut *ARCH_SHOTS.lock().unwrap());
        if bbm {
            assert!(shots.iter().any(|&(root, at, len, held)| (root, at, len, held) == (pt, va, 16 * PAGE_SIZE, true)), "the break-before-make split in the hold: {shots:?}");
        } else {
            assert!(shots.iter().all(|&(_, _, _, held)| !held), "no shootdown under the table: {shots:?}");
            assert!(shots.contains(&(pt, va, 16 * PAGE_SIZE, false)), "the whole run, after the table: {shots:?}");
        }
        src.keep(v);
    }
}

static RUN_PA: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
static RUN_SLOT0: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
static RACED: AtomicU32 = AtomicU32::new(0);

fn member_slot(k: usize) -> &'static core::sync::atomic::AtomicU64 {
    // SAFETY: a word of a live table page of the host arena, which the shim identity-maps.
    unsafe { &*((RUN_SLOT0.load(Ordering::SeqCst) + k * 8) as *const core::sync::atomic::AtomicU64) }
}

/// The MMU sets accessed on a member the first time the split looks at it.
fn mmu_touches_the_member(word: u64) {
    let k = azos_arch::mmu::Pte(word).phys_addr().wrapping_sub(RUN_PA.load(Ordering::SeqCst)) / PAGE_SIZE;
    if k < 16 && RACED.fetch_or(1 << k, Ordering::SeqCst) & (1 << k) == 0 {
        member_slot(k).fetch_xor(azos_arch::mmu::PteFlags::ACCESSED.bits(), Ordering::SeqCst);
    }
}

fn l0_slot(pt: usize, va: usize) -> usize {
    use azos_arch::mmu::{vpn0, vpn1, vpn2, Pte};
    let word = |table: usize, i: usize| Pte(unsafe { (*((table + i * 8) as *const core::sync::atomic::AtomicU64)).load(Ordering::SeqCst) });
    let l1 = word(pt, vpn2(va)).phys_addr();
    word(l1, vpn1(va)).phys_addr() + vpn0(va) * 8
}

/// **A split of a contiguous run drops the hint of every member, also of one
/// the MMU changed between the split's load and its compare-and-swap.** Each
/// member's accessed bit flips once in that gap: the split goes again on the
/// word it finds, and the flip stays. With and without break-before-make.
///
/// **Canary.** The split tries each member's compare-and-swap once: the
/// members the MMU touched keep the hint.
#[test]
fn split_drops_touched_member_hint() {
    let _g = serial();
    for bbm in [false, true] {
        let a = fresh_tid();
        let _s = Scene::new(&[a]);
        let _c = ContigScene::new(bbm);
        let pt = ring3(a, SLOT_A);
        let va = 0x4000_0000;
        let base = azos_mm::pmm::alloc_contiguous_aligned(16, 16 * PAGE_SIZE).expect("a run of frames").as_usize();
        let frames: Vec<usize> = (0..16).map(|k| base + k * PAGE_SIZE).collect();
        azos_mm::vmm::map_contig_range(pt, va, &frames, PagePerms::USER_RW).expect("the run");
        RUN_PA.store(base, Ordering::SeqCst);
        RUN_SLOT0.store(l0_slot(pt, va), Ordering::SeqCst);
        RACED.store(0, Ordering::SeqCst);
        let before: Vec<u64> = (0..16).map(|k| member_slot(k).load(Ordering::SeqCst)).collect();
        assert!(before.iter().all(|&w| w & azos_arch::CONTIG_HINT != 0), "mapped as one run");
        *azos_arch::CONTIG_PROBE_HOOK.lock().unwrap() = Some(mmu_touches_the_member);
        let changed = azos_mm::vmm::set_user_range_write(pt, va + 3 * PAGE_SIZE, va + 4 * PAGE_SIZE, false);
        *azos_arch::CONTIG_PROBE_HOOK.lock().unwrap() = None;
        assert_eq!(changed, 1, "bbm={bbm}: the member lost write");
        for k in 0..16 {
            let now = member_slot(k).load(Ordering::SeqCst);
            assert_eq!(now & azos_arch::CONTIG_HINT, 0, "bbm={bbm}: member {k} keeps the hint");
            assert_eq!(translate(pt, va + k * PAGE_SIZE), Some(frames[k]), "bbm={bbm}: member {k} translates");
            if k != 3 {
                let touched = (before[k] & !azos_arch::CONTIG_HINT) ^ azos_arch::mmu::PteFlags::ACCESSED.bits();
                assert_eq!(now, touched, "bbm={bbm}: member {k} keeps the MMU's change");
            }
        }
    }
}

/// The CPU that breaks a run holds the park from before its shootdown until every word is back, and the shootdown waits for the copies.
#[test]
fn lockdep_hears_a_run_parked() {
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    let _c = ContigScene::new(true);
    let pt = ring3(a, SLOT_A);
    let va = 0x4000_0000;
    let base = azos_mm::pmm::alloc_contiguous_aligned(16, 16 * PAGE_SIZE).expect("a run of frames").as_usize();
    let frames: Vec<usize> = (0..16).map(|k| base + k * PAGE_SIZE).collect();
    azos_mm::vmm::map_contig_range(pt, va, &frames, PagePerms::USER_RW).expect("the run");
    let mut heard = azos_sync::lockdep::heard(|| {
        assert_eq!(azos_mm::vmm::set_user_range_write(pt, va + 3 * PAGE_SIZE, va + 4 * PAGE_SIZE, false), 1);
    });
    heard.retain(|h| h.0 != "raw");
    let at = heard.iter().position(|h| *h == ("park", "hold")).expect("the park is held");
    let want = [("park", "hold"), ("shoot", "enter"), ("section", "wait"), ("shoot", "leave"), ("park", "leave")];
    assert_eq!(heard.get(at..at + want.len()), Some(&want[..]), "{heard:?}");
}

static PARKED: std::sync::Mutex<Option<std::thread::JoinHandle<()>>> = std::sync::Mutex::new(None);

/// Another CPU's split of the run: every member parked now, and a plain leaf 100 ms later.
fn park_the_run(_: u64) {
    *azos_arch::CONTIG_PROBE_HOOK.lock().unwrap() = None;
    let old: Vec<u64> = (0..16).map(|k| member_slot(k).swap(azos_arch_api::PTE_BBM_PARK, Ordering::SeqCst)).collect();
    *PARKED.lock().unwrap() = Some(std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(100));
        for (k, w) in old.into_iter().enumerate() {
            member_slot(k).store(w & !azos_arch::CONTIG_HINT, Ordering::SeqCst);
        }
    }));
}

/// The member at page 3 of a run loses write while another CPU parks the run, `before` this one reads the word or right after.
fn write_goes_from_a_parked_run(before: bool) {
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    let _c = ContigScene::new(true);
    let pt = ring3(a, SLOT_A);
    let va = 0x4000_0000;
    let base = azos_mm::pmm::alloc_contiguous_aligned(16, 16 * PAGE_SIZE).expect("a run of frames").as_usize();
    let frames: Vec<usize> = (0..16).map(|k| base + k * PAGE_SIZE).collect();
    azos_mm::vmm::map_contig_range(pt, va, &frames, PagePerms::USER_RW).expect("the run");
    RUN_SLOT0.store(l0_slot(pt, va), Ordering::SeqCst);
    if before {
        park_the_run(0);
    } else {
        *azos_arch::CONTIG_PROBE_HOOK.lock().unwrap() = Some(park_the_run);
    }
    let changed = azos_mm::vmm::set_user_range_write(pt, va + 3 * PAGE_SIZE, va + 4 * PAGE_SIZE, false);
    PARKED.lock().unwrap().take().expect("the run was parked").join().unwrap();
    assert_eq!(changed, 1, "the change was lost");
    let writable = |k: usize| azos_arch::mmu::Pte(member_slot(k).load(Ordering::SeqCst)).flags().contains(azos_arch::mmu::PteFlags::WRITE);
    assert_eq!([writable(2), writable(3), writable(4)], [true, false, true]);
}

/// Canary `contig-run-raw-read-canary`.
#[test]
fn change_waits_for_parked_member() {
    write_goes_from_a_parked_run(true);
}

/// Canary `contig-run-parked-return-canary`: the split finds nothing to park and returns with its word parked.
#[test]
fn change_waits_when_run_parked() {
    write_goes_from_a_parked_run(false);
}
