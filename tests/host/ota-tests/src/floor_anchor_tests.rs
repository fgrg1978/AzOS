// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The floors in `FLOORS.A`/`.B` and the extend index that vouches for them, over a volume and a TPM that can stop at any step.

use crate::floor_anchor::{commit, extended, load, vouched, FloorSet, Home, Lost, FILE_MAX, LINES_MAX};
use azos_crypto::sha256::Digest;

const FW: &[u8] = b"min_fw_version";

/// Each write and each extend is a step; past `steps` nothing happens, and the write that fails leaves half a file.
struct Fake {
    files: [Vec<u8>; 2],
    nv: Digest,
    /// The index is bound to the loader and kernel before this one.
    moved: bool,
    steps: usize,
    /// The TPM extends and its answer is lost.
    mute: bool,
    /// It takes nothing.
    refuses: Refuses,
}

#[derive(Clone, Copy, PartialEq)]
enum Refuses {
    No,
    /// Known only when it is tried.
    Untold,
    Told,
}

impl Fake {
    fn new() -> Self {
        Fake { files: [Vec::new(), Vec::new()], nv: [0; 32], moved: false, steps: usize::MAX, mute: false, refuses: Refuses::No }
    }

    fn step(&mut self) -> bool {
        let on = self.steps > 0;
        self.steps = self.steps.saturating_sub(1);
        on
    }

    /// Power is back.
    fn boot(&mut self) -> Result<Option<FloorSet>, Lost> {
        self.steps = usize::MAX;
        self.mute = false;
        load(self)
    }

    fn floor(&mut self, name: &[u8]) -> Result<u32, Lost> {
        self.boot().map(|held| held.expect("an anchor").get(name))
    }
}

impl Home for Fake {
    fn read(&mut self, i: usize, out: &mut [u8]) -> Option<usize> {
        let n = self.files[i].len().min(out.len());
        out[..n].copy_from_slice(&self.files[i][..n]);
        (n != 0).then_some(n)
    }
    fn write(&mut self, i: usize, bytes: &[u8]) -> bool {
        let on = self.step();
        self.files[i] = bytes[..if on { bytes.len() } else { bytes.len() / 2 }].to_vec();
        on
    }
    fn anchor(&mut self) -> Option<Digest> {
        (!self.mute).then_some(self.nv)
    }
    fn extend(&mut self, data: &Digest) -> bool {
        let on = !self.moved && self.refuses == Refuses::No && self.step();
        if on {
            self.nv = extended(&self.nv, data);
        }
        on
    }
    fn moved(&mut self) -> bool {
        self.moved
    }
    fn renewable(&mut self) -> bool {
        self.refuses != Refuses::Told
    }
    fn renew(&mut self, data: &Digest) -> bool {
        let on = self.refuses == Refuses::No && self.step();
        if on {
            (self.nv, self.moved) = (extended(&[0; 32], data), false);
        }
        on
    }
}

fn set(floors: &[(&[u8], u32)]) -> FloorSet {
    let mut s = FloorSet::EMPTY;
    for (name, to) in floors {
        assert_eq!(s.raise(name, *to), Some(true));
    }
    s
}

fn holding(fw: u32) -> Fake {
    let mut home = Fake::new();
    assert_eq!(commit(&mut home, &set(&[(FW, fw)])), Some(true));
    home
}

/// Wherever a raise is cut, the boot finds the old floors or the new ones, whole.
/// **Canary:** `update-canary-anchor-first`.
#[test]
fn cut_raise_keeps_a_floor() {
    for steps in 0..=3 {
        let mut home = holding(4);
        home.steps = steps;
        let done = commit(&mut home, &set(&[(FW, 5)]));
        assert_eq!(done, [None, None, Some(false), Some(true)][steps], "cut after {steps} steps");
        assert_eq!(home.floor(FW), Ok(if steps < 2 { 4 } else { 5 }), "cut after {steps} steps");
        assert_eq!(commit(&mut home, &set(&[(FW, 6)])), Some(true), "the next raise goes on from there");
        assert_eq!(home.floor(FW), Ok(6));
    }
}

/// An older pair of files, no files or damaged ones are not "no floor". **Canary:** `update-canary-anchor-lost-open`.
#[test]
fn replaced_floor_files_are_lost() {
    let mut home = holding(4);
    let old = home.files.clone();
    assert_eq!(commit(&mut home, &set(&[(FW, 5)])), Some(true));
    let mut bent = home.files.clone();
    bent.iter_mut().for_each(|f| *f.last_mut().unwrap() ^= 1);
    for files in [old, [Vec::new(), Vec::new()], bent] {
        let mut home = Fake { files, nv: home.nv, moved: false, steps: usize::MAX, mute: false, refuses: Refuses::No };
        assert_eq!(home.floor(FW), Err(Lost));
        assert_eq!(home.floor(FW), Err(Lost), "reading them changed nothing");
        assert_eq!(commit(&mut home, &set(&[(FW, 5)])), Some(true), "a repair starts them again");
        assert_eq!(home.floor(FW), Ok(5));
    }
}

/// Losing either file loses nothing, and the boot writes it again.
#[test]
fn one_floor_file_is_enough() {
    for lost in [0, 1] {
        let mut home = holding(4);
        home.files[lost].clear();
        assert_eq!(home.floor(FW), Ok(4));
        assert_eq!(home.files[0], home.files[1]);
    }
}

/// The TPM took the floors and its answer was lost: the raise failed as far as anyone knows, and neither the boot nor
/// another raise in the same one loses the floors.
#[test]
fn unanswered_extend_is_found_again() {
    let mut home = holding(4);
    let raised = set(&[(FW, 5)]);
    let mut once = Unanswered(&mut home);
    assert_eq!(commit(&mut once, &raised), None);
    assert_eq!(commit(&mut home, &set(&[(FW, 6)])), Some(true));
    assert_eq!(home.floor(FW), Ok(6));

    let mut home = holding(4);
    assert_eq!(commit(&mut Unanswered(&mut home), &raised), None);
    assert_eq!(home.floor(FW), Ok(5));
}

struct Unanswered<'a>(&'a mut Fake);
impl Home for Unanswered<'_> {
    fn read(&mut self, i: usize, out: &mut [u8]) -> Option<usize> {
        self.0.read(i, out)
    }
    fn write(&mut self, i: usize, bytes: &[u8]) -> bool {
        self.0.write(i, bytes)
    }
    fn anchor(&mut self) -> Option<Digest> {
        self.0.anchor()
    }
    fn extend(&mut self, data: &Digest) -> bool {
        self.0.extend(data);
        false
    }
    fn moved(&mut self) -> bool {
        self.0.moved()
    }
    fn renewable(&mut self) -> bool {
        self.0.renewable()
    }
    fn renew(&mut self, data: &Digest) -> bool {
        self.0.renew(data);
        false
    }
}

/// Another loader or kernel starts, and its boot is cut after each step: the floors are the ones the old index vouched for,
/// and the boot after it has them bound to itself, whichever kernel it is.
/// **Mutants** `floor-anchor-stays-moved`, `floor-anchor-renews-over-old`: red.
#[test]
fn another_kernel_keeps_the_floors() {
    for lost in [None, Some(0), Some(1)] {
        for steps in 0..=4 {
            for again in [false, true] {
                let mut home = holding(4);
                assert_eq!(commit(&mut home, &set(&[(FW, 5)])), Some(true));
                if let Some(i) = lost {
                    home.files[i].clear();
                }
                (home.moved, home.steps) = (true, steps);
                let held = load(&mut home).map(|h| h.unwrap().get(FW));
                let case = format!("file {lost:?} lost, cut after {steps}");
                assert_eq!(held, Ok(5), "{case}: a move that fails loses nothing this boot");
                home.moved |= again;
                assert_eq!(home.floor(FW), Ok(5), "{case}");
                assert!(!home.moved, "{case}: nothing binds the index to this kernel");
                assert_eq!(commit(&mut home, &set(&[(FW, 6)])), Some(true), "{case}: and it rises");
                assert_eq!(home.floor(FW), Ok(6), "{case}");
            }
        }
    }
}

/// The old value is asked before the index is bound again: files it does not vouch for stay lost, and only the repair ends it.
/// **Mutant** `floor-anchor-binds-old-files`: red.
#[test]
fn another_kernel_refuses_old_files() {
    let mut home = holding(4);
    let old = home.files.clone();
    assert_eq!(commit(&mut home, &set(&[(FW, 5)])), Some(true));
    let nv = home.nv;
    (home.files, home.moved) = (old, true);
    assert_eq!(home.floor(FW), Err(Lost));
    assert_eq!((home.nv, home.moved), (nv, true), "the value that says so is kept");
    assert_eq!(commit(&mut home, &set(&[(FW, 5)])), Some(true), "the repair binds it");
    assert_eq!(home.floor(FW), Ok(5));
}

/// An anchor at zeros vouches for no file: a start of another kernel, such as a recovery medium's, leaves it so, and the first
/// raise binds it. **Canary:** `update-canary-anchor-zero-bound`.
#[test]
fn zero_anchor_waits_for_raise() {
    let mut home = Fake::new();
    home.moved = true;
    for _ in 0..2 {
        assert_eq!(home.floor(FW), Ok(0));
        assert_eq!((home.nv, home.moved), ([0; 32], true), "a start vouched for its own volume");
        assert!(home.files.iter().all(Vec::is_empty));
    }
    assert_eq!(commit(&mut home, &set(&[(FW, 4)])), Some(true));
    assert_eq!((home.floor(FW), home.moved), (Ok(4), false));
}

/// The TPM bound the index and its answer was lost: the same boot and the next one both find the floors.
#[test]
fn unanswered_renewal_is_found_again() {
    for next in [false, true] {
        let mut home = holding(4);
        home.moved = true;
        assert_eq!(load(&mut Unanswered(&mut home)).map(|h| h.unwrap().get(FW)), Ok(4));
        if !next {
            assert_eq!(commit(&mut home, &set(&[(FW, 6)])), Some(true));
        }
        assert_eq!(home.floor(FW), Ok(if next { 4 } else { 6 }));
    }
}

/// An index that says it cannot be bound again costs no write, at a start or for a raise, and takes the raise once it can.
/// **Mutant** `floor-anchor-stuck-written`: red.
#[test]
fn stuck_anchor_writes_nothing() {
    let mut home = holding(4);
    let files = home.files.clone();
    (home.moved, home.refuses, home.steps) = (true, Refuses::Told, 100);
    for start in 0..3 {
        assert_eq!(load(&mut home).map(|h| h.unwrap().get(FW)), Ok(4), "start {start}");
        assert_eq!(commit(&mut home, &set(&[(FW, 5)])), None);
        assert_eq!((home.steps, home.files == files), (100, true), "start {start}");
    }
    home.refuses = Refuses::No;
    assert_eq!(commit(&mut home, &set(&[(FW, 6)])), Some(true));
    assert_eq!(home.floor(FW), Ok(6));
}

/// A step the TPM refuses only when it is tried leaves both files vouched for, also when one was lost before.
/// **Mutant** `floor-anchor-refused-file-kept`: red.
#[test]
fn refused_step_keeps_two_files() {
    for moved in [false, true] {
        for lost in [None, Some(0), Some(1)] {
            let mut home = holding(4);
            let files = home.files.clone();
            if let Some(i) = lost {
                home.files[i].clear();
            }
            (home.moved, home.refuses) = (moved, Refuses::Untold);
            assert_eq!(commit(&mut home, &set(&[(FW, 5)])), None);
            assert!(home.files == files, "moved {moved}, file {lost:?} lost");
            assert_eq!(home.floor(FW), Ok(4));
            assert!(home.files == files, "moved {moved}, file {lost:?} lost, after a start");
            home.refuses = Refuses::No;
            assert_eq!(commit(&mut home, &set(&[(FW, 6)])), Some(true));
            assert_eq!(home.floor(FW), Ok(6));
        }
    }
}

/// A floor a later version added stays, whatever this one raises.
#[test]
fn unknown_floor_survives_raise() {
    let mut s = set(&[(b"min_wall", 9), (FW, 4), (b"azfloor.ADC", 2)]);
    assert_eq!(s.raise(FW, 4), Some(false));
    assert_eq!(s.raise(FW, 7), Some(true));
    assert_eq!((s.get(b"min_wall"), s.get(FW), s.get(b"azfloor.ADC"), s.get(b"min_fw")), (9, 7, 2, 0));
    assert_eq!(s.lines().split(|&b| b == b'\n').filter(|l| l.starts_with(FW)).count(), 1);
}

#[test]
fn floor_set_room_is_bounded() {
    let mut s = FloorSet::EMPTY;
    let mut n = 0u32;
    while s.raise(format!("floor{n:04}").as_bytes(), u32::MAX) == Some(true) {
        n += 1;
    }
    assert!(s.lines().len() <= LINES_MAX && n > 8);
    assert_eq!(s.get(b"floor0000"), u32::MAX, "what did not fit changed nothing");
    assert_eq!(s.raise(&[b'x'; 64], 1), None);
    let mut home = Fake::new();
    assert_eq!(commit(&mut home, &s), Some(true));
    assert!(home.files[0].len() <= FILE_MAX);
    assert_eq!(home.floor(b"floor0000"), Ok(u32::MAX));
}

#[test]
fn untouched_anchor_holds_no_floor() {
    let mut home = Fake::new();
    assert_eq!(home.floor(FW), Ok(0));
    assert_eq!(vouched(b"", &[0; 32]).map(|_| ()), None);
    let mut mute = holding(4);
    mute.mute = true;
    assert!(matches!(load(&mut mute), Ok(None)), "an anchor that cannot be read leaves BOOTMETA's floors alone");
}
