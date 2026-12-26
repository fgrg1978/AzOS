// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// The promise of a revoke, over every order of what three Domains can do with a folder lent on twice: **after an answer 0 nothing below
// that grant takes effect any more**, and an answer that is not 0 has something below that grant that does. The tables, the sweep, the
// list of what acts and the closes are the kernel's. A second run has room for two entries and one mark, where an answer that is not 0
// may wait for what another below the same Domain does. In both a Domain that lent them nothing hears of its own work alone: 0 at once
// when it has none, and 0 as soon as that is over. A third run counts everything together, where only the first half of the promise
// holds. `made.rs` includes this file.

/// Steps after the two loans. `REVOKE_MODEL_DEPTH` in the environment says another number.
const MODEL_DEPTH: usize = 4;

/// The grants something is below, and the Domains whose loan it is or whose own work.
const BELOW_A: u8 = 1;
const BELOW_B: u8 = 2;
const BELOW_C: u8 = 4;
const OF_B: u8 = 8;
const OF_C: u8 = 16;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Step {
    /// A Domain closes its folder.
    Close(usize),
    Revoke(usize),
    /// A Domain ends, by an order that takes back what it lent or without, and another takes its place.
    End { who: usize, cut: bool },
    /// Whether all that the order on a Domain reached has ended.
    Ask(usize),
    Open { detached: bool },
    /// A call by a name beneath C's folder.
    CallByName,
    CallOnFile(usize),
    CloseFile(usize),
    /// C gives its open file to a fourth Domain.
    Give(usize),
    /// A call takes effect and is over.
    Finish(usize),
    /// The sweeping task runs.
    CloseTaken,
}

struct OpenFile {
    holder: usize,
    cap: CapHandle,
    below: u8,
    open: bool,
}

struct Acting {
    call: Option<cap_store::Call>,
    file: Option<usize>,
    below: u8,
    /// The slot of the task that makes it.
    slot: usize,
}

/// Descriptors with a call in them, and those closed for good.
static IN_USE: Mutex<Vec<u32>> = Mutex::new(Vec::new());

static MODEL_HOOK: cap_store::EndHook = cap_store::EndHook {
    owns: |_, _| true,
    take: |_, _| true,
    close: |kind, at| {
        let over = !IN_USE.lock().unwrap_or_else(|e| e.into_inner()).contains(&at);
        if over {
            tell(kind, at);
        }
        over
    },
};

const FD: u32 = 5;

struct Model {
    /// A, B, C and the fourth.
    who: [Task; 4],
    /// Has a folder and nothing to do with them, and a program it lends to.
    stranger: (Task, CapHandle),
    borrower: Task,
    /// There is room for all: an answer that is not 0 has a reason below that grant.
    exact: bool,
    key: [u32; 4],
    folder: [Option<CapHandle>; 3],
    ended: [bool; 3],
    ordered: [bool; 3],
    files: Vec<OpenFile>,
    calls: Vec<Acting>,
    /// The programs that took the places of those that ended.
    heirs: Vec<Task>,
}

impl Model {
    fn new(exact: bool) -> Self {
        let who = [wtask(44), wtask(45), wtask(46), wtask(47)];
        let (stranger, borrower) = (wtask(50), wtask(51));
        let own = folder(&stranger);
        crate::cap::set_clock(ticking);
        let (a, b) = lent_folder(&who[0], &who[1]);
        let mut out = [azos_abi::cap::CAP_NULL; 1];
        cap_store::move_kernel(who[1].tid, who[2].tid, &[CapXfer::new(b, true)], &mut out).expect("lent on");
        let key = [key(&who[0]), key(&who[1]), key(&who[2]), key(&who[3])];
        Model { who, stranger: (stranger, own), borrower, exact, key, folder: [Some(a), Some(b), Some(out[0])], ended: [false; 3], ordered: [false; 3], files: Vec::new(), calls: Vec::new(), heirs: Vec::new() }
    }

    fn usable(&self, who: usize, h: CapHandle) -> bool {
        cap_store::with_table(self.who[who].tid, |t| t.peek_stored(h).is_some() && !t.is_void(h)).unwrap()
    }

    fn holds(&self, who: usize) -> Option<CapHandle> {
        self.folder[who].filter(|&h| !self.ended[who] && self.usable(who, h))
    }

    /// Does anything below `grant` act yet?
    fn acts(&self, grant: u8) -> bool {
        self.calls.iter().any(|c| c.call.is_some() && c.below & grant != 0) || self.files.iter().any(|f| f.open && f.below & grant != 0)
    }

    fn steps(&self) -> Vec<Step> {
        let mut all = Vec::new();
        for who in 1..3 {
            if self.holds(who).is_some() {
                all.push(Step::Close(who));
            }
            if !self.ended[who] {
                all.extend([false, true].map(|cut| Step::End { who, cut }));
            } else if self.ordered[who] {
                all.push(Step::Ask(who));
            }
        }
        all.extend((0..3).filter(|&who| self.holds(who).is_some()).map(Step::Revoke));
        let room = self.calls.iter().filter(|c| c.call.is_some()).count() < 2;
        if self.holds(2).is_some() {
            if self.files.len() < 2 {
                all.extend([false, true].map(|detached| Step::Open { detached }));
            }
            if room {
                all.push(Step::CallByName);
            }
        }
        for (i, f) in self.files.iter().enumerate().filter(|(_, f)| f.holder == 3 || !self.ended[2]) {
            if self.usable(f.holder, f.cap) {
                if room {
                    all.push(Step::CallOnFile(i));
                }
                if f.holder == 2 {
                    all.extend([Step::CloseFile(i), Step::Give(i)]);
                }
            }
        }
        all.extend((0..self.calls.len()).filter(|&i| self.calls[i].call.is_some()).map(Step::Finish));
        all.push(Step::CloseTaken);
        all
    }

    fn call(&mut self, holder: usize, cap: CapHandle, file: Option<usize>, below: u8) {
        let slot = 48 + usize::from(self.calls.iter().any(|c| c.call.is_some() && c.slot == 48));
        azos_sched::shim_run(Some((slot, 1)));
        let call = cap_store::Call::begin();
        cap_store::uses(self.who[holder].tid, cap);
        azos_sched::shim_run(None);
        if let Some(i) = file {
            IN_USE.lock().unwrap().push(FD + i as u32);
        }
        self.calls.push(Acting { call: Some(call), file, below, slot });
    }

    /// What the answer 0 has to say, `zero` being the one given.
    fn judge(&self, zero: bool, grant: u8, what: &str) {
        assert!(!(zero && self.acts(grant)), "{what} answered 0 and something below acts yet");
        assert!(zero || !self.exact || self.acts(grant), "{what} waits for nothing of its own");
    }

    /// Nothing the others do holds the revokes of a Domain that lent them nothing, not even with work of its own among theirs.
    fn stranger_hears_zero(&self) {
        let (stranger, own) = &self.stranger;
        assert!(revoked(stranger, *own).1, "a stranger's revoke");
        let (lent, of_borrower) = lent_folder(stranger, &self.borrower);
        azos_sched::shim_run(Some((52, 1)));
        let write = cap_store::Call::begin();
        cap_store::uses(self.borrower.tid, of_borrower);
        azos_sched::shim_run(None);
        let (lent, zero) = revoked(stranger, lent);
        assert!(!zero, "the write below the stranger's folder is under way");
        drop(write);
        assert!(revoked(stranger, lent).1, "the stranger's own write is over");
        let new = folder(&self.who[3]);
        assert!(revoked(&self.who[3], new).1, "nothing was ever below this one");
    }

    fn learn_closed(&mut self) {
        for (_, fd) in ended() {
            self.files[(fd - FD) as usize].open = false;
        }
    }

    fn take(&mut self, step: Step) {
        const GRANT: [u8; 3] = [BELOW_A, BELOW_B, BELOW_C];
        const ORDER: [u8; 3] = [0, OF_B, OF_C];
        match step {
            Step::Close(who) => shut(&self.who[who], self.folder[who].take().unwrap()),
            Step::Revoke(who) => {
                let (new, zero) = revoked(&self.who[who], self.folder[who].unwrap());
                self.folder[who] = Some(new);
                self.judge(zero, GRANT[who], "a revoke");
            }
            Step::End { who, cut } => {
                if cut {
                    cap_store::withdraw_at_end(self.key[who], true);
                    self.ordered[who] = true;
                }
                // An exit closes the files of the program itself.
                let mine = |f: &OpenFile| who == 2 && f.holder == 2 && f.open && cap_store::with_table(self.who[2].tid, |t| t.peek_stored(f.cap).is_some()).unwrap();
                let closes: Vec<bool> = self.files.iter().map(mine).collect();
                cap_store::reset(self.who[who].tid);
                self.files.iter_mut().zip(closes).filter(|(_, c)| *c).for_each(|(f, _)| f.open = false);
                sweep_now();
                self.ended[who] = true;
                self.heirs.push(wtask(self.who[who].slot));
                crate::cap::set_clock(ticking);
            }
            Step::Ask(who) => {
                let zero = cap_store::withdrawn(self.key[who]) == Some(Withdrawn::All);
                self.judge(zero, ORDER[who], "an order");
            }
            Step::Open { detached } => {
                let c = self.folder[2].unwrap();
                let under = cap_store::made_under(self.who[2].tid, c, detached).expect("live");
                let cap = opened(&self.who[2], &under, FD + self.files.len() as u32);
                let below = BELOW_A | BELOW_B | OF_B | OF_C | if detached { 0 } else { BELOW_C };
                self.files.push(OpenFile { holder: 2, cap, below, open: true });
            }
            Step::CallByName => self.call(2, self.folder[2].unwrap(), None, BELOW_A | BELOW_B | OF_B | OF_C),
            Step::CallOnFile(i) => {
                let (holder, cap, below) = (self.files[i].holder, self.files[i].cap, self.files[i].below);
                self.call(holder, cap, Some(i), below | if holder == 2 { OF_C } else { 0 });
            }
            Step::CloseFile(i) => {
                shut(&self.who[2], self.files[i].cap);
                self.files[i].open = false;
            }
            Step::Give(i) => {
                let f = &mut self.files[i];
                f.cap = cap_store::move_cap(self.who[2].tid, self.who[3].tid, f.cap, None).expect("given");
                f.holder = 3;
                // What it moved is no loan of C, unless it hangs under C's folder.
                if f.below & BELOW_C == 0 {
                    f.below &= !OF_C;
                }
            }
            Step::Finish(i) => {
                let c = &mut self.calls[i];
                c.call = None;
                if let Some(f) = c.file {
                    let mut busy = IN_USE.lock().unwrap();
                    let at = busy.iter().position(|&fd| fd == FD + f as u32).unwrap();
                    busy.remove(at);
                }
            }
            Step::CloseTaken => cap_store::end_withdrawn(),
        }
        self.learn_closed();
    }
}

impl Drop for Model {
    fn drop(&mut self) {
        self.calls.clear();
        IN_USE.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.who.iter().chain([&self.stranger.0, &self.borrower]).for_each(|t| cap_store::reset(t.tid));
        sweep_now();
        cap_store::end_withdrawn();
        let _ = ended();
        self.who.iter().chain([&self.stranger.0, &self.borrower]).chain(&self.heirs).for_each(|t| {
            azos_sched::domain::forget(key(t));
            azos_sched::shim_kill(t.tid);
        });
    }
}

/// Every order of the steps to the depth, each from the start.
///
/// **Canary (mutants `revoked-link-forgotten`, `mark-of-a-freed-link-dropped`, `new-handle-has-no-name`, `order-misses-revoked-loans`,
/// `own-ring-pass-unordered`).** A lends to B and B to C, C is in a slow write. B revokes and hears that it is not over; A revokes and
/// hears 0, and the write lands.
#[test]
fn zero_means_nothing_acts() {
    each_order(None, None);
}

/// The same with a list that is full at once.
///
/// **Canary (mutants `full-list-forgets-who`, `lost-mark-forgets-who`, `lost-link-left-out`).** A program that
/// fills the list hears 0 for a write that lands. **`full-list-holds-all`, `one-count-for-all`:** it keeps the revoke of a stranger
/// from its 0, for as long as it likes once the stranger had a write there itself.
#[test]
fn full_list_means_nothing_acts() {
    each_order(Some((2, 1)), None);
}

/// The same with one count for all Domains.
///
/// **Canary (mutant `full-list-forgets-who`).** A machine with more Domains at work than it counts apart says 0 for a write that lands.
#[test]
fn one_count_means_nothing_acts() {
    each_order(Some((1, 1)), Some(0));
}

/// The list as the kernel has it again, whatever happened.
struct Room;

impl Drop for Room {
    fn drop(&mut self) {
        cap_store::__set_room_for_tests(None);
        cap_store::__set_rests_for_tests(None);
    }
}

fn each_order(small: Option<(u32, u32)>, rests: Option<u32>) {
    let _g = wguard();
    let _k = Kernel::new();
    let _i = Idle;
    let _r = Room;
    cap_store::__set_room_for_tests(small);
    cap_store::__set_rests_for_tests(rests);
    cap_store::__clear_end_hook_for_tests();
    cap_store::set_end_hook(&MODEL_HOOK);
    let depth = std::env::var("REVOKE_MODEL_DEPTH").ok().and_then(|d| d.parse().ok()).unwrap_or(MODEL_DEPTH);
    let mut orders = vec![Vec::<Step>::new()];
    let (mut ran, mut zeros) = (0u32, 0u32);
    while let Some(order) = orders.pop() {
        let mut m = Model::new(small.is_none());
        let told = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| order.iter().for_each(|&s| m.take(s))));
        assert!(told.is_ok(), "{order:?}");
        if rests.is_none() {
            let told = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| m.stranger_hears_zero()));
            assert!(told.is_ok(), "{order:?}");
        }
        assert_eq!(cap_store::__unknown_links_for_tests(), 0, "{order:?}: a link went and nothing says where it hung");
        ran += 1;
        zeros += u32::from(matches!(order.last(), Some(Step::Revoke(_) | Step::Ask(_))));
        if order.len() < depth {
            orders.extend(m.steps().into_iter().map(|s| order.iter().copied().chain([s]).collect()));
        }
    }
    assert!(ran > 1_000 && zeros > 100, "{ran} orders, {zeros} answers");
}
