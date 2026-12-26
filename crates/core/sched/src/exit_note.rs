// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Whether an exit notice is queued, where it sits, and who adopts the children.

/// `(parent_tid, child_tid, exit_code, domain)`. `domain` is the `Cap<Domain>` key, generation included. `parent_tid == 0` is empty.
pub type ExitNote = (u32, u32, i32, u32);

/// `false` for parent 0 or a parent that is already dead. TIDs are never reused.
pub fn should_queue(parent: u32, is_alive: impl Fn(u32) -> bool) -> bool {
    parent != 0 && is_alive(parent)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Placed {
    /// One more entry in use.
    Empty,
    /// Same number of entries in use.
    Orphan,
    /// Every slot is a live parent's notice.
    Full,
}

/// Empty slot, else an orphan's. A live notice is never evicted. An orphan's is: nothing can ask for it, since TIDs are never reused.
pub fn insert(table: &mut [ExitNote], note: ExitNote, is_alive: impl Fn(u32) -> bool) -> Placed {
    if let Some(empty) = table.iter_mut().find(|e| e.0 == 0) {
        *empty = note;
        return Placed::Empty;
    }
    if let Some(orphan) = table.iter_mut().find(|e| !is_alive(e.0)) {
        *orphan = note;
        return Placed::Orphan;
    }
    Placed::Full
}

/// Drop notices addressed to an exiting `parent`. Returns how many.
pub fn purge_parent(table: &mut [ExitNote], parent: u32) -> usize {
    if parent == 0 {
        return 0;
    }
    let mut n = 0;
    for e in table.iter_mut() {
        if e.0 == parent {
            *e = (0, 0, 0, 0);
            n += 1;
        }
    }
    n
}

/// A child may be created only while every queued notice still has a slot, plus one for the new task. Otherwise the notice table can fill.
pub fn admits(free_slots: usize, notices: usize) -> bool {
    free_slots > notices
}

/// Move notices from an exiting parent to `to`. `to == 0` moves nothing. The number of entries in use stays the same.
pub fn readdress(table: &mut [ExitNote], from: u32, to: u32) -> usize {
    if from == 0 || to == 0 || from == to {
        return 0;
    }
    let mut n = 0;
    for e in table.iter_mut() {
        if e.0 == from {
            e.0 = to;
            n += 1;
        }
    }
    n
}

/// `(child, code)` for `parent`'s notice of Domain `domain`, and the slot emptied. `None` if there is none, or `domain` is 0.
pub fn take_of_domain(table: &mut [ExitNote], parent: u32, domain: u32) -> Option<(u32, i32)> {
    if parent == 0 || domain == 0 {
        return None;
    }
    // Canary `exit-note-any-domain-canary`: any notice of the parent answers.
    let any = cfg!(feature = "exit-note-any-domain-canary");
    let e = table.iter_mut().find(|e| e.0 == parent && (any || e.3 == domain))?;
    let r = (e.1, e.2);
    *e = (0, 0, 0, 0);
    Some(r)
}

/// Does `parent` have a notice of Domain `domain`?
pub fn waits_of_domain(table: &[ExitNote], parent: u32, domain: u32) -> bool {
    parent != 0 && domain != 0 && table.iter().any(|e| e.0 == parent && e.3 == domain)
}

#[cfg(any(test, feature = "personality-linux", feature = "personality-foreign", feature = "domain-child-cap-canary"))]
pub fn domain_of(table: &[ExitNote], parent: u32, child: u32) -> Option<u32> {
    if parent == 0 || child == 0 {
        return None;
    }
    table.iter().find(|e| e.0 == parent && e.1 == child).map(|e| e.3).filter(|&d| d != 0)
}

/// Parent, whether this task is a child subreaper, and whether it may take children (live and not exiting).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Ancestor {
    pub parent: u32,
    pub subreaper: bool,
    pub can_adopt: bool,
}

/// Nearest child-subreaper ancestor that can adopt, within `max` steps. Else `init` if it can adopt and is not `dying`. Else 0.
/// `look` is `None` for a TID with no live slot. An exiting ancestor is walked past.
pub fn reaper_for(
    dying: u32,
    parent: u32,
    init: u32,
    look: impl Fn(u32) -> Option<Ancestor>,
    max: usize,
) -> u32 {
    let mut p = parent;
    for _ in 0..max {
        if p == 0 || p == dying {
            break;
        }
        let Some(a) = look(p) else { break };
        if a.subreaper && a.can_adopt {
            return p;
        }
        p = a.parent;
    }
    if init != 0 && init != dying && look(init).is_some_and(|a| a.can_adopt) {
        init
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn anc(parent: u32, subreaper: bool, can_adopt: bool) -> Option<Ancestor> {
        Some(Ancestor { parent, subreaper, can_adopt })
    }

    // 1 init <- 2 <- 3 (subreaper) <- 4 <- 5 dying; 6 exiting subreaper.
    fn tree(tid: u32) -> Option<Ancestor> {
        match tid {
            1 => anc(0, false, true),
            2 => anc(1, false, true),
            3 => anc(2, true, true),
            4 => anc(3, false, true),
            5 => anc(4, false, true),
            6 => anc(1, true, false),
            7 => anc(6, false, true),
            _ => None,
        }
    }

    #[test]
    fn reaper_is_the_nearest_subreaper_ancestor() {
        assert_eq!(reaper_for(5, 4, 1, tree, 8), 3);
        assert_eq!(reaper_for(4, 3, 1, tree, 8), 3);
    }

    #[test]
    fn reaper_falls_back_to_init_without_a_subreaper() {
        assert_eq!(reaper_for(3, 2, 1, tree, 8), 1);
        assert_eq!(reaper_for(2, 1, 1, tree, 8), 1);
    }

    #[test]
    fn an_exiting_subreaper_is_walked_past() {
        assert_eq!(reaper_for(7, 6, 1, tree, 8), 1);
    }

    #[test]
    fn init_never_adopts_its_own_children_and_no_init_means_nobody() {
        assert_eq!(reaper_for(1, 0, 1, tree, 8), 0);
        assert_eq!(reaper_for(2, 1, 0, tree, 8), 0);
        // A dead or exiting init adopts nothing.
        assert_eq!(reaper_for(2, 1, 99, tree, 8), 0);
        assert_eq!(reaper_for(2, 1, 6, tree, 8), 0);
    }

    #[test]
    fn the_walk_is_bounded() {
        assert_eq!(reaper_for(5, 4, 1, tree, 1), 1);
    }

    #[test]
    fn readdress_moves_only_the_dying_parents_notices() {
        let mut t: [ExitNote; 4] = [(5, 50, 1, 0), (6, 60, 2, 0), (5, 51, 3, 0), (0, 0, 0, 0)];
        assert_eq!(readdress(&mut t, 5, 3), 2);
        assert_eq!(t, [(3, 50, 1, 0), (6, 60, 2, 0), (3, 51, 3, 0), (0, 0, 0, 0)]);
        assert_eq!(readdress(&mut t, 6, 0), 0);
        assert_eq!(t[1], (6, 60, 2, 0));
    }

    #[test]
    fn a_notice_is_taken_by_its_domain_and_only_by_its_parent() {
        let mut t: [ExitNote; 4] = [(5, 50, 1, 0x100), (5, 51, 2, 0x200), (6, 60, 3, 0x300), (0, 0, 0, 0)];
        assert_eq!(take_of_domain(&mut t, 5, 0x200), Some((51, 2)));
        assert_eq!(t[0], (5, 50, 1, 0x100), "the sibling's notice stays");
        assert_eq!(take_of_domain(&mut t, 5, 0x200), None, "taken once");
        assert_eq!(take_of_domain(&mut t, 5, 0x300), None, "another parent's");
        assert_eq!(take_of_domain(&mut t, 5, 0), None, "no Domain");
        assert_eq!(domain_of(&t, 6, 60), Some(0x300));
        assert_eq!(domain_of(&t, 5, 60), None);
        readdress(&mut t, 6, 5);
        assert_eq!(take_of_domain(&mut t, 5, 0x300), Some((60, 3)), "the key moves with an adopted notice");
    }

    fn alive_set(set: &'static [u32]) -> impl Fn(u32) -> bool {
        move |tid| set.contains(&tid)
    }

    #[test]
    fn should_queue_rejects_no_parent() {
        assert!(!should_queue(0, alive_set(&[1, 2, 3])));
    }

    #[test]
    fn should_queue_rejects_dead_parent() {
        assert!(!should_queue(99, alive_set(&[1, 2, 3])));
    }

    #[test]
    fn should_queue_accepts_live_parent() {
        assert!(should_queue(2, alive_set(&[1, 2, 3])));
    }

    #[test]
    fn insert_fills_empty_slot_first() {
        let mut t: [ExitNote; 4] = [(0, 0, 0, 0); 4];
        t[1] = (5, 50, 0, 0);
        assert_eq!(insert(&mut t, (7, 70, 1, 0), alive_set(&[5, 7])), Placed::Empty);
        assert_eq!(t[0], (7, 70, 1, 0));
        assert_eq!(t[1], (5, 50, 0, 0));
    }

    #[test]
    fn insert_evicts_an_orphan_before_a_live_notice() {
        let mut t: [ExitNote; 4] = [(1, 10, 0, 0), (99, 20, 0, 0), (98, 30, 0, 0), (97, 40, 0, 0)];
        let alive = alive_set(&[1, 2]);
        assert_eq!(insert(&mut t, (2, 21, 2, 0), &alive), Placed::Orphan);
        assert!(t.contains(&(1, 10, 0, 0)), "the live parent's notice must stay: {t:?}");
        assert!(t.contains(&(2, 21, 2, 0)), "the new notice must be queued: {t:?}");
        let orphans_left = t.iter().filter(|e| [99, 98, 97].contains(&e.0)).count();
        assert_eq!(orphans_left, 2, "exactly one orphan evicted: {t:?}");
    }

    /// Canary: restore the FIFO fallback and `insert` places the notice and `(1, 10, 0, 0)` is gone.
    #[test]
    fn a_full_table_of_live_notices_refuses_and_keeps_them_all() {
        let mut t: [ExitNote; 3] = [(1, 10, 0, 0), (2, 20, 0, 0), (3, 30, 0, 0)];
        let alive = alive_set(&[1, 2, 3, 4]);
        assert_eq!(insert(&mut t, (4, 40, 0, 0), &alive), Placed::Full);
        assert_eq!(t, [(1, 10, 0, 0), (2, 20, 0, 0), (3, 30, 0, 0)]);
    }

    #[test]
    fn a_burst_of_orphans_never_displaces_the_one_live_notice() {
        let mut t: [ExitNote; 4] = [(0, 0, 0, 0); 4];
        let alive = alive_set(&[1]);
        assert_eq!(insert(&mut t, (1, 10, 0, 0), &alive), Placed::Empty);
        for dead_parent in 100..120u32 {
            assert_ne!(insert(&mut t, (dead_parent, dead_parent + 1000, 0, 0), &alive), Placed::Full);
        }
        assert!(t.contains(&(1, 10, 0, 0)), "20 orphan insertions evicted the live notice: {t:?}");
    }

    #[test]
    fn purge_parent_drops_exactly_that_parents_notices() {
        let mut t: [ExitNote; 5] = [(1, 10, 0, 0), (2, 20, 0, 0), (1, 11, 3, 0), (0, 0, 0, 0), (3, 30, 0, 0)];
        assert_eq!(purge_parent(&mut t, 1), 2);
        assert_eq!(t, [(0, 0, 0, 0), (2, 20, 0, 0), (0, 0, 0, 0), (0, 0, 0, 0), (3, 30, 0, 0)]);
        assert_eq!(purge_parent(&mut t, 0), 0, "0 is the empty marker, never a parent");
        assert_eq!(purge_parent(&mut t, 9), 0);
    }

    /// Canary: make `admits` answer `true` and children keep being created while notices pile up, `insert` refuses, and the drop assertion fires.
    #[test]
    fn admission_keeps_a_task_table_sized_notice_table_from_ever_dropping() {
        const SLOTS: usize = 8;
        const PARENT: u32 = 1;
        let mut table = [(0u32, 0u32, 0i32, 0u32); SLOTS];
        let mut live: Vec<u32> = Vec::new();
        let mut next_tid = 2u32;
        let (mut exited, mut reaped, mut refused) = (0u32, 0u32, 0u32);
        let mut rng = 0x2545_F491_4F6C_DD1Du64;
        for _ in 0..20_000 {
            rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
            let notices = table.iter().filter(|e| e.0 != 0).count();
            // One slot is the parent's own.
            let free = SLOTS - 1 - live.len();
            match rng % 3 {
                0 => {
                    if free > 0 && admits(free, notices) {
                        live.push(next_tid);
                        next_tid += 1;
                    } else {
                        refused += 1;
                    }
                }
                1 => {
                    if let Some(child) = live.pop() {
                        exited += 1;
                        assert_ne!(insert(&mut table, (PARENT, child, 0, 0), |t| t == PARENT),
                                   Placed::Full, "a notice was dropped: {table:?}");
                    }
                }
                _ => {
                    if let Some(e) = table.iter_mut().find(|e| e.0 == PARENT) {
                        *e = (0, 0, 0, 0);
                        reaped += 1;
                    }
                }
            }
        }
        let left = table.iter().filter(|e| e.0 == PARENT).count() as u32;
        assert_eq!(reaped + left, exited, "every exit is reaped or still queued");
        assert!(refused > 0 && exited > 1000, "the model must exercise both edges");
    }
}
