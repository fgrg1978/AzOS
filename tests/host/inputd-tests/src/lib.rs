// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#[path = "../../../../userspace/services/inputd/src/focus.rs"]
pub mod focus;
#[path = "../../../../userspace/services/inputd/src/stream.rs"]
pub mod stream;

#[cfg(test)]
mod inputd {
    use crate::focus::*;
    use crate::stream::Stream;
    use azos_abi::cap::CapPerms;
    use azos_devif::input::*;
    use azos_devif::{outcome, InputClient, InputIdl};
    use azos_idl::{IdlError, MsgDesc, Transport, CAP_MODE_DUP};
    use azos_input_wire::event::*;
    use azos_rings::region::{RingHead, SharedMap, SpscRing};
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::rc::Rc;

    /// A zeroed page held for the rest of the process.
    fn page() -> SharedMap<'static> {
        #[repr(align(4096))]
        struct Page([u8; 4096]);
        let page = Box::leak(Box::new(Page([0; 4096])));
        // SAFETY: leaked, and only the atomics of its layout touch it.
        unsafe { SharedMap::from_mapping(page.0.as_mut_ptr() as usize, 4096) }.unwrap()
    }

    #[derive(Default)]
    struct FakeRing {
        words: Vec<u64>,
        cap: usize,
        closed: bool,
        /// The holder's copy was revoked and the region given back.
        revoked: bool,
        drops: u32,
    }

    #[derive(Default)]
    struct World {
        stream: VecDeque<u64>,
        /// A real ring in memory, read through the server's own `Stream`; the queue above is unused while set.
        wire: Option<Stream>,
        stream_drops: u32,
        /// Every event read is followed by another.
        endless: bool,
        now: u64,
        rings: Vec<FakeRing>,
        ring_cap: usize,
        /// Rings that may be live at once. 0 means no limit, as the Domain's frames allow.
        ring_limit: usize,
        no_ring: bool,
        no_warrant: bool,
        warrants: Vec<(u32, azos_abi::cap::HandleWord)>,
        revoked: Vec<azos_abi::cap::HandleWord>,
        sak: Vec<u64>,
        console: Vec<u8>,
        focus: Vec<u32>,
    }

    const RING_HANDLE0: azos_abi::cap::HandleWord = 100;
    const WARRANT_HANDLE0: azos_abi::cap::HandleWord = 500;
    const PAGE_HANDLE: azos_abi::cap::HandleWord = 900;

    #[derive(Clone, Default)]
    struct Fake(Rc<RefCell<World>>);

    impl Host for Fake {
        fn pop(&mut self) -> Option<u64> {
            let mut guard = self.0.borrow_mut();
            let w = &mut *guard;
            match w.wire.as_mut() {
                Some(s) => s.pop(),
                None => {
                    if w.endless {
                        w.stream.push_back(pack(EV_REL, REL_Y, 1));
                    }
                    w.stream.pop_front()
                }
            }
        }
        fn stream_drops(&mut self) -> u32 {
            let w = self.0.borrow();
            w.wire.as_ref().map_or(w.stream_drops, |s| s.drops())
        }
        fn now_ns(&mut self) -> u64 {
            self.0.borrow().now
        }
        fn make_ring(&mut self) -> Option<Ring> {
            let mut w = self.0.borrow_mut();
            // The Domain's frames: a ring is charged until nobody holds a copy.
            if w.no_ring || (w.ring_limit != 0 && w.rings.iter().filter(|r| !r.revoked).count() >= w.ring_limit) {
                return None;
            }
            let cap = w.ring_cap;
            let n = w.rings.len();
            w.rings.push(FakeRing { cap, ..FakeRing::default() });
            Some(Ring { handle: RING_HANDLE0 + n, at: SpscRing::new(page(), RING_SLOTS).unwrap() })
        }
        fn push(&mut self, ring: &Ring, word: u64) -> bool {
            let mut w = self.0.borrow_mut();
            let r = &mut w.rings[(ring.handle - RING_HANDLE0) as usize];
            assert!(!r.closed, "nothing is written to a ring after it is closed");
            if r.words.len() >= r.cap {
                r.drops += 1;
                return false;
            }
            r.words.push(word);
            true
        }
        fn note_loss(&mut self, ring: &Ring) {
            self.0.borrow_mut().rings[(ring.handle - RING_HANDLE0) as usize].drops += 1;
        }
        fn close_ring(&mut self, ring: &Ring) {
            self.0.borrow_mut().rings[(ring.handle - RING_HANDLE0) as usize].closed = true;
        }
        fn revoke_ring(&mut self, ring: &Ring) {
            self.0.borrow_mut().rings[(ring.handle - RING_HANDLE0) as usize].revoked = true;
        }
        fn derive_warrant(&mut self, generation: u32) -> Option<azos_abi::cap::HandleWord> {
            let mut w = self.0.borrow_mut();
            if w.no_warrant {
                return None;
            }
            let h = WARRANT_HANDLE0 + w.warrants.len();
            w.warrants.push((generation, h));
            Some(h)
        }
        fn revoke(&mut self, warrant: azos_abi::cap::HandleWord) {
            self.0.borrow_mut().revoked.push(warrant);
        }
        fn trusted_page(&mut self) -> Option<azos_abi::cap::HandleWord> {
            Some(PAGE_HANDLE)
        }
        fn note_sak(&mut self, now_ns: u64) {
            self.0.borrow_mut().sak.push(now_ns);
        }
        fn set_focus(&mut self, generation: u32) {
            self.0.borrow_mut().focus.push(generation);
        }
        fn log(&mut self, line: &[u8]) {
            self.0.borrow_mut().console.extend_from_slice(line);
        }
    }

    impl Fake {
        fn send(&self, evs: &[(u16, u16, u32)]) {
            let mut w = self.0.borrow_mut();
            for &(t, c, v) in evs {
                w.stream.push_back(pack(t, c, v));
            }
        }
        /// Events the drivers gave the console, when the focus word was 0. Marked.
        fn send_console(&self, evs: &[(u16, u16, u32)]) {
            let mut w = self.0.borrow_mut();
            for &(t, c, v) in evs {
                w.stream.push_back(pack(t, c, v) | STREAM_CONSOLE);
            }
        }
        /// The focus word as last written. 0 if the server never wrote it.
        fn word(&self) -> u32 {
            self.0.borrow().focus.last().copied().unwrap_or(0)
        }
        fn ring(&self, n: usize) -> Vec<(u16, u16, u32)> {
            self.0.borrow().rings[n].words.iter().map(|&w| unpack(w)).collect()
        }
        fn console(&self) -> String {
            String::from_utf8(self.0.borrow().console.clone()).unwrap()
        }
    }

    struct Loop {
        svc: RefCell<Service<Fake>>,
        badge: RefCell<u32>,
        last: RefCell<MsgDesc>,
    }

    impl Transport for &Loop {
        fn call(&self, msg: &mut MsgDesc) -> Result<(), IdlError> {
            let mut svc = self.svc.borrow_mut();
            svc.caller = *self.badge.borrow();
            let mut rep = MsgDesc::default();
            InputIdl::dispatch(&mut *svc, msg, &mut rep)?;
            *self.last.borrow_mut() = rep;
            *msg = rep;
            Ok(())
        }
    }

    /// `gated`: the chord closes the gate on every caller but the trusted badge. The caller starts as badge 3.
    fn lp(w: &Fake) -> Loop {
        lp_gated(w, true)
    }

    fn lp_gated(w: &Fake, gated: bool) -> Loop {
        lp_held(w, gated, 0)
    }

    fn lp_held(w: &Fake, gated: bool, hold_ms: u32) -> Loop {
        w.0.borrow_mut().ring_cap = 64;
        Loop { svc: RefCell::new(Service::new(w.clone(), gated, hold_ms)), badge: RefCell::new(3), last: RefCell::new(MsgDesc::default()) }
    }

    /// The status as the trusted surface reads it.
    fn seen(l: &Loop) -> Status {
        let was = l.badge.replace(TRUSTED_BADGE);
        let st = InputClient::new(l).status().unwrap().value;
        l.badge.replace(was);
        st
    }

    fn pump(l: &Loop) {
        while l.svc.borrow_mut().pump() {}
    }

    const CTRL: (u16, u16, u32) = (EV_KEY, KEY_LEFTCTRL, 1);
    const ALT: (u16, u16, u32) = (EV_KEY, KEY_LEFTALT, 1);
    const DEL: (u16, u16, u32) = (EV_KEY, KEY_DELETE, 1);
    const DEL_UP: (u16, u16, u32) = (EV_KEY, KEY_DELETE, 0);
    const A: (u16, u16, u32) = (EV_KEY, KEY_A, 1);

    /// The warrant is the call right alone, so the holder cannot hand the focus on. Its badge is the generation.
    /// **Canaries.** Lend the warrant with `WARRANT_RIGHTS | DUP`: the rights assertion goes red. Derive the warrant with a generation-less badge: `generation_of` goes red.
    #[test]
    fn a_grant_lends_the_warrant_and_the_ring_with_their_own_rights() {
        let w = Fake::default();
        let l = lp(&w);
        let lease = InputClient::new(&l).take_focus().unwrap();
        assert!(lease.is_ok());
        assert_eq!(lease.value.generation, 1);
        assert!(lease.value.warrant.get().is_some() && lease.value.ring.get().is_some());
        let rep = *l.last.borrow();
        assert_eq!(rep.n_caps, 2);
        let (warrant, ring) = (rep.caps[0], rep.caps[1]);
        assert_eq!((warrant.handle, warrant.mode), (WARRANT_HANDLE0 as u64, CAP_MODE_DUP));
        assert_eq!(warrant.rights, CapPerms::WRITE.bits() as u16, "the call right and nothing else");
        assert_eq!(WARRANT_RIGHTS, CapPerms::WRITE);
        assert_eq!((ring.handle, ring.mode), (RING_HANDLE0 as u64, CAP_MODE_DUP));
        assert_eq!(ring.rights, RING_RIGHTS.bits() as u16);
        assert_eq!(w.0.borrow().warrants, [(1, WARRANT_HANDLE0)]);
        assert_eq!(generation_of(warrant_badge(1)), Some(1));
        assert_eq!(generation_of(3), None, "a row's badge is no warrant");
        assert_eq!(l.svc.borrow().holder(), 1);
        assert!(w.console().contains("focus 0 -> 1 (moved)"), "{}", w.console());
    }

    /// Keys from before the grant are not replayed. Events with no holder are dropped, not queued.
    /// **Canary.** Deliver with no holder into a ring made earlier: the "nothing before the grant" assertion goes red.
    #[test]
    fn the_holder_gets_the_events_after_its_grant_in_order() {
        let w = Fake::default();
        let l = lp(&w);
        w.send(&[A, (EV_REL, REL_X, 5)]);
        pump(&l);
        let mut c = InputClient::new(&l);
        c.take_focus().unwrap();
        assert_eq!(w.ring(0), [], "nothing from before the grant");
        w.send(&[(EV_REL, REL_X, 7), A, (EV_KEY, KEY_A, 0), (EV_ABS, ABS_X, 100)]);
        pump(&l);
        assert_eq!(w.ring(0), [(EV_REL, REL_X, 7), A, (EV_KEY, KEY_A, 0), (EV_ABS, ABS_X, 100)]);
        assert_eq!(seen(&l).events, 6);
    }

    /// **Canaries.** Skip `host.revoke` in `drop_holder`: the revoked list goes red. Keep delivering to the old ring: the fake host panics on a write to a closed ring.
    #[test]
    fn the_second_grant_revokes_the_first_and_closes_its_ring() {
        let w = Fake::default();
        let l = lp(&w);
        let mut c = InputClient::new(&l);
        c.take_focus().unwrap();
        w.send(&[A]);
        pump(&l);
        let second = c.take_focus().unwrap();
        assert_eq!(second.value.generation, 2);
        {
            let wd = w.0.borrow();
            assert_eq!(wd.revoked, [WARRANT_HANDLE0], "the first warrant is revoked");
            assert!(wd.rings[0].closed && !wd.rings[1].closed);
        }
        w.send(&[(EV_KEY, KEY_A, 0)]);
        pump(&l);
        assert_eq!(w.ring(0), [A], "the old ring stopped where the focus moved");
        assert_eq!(w.ring(1), [(EV_KEY, KEY_A, 0)]);
        assert_eq!(l.svc.borrow().holder(), 2);
        assert!(w.console().contains("focus 1 -> 2 (moved)"));
    }

    /// Nothing of the old hold is revoked, and a ring made for the failed grant is given back.
    /// **Canary.** Drop the old holder before making the new ring: the holder and revoked assertions go red.
    #[test]
    fn a_grant_that_fails_leaves_the_focus_where_it_was() {
        let w = Fake::default();
        let l = lp(&w);
        let mut c = InputClient::new(&l);
        c.take_focus().unwrap();
        w.0.borrow_mut().no_ring = true;
        let r = c.take_focus().unwrap();
        assert_eq!(r.code, outcome::BUSY);
        assert_eq!(l.last.borrow().n_caps, 0, "nothing is lent on a refusal");
        w.0.borrow_mut().no_ring = false;
        w.0.borrow_mut().no_warrant = true;
        assert_eq!(c.take_focus().unwrap().code, outcome::BUSY);
        {
            let wd = w.0.borrow();
            assert!(wd.revoked.is_empty(), "the holder keeps its warrant");
            assert!(!wd.rings[0].closed, "and its ring");
            assert!(wd.rings[1].closed, "the ring made for the failed grant is given back");
        }
        assert_eq!(l.svc.borrow().holder(), 1);
        w.0.borrow_mut().no_warrant = false;
        assert_eq!(c.take_focus().unwrap().value.generation, 2, "a failed grant used no generation");
    }

    /// **Canary.** Accept any warrant badge in `release`: the stale-generation refusal goes red.
    #[test]
    fn release_needs_the_live_warrant() {
        let w = Fake::default();
        let l = lp(&w);
        let mut c = InputClient::new(&l);
        assert_eq!(c.release().unwrap().code, outcome::DENIED, "no holder at all");
        c.take_focus().unwrap();
        c.take_focus().unwrap();
        for badge in [3, 0, warrant_badge(1), warrant_badge(9)] {
            *l.badge.borrow_mut() = badge;
            assert_eq!(c.release().unwrap().code, outcome::DENIED, "badge {badge:#x}");
            assert_eq!(l.svc.borrow().holder(), 2);
        }
        assert_eq!(seen(&l).refused, 5);
        *l.badge.borrow_mut() = warrant_badge(2);
        assert!(c.release().unwrap().is_ok());
        assert_eq!(l.svc.borrow().holder(), 0);
        assert!(w.0.borrow().rings[1].closed && w.0.borrow().revoked.contains(&(WARRANT_HANDLE0 + 1)));
        assert!(w.console().contains("refused: no grant") && w.console().contains("released"));
        // Nobody holds the focus: an event is dropped, not queued for the next.
        w.send(&[A]);
        pump(&l);
        c.take_focus().unwrap();
        assert_eq!(w.ring(2), []);
    }

    /// Modifiers pass, because a chord is not known yet. The Delete press, repeat and release do not.
    /// **Canaries.** Skip `drop_holder` in `attention`: the holder and revoked assertions go red. Do not set `swallowing`: the new holder's ring receives the Delete repeat and release.
    #[test]
    fn the_attention_key_is_swallowed_and_takes_the_focus() {
        let w = Fake::default();
        w.0.borrow_mut().now = 1234;
        let l = lp(&w);
        let mut c = InputClient::new(&l);
        c.take_focus().unwrap();
        w.send(&[CTRL, ALT, DEL]);
        pump(&l);
        assert_eq!(w.ring(0), [CTRL, ALT], "the Delete of the chord never reached the holder");
        {
            let wd = w.0.borrow();
            assert!(wd.rings[0].closed);
            assert_eq!(wd.revoked, [WARRANT_HANDLE0]);
            assert_eq!(wd.sak, [1234]);
        }
        assert_eq!(l.svc.borrow().holder(), 0);
        assert_eq!(c.status().unwrap().value.sak, 1);
        assert!(w.console().contains("focus 1 -> 0 (trusted path)"), "{}", w.console());
        // The new holder is told the modifiers still down, not the Delete.
        *l.badge.borrow_mut() = TRUSTED_BADGE;
        let r = c.take_focus().unwrap();
        assert_eq!(r.value.generation, 2);
        w.send(&[(EV_KEY, KEY_DELETE, 2), DEL_UP, (EV_KEY, KEY_LEFTALT, 0), (EV_KEY, KEY_LEFTCTRL, 0)]);
        pump(&l);
        assert_eq!(w.ring(1), [CTRL, ALT, (EV_KEY, KEY_LEFTALT, 0), (EV_KEY, KEY_LEFTCTRL, 0)]);
        // After the release a lone Delete is ordinary, and either Ctrl with either Alt (AltGr) is the chord.
        w.send(&[DEL_UP, DEL]);
        pump(&l);
        assert_eq!(w.ring(1).last(), Some(&DEL));
        w.send(&[(EV_KEY, KEY_RIGHTCTRL, 1), (EV_KEY, KEY_RIGHTALT, 1), DEL]);
        pump(&l);
        assert_eq!(c.status().unwrap().value.sak, 2);
    }

    /// **Canaries.** Drop the `self.pending && !trusted` refusal in `take_focus`: the DENIED assertions go red. Never clear `pending`: the last plain grant is refused and the test goes red.
    #[test]
    fn after_the_attention_key_only_the_trusted_surface_takes_the_focus() {
        let w = Fake::default();
        let l = lp(&w);
        let mut c = InputClient::new(&l);
        let mut expected_refused = 0;
        for badge in [3, 0, 12, warrant_badge(1), warrant_badge(77)] {
            *l.badge.borrow_mut() = 3;
            let held = c.take_focus().unwrap().value.generation;
            w.send(&[CTRL, ALT, DEL]);
            pump(&l);
            assert_eq!(l.svc.borrow().holder(), 0, "the chord took the focus (badge {badge})");
            assert!(l.svc.borrow().pending(), "the chord closed the gate");
            assert_eq!(c.status().unwrap().value.pending, 1, "and the status says so");
            let (rings, warrants, revoked) = {
                let wd = w.0.borrow();
                (wd.rings.len(), wd.warrants.len(), wd.revoked.len())
            };
            *l.badge.borrow_mut() = badge;
            let again = c.take_focus().unwrap();
            assert_eq!(again.code, outcome::DENIED, "a plain caller (badge {badge}) is refused after the chord");
            expected_refused += 1;
            assert_eq!(l.svc.borrow().holder(), 0, "the focus stays with nobody");
            {
                let wd = w.0.borrow();
                assert_eq!((wd.rings.len(), wd.warrants.len(), wd.revoked.len()), (rings, warrants, revoked));
            }
            assert_eq!(seen(&l).refused, expected_refused);
            let newest = *l.svc.borrow().records().next().unwrap();
            assert_eq!((newest.reason, newest.from, newest.to), (reason::NO_GRANT, 0, 0), "recorded as a refusal, not a move");
            *l.badge.borrow_mut() = TRUSTED_BADGE;
            let t = c.take_focus().unwrap();
            assert!(t.is_ok(), "the trusted surface takes the focus after the chord");
            assert_eq!(t.value.generation, held + 1);
            assert!(!l.svc.borrow().pending());
            assert_eq!(c.status().unwrap().value.pending, 0, "the trusted surface's grant opened it");
            *l.badge.borrow_mut() = badge;
            let plain = c.take_focus().unwrap();
            assert!(plain.is_ok(), "the trusted surface opened the gate: badge {badge} may take the focus again");
            assert_eq!(plain.value.generation, held + 2);
            w.send(&[(EV_KEY, KEY_DELETE, 0), (EV_KEY, KEY_LEFTALT, 0), (EV_KEY, KEY_LEFTCTRL, 0)]);
            pump(&l);
        }
        assert_eq!(w.0.borrow().sak.len(), 5, "every chord was counted on the trusted page");
        assert_eq!(w.console().matches("(trusted path)").count(), 5);
        assert_eq!(w.console().matches("(refused: no grant)").count(), 5);
    }

    /// **Canary.** Clear `pending` before the grant is whole in `take_focus`: the plain caller after the failed trusted grant is granted and this goes red.
    #[test]
    fn a_failed_trusted_grant_leaves_the_gate_closed() {
        let w = Fake::default();
        let l = lp(&w);
        let mut c = InputClient::new(&l);
        c.take_focus().unwrap();
        w.send(&[CTRL, ALT, DEL]);
        pump(&l);
        w.send(&[DEL_UP, (EV_KEY, KEY_LEFTALT, 0), (EV_KEY, KEY_LEFTCTRL, 0)]);
        pump(&l);
        w.send(&[CTRL, ALT, DEL]);
        pump(&l);
        assert!(l.svc.borrow().pending(), "two chords, one closed gate");
        *l.badge.borrow_mut() = TRUSTED_BADGE;
        w.0.borrow_mut().no_ring = true;
        assert_eq!(c.take_focus().unwrap().code, outcome::BUSY);
        w.0.borrow_mut().no_ring = false;
        w.0.borrow_mut().no_warrant = true;
        assert_eq!(c.take_focus().unwrap().code, outcome::BUSY);
        w.0.borrow_mut().no_warrant = false;
        assert!(l.svc.borrow().pending(), "a grant that failed opens nothing");
        *l.badge.borrow_mut() = 3;
        assert_eq!(c.take_focus().unwrap().code, outcome::DENIED);
        *l.badge.borrow_mut() = TRUSTED_BADGE;
        assert!(c.take_focus().unwrap().is_ok());
        assert!(!l.svc.borrow().pending());
    }

    /// It releases only through its own warrant.
    /// **Canary.** Let `release` accept any badged caller: the first two assertions go red.
    #[test]
    fn the_trusted_badge_is_an_ordinary_caller_when_no_chord_is_pending() {
        let w = Fake::default();
        let l = lp(&w);
        let mut c = InputClient::new(&l);
        *l.badge.borrow_mut() = TRUSTED_BADGE;
        let lease = c.take_focus().unwrap();
        assert!(lease.is_ok() && !l.svc.borrow().pending());
        assert_eq!(c.release().unwrap().code, outcome::DENIED);
        *l.badge.borrow_mut() = 3;
        assert_eq!(c.release().unwrap().code, outcome::DENIED);
        *l.badge.borrow_mut() = warrant_badge(lease.value.generation);
        assert!(c.release().unwrap().is_ok());
        assert_eq!(l.svc.borrow().holder(), 0);
    }

    /// With no compositor row (`COMPOSITOR`) nobody holds the badge, so a closed gate could never be opened.
    /// **Canary.** Set `pending` whatever `gated` says: this goes red.
    #[test]
    fn without_a_trusted_surface_the_chord_only_revokes() {
        let w = Fake::default();
        let l = lp_gated(&w, false);
        let mut c = InputClient::new(&l);
        for badge in [3, 0, 12] {
            *l.badge.borrow_mut() = badge;
            let held = c.take_focus().unwrap().value.generation;
            w.send(&[CTRL, ALT, DEL]);
            pump(&l);
            assert_eq!(l.svc.borrow().holder(), 0);
            assert!(!l.svc.borrow().pending());
            let again = c.take_focus().unwrap();
            assert!(again.is_ok(), "badge {badge} takes it straight back");
            assert_eq!(again.value.generation, held + 1);
            w.send(&[(EV_KEY, KEY_DELETE, 0), (EV_KEY, KEY_LEFTALT, 0), (EV_KEY, KEY_LEFTCTRL, 0)]);
            pump(&l);
        }
        assert_eq!(seen(&l).refused, 0);
        assert_eq!(c.status().unwrap().value.pending, 0, "no trusted surface, no gate to be pending");
    }

    /// `pending` and `sak` share a word, so distinct values catch a swapped half.
    /// **Canary.** Swap `pending` and `sak` in `Status::put`: red.
    #[test]
    fn the_status_round_trips_on_the_wire() {
        use azos_idl::{Reader, Wire, Writer};
        let s = Status { holder: 1, grants: 2, sak: 3, events: u64::MAX - 5, lost: 4, refused: 5, pending: 1 };
        let mut msg = MsgDesc::default();
        s.put(&mut Writer::new(&mut msg));
        msg.n_words = <Status as Wire>::WORDS as u8;
        assert_eq!(Status::get(&mut Reader::new(&msg)), s);
        assert_eq!(<Status as Wire>::WORDS, 4);
    }

    /// The kernel stamps it on a calling grant with `EXEC` and not `READ`. A serving grant (`READ`) or a plain call right (`WRITE`) gets none.
    /// **Canary.** Give `TRUSTED_BADGE` the warrant bit: `generation_of` answers `Some` and this goes red.
    #[test]
    fn the_trusted_badge_is_no_warrant_and_no_row_badge() {
        assert_eq!(generation_of(TRUSTED_BADGE), None);
        assert_ne!(TRUSTED_BADGE, 0);
        assert_eq!(TRUSTED_BADGE & WARRANT_BADGE, 0);
        for g in [0, 1, 2, 77, !WARRANT_BADGE] {
            assert_ne!(warrant_badge(g), TRUSTED_BADGE, "generation {g}");
        }
        let (w, x, r) = (CapPerms::WRITE.bits(), CapPerms::EXEC.bits(), CapPerms::READ.bits());
        assert_eq!(grant_badge(w | x), Some(TRUSTED_BADGE));
        assert_eq!(grant_badge(x), Some(TRUSTED_BADGE));
        assert_eq!(grant_badge(w), None, "the plain call right is unbadged");
        assert_eq!(grant_badge(r | w), None, "the serving grant is unbadged");
        assert_eq!(grant_badge(r | w | x), None);
    }

    /// **Canary.** Test `CTRL | ALT` as `CTRL || ALT`: the first two lines go red.
    #[test]
    fn a_partial_chord_is_an_ordinary_key() {
        let w = Fake::default();
        let l = lp(&w);
        InputClient::new(&l).take_focus().unwrap();
        w.send(&[DEL, DEL_UP, CTRL, DEL, DEL_UP, (EV_KEY, KEY_LEFTCTRL, 0), ALT, DEL, DEL_UP, (EV_KEY, KEY_LEFTALT, 0)]);
        // Ctrl released before Alt, so the holds do not overlap.
        w.send(&[CTRL, (EV_KEY, KEY_LEFTCTRL, 0), ALT, DEL, DEL_UP, (EV_KEY, KEY_LEFTALT, 0)]);
        // A repeat (2) of a Delete whose press was before the modifiers is no chord. Only a press (1) completes one.
        w.send(&[(EV_KEY, KEY_DELETE, 2), CTRL, ALT, (EV_KEY, KEY_DELETE, 2)]);
        pump(&l);
        assert_eq!(l.svc.borrow().holder(), 1, "no chord, the focus stays");
        assert_eq!(w.0.borrow().sak.len(), 0);
        assert_eq!(w.ring(0).len(), 10 + 6 + 4, "every key was delivered");
    }

    /// **Canary.** Drop the replay loop in `take_focus`: the first assertion goes red.
    #[test]
    fn a_new_holder_is_told_what_is_down() {
        let w = Fake::default();
        let l = lp(&w);
        w.send(&[(EV_KEY, KEY_LEFTSHIFT, 1), (EV_KEY, BTN_LEFT, 1), (EV_KEY, KEY_RIGHTALT, 1), (EV_KEY, KEY_RIGHTALT, 0), A]);
        pump(&l);
        InputClient::new(&l).take_focus().unwrap();
        assert_eq!(w.ring(0), [(EV_KEY, KEY_LEFTSHIFT, 1), (EV_KEY, BTN_LEFT, 1)]);
    }

    /// **Canary.** Ignore `stream_drops`: the releases and the `lost` count go red.
    #[test]
    fn a_dropped_stream_event_releases_what_was_held() {
        let w = Fake::default();
        let l = lp(&w);
        let mut c = InputClient::new(&l);
        c.take_focus().unwrap();
        w.send(&[(EV_KEY, KEY_LEFTSHIFT, 1), (EV_KEY, BTN_RIGHT, 1)]);
        pump(&l);
        w.0.borrow_mut().stream_drops = 3;
        w.send(&[(EV_REL, REL_Y, 1)]);
        pump(&l);
        assert_eq!(
            w.ring(0),
            [(EV_KEY, KEY_LEFTSHIFT, 1), (EV_KEY, BTN_RIGHT, 1), (EV_REL, REL_Y, 1), (EV_KEY, KEY_LEFTSHIFT, 0), (EV_KEY, BTN_RIGHT, 0)]
        );
        assert_eq!(seen(&l).lost, 3);
        assert_eq!(w.0.borrow().rings[0].drops, 1, "the holder is told: a key it holds may have come up");
        c.take_focus().unwrap();
        assert_eq!(w.ring(1), []);
        pump(&l);
        assert_eq!(seen(&l).lost, 3);
    }

    /// **Canaries.** Ignore `push`'s `false` in `deliver`: the `lost` assertion goes red. Overwrite instead of refusing in the fake ring (the drop-oldest policy): the ring-content assertion goes red.
    #[test]
    fn a_full_holder_ring_drops_the_newest_and_counts() {
        let w = Fake::default();
        let l = lp(&w);
        w.0.borrow_mut().ring_cap = 3;
        let mut c = InputClient::new(&l);
        c.take_focus().unwrap();
        for i in 0..5 {
            w.send(&[(EV_REL, REL_X, i)]);
        }
        pump(&l);
        assert_eq!(w.ring(0), [(EV_REL, REL_X, 0), (EV_REL, REL_X, 1), (EV_REL, REL_X, 2)]);
        assert_eq!(w.0.borrow().rings[0].drops, 2);
        assert_eq!(seen(&l).lost, 2);
    }

    /// A program that reads the status in a loop learns nothing of what is typed for another one.
    #[test]
    fn plain_caller_counts_no_keys() {
        let w = Fake::default();
        let l = lp(&w);
        let g = InputClient::new(&l).take_focus().unwrap().value.generation;
        let before = InputClient::new(&l).status().unwrap().value;
        w.0.borrow_mut().stream_drops = 2;
        w.send(&[A, (EV_KEY, KEY_A, 0)]);
        pump(&l);
        assert_eq!(InputClient::new(&l).status().unwrap().value, before, "nothing moved for a plain caller");
        for (badge, sees) in [(TRUSTED_BADGE, true), (warrant_badge(g), true), (warrant_badge(g + 1), false), (0, false)] {
            l.badge.replace(badge);
            let st = InputClient::new(&l).status().unwrap().value;
            assert_eq!((st.events, st.lost), if sees { (2, 2) } else { (0, 0) }, "badge {badge:#x}");
        }
    }

    /// Nor when the user moves from one program to another. The holder reads its own grant, everybody the chord.
    #[test]
    fn plain_caller_sees_no_moves() {
        let w = Fake::default();
        let l = lp(&w);
        let read = |badge| {
            l.badge.replace(badge);
            InputClient::new(&l).status().unwrap().value
        };
        let before = read(3);
        assert_eq!(before, Status::default());
        for g in 1..=3 {
            l.badge.replace(4);
            assert_eq!(InputClient::new(&l).take_focus().unwrap().value.generation, g);
            assert_eq!(InputClient::new(&l).release().unwrap().code, outcome::DENIED);
            assert_eq!(read(3), before);
            assert_eq!(read(warrant_badge(g + 1)), before, "a warrant that is not the holder's");
            for badge in [warrant_badge(g), TRUSTED_BADGE] {
                let st = read(badge);
                assert_eq!((st.holder, st.grants, st.refused), (g, g, g), "badge {badge:#x}");
            }
        }
        w.send(&[CTRL, ALT, DEL]);
        pump(&l);
        assert_eq!(read(3), Status { sak: 1, pending: 1, ..Status::default() });
    }

    /// A device that is read no faster than it sends does not hold the caller, and what was queued at the call is still the
    /// old holder's.
    #[test]
    fn busy_stream_ends_the_drain() {
        let w = Fake::default();
        let l = lp(&w);
        w.0.borrow_mut().ring_cap = 4 * STREAM_CAP as usize;
        let mut c = InputClient::new(&l);
        c.take_focus().unwrap();
        w.0.borrow_mut().endless = true;
        let queued: Vec<_> = (0..STREAM_CAP).map(|i| (EV_REL, REL_X, i)).collect();
        w.send(&queued);
        assert!(c.take_focus().unwrap().is_ok());
        w.0.borrow_mut().endless = false;
        assert_eq!(w.ring(0)[..queued.len()], queued[..]);
        assert!(w.ring(0).len() <= queued.len() + 2 * BATCH);
    }

    /// **Canary.** Lend the page with `WRITE`: the rights assertion goes red.
    #[test]
    fn the_trusted_page_is_lent_read_only() {
        let w = Fake::default();
        let l = lp(&w);
        let r = InputClient::new(&l).trusted().unwrap();
        assert!(r.is_ok() && r.value.page.get().is_some());
        let rep = *l.last.borrow();
        assert_eq!((rep.caps[0].handle, rep.caps[0].mode), (PAGE_HANDLE as u64, CAP_MODE_DUP));
        assert_eq!(rep.caps[0].rights, PAGE_RIGHTS.bits() as u16);
    }

    /// **Canaries.** Do not advance `made` in `record`: the length and the newest-first assertions go red. Index `records` without the modulus in `record`: the test panics past [`RECORDS_KEPT`].
    #[test]
    fn the_decision_record_keeps_the_newest() {
        let w = Fake::default();
        let l = lp(&w);
        let mut c = InputClient::new(&l);
        for _ in 0..RECORDS_KEPT + 2 {
            c.take_focus().unwrap();
        }
        let svc = l.svc.borrow();
        let r: Vec<Record> = svc.records().copied().collect();
        assert_eq!(r.len(), RECORDS_KEPT);
        assert_eq!((r[0].from, r[0].to, r[0].reason), (RECORDS_KEPT as u32 + 1, RECORDS_KEPT as u32 + 2, reason::MOVED));
        assert_eq!((r[1].from, r[1].to), (RECORDS_KEPT as u32, RECORDS_KEPT as u32 + 1));
    }

    /// **Canaries.** Skip the drain loop in `attach`: the backlog reaches the first holder and the ring assertion goes red. Skip the `drops_seen` assignment: the first `pump` charges the 40 old drops and the `lost` assertion goes red.
    #[test]
    fn attach_drops_the_backlog_and_the_old_drop_count() {
        let w = Fake::default();
        w.send(&[A, (EV_REL, REL_X, 1)]);
        w.0.borrow_mut().stream_drops = 40;
        let l = lp(&w);
        l.svc.borrow_mut().attach();
        InputClient::new(&l).take_focus().unwrap();
        pump(&l);
        // Ring 0 is the reserve `attach` made; ring 1 is the holder's.
        assert_eq!(w.ring(1), []);
        assert_eq!(seen(&l).lost, 0);
    }

    /// The close word and the drop counter share the head line and must not collide.
    /// Mutant `input-closed-reason-open`. **Canaries.** Give `CLOSED_OFF` the value of `DROPS_OFF`: the "a drop is not a close" assertion goes red. Give `SAK_AT_OFF` the value of `SAK_COUNT_OFF`: the count/time assertion goes red.
    #[test]
    fn the_ring_and_page_words_read_back() {
        let map = page();
        let ring: RingHead<'_> = map.words().unwrap();
        assert!(!EventRing::closed(ring));
        EventRing::drop_one(ring);
        EventRing::drop_one(ring);
        assert_eq!(EventRing::drops(ring), 2);
        assert!(!EventRing::closed(ring), "a drop is not a close");
        EventRing::close(ring);
        assert!(EventRing::closed(ring));
        assert_eq!(EventRing::drops(ring), 2);
        use azos_abi::reserved::{CLOSED_EXPIRED, CLOSED_LINK_CUT, CLOSED_WITHDRAWN};
        for why in [CLOSED_LINK_CUT, CLOSED_WITHDRAWN, CLOSED_EXPIRED] {
            ring.word::<std::sync::atomic::AtomicU32, 8>().store(why, std::sync::atomic::Ordering::SeqCst);
            assert!(EventRing::closed(ring), "closed, reason {why}");
        }
        let head: TrustedHead<'_> = map.words().unwrap();
        assert_eq!(TrustedPage::count(head), 0);
        TrustedPage::record(head, 77);
        TrustedPage::record(head, 99);
        assert_eq!((TrustedPage::count(head), TrustedPage::at_ns(head)), (2, 99));
        assert!(RING_SLOTS.is_power_of_two());
    }

    /// Holder to holder never passes through the console (0).
    /// **Canary.** Install the new holder after dropping the old one through `drop_holder` (which hands the keyboard to the console): the history shows a 0 between 1 and 2 and the assertion goes red.
    #[test]
    fn the_focus_word_follows_every_move_of_the_focus() {
        let w = Fake::default();
        let l = lp_gated(&w, false);
        l.svc.borrow_mut().attach();
        assert_eq!(w.0.borrow().focus, [0], "a server that starts gives the keyboard to the console");
        let mut c = InputClient::new(&l);
        let g1 = c.take_focus().unwrap().value.generation;
        assert_eq!(w.word(), g1);
        let g2 = c.take_focus().unwrap().value.generation;
        assert_eq!(w.0.borrow().focus, [0, g1, g2], "holder to holder, never through the console");
        *l.badge.borrow_mut() = warrant_badge(g2);
        assert!(InputClient::new(&l).release().unwrap().is_ok());
        assert_eq!(w.word(), 0);
        *l.badge.borrow_mut() = 3;
        let g3 = InputClient::new(&l).take_focus().unwrap().value.generation;
        assert_eq!(w.word(), g3);
        w.send(&[CTRL, ALT, DEL, DEL_UP]);
        pump(&l);
        assert_eq!(l.svc.borrow().holder(), 0);
        assert_eq!(w.word(), 0, "the chord gives the keyboard back to the console");
    }

    /// Marked modifiers still count, so the chord is seen from them.
    /// **Canary.** Deliver whatever the mark says (`if !console` removed): the holder's ring gets the console's `a` and the assertion goes red.
    #[test]
    fn an_event_the_console_was_given_reaches_no_holder() {
        let w = Fake::default();
        let l = lp_gated(&w, false);
        let g = InputClient::new(&l).take_focus().unwrap().value.generation;
        assert!(g != 0);
        w.send_console(&[A, (EV_KEY, KEY_A, 0)]);
        w.send(&[(EV_KEY, KEY_SPACE, 1)]);
        pump(&l);
        assert_eq!(w.ring(0), [(EV_KEY, KEY_SPACE, 1)], "the console's key is not the holder's too");
        w.send_console(&[CTRL, ALT]);
        w.send(&[DEL]);
        pump(&l);
        assert_eq!(l.svc.borrow().holder(), 0);
        assert_eq!(w.0.borrow().sak.len(), 1);
    }

    /// **Canary.** Drop the drain at the top of `take_focus`: the second ring gets the first holder's `a`.
    #[test]
    fn a_grant_hands_the_old_holder_what_the_stream_had_for_it() {
        let w = Fake::default();
        let l = lp_gated(&w, false);
        let mut c = InputClient::new(&l);
        assert!(c.take_focus().unwrap().is_ok());
        w.send(&[A, (EV_KEY, KEY_A, 0)]);
        assert!(c.take_focus().unwrap().is_ok());
        assert_eq!(w.ring(0), [A, (EV_KEY, KEY_A, 0)], "the first holder's keys");
        assert!(w.ring(1).is_empty(), "and none of them in the second ring");
    }

    /// The hand-on grant does not take the keyboard. A trusted grant with the gate open does.
    /// **Canary.** Write the word for every grant: the word is the trusted grant's generation and the assertion goes red.
    #[test]
    fn the_trusted_hand_on_leaves_the_keyboard_with_the_console() {
        let w = Fake::default();
        let l = lp(&w);
        let g = InputClient::new(&l).take_focus().unwrap().value.generation;
        assert_eq!(w.word(), g);
        w.send(&[CTRL, ALT, DEL]);
        pump(&l);
        assert!(l.svc.borrow().pending());
        assert_eq!(w.word(), 0);
        *l.badge.borrow_mut() = TRUSTED_BADGE;
        let t = InputClient::new(&l).take_focus().unwrap().value.generation;
        assert_eq!(l.svc.borrow().holder(), t, "the trusted surface holds the grant");
        assert_eq!(w.word(), 0, "and the keyboard is still the console's");
        *l.badge.borrow_mut() = warrant_badge(t);
        assert!(InputClient::new(&l).release().unwrap().is_ok());
        assert_eq!(w.word(), 0);
        *l.badge.borrow_mut() = TRUSTED_BADGE;
        let t2 = InputClient::new(&l).take_focus().unwrap().value.generation;
        assert_eq!(w.word(), t2);
    }

    /// Every retired ring is revoked, so a hundred grants stay inside a Domain that holds four rings.
    /// **Canary.** Skip the revoke of the ring in `retire_ring`: the live rings reach the limit and a grant is refused `BUSY`.
    #[test]
    fn a_client_that_hoards_its_rings_cannot_exhaust_the_servers() {
        let w = Fake::default();
        w.0.borrow_mut().ring_limit = 4;
        let l = lp(&w);
        l.svc.borrow_mut().attach();
        let mut c = InputClient::new(&l);
        for i in 0..100 {
            let r = c.take_focus().unwrap();
            assert!(r.is_ok(), "grant {i}: {}", r.code);
        }
        let live = w.0.borrow().rings.iter().filter(|r| !r.revoked).count();
        assert!(live <= 3, "the holder's, the reserve and at most the one being replaced: {live}");
        assert_eq!(l.svc.borrow().holder(), 100);
    }

    /// The reserve made when the server started is what lets the trusted surface open the gate.
    /// **Canary.** Do not fall back on the reserve for the trusted caller: its grant is refused `BUSY` and the gate stays closed.
    #[test]
    fn the_trusted_surface_can_open_the_gate_when_the_plain_callers_took_every_frame() {
        let w = Fake::default();
        let l = lp(&w);
        l.svc.borrow_mut().attach();
        w.send(&[CTRL, ALT, DEL]);
        pump(&l);
        assert!(l.svc.borrow().pending());
        w.0.borrow_mut().no_ring = true;
        *l.badge.borrow_mut() = 3;
        assert_eq!(InputClient::new(&l).take_focus().unwrap().code, outcome::DENIED, "the gate is closed to a plain caller");
        *l.badge.borrow_mut() = TRUSTED_BADGE;
        let r = InputClient::new(&l).take_focus().unwrap();
        assert!(r.is_ok(), "the reserve opens the gate: {}", r.code);
        assert!(!l.svc.borrow().pending());
        *l.badge.borrow_mut() = 3;
        assert_eq!(InputClient::new(&l).take_focus().unwrap().code, outcome::BUSY, "a plain caller has no reserve");
    }

    /// The trusted surface is not held back.
    /// **Canary.** Ignore the hold in `take_focus`: the second caller takes the focus inside the hold and the first block goes red.
    #[test]
    fn a_holder_keeps_the_focus_for_its_hold_against_a_plain_caller() {
        let w = Fake::default();
        let l = lp_held(&w, true, 1000);
        w.0.borrow_mut().now = 5_000_000;
        let first = InputClient::new(&l).take_focus().unwrap().value.generation;
        w.0.borrow_mut().now += 999_000_000;
        let r = InputClient::new(&l).take_focus().unwrap();
        assert_eq!(r.code, outcome::DENIED, "inside the hold");
        assert_eq!(l.svc.borrow().holder(), first);
        assert!(!w.0.borrow().rings[0].closed, "the holder's ring is still open");
        let rec = *l.svc.borrow().records().next().unwrap();
        assert_eq!((rec.reason, rec.from, rec.to), (reason::NO_GRANT, first, first));
        *l.badge.borrow_mut() = TRUSTED_BADGE;
        assert!(InputClient::new(&l).take_focus().unwrap().is_ok());
        *l.badge.borrow_mut() = 3;
        let t = l.svc.borrow().holder();
        w.0.borrow_mut().now += 1_001_000_000;
        let r = InputClient::new(&l).take_focus().unwrap();
        assert!(r.is_ok(), "after the hold: {}", r.code);
        assert_ne!(l.svc.borrow().holder(), t);
        assert!(w.0.borrow().rings[1].closed, "and the previous holder's ring is closed");
    }

    #[test]
    fn without_a_hold_a_plain_caller_takes_the_focus_at_once() {
        let w = Fake::default();
        let l = lp_held(&w, true, 0);
        let mut c = InputClient::new(&l);
        let a = c.take_focus().unwrap().value.generation;
        let b = c.take_focus().unwrap().value.generation;
        assert_ne!(a, b);
        assert_eq!(l.svc.borrow().holder(), b);
        assert!(w.0.borrow().rings[0].closed);
    }

    /// A zeroed, initialized focus page held for the rest of the process, read as the server reads it.
    fn live_stream() -> Stream {
        let s = Stream::new(page()).unwrap();
        s.ring.init();
        s
    }

    fn store<const OFF: usize>(ring: RingHead<'_>, v: u32) {
        ring.word::<std::sync::atomic::AtomicU32, OFF>().store(v, std::sync::atomic::Ordering::SeqCst);
    }

    fn load<const OFF: usize>(ring: RingHead<'_>) -> u32 {
        ring.word::<std::sync::atomic::AtomicU32, OFF>().load(std::sync::atomic::Ordering::SeqCst)
    }

    /// A head or a tail written by anyone but the drivers can say anything. The
    /// server never reads past one capacity of it, and counts the skip as a drop.
    /// **Canary.** Take `len()` on trust in `Stream::pop`: red.
    #[test]
    fn hostile_head_tail_are_clamped() {
        use azos_rings::region::{RING_HEAD, RING_TAIL};
        let mut s = live_stream();
        let base = s.ring.head();
        for i in 0..STREAM_CAP {
            assert!(s.ring.try_push(pack(EV_KEY, KEY_A, i)) != azos_rings::region::RingStep::Blocked);
        }
        for i in 0..STREAM_CAP {
            assert_eq!(s.pop(), Some(pack(EV_KEY, KEY_A, i)), "a full ring is legitimate: slot {i}");
        }
        assert_eq!((s.pop(), s.drops()), (None, 0), "drained, nothing skipped");

        // The head far ahead of the tail.
        let tail = load::<RING_TAIL>(base);
        store::<RING_HEAD>(base, tail.wrapping_add(STREAM_CAP + 1));
        assert_eq!(s.pop(), None, "one more than a ring holds is not a fill");
        assert_eq!(s.ring.len(), 0, "the tail went to the head");
        assert_eq!(s.drops(), 1, "and the skip is a drop");

        // The tail ahead of the head: the wrapping fill is huge.
        store::<RING_TAIL>(base, load::<RING_HEAD>(base).wrapping_add(5));
        assert_eq!(s.pop(), None);
        assert_eq!(s.ring.len(), 0);
        assert_eq!(s.drops(), 2);

        // The ring works after both.
        assert!(s.ring.try_push(pack(EV_KEY, KEY_A, 9)) != azos_rings::region::RingStep::Blocked);
        assert_eq!(s.pop(), Some(pack(EV_KEY, KEY_A, 9)));
        assert_eq!(s.drops(), 2);
    }

    /// A page of Ctrl, Alt, Delete under a head no driver wrote is no chord:
    /// nothing is counted, nobody loses the focus. The same words under an honest head are.
    /// **Canary.** Take `len()` on trust in `Stream::pop`: red.
    #[test]
    fn a_forged_sak_is_ignored() {
        use azos_rings::region::{RING_HEAD, RING_TAIL};
        let chord = [CTRL, ALT, DEL, DEL_UP];
        let fill = |s: &Stream| {
            for i in 0..STREAM_CAP as usize {
                let (t, c, v) = chord[i % chord.len()];
                assert!(s.ring.try_push(pack(t, c, v)) != azos_rings::region::RingStep::Blocked);
            }
        };

        let honest = live_stream();
        fill(&honest);
        let w = Fake::default();
        w.0.borrow_mut().wire = Some(honest);
        let l = lp(&w);
        pump(&l);
        assert!(!w.0.borrow().sak.is_empty(), "the chord under an honest head is counted");

        let forged = live_stream();
        fill(&forged);
        let base = forged.ring.head();
        store::<RING_HEAD>(base, load::<RING_HEAD>(base).wrapping_add(1000));
        let w = Fake::default();
        w.0.borrow_mut().wire = Some(forged);
        let l = lp(&w);
        pump(&l);
        assert_eq!(w.0.borrow().sak.len(), 0, "a forged head makes no chord");
        assert_eq!(load::<RING_TAIL>(base), load::<RING_HEAD>(base), "the forged span was skipped, not read");
    }
}
