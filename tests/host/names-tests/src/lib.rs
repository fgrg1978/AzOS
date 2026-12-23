// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `#[path]` pulls in the namesd service, so the code under test is the one `NAMESD.ELF` is built from. The stub is loopback, so the wire form is what is checked.

#[path = "../../../../userspace/services/namesd/src/service.rs"]
pub mod service;

#[cfg(test)]
mod namesd {
    use crate::service::{Host, Refusal, Service, Why, LENT_RIGHTS, REFUSALS_KEPT};
    use azos_abi::cap::CapPerms;
    use azos_idl::{CAP_MODE_DUP, MSG_VERSION};
    use azos_names::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    #[derive(Default)]
    struct World {
        view: Vec<u8>,
        handles: Vec<(u32, azos_abi::cap::HandleWord)>,
        console: Vec<u8>,
        view_reads: u32,
        now: u64,
    }

    #[derive(Clone, Default)]
    struct Fake(Rc<RefCell<World>>);

    /// `export <name> <index> <server or ->`, or `allow <badge> <name>`.
    fn lines(view: &[u8]) -> impl Iterator<Item = Vec<&[u8]>> {
        view.split(|&c| c == b'\n').map(|l| l.split(|&c| c == b' ').filter(|w| !w.is_empty()).collect())
    }

    fn num(w: &[u8]) -> Option<u32> {
        std::str::from_utf8(w).ok()?.parse().ok()
    }

    impl Host for Fake {
        fn imports(&mut self, badge: u32, name: &[u8]) -> bool {
            let mut w = self.0.borrow_mut();
            w.view_reads += 1;
            let found = lines(&w.view).any(|l| l.len() == 3 && l[0] == b"allow" && num(l[1]) == Some(badge) && l[2] == name);
            found
        }
        fn export(&mut self, name: &[u8], server: &mut [u8; NAME_MAX]) -> Option<(u32, usize)> {
            let w = self.0.borrow();
            let found = lines(&w.view).find_map(|l| {
                if l.len() != 4 || l[0] != b"export" || l[1] != name {
                    return None;
                }
                let s: &[u8] = if l[3] == b"-" { b"" } else { l[3] };
                server[..s.len()].copy_from_slice(s);
                Some((num(l[2])?, s.len()))
            });
            found
        }
        fn handle(&mut self, index: u32) -> Option<azos_abi::cap::HandleWord> {
            self.0.borrow().handles.iter().find(|(i, _)| *i == index).map(|(_, h)| *h)
        }
        fn log(&mut self, line: &[u8]) {
            self.0.borrow_mut().console.extend_from_slice(line);
        }
        fn now_ns(&mut self) -> u64 {
            self.0.borrow().now
        }
    }

    const VIEW: &str = "export term 1 TERMD.ELF\nexport log 3 -\nallow 7 term\nallow 9 log\n";

    fn world() -> Fake {
        let f = Fake::default();
        f.0.borrow_mut().view = VIEW.as_bytes().to_vec();
        f.0.borrow_mut().handles = vec![(1, 0x1111), (3, 0x3333)];
        f
    }

    struct Loop {
        svc: RefCell<Service<Fake>>,
        badge: u32,
        last: RefCell<MsgDesc>,
    }

    impl Transport for &Loop {
        fn call(&self, msg: &mut MsgDesc) -> Result<(), IdlError> {
            let mut svc = self.svc.borrow_mut();
            svc.caller = self.badge;
            let mut rep = MsgDesc::default();
            NamesIdl::dispatch(&mut *svc, msg, &mut rep)?;
            *self.last.borrow_mut() = rep;
            *msg = rep;
            Ok(())
        }
    }

    fn lp(badge: u32, w: &Fake) -> Loop {
        lp_ttl(badge, w, 0)
    }

    fn lp_ttl(badge: u32, w: &Fake, ttl_ns: u64) -> Loop {
        Loop { svc: RefCell::new(Service::new(w.clone(), ttl_ns)), badge, last: RefCell::new(MsgDesc::default()) }
    }

    fn name(n: &str) -> PackedName {
        pack_name(n.as_bytes()).unwrap()
    }

    /// Canaries. Skip the `allowed` check in `decide`: row 8's lookup is lent too. Look the handle up at the wrong index: the handle assertion goes red.
    #[test]
    fn an_allowed_lookup_is_lent_as_a_dup_entry() {
        let w = world();
        let l = lp(7, &w);
        let mut c = NamesClient::new(&l);
        let got = c.lookup(name("term")).unwrap();
        assert!(got.get().is_some());
        let rep = *l.last.borrow();
        assert_eq!(rep.n_caps, 1);
        assert_eq!(rep.caps[0].handle, 0x1111, "the server's handle for the `term` endpoint");
        assert_eq!(rep.caps[0].mode, CAP_MODE_DUP, "a copy; the server keeps its own");
        assert_eq!(l.svc.borrow().refused, 0, "an allowed lookup records nothing");
        assert_eq!(rep.version, MSG_VERSION);
    }

    /// Canaries. Drop `self.refuse(..)` from the `NotImported` arm: the count and the console line go red. Return `Lent::dup` on refusal: the entry assertion goes red.
    #[test]
    fn a_refused_lookup_lends_nothing_and_is_recorded() {
        let w = world();

        let l = lp(8, &w);
        let got = NamesClient::new(&l).lookup(name("term")).unwrap();
        assert_eq!(got.get(), None);
        assert_eq!(l.last.borrow().n_caps, 0, "no capability entry crossed");
        let svc = l.svc.borrow();
        assert_eq!(svc.refused, 1);
        let r: Vec<Refusal> = svc.refusals().copied().collect();
        assert_eq!(r.len(), 1);
        assert_eq!((r[0].badge, r[0].op, r[0].why), (8, 1, Why::NotImported));
        assert_eq!(&r[0].name[..r[0].name_len as usize], b"term");
        drop(svc);
        let console = String::from_utf8(w.0.borrow().console.clone()).unwrap();
        assert!(console.contains("REFUSED lookup badge=8 name=term (not-imported)"), "{console}");

        // Nothing is held for index 3: NotHeld, still no entry.
        w.0.borrow_mut().handles.retain(|(i, _)| *i != 3);
        let l = lp(9, &w);
        assert_eq!(NamesClient::new(&l).lookup(name("log")).unwrap().get(), None);
        assert_eq!(l.svc.borrow().refusals().next().unwrap().why, Why::NotHeld);

        w.0.borrow_mut().view = b"allow 7 term\n".to_vec();
        let l = lp(7, &w);
        assert_eq!(NamesClient::new(&l).lookup(name("term")).unwrap().get(), None);
        assert_eq!(l.svc.borrow().refusals().next().unwrap().why, Why::NotHeld);

        w.0.borrow_mut().view = VIEW.as_bytes().to_vec();
        let l = lp(0, &w);
        assert_eq!(NamesClient::new(&l).lookup(name("term")).unwrap().get(), None);
        assert_eq!(l.svc.borrow().refusals().next().unwrap().why, Why::Unidentified);

        let l = lp(7, &w);
        assert_eq!(NamesClient::new(&l).lookup([0; 3]).unwrap().get(), None);
        assert_eq!(l.svc.borrow().refusals().next().unwrap().why, Why::Malformed);
    }

    /// Canary (`names-slash-canary`): `decide` lets such a name through and the lookup is lent. The slash would read another node of the kernel's view.
    #[test]
    fn a_name_with_a_slash_is_refused() {
        let w = world();
        w.0.borrow_mut().view = b"export a/b 5 -\nallow 7 a/b\n".to_vec();
        w.0.borrow_mut().handles = vec![(5, 0x5555)];
        let l = lp(7, &w);
        assert_eq!(NamesClient::new(&l).lookup(name("a/b")).unwrap().get(), None);
        assert_eq!(l.last.borrow().n_caps, 0);
        assert_eq!(l.svc.borrow().refusals().next().unwrap().why, Why::Malformed);
        assert_eq!(NamesClient::new(&l).who_serves(name("a/b")).unwrap(), [0; 3]);
    }

    #[test]
    fn the_refusal_ring_keeps_the_newest_and_the_count_keeps_going() {
        let w = world();
        let l = lp(8, &w);
        let mut c = NamesClient::new(&l);
        for i in 0..REFUSALS_KEPT + 3 {
            let n = format!("n{i}");
            let _ = c.lookup(name(&n)).unwrap();
        }
        let svc = l.svc.borrow();
        assert_eq!(svc.refused as usize, REFUSALS_KEPT + 3);
        let newest = svc.refusals().next().unwrap();
        assert_eq!(&newest.name[..newest.name_len as usize], format!("n{}", REFUSALS_KEPT + 2).as_bytes());
        assert_eq!(svc.refusals().count(), REFUSALS_KEPT);
    }

    /// Canaries. `LENT_RIGHTS = RW | DUP`: both inequalities go red. `Lent::dup(h, 0)`: the non-zero assertion goes red.
    #[test]
    fn the_lent_capability_is_attenuated_to_the_call_right() {
        let w = world();
        let l = lp(7, &w);
        let _ = NamesClient::new(&l).lookup(name("term")).unwrap();
        let rights = CapPerms::from_bits_truncate(l.last.borrow().caps[0].rights as u8);
        assert_ne!(l.last.borrow().caps[0].rights, 0, "the kernel refuses 0 rights");
        assert_eq!(rights, CapPerms::WRITE);
        assert!(!rights.contains(CapPerms::DUP), "the borrower must not be able to gift it");
        assert!(!rights.contains(CapPerms::READ), "a borrower is not the server");
        assert_eq!(LENT_RIGHTS, CapPerms::WRITE);
    }

    /// Canary. Skip the `allowed` check: row 8 learns who serves `term`.
    #[test]
    fn who_serves_answers_the_row_and_only_the_row() {
        let w = world();
        let l = lp(7, &w);
        let mut c = NamesClient::new(&l);
        let mut b = [0u8; NAME_MAX];
        let r = c.who_serves(name("term")).unwrap();
        let n = unpack_name(&r, &mut b);
        assert_eq!(&b[..n], b"TERMD.ELF");
        assert_eq!(l.svc.borrow().refused, 0);

        let l9 = lp(9, &w);
        assert_eq!(NamesClient::new(&l9).who_serves(name("log")).unwrap(), [0; 3]);
        assert_eq!(l9.svc.borrow().refused, 0);

        let l8 = lp(8, &w);
        assert_eq!(NamesClient::new(&l8).who_serves(name("term")).unwrap(), [0; 3]);
        let svc = l8.svc.borrow();
        let r = svc.refusals().next().unwrap();
        assert_eq!((r.op, r.why), (2, Why::NotImported));
    }

    /// Canaries. Drop `until` in `lookup`: the stamped assertion reads 0. Stamp `ttl` instead of `now + ttl`: the equality goes red. Stamp when `ttl` is 0: the last assertion goes red.
    #[test]
    fn a_lookup_is_stamped_with_now_plus_the_lifetime() {
        let w = world();
        w.0.borrow_mut().now = 10_000_000_000;
        let l = lp_ttl(7, &w, 600_000_000_000);
        let got = NamesClient::new(&l).lookup(name("term")).unwrap();
        assert!(got.get().is_some());
        assert_eq!(l.last.borrow().caps[0].expiry_ns, 610_000_000_000);

        let l = lp_ttl(7, &w, 0);
        let _ = NamesClient::new(&l).lookup(name("term")).unwrap();
        assert_eq!(l.last.borrow().caps[0].expiry_ns, 0, "no lifetime, no deadline of the lease's own");
    }

    /// A handle answers until its deadline, then the call is `Refused`.
    struct Kernel {
        svc: RefCell<Service<Fake>>,
        world: Fake,
        leases: RefCell<Vec<(azos_abi::cap::HandleWord, u64)>>,
        closed: RefCell<Vec<azos_abi::cap::HandleWord>>,
        next: std::cell::Cell<azos_abi::cap::HandleWord>,
        ttl_ns: u64,
    }

    const NAMES_H: azos_abi::cap::HandleWord = 0x77;

    impl azos_names::Call for &Kernel {
        fn call(&self, handle: azos_abi::cap::HandleWord, msg: &mut MsgDesc) -> isize {
            let now = self.world.0.borrow().now;
            if handle == NAMES_H {
                let mut svc = self.svc.borrow_mut();
                svc.caller = 7;
                let mut rep = MsgDesc::default();
                if NamesIdl::dispatch(&mut *svc, msg, &mut rep).is_err() {
                    return -22;
                }
                if rep.n_caps == 1 {
                    let h = self.next.get();
                    self.next.set(h + 1);
                    let dl = rep.caps[0].expiry_ns;
                    self.leases.borrow_mut().push((h, dl));
                    rep.caps[0].handle = h as u64;
                }
                *msg = rep;
                return 0;
            }
            match self.leases.borrow().iter().find(|(h, _)| *h == handle) {
                Some((_, dl)) if *dl == 0 || now < *dl && !self.closed.borrow().contains(&handle) => {
                    msg.n_words = 1;
                    msg.words[0] = 0;
                    0
                }
                _ => -1,
            }
        }
        fn close(&self, handle: azos_abi::cap::HandleWord) {
            self.closed.borrow_mut().push(handle);
        }
    }

    fn kernel(ttl_ns: u64) -> Kernel {
        let w = world();
        w.0.borrow_mut().now = 1_000;
        Kernel {
            svc: RefCell::new(Service::new(w.clone(), ttl_ns)),
            world: w,
            leases: RefCell::new(Vec::new()),
            closed: RefCell::new(Vec::new()),
            next: std::cell::Cell::new(0x100),
            ttl_ns,
        }
    }

    fn ping(t: &impl Transport) -> Result<(), IdlError> {
        let mut m = MsgDesc::default();
        m.version = MSG_VERSION;
        m.n_words = 1;
        t.call(&mut m)
    }

    /// Canaries. Make `lease_lapsed` return false: the second call fails. Skip the `close` in `renew`: the closed list stays empty. Retry more than once: the call count goes red.
    #[test]
    fn a_lapsed_lease_is_asked_for_again_and_the_call_succeeds() {
        let k = kernel(100);
        let r = azos_names::Renewing::new(&k, NAMES_H, name("term"), 0);
        assert_eq!(ping(&r), Ok(()));
        let first = r.handle();
        assert_eq!(first, 0x100);
        assert_eq!(k.leases.borrow()[0], (0x100, 1_000 + k.ttl_ns));

        k.world.0.borrow_mut().now = 1_050;
        assert_eq!(ping(&r), Ok(()));
        assert_eq!(r.handle(), first);
        assert_eq!(k.leases.borrow().len(), 1);

        k.world.0.borrow_mut().now = 1_100;
        assert_eq!(ping(&r), Ok(()));
        assert_ne!(r.handle(), first);
        assert_eq!(k.leases.borrow().len(), 2);
        assert_eq!(*k.closed.borrow(), vec![first], "the lapsed handle is released");
    }

    #[test]
    fn a_lapsed_lease_the_server_will_not_renew_stays_refused() {
        let k = kernel(100);
        let r = azos_names::Renewing::new(&k, NAMES_H, name("term"), 0);
        assert_eq!(ping(&r), Ok(()));
        k.world.0.borrow_mut().now = 1_200;
        k.world.0.borrow_mut().view = b"export term 1 TERMD.ELF\n".to_vec();
        assert_eq!(ping(&r), Err(IdlError::Transport(-1)));
    }

    #[test]
    fn the_view_is_read_per_call() {
        let w = world();
        let l = lp(7, &w);
        let mut c = NamesClient::new(&l);
        let _ = c.lookup(name("term"));
        let _ = c.lookup(name("term"));
        assert_eq!(w.0.borrow().view_reads, 2);
    }
}

#[cfg(test)]
mod codec {
    use azos_names::*;

    #[test]
    fn names_pack_and_unpack() {
        let w = pack_name(b"term").unwrap();
        let mut b = [0u8; NAME_MAX];
        assert_eq!(unpack_name(&w, &mut b), 4);
        assert_eq!(&b[..4], b"term");
        let full = [b'a'; NAME_MAX];
        let w = pack_name(&full).unwrap();
        assert_eq!(unpack_name(&w, &mut b), NAME_MAX);
        assert!(pack_name(b"").is_none());
        assert!(pack_name(&[b'a'; NAME_MAX + 1]).is_none());
        assert_ne!(pack_name(b"term").unwrap(), pack_name(b"termx").unwrap());
    }
}
