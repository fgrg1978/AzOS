// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Whose session a program starts in (`row_seed::in_session`), over the real Domain table: the seeding asks it before it gives
// the shell tools their sound on a locked console. What the seeding does with the answer is `row_seed_tests` of topology-tests.
// Mutants: `console-login-not-inherited` (`sound_session_ends_at_logout`), `session-sound-any-login` and `ssh-login-as-console`
// (`ssh_login_gives_no_sound`).

use super::harness::serial;
use crate::row_seed::in_session;
use azos_sched::domain::{self, Key, LoginOrigin::*};
use std::sync::atomic::{AtomicU32, Ordering};

static NEXT_TID: AtomicU32 = AtomicU32::new(0x7b60_0001);

fn program_in(dom: Key) -> u32 {
    let tid = NEXT_TID.fetch_add(1, Ordering::SeqCst);
    azos_sched::shim_bind_domain(tid, dom);
    tid
}

/// The shell's Domain and what is started beneath it are the person's until the logout ends them; the Domain that comes next is
/// nobody's.
#[test]
fn sound_session_ends_at_logout() {
    let _g = serial();
    let service = domain::create().unwrap();
    let shell = domain::create_child(service).unwrap();
    assert!(!in_session(program_in(shell)), "before the login");
    assert!(domain::begin_login(shell, 7, Console));
    let tool = domain::create_child(shell).unwrap();
    let beep = program_in(tool);
    assert!(in_session(beep) && in_session(program_in(shell)));
    assert!(!in_session(program_in(service)), "the login service is nobody's session");
    domain::leave(tool);
    domain::leave(shell);
    assert!(!in_session(beep), "a Domain that ended");
    let next = domain::create_child(service).unwrap();
    assert!(!in_session(program_in(next)), "the next one, in a slot the person's had");
    azos_sched::shim_unbind_domains();
    domain::leave(next);
    domain::leave(service);
}

/// A session over SSH has its user and none of the person's sound, wherever it began and whatever it starts; nor has a console
/// that asked nobody.
#[test]
fn ssh_login_gives_no_sound() {
    let _g = serial();
    let service = domain::create().unwrap();
    let console = domain::create_child(service).unwrap();
    assert!(domain::begin_login(console, 7, Console));
    let refused = [(service, Ssh, 7), (console, Ssh, 7), (console, Unproven, 0)].map(|(starter, origin, root)| {
        let shell = domain::create_child(starter).unwrap();
        assert!(domain::begin_login(shell, root, origin));
        let tool = domain::create_child(shell).unwrap();
        assert_eq!(domain::info(tool).map(|d| d.owner_root), Some(root));
        assert!(!in_session(program_in(shell)) && !in_session(program_in(tool)), "{origin:?}");
        [tool, shell]
    });
    assert!(in_session(program_in(console)), "the console's own session is as it was");
    azos_sched::shim_unbind_domains();
    for dom in refused.into_iter().flatten().chain([console, service]) {
        domain::leave(dom);
    }
}
