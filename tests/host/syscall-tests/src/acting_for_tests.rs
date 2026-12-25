// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Whose work a message is: `acting_for.rs`, the real file, over the real Domains.

use crate::acting_for::{carried, hosted, seen_by, Carried};
use azos_abi::error::Status;
use azos_abi::ipc_msg::{MsgDesc, MSG_FOR, MSG_VERSION};
use azos_ipc::fastcall::{shim_answer_all, shim_serve, shim_tell, Told};
use azos_sched::domain::{self, launch_id};

const APP: u32 = 0x7A60_0001;
const MIDDLE: u32 = 0x7A60_0002;
const SERVER: u32 = 0x7A60_0003;
const CALL: u64 = 0x51;

/// Three tasks, each in a Domain of its own.
struct Scene([domain::Key; 3]);

impl Scene {
    fn new() -> Self {
        let keys = [APP, MIDDLE, SERVER].map(|tid| {
            ipc_task_pool::shim_bind(tid, 40 + (tid & 3) as usize);
            let key = domain::create().expect("a free Domain slot");
            azos_sched::shim_bind_domain(tid, key);
            key
        });
        azos_sched::shim_caps_see_domains();
        shim_answer_all();
        Scene(keys)
    }
}

impl Drop for Scene {
    fn drop(&mut self) {
        shim_answer_all();
        azos_sched::shim_unbind_domains();
        self.0.iter().for_each(|&k| {
            domain::leave(k);
        });
        [APP, MIDDLE, SERVER].iter().for_each(|&t| ipc_task_pool::shim_kill(t));
    }
}

fn plain(request: u64) -> MsgDesc {
    MsgDesc { version: MSG_VERSION, request, ..MsgDesc::default() }
}

fn made_for(call: u64, request: u64) -> MsgDesc {
    MsgDesc { flags: MSG_FOR, origin: call, ..plain(request) }
}

/// **The origin is the caller's launch, or that of the call it is made for**, over any number of servers in between; nobody names one.
///
/// **Canary (mutants `origin-of-the-one-between`, `made-for-any-call`, `made-for-another-request`).** The server at the end holds the
/// one in between to account, or whoever it names.
#[test]
fn origin_follows_the_first_caller() {
    let _g = crate::handlers::harness::serial();
    let s = Scene::new();
    let [app, middle, _] = s.0.map(launch_id);
    assert!(app != 0 && middle != 0 && app != middle);
    assert_eq!(carried(APP, &plain(7)), Ok(Carried { origin: app, request: 7, label: 0 }));
    shim_serve(CALL, MIDDLE, APP);
    shim_tell(CALL, Told { label: 4, origin: app, request: 7 });
    let first = Ok(Carried { origin: app, request: 7, label: 4 });
    assert_eq!((carried(MIDDLE, &made_for(CALL, 0)), carried(MIDDLE, &made_for(CALL, 7))), (first, first));
    assert_eq!(carried(MIDDLE, &made_for(CALL, 8)), Err(Status::Invalid.to_syscall_ret()), "another request's number");
    assert_eq!(carried(MIDDLE, &plain(0)), Ok(Carried { origin: middle, request: 0, label: 0 }), "its own work");
    for (who, call) in [(SERVER, CALL), (MIDDLE, CALL + 1), (APP, CALL)] {
        assert_eq!(carried(who, &made_for(call, 0)), Err(Status::NotOwner.to_syscall_ret()), "{who:#x} does not serve {call:#x}");
    }
    shim_serve(CALL + 1, SERVER, MIDDLE);
    shim_tell(CALL + 1, Told { label: 0, origin: app, request: 7 });
    assert_eq!(carried(SERVER, &made_for(CALL + 1, 0)).map(|c| c.origin), Ok(app), "two servers on");
    shim_serve(CALL + 2, MIDDLE, APP);
    assert_eq!(carried(MIDDLE, &made_for(CALL + 2, 0)).map(|c| (c.origin, c.request)), Ok((app, 0)), "a register-form call tells no number");
}

/// **A hosted interface reads one origin, none**, whatever deadline the call is held to and whoever it is for.
///
/// **Canary (mutant `hosted-origin-by-deadline`).** The interface is told the launch when the call has a ceiling and not otherwise.
#[test]
fn hosted_call_tells_no_origin() {
    let with = Carried { origin: 0x77, request: 7, label: 0 };
    let read = |d: MsgDesc, eff: u64| {
        let d = hosted(&d, eff, with).unwrap_or(d);
        (d.origin, d.request, d.deadline, d.flags)
    };
    assert_eq!(read(plain(7), 0), (0, 7, 0, 0));
    assert_eq!(read(plain(7), 900), (0, 7, 900, 0));
    assert_eq!(read(made_for(CALL, 0), 0), (0, 7, 0, 0), "the call it is for stays its server's");
}

/// **Only a server whose row says so reads the origin**; the others read 0.
///
/// **Canary (mutant `origin-told-to-all`).** Every server learns which launch calls it.
#[test]
fn row_tells_origin() {
    let _g = crate::handlers::harness::serial();
    let s = Scene::new();
    let app = launch_id(s.0[0]);
    assert_eq!((seen_by(SERVER, APP, Some(app)), seen_by(SERVER, APP, None)), (0, 0));
    domain::set_sees_origin(s.0[2], true);
    assert_eq!((seen_by(SERVER, APP, Some(app)), seen_by(SERVER, APP, None)), (app, app));
    assert_eq!(seen_by(SERVER, APP, Some(0)), 0, "the kernel's own work is not told as the caller's");
    assert_eq!(seen_by(MIDDLE, APP, Some(app)), 0, "of its Domain alone");
}
