// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_abi::cap::{CapKind, CapPerms};
use azos_topology::neverallow::{self, Env, RULES};
use azos_topology::{parse_caps, parse_sched, AdmissionError, CapSpec, MaybeStr, ParseError, SchedProfile, Topology};

const SCHED: &[u8] = b"[class.best_effort]\ncpu_budget_min_pct = 5\npolicy = \"fair\"\n";

/// The RPC server's row (serves a proxy endpoint, may lend `decisions`)
/// with `extra` lines in it, then the peer sections `peers`.
fn file(extra: &str, peers: &str) -> &'static str {
    Box::leak(format!(
        "format = 1\n\
[task.RPCSRV.ELF]\n{extra}caps = [\n\
  {{ kind = \"endpoint\", target = \"endpoint.rpc-decisions\", perm = \"r\" }},\n\
  {{ kind = \"endpoint\", target = \"endpoint.decisions\", perm = \"w\", transfer = true }},\n\
  {{ kind = \"endpoint\", target = \"endpoint.kept\", perm = \"w\" }},\n\
]\n{peers}"
    ).into_boxed_str())
}

const FLEET: &str = "[peer.fleet]\nnodes = [2, 3]\n";

fn parse(text: &str) -> (Topology<'_>, Result<(), ParseError>) {
    let mut t = Topology::empty();
    parse_sched(SCHED, &mut t).unwrap();
    let r = parse_caps(text.as_bytes(), &mut t);
    (t, r)
}

/// **`export` and `[peer.NAME]`** are recorded per row and per class.
///
/// **Canaries.** Skip `set_last_task_exports` in the parser: the list is
/// empty and the first assertion goes red.
#[test]
fn exports_and_peers_parse() {
    let (t, r) = parse(&file("export = [\"decisions@fleet\"]\n", FLEET));
    assert_eq!(r, Ok(()));
    assert_eq!(t.admission_check(), Ok(()));
    let e = t.exports_of(&t.tasks()[0]);
    assert_eq!((e.len(), e[0].endpoint.as_bytes(), e[0].peer.as_bytes()), (1, &b"decisions"[..], &b"fleet"[..]));
    assert_eq!(t.peers().len(), 1);
    assert_eq!(t.find_peer(b"fleet").unwrap().nodes(), [2, 3]);
    // No export unless the row says so.
    let (t, _) = parse(&file("", FLEET));
    assert!(t.exports_of(&t.tasks()[0]).is_empty());
    // A peer section before the rows, and a second class.
    let text: &'static str = Box::leak(format!(
        "format = 1\n[peer.a]\nnodes = [1]\n[peer.b]\nnodes = [4, 5]\n{}", file("export = [\"decisions@b\"]\n", "").split_once('\n').unwrap().1
    ).into_boxed_str());
    let (t, r) = parse(text);
    assert_eq!(r, Ok(()));
    assert_eq!(t.admission_check(), Ok(()));
    assert_eq!(t.peers().iter().map(|p| p.nodes().len()).collect::<Vec<_>>(), [1, 2]);
}

/// **Nothing leaves the node but through a row that holds what it lends,
/// to a class that exists.** Admission refuses an export of an endpoint
/// the row cannot lend (not held, or held without `transfer`) and a class
/// nobody declared.
///
/// **Canary.** Skip the exports loop of `admission_check`: every
/// assertion goes red.
#[test]
fn an_export_the_row_cannot_lend_or_no_class_receives_is_refused() {
    // A proxy endpoint is served, never lent: the row holds only its `READ`.
    for bad in ["nothere@fleet", "kept@fleet", "decisions@nobody", "rpc-decisions@fleet"] {
        let (t, r) = parse(&file(&format!("export = [\"{bad}\"]\n"), FLEET));
        assert_eq!(r, Ok(()), "{bad} parses; admission decides");
        assert_eq!(t.admission_check(), Err(AdmissionError::UnknownExport), "{bad}");
    }
}

/// The shape: `NAME@CLASS` over the endpoint alphabet, once per row,
/// only in the RPC server's row, at most `EXPORTS_TOTAL`; a class has 1 to
/// `PEER_NODES` distinct non-zero nodes, none shared with another class.
///
/// **Canary.** Drop the `RPC_IMAGE` test of `set_last_task_exports`: the
/// stranger's row stops being refused and the assertion goes red.
#[test]
fn a_malformed_export_or_peer_is_refused_when_it_is_committed() {
    for bad in ["decisions", "@fleet", "decisions@", "a.b@fleet", "decisions@fl eet", "rpc.decisions@fleet"] {
        let (_, r) = parse(&file(&format!("export = [\"{bad}\"]\n"), FLEET));
        assert!(r.is_err(), "{bad:?}");
    }
    let (_, r) = parse(&file("export = [\"decisions@fleet\", \"decisions@fleet\"]\n", FLEET));
    assert_eq!(r, Err(ParseError::Admission(AdmissionError::BadExport)), "a repeat");
    let many: Vec<String> = (0..azos_topology::EXPORTS_TOTAL + 1).map(|i| format!("\"n{i}@fleet\"")).collect();
    let (_, r) = parse(&file(&format!("export = [{}]\n", many.join(", ")), FLEET));
    assert_eq!(r, Err(ParseError::Admission(AdmissionError::TooManyExports)));
    // Only the RPC server's row may export.
    let text: &'static str = Box::leak(file("export = [\"decisions@fleet\"]\n", FLEET).replace("RPCSRV.ELF", "STRANGER.ELF").into_boxed_str());
    let (_, r) = parse(text);
    assert_eq!(r, Err(ParseError::Admission(AdmissionError::BadExport)));
    for bad in ["export = decisions@fleet\n", "export = [\"decisions@fleet\"\n", "export = [\"decisions@fleet\" \"x@fleet\"]\n"] {
        let (_, r) = parse(&file(bad, FLEET));
        assert!(r.is_err(), "{bad:?}");
    }
    // Peers.
    for (bad, want) in [
        ("[peer.f]\nnodes = []\n", AdmissionError::BadPeer),
        ("[peer.f]\nnodes = [0]\n", AdmissionError::BadPeer),
        ("[peer.f]\nnodes = [2, 2]\n", AdmissionError::BadPeer),
        ("[peer.f]\nnodes = [2]\n[peer.g]\nnodes = [2]\n", AdmissionError::BadPeer),
        ("[peer.f]\nnodes = [2]\n[peer.f]\nnodes = [3]\n", AdmissionError::DuplicatePeer),
        ("[peer.a.b]\nnodes = [2]\n", AdmissionError::BadPeer),
    ] {
        let (_, r) = parse(&file("", bad));
        assert_eq!(r, Err(ParseError::Admission(want)), "{bad:?}");
    }
    let (_, r) = parse(&file("", "[peer.f]\nnodes = [4294967296]\n"));
    assert_eq!(r, Err(ParseError::BadValue), "a node that does not fit is refused, not truncated");
    let (_, r) = parse(&file("", "[peer.f]\nname = 1\n"));
    assert!(r.is_err());
}

/// The emitter writes both and the round trip keeps them.
///
/// **Canary.** Drop the `export` line or the `[peer.NAME]` section from
/// `emit_caps`: the round trip differs and this goes red.
#[test]
fn the_emitter_round_trips_exports_and_peers() {
    use azos_topology::emit::{emit_caps, first_difference};
    use azos_topology::Binding;
    let (t, r) = parse(&file("export = [\"decisions@fleet\"]\n", FLEET));
    assert_eq!(r, Ok(()));
    let mut caps = String::new();
    emit_caps(&t, &Binding::default(), &mut caps).unwrap();
    assert!(caps.contains("export = [\"decisions@fleet\"]") && caps.contains("[peer.fleet]\nnodes = [2, 3]"), "{caps}");
    let mut back = Topology::empty();
    parse_sched(SCHED, &mut back).unwrap();
    parse_caps(caps.as_bytes(), &mut back).unwrap();
    assert_eq!(first_difference(&t, &back), None);
    // And the comparison sees a difference when one is there.
    let (u, _) = parse(&file("export = [\"decisions@fleet\"]\n", "[peer.fleet]\nnodes = [2, 4]\n"));
    assert_eq!(first_difference(&t, &u), Some("peer"));
    let (u, _) = parse(&file("", FLEET));
    assert_eq!(first_difference(&t, &u), Some("task exports"));
}

fn cap(perms: CapPerms, target: &'static [u8]) -> CapSpec<'static> {
    CapSpec { kind: CapKind::Endpoint, perms, target: MaybeStr::from_bytes(target), transfer: false, actuator: false, ops: 0 }
}

fn row(name: &'static [u8], profile: SchedProfile, caps: &[CapSpec<'static>]) -> Box<Topology<'static>> {
    class_row(name, b"best_effort", profile, caps)
}

fn class_row(name: &'static [u8], class: &'static [u8], profile: SchedProfile, caps: &[CapSpec<'static>]) -> Box<Topology<'static>> {
    let mut t = Box::new(Topology::empty());
    t.push_task_profiled(MaybeStr::from_bytes(name), MaybeStr::from_bytes(class), 0, caps, profile).unwrap();
    t
}

fn rule(id: &str) -> u8 {
    RULES.iter().position(|r| r.id == id).unwrap_or_else(|| panic!("no rule {id}")) as u8
}

/// **A real-time row (a declared reservation, or a real-time class) holds
/// no proxy endpoint**, in either half, and **only the RPC server serves
/// one**.
///
/// **Canaries.** Make `proxy_endpoint_not_realtime` ignore the profile:
/// the ordinary row in the third assertion is refused and it goes red.
/// Drop the `READ` test of `proxy_endpoint_served_by_rpcsrv_only`: the
/// caller's `WRITE` grant is refused and the same assertion goes red.
#[test]
fn a_proxy_endpoint_is_called_by_ordinary_rows_and_served_by_rpcsrv_only() {
    let env = Env { desktop: false, certifiable: false };
    let rt = SchedProfile { period_us: 1000, runtime_us: 100, deadline_us: 0, cpu_mask: 0, core_class: None };
    let call = cap(CapPerms::WRITE, b"endpoint.rpc-decisions");
    let serve = cap(CapPerms::READ, b"endpoint.rpc-decisions");
    // A real-time caller, and a real-time row of any right.
    let t = row(b"MOTORLOOP.ELF", rt, &[call]);
    assert_eq!(neverallow::check(&t, &env).map(|_| ()).unwrap_err().rule, rule("proxy-endpoint-not-realtime"));
    // A row of a real-time class with no profile declared is real time too.
    for class in [&b"safety_critical"[..], b"hard_rt", b"soft_rt"] {
        let t = class_row(b"MOTORLOOP.ELF", class, SchedProfile::NONE, &[call]);
        assert_eq!(
            neverallow::check(&t, &env).unwrap_err().rule,
            rule("proxy-endpoint-not-realtime"),
            "{}", String::from_utf8_lossy(class),
        );
    }
    // An ordinary caller is fine, and so is one of the fair classes.
    let t = row(b"WHY.ELF", SchedProfile::NONE, &[call]);
    assert_eq!(neverallow::check(&t, &env), Ok(()));
    let t = class_row(b"WHY.ELF", b"idle", SchedProfile::NONE, &[call]);
    assert_eq!(neverallow::check(&t, &env), Ok(()));
    // The server half in any other row is refused; in the RPC server's, not.
    let t = row(b"STRANGER.ELF", SchedProfile::NONE, &[serve]);
    assert_eq!(neverallow::check(&t, &env).unwrap_err().rule, rule("proxy-endpoint-served-by-rpcsrv-only"));
    let t = row(b"RPCSRV.ELF", SchedProfile::NONE, &[serve]);
    assert_eq!(neverallow::check(&t, &env), Ok(()));
    // An endpoint that merely resembles a proxy is none.
    let t = row(b"MOTORLOOP.ELF", rt, &[cap(CapPerms::WRITE, b"endpoint.rpcx"), cap(CapPerms::WRITE, b"endpoint.names")]);
    assert_eq!(neverallow::check(&t, &env), Ok(()));
}
