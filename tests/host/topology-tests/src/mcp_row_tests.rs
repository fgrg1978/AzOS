// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_abi::cap::{CapKind, CapPerms};
use azos_topology::{default_minimal, parse_caps, Topology};

/// **The row is the whole of the bridge's authority**: the lend right on
/// `decisions` (the receipts, and the source of the per-call warrants of
/// the interface it fronts), `READ` on `entropy` (its boot epoch and the
/// allocator's seed) and `READ` on `linkkey` masked to `node_dh` (the
/// image's DICE identity, the root of the warrants it signs). The row exists, and starts, only with Kconfig
/// `MCP_BRIDGE`; it exports nothing (it is a client of the endpoints it
/// fronts, not a server of any).
///
/// **Canary.** Give the row `READ` on `endpoint.decisions`: the lend
/// assertion goes red. With `MCP_BRIDGE` off the test checks that no row
/// exists and says it skipped the rest.
#[test]
fn the_bridge_row_calls_decisions_and_reads_its_two_secrets() {
    let t = default_minimal();
    assert_eq!(t.admission_check(), Ok(()));
    let row = t.tasks().iter().find(|r| r.name.as_bytes() == azos_topology::builder::TASK_MCPD_IMAGE);
    assert_eq!(row.is_some(), azos_topology::builder::MCP_BRIDGE_ROW, "a row exactly when Kconfig MCP_BRIDGE");
    host_needs!(azos_topology::builder::MCP_BRIDGE_ROW, "CONFIG_MCP_BRIDGE=y");
    let row = row.expect("the row the option adds");
    let caps = t.caps_of(row);
    assert_eq!(caps.len(), 5, "decisions, entropy, linkkey, the inspect view and the network");
    assert!(t.row_lends(row, b"decisions"), "the lend right on decisions");
    assert_eq!((caps[1].kind, caps[1].perms, caps[1].target.as_bytes(), caps[1].transfer), (CapKind::Endpoint, CapPerms::READ, &b"entropy"[..], false));
    assert_eq!(caps[2].ops, super::linkkey_mask_seed_tests::linkkey_ops(row.name.as_bytes()));
    assert_eq!((caps[3].kind, caps[3].perms, caps[3].target.as_bytes()), (CapKind::MemObj, CapPerms::READ.union(CapPerms::MAP), &b"inspect.mcp"[..]));
    assert!(row.start, "the kernel starts it with the row");
    assert!(t.exports_of(row).is_empty());
}

/// **The row is the whole of the SSH server's authority**: `READ` on
/// `entropy` (the ephemeral keys) and `READ` and `WRITE` on `keys` masked to
/// open a key, read its public part and sign (its host key, which lives in
/// the kernel's keystore; no `linkkey`, so no board seed and no node key),
/// the `/fat` tree read-write (wider than it needs: the file layer opens no
/// file inside a directory, see `SSHD_CAPS`), the right to start the tool image a
/// command runs
/// as, with Kconfig `SSHD_ADMIN_TOOLS` the administrator's tools, and nothing else; `/fat` is its own directory. It exports
/// nothing and lends nothing. The row exists, and starts, with Kconfig
/// `SSHD`, and acts as a `User`.
///
/// **Canary.** Add a launch grant for `SH.ELF` to the row: the count and the launch-list assertion go red.
#[test]
fn the_ssh_row_reads_entropy_and_the_keystore_writes_the_volume_and_starts_only_the_tool_image() {
    let t = default_minimal();
    assert_eq!(t.admission_check(), Ok(()));
    let row = t.tasks().iter().find(|r| r.name.as_bytes() == azos_topology::builder::TASK_SSHD_IMAGE);
    assert_eq!(row.is_some(), azos_topology::builder::SSHD_ROW, "a row exactly when Kconfig SSHD");
    host_needs!(azos_topology::builder::SSHD_ROW, "CONFIG_SSHD=y");
    let row = row.expect("the row the option adds");
    let caps = t.caps_of(row);
    let coreutil = azos_limits::SSHD_COREUTIL_EXEC;
    let commands: Vec<_> = azos_topology::builder::COMMANDS.iter().filter(|c| c.carried && (c.for_logins || coreutil)).map(|c| c.image).collect();
    let asks_usb = azos_topology::builder::SSH_ASKS_USB;
    let n = 5 + coreutil as usize + commands.len();
    let admin = azos_topology::builder::SSH_ADMIN_IMAGES.iter().filter(|(_, carried)| azos_limits::SSHD_ADMIN_TOOLS && *carried).count();
    assert_eq!(caps.len(), n + 1 + asks_usb as usize + admin, "entropy, the keystore, the volume, the tool launch(es), the logins view, the network, the USB listing, the administrator's tools");
    let keys_perms = if asks_usb { CapPerms::RW.union(CapPerms::EXEC) } else { CapPerms::RW };
    assert_eq!((caps[0].kind, caps[0].perms, caps[0].target.as_bytes()), (CapKind::Endpoint, CapPerms::READ, &b"entropy"[..]));
    assert_eq!(
        (caps[1].kind, caps[1].perms, caps[1].target.as_bytes(), caps[1].transfer, caps[1].ops),
        (CapKind::Endpoint, keys_perms, &b"keys"[..], false, azos_topology::builder::KEYS_SSH_OPS),
        "the host key is opened, read and signed with, the logins reported, a USB device answered for with SSHD_USB_APPROVE, and nothing else of the keystore",
    );
    assert!(
        caps.iter().all(|c| c.target.as_bytes() != b"linkkey"),
        "the server that faces the network holds neither the board seed nor a node key",
    );
    assert_eq!((caps[2].kind, caps[2].perms, caps[2].target.as_bytes()), (CapKind::Node, CapPerms::RW, &b"/fat"[..]));
    assert_eq!((caps[3].kind, caps[3].perms, caps[3].target.as_bytes()), (CapKind::Node, CapPerms::EXEC, &b"TOOLBOX.ELF"[..]));
    if coreutil {
        assert_eq!((caps[4].kind, caps[4].perms, caps[4].target.as_bytes()), (CapKind::Node, CapPerms::EXEC, &b"COREUTIL.ELF"[..]));
    }
    assert!(caps.iter().all(|c| c.target.as_bytes() != b"/"), "no root directory");
    assert_eq!(
        (caps[n - 1].kind, caps[n - 1].perms, caps[n - 1].target.as_bytes()),
        (CapKind::MemObj, CapPerms::READ.union(CapPerms::MAP), &b"inspect.logins"[..])
    );
    let launches: Vec<_> = caps.iter().filter(|c| c.kind == CapKind::Node && c.perms == CapPerms::EXEC).collect();
    assert_eq!(launches.len(), 1 + coreutil as usize + commands.len() + admin, "a login starts the read-only tool images, and the write one and the administrator's only by Kconfig");
    assert!(commands.iter().all(|i| launches.iter().any(|c| c.target.as_bytes() == *i)), "a command it may start has no grant");
    assert!(caps.iter().all(|c| !c.transfer), "nothing it holds can be passed on");
    assert!(row.start, "the kernel starts it with the row");
    assert!(t.exports_of(row).is_empty());
    // A login is a human's session: the row is a `User` whatever its class
    // says, and the images it starts inherit that at the spawn.
    assert_eq!(t.row_principal(azos_topology::builder::TASK_SSHD_IMAGE), Some(azos_topology::PrincipalKind::User));
}

/// **The device view (the device id, the topology counter floor, the boot
/// count) goes to the installer and the RPC server and to no other row**,
/// read-only (`READ|MAP`).
///
/// **Canary** (`device-view-canary`): the name server's row holds it too.
#[test]
fn the_device_view_goes_to_the_installer_and_the_rpc_server_only() {
    let t = default_minimal();
    let holders: Vec<&[u8]> = t
        .tasks()
        .iter()
        .filter(|r| t.caps_of(r).iter().any(|c| c.kind == CapKind::MemObj && c.target.as_bytes() == b"inspect.device"))
        .map(|r| r.name.as_bytes())
        .collect();
    let mut expect: Vec<&[u8]> = Vec::new();
    if azos_limits::USERSPACE_RPCSRV {
        expect.push(b"RPCSRV.ELF");
    }
    if azos_topology::builder::PKGD_ROW {
        expect.push(b"PKGD.ELF");
    }
    let mut got = holders.clone();
    got.sort();
    expect.sort();
    assert_eq!(got, expect);
    for r in t.tasks() {
        for c in t.caps_of(r).iter().filter(|c| c.target.as_bytes() == b"inspect.device") {
            assert_eq!((c.kind, c.perms, c.transfer), (CapKind::MemObj, CapPerms::READ.union(CapPerms::MAP), false));
        }
    }
}

/// The view that names the USB devices goes to the rows that ask an administrator about one, the terminal server and the SSH
/// server, each only where it asks, and to no other row: read-only, not to be passed on.
///
/// **Canary.** `INSPECT_USB_CAP` for `INSPECT_LOGINS_CAP` in `LOGIND_CAPS`: red, naming `LOGIND.ELF`.
#[test]
fn usb_view_goes_to_who_asks() {
    let t = default_minimal();
    let held = |r: &azos_topology::TaskSpec<'_>| t.caps_of(r).iter().filter(|c| c.target.as_bytes() == b"inspect.usb").count();
    for r in t.tasks() {
        let asks = match r.name.as_bytes() {
            b"TERMD.ELF" => azos_topology::builder::TERM_ASKS_USB,
            b"SSHD.ELF" => azos_topology::builder::SSH_ASKS_USB,
            _ => false,
        };
        assert_eq!(held(r), asks as usize, "{}", r.name.as_str());
        for c in t.caps_of(r).iter().filter(|c| c.target.as_bytes() == b"inspect.usb") {
            assert_eq!((c.kind, c.perms, c.transfer), (CapKind::MemObj, CapPerms::READ.union(CapPerms::MAP), false));
        }
    }
}

/// **A login does not start `COREUTIL.ELF` unless Kconfig says so**: that
/// image's row is the shell's write authority over the whole volume. The
/// row builder, asked both ways, grants the right to start it exactly when
/// told to, and in neither case anything else.
///
/// **Canary.** `sshd-coreutil-canary`: the row starts it whatever the
/// option says.
#[test]
fn the_ssh_row_starts_the_write_tools_only_when_the_option_says_so() {
    let is_exec = |c: &azos_topology::CapSpec<'_>, img: &[u8]| c.kind == CapKind::Node && c.perms == CapPerms::EXEC && c.target.as_bytes() == img;
    let off = azos_topology::builder::sshd_caps(false, false);
    assert!(off.iter().any(|c| is_exec(c, b"TOOLBOX.ELF")));
    assert!(!off.iter().any(|c| is_exec(c, b"COREUTIL.ELF")), "a login can start the tool whose row writes the volume");
    let on = azos_topology::builder::sshd_caps(true, false);
    assert!(on.iter().any(|c| is_exec(c, b"COREUTIL.ELF")));
    let more = azos_topology::builder::COMMANDS.iter().filter(|c| c.carried && !c.for_logins).count();
    assert_eq!(on.len(), off.len() + 1 + more, "the option adds launch grants and nothing else");
    assert!(on.iter().filter(|c| !off.iter().any(|o| o.target == c.target)).all(|c| c.kind == CapKind::Node && c.perms == CapPerms::EXEC));
}

/// The option gives the row the start of the power, update and package tools the volume carries, and nothing that makes a user,
/// opens a shell or writes the configuration. Mutants `ssh-admin-row-always`, `ssh-admin-image-more`.
#[test]
fn ssh_row_tools_need_option() {
    use azos_topology::builder as b;
    let carried = [(&b"POWER.ELF"[..], azos_limits::USERSPACE_POWER), (b"OTA.ELF", azos_limits::USERSPACE_OTA), (b"AZPKG.ELF", b::PKGD_ROW)];
    assert_eq!(b::SSH_ADMIN_IMAGES, carried);
    for coreutil in [false, true] {
        let (off, on) = (b::sshd_caps(coreutil, false), b::sshd_caps(coreutil, true));
        assert!(off.iter().all(|c| carried.iter().all(|(image, _)| c.target.as_bytes() != *image)), "the option is off");
        let (same, more) = on.split_at(off.len());
        assert!(same.iter().zip(off).all(|(a, b)| (a.kind, a.perms, a.target, a.ops) == (b.kind, b.perms, b.target, b.ops)));
        assert!(more.iter().map(|c| c.target.as_bytes()).eq(carried.iter().filter(|(_, carried)| *carried).map(|(image, _)| *image)));
        assert!(more.iter().all(|c| (c.kind, c.perms, c.transfer) == (CapKind::Node, CapPerms::EXEC, false)));
    }
}

#[test]
fn signed_peer_pin_selection() {
    let mut topo = Topology::empty();
    topo.push_peer(azos_topology::MaybeStr::from_bytes(b"builtin"), &[3], &[[1; 32]]).unwrap();
    assert_eq!(topo.signed_peer_pin(3), None);
    let text = format!("[peer.router]\nnodes = [2, 4]\nnoise_pk = [\"{}\", \"{}\"]\n", "02".repeat(32), "04".repeat(32));
    let mut signed = Topology::empty();
    parse_caps(text.as_bytes(), &mut signed).unwrap();
    assert_eq!(signed.signed_peer_pin(4), Some(&[4; 32]));
    assert_eq!(signed.signed_peer_pin(3), None);
}

/// **The builder's copy of the mask is the interface's.** The topology crate
/// cannot depend on `azos_devif`, so it restates the bit of `node_dh`; the
/// op table says which op that is, and that `link_dh` and `companion_pk` are other bits.
///
/// **Canary.** Move `node_dh` in the trait (or change the builder's
/// constant): red.
#[test]
fn builder_mask_is_node_dh() {
    let bit = |name: &str| azos_devif::LinkKeyIdl::OPS.iter().find(|o| o.name == name).map(|o| 1u64 << o.op).expect("an op of that name");
    assert_eq!(azos_topology::builder::LINK_KEY_NODE_DH_OPS, bit("node_dh"));
    assert_eq!(azos_devif::linkkey::NODE_DH_OPS, bit("node_dh"));
    assert_eq!(
        azos_devif::linkkey::NODE_DH_OPS & (bit("link_dh") | bit("companion_pk")),
        0
    );
}

/// **The builder's SSH mask is the interface's.** Both take it from `azos_abi::keys_ops`;
/// the generated op table says which ops the bits are.
///
/// **Canary.** Move an op in the trait (or change the shared constant): red.
#[test]
fn the_builders_signer_mask_is_the_interfaces() {
    let bit = |name: &str| azos_devif::KeysIdl::OPS.iter().find(|o| o.name == name).map(|o| 1u64 << o.op).expect("an op of that name");
    assert_eq!(azos_devif::keys::SIGNER_OPS, bit("generate") | bit("public") | bit("sign"));
    let answer = if azos_topology::builder::SSH_ASKS_USB { bit("device_answer") } else { 0 };
    assert_eq!(azos_topology::builder::KEYS_SSH_OPS, azos_devif::keys::SSH_OPS | answer);
    assert_eq!(
        azos_devif::keys::SSH_OPS,
        azos_devif::keys::SIGNER_OPS | bit("login_report") | bit("login_grant") | bit("login_drop") | bit("login_prove") | bit("kex_cookie") | bit("sign_kex") | bit("login_confirm")
    );
}

/// **The builder's copy of the login mask is the interface's**: `login`,
/// `login_drop`, `first_user`, `ssh_key` and `device_answer`, and nothing a signer or a key user needs.
///
/// **Canary.** Move `login` in the trait (or change the builder's constant): red.
#[test]
fn the_builders_login_mask_is_the_interfaces() {
    assert_eq!(azos_topology::builder::KEYS_LOGIN_OPS, azos_devif::keys::LOGIN_OPS);
    let bit = |name: &str| azos_devif::KeysIdl::OPS.iter().find(|o| o.name == name).map(|o| 1u64 << o.op).expect("an op of that name");
    assert_eq!(azos_devif::keys::LOGIN_OPS, bit("login") | bit("login_drop") | bit("first_user") | bit("ssh_key") | bit("device_answer"));
    assert_eq!(azos_devif::keys::LOGIN_OPS & azos_devif::keys::SIGNER_OPS, 0);
}

/// **The login service's row is the whole of its authority, and the terminal
/// server calls it.** Serve `endpoint.login`, the login ops on `keys`,
/// the right to start the shell, the read-only root: no file tree, no
/// entropy, no device. The terminal server's row serves `endpoint.term`
/// first and calls `endpoint.login` second (`READ` and `WRITE`), so ring 3
/// can tell them apart by the rights in the handles. Without a console
/// login there is neither the row nor the call right.
///
/// **Canary.** Grant the login service `RW` on `keys` or no mask: the mask
/// assertion is red. Grant the terminal server `endpoint.login` with
/// `READ`: it would serve what it calls.
#[test]
fn the_login_service_row_and_the_terminal_servers_call() {
    use azos_abi::cap::CapPerms;
    use azos_abi::cap::CapKind;
    use azos_topology::MaybeStr;
    let t = azos_topology::default_minimal();
    let row = |n: &[u8]| t.tasks().iter().find(|r| r.name.as_bytes() == n);
    let eps = |n: &[u8]| -> Vec<(CapPerms, String)> {
        let Some(r) = row(n) else { return vec![] };
        t.caps_of(r).iter().filter(|c| c.kind == CapKind::Endpoint && c.target.as_bytes().starts_with(b"endpoint.")).map(|c| (c.perms, c.target.as_str().to_string())).collect()
    };
    let termd = eps(b"TERMD.ELF");
    if crate::optional_row(&t, b"TERMD.ELF", azos_limits::USERSPACE_TERMD).is_some() {
        assert_eq!(termd[0], (CapPerms::READ, "endpoint.term".to_string()), "it serves the terminal first");
        assert_eq!(termd.last(), Some(&(CapPerms::WRITE, "endpoint.term".to_string())), "and lends jobs from a call right, last");
    }
    let logind = row(azos_topology::builder::TASK_LOGIND_IMAGE);
    assert_eq!(logind.is_some(), azos_topology::builder::LOGIND_ROW, "a row exactly when Kconfig CONSOLE_LOGIN");
    if logind.is_none() {
        assert_eq!(termd.len(), 2 * usize::from(azos_limits::USERSPACE_TERMD), "no login service, no call to it");
    }
    host_needs!(azos_topology::builder::LOGIND_ROW, "CONFIG_CONSOLE_LOGIN=y");
    let l = logind.expect("the row the option adds");
    assert_eq!(termd[1], (CapPerms::WRITE, "endpoint.login".to_string()), "and calls the login service second");
    assert!(l.start);
    assert_eq!(t.restart_of(b"LOGIND.ELF"), azos_topology::RestartPolicy::OnFailure);
    let caps = t.caps_of(l);
    assert_eq!(caps.len(), 4);
    assert_eq!((caps[0].kind, caps[0].perms, caps[0].target.as_str()), (CapKind::Endpoint, CapPerms::READ, "endpoint.login"));
    assert_eq!((caps[1].kind, caps[1].perms, caps[1].target.as_str(), caps[1].ops), (CapKind::Endpoint, CapPerms::EXEC, "keys", azos_devif::keys::LOGIN_OPS));
    assert_eq!((caps[2].kind, caps[2].perms, caps[2].target), (CapKind::Node, CapPerms::EXEC, MaybeStr::from_bytes(b"SH.ELF")));
    assert_eq!((caps[3].kind, caps[3].perms, caps[3].target.as_str()), (CapKind::MemObj, CapPerms::READ.union(CapPerms::MAP), "inspect.logins"), "the kernel's view of the logins");
    assert!(!caps.iter().any(|c| c.perms.contains(CapPerms::WRITE)), "nothing it can write");
}

/// **The gate's enrolment is a text append.** `tools/gate/ci_check.sh` (the
/// `login: console` rows) takes the CAPS.TOM the emitter wrote for a volume,
/// appends a `[login.alice]` row and signs it again; the kernel reads that
/// file. The result must parse, enrol exactly that user and leave the rows
/// alone.
#[test]
fn a_login_row_appended_to_the_emitted_topology_parses_and_changes_only_the_logins() {
    use azos_topology::emit::emit_caps;
    use azos_topology::{parse_caps, Binding, Topology};
    let topo = azos_topology::default_minimal();
    let mut text = String::new();
    emit_caps(&topo, &Binding::default(), &mut text).unwrap();
    let key = "11".repeat(32);
    text.push_str(&format!("\n[login.alice]\nid = 1\nssh_key = [\"{key}\"]\n"));
    let mut back = Topology::empty();
    parse_caps(text.as_bytes(), &mut back).expect("the emitted file plus a login row parses");
    assert_eq!(back.logins().len(), 1);
    assert_eq!(back.logins()[0].name.as_str(), "alice");
    assert_eq!(back.logins()[0].keys()[0], [0x11u8; 32]);
    assert_eq!(back.tasks_len(), topo.tasks_len());
    assert_eq!(azos_topology::builder::console_gated(1), azos_topology::builder::LOGIND_ROW || azos_limits::CONSOLE_FIRST_USER);
}

/// **The component manager starts the shell unless the console is gated.**
///
/// **Canary.** Gate on the row alone: the console is gated with nobody
/// enrolled and the shell never starts.
#[test]
fn the_console_is_gated_only_with_the_service_and_a_user() {
    use azos_topology::builder::{console_gated_under, LOGIND_ROW};
    assert!(!console_gated_under(false, true, 0), "nobody enrolled: the shell starts as it always did");
    assert!(console_gated_under(true, true, 0), "a console that takes only a first user is shut until there is one");
    assert!(console_gated_under(true, false, 0) && console_gated_under(true, false, 1), "with no login service too: nobody is let in");
    assert!(!console_gated_under(false, false, 1), "General without the service opens, as before");
    assert_eq!(azos_topology::builder::console_gated(0), console_gated_under(azos_limits::CONSOLE_FIRST_USER, LOGIND_ROW, 0));
    assert_eq!(azos_topology::builder::console_gated(1), console_gated_under(azos_limits::CONSOLE_FIRST_USER, LOGIND_ROW, 1));
    assert_eq!(azos_topology::builder::console_gated(8), console_gated_under(azos_limits::CONSOLE_FIRST_USER, LOGIND_ROW, 8));
}

/// **The terminal server's call right on the login service is minted only for
/// a gated console.** The call right follows the console's policy, including
/// first-user enrollment. The right to serve the endpoint and every other
/// capability are kept.
///
/// **Canary.** Drop the `console_gated` clause of `login_call_withheld`: the
/// first assertion is red; drop the `READ` clause: the serving half is withheld.
#[test]
fn the_login_call_right_is_minted_only_for_a_gated_console() {
    use azos_abi::cap::{CapKind, CapPerms};
    use azos_topology::builder::{console_gated, login_call_withheld};
    use azos_topology::{CapSpec, MaybeStr};
    let cap = |kind, perms, target: &'static [u8]| CapSpec { kind, perms, target: MaybeStr::from_bytes(target), transfer: false, actuator: false, ops: 0 };
    let call = cap(CapKind::Endpoint, CapPerms::WRITE, b"endpoint.login");
    assert_eq!(login_call_withheld(&call, 0), !console_gated(0), "nobody enrolled: a right to ask only to make the first user");
    assert_eq!(login_call_withheld(&call, 1), !console_gated(1), "a user enrolled: kept exactly when the build gates");
    let serve = cap(CapKind::Endpoint, CapPerms::READ, b"endpoint.login");
    assert!(!login_call_withheld(&serve, 0) && !login_call_withheld(&serve, 1), "the service's own half");
    let other = cap(CapKind::Endpoint, CapPerms::WRITE, b"endpoint.decisions");
    assert!(!login_call_withheld(&other, 0), "no other endpoint");
    assert!(!login_call_withheld(&cap(CapKind::Node, CapPerms::WRITE, b"endpoint.login"), 0), "only an endpoint");
}

/// **No task row but the link's can reach the board key.** `LinkKey::link_dh`
/// derives from the board key, every node key's seed: only the
/// `autorun` row (`companion_client`) holds the link's ops, and not `node_dh`. The
/// network-facing rows (`RPCSRV.ELF`, `MCPD.ELF`, `ZENOHD.ELF`) hold `READ` masked to
/// their own image's key (`node_dh`, and `peer_pk` for the stream services); any other
/// holder, `SSHD.ELF` included, is refused by [`linkkey_ops`](super::linkkey_mask_seed_tests::linkkey_ops).
///
/// **Canary.** Give `MCPD.ELF` or `ZENOHD.ELF` the `link_dh` bit (red under the gate's row with
/// `MCP_BRIDGE` and `ZENOH_GW`), a row the grant without its mask, or the link's grant a bit more or less: red.
#[test]
fn no_task_row_may_read_the_board_seed_and_the_identity_rows_hold_a_masked_read() {
    let t = default_minimal();
    let linkkey = |c: &&azos_topology::CapSpec<'_>| c.kind == CapKind::Endpoint && c.target.as_bytes() == b"linkkey";
    let link = super::linkkey_mask_seed_tests::linkkey_ops(b"autorun");
    let mut holders = 0;
    for row in t.tasks() {
        for c in t.caps_of(row).iter().filter(linkkey) {
            holders += 1;
            assert_eq!((c.perms, c.transfer, c.ops), (CapPerms::READ, false, super::linkkey_mask_seed_tests::linkkey_ops(row.name.as_bytes())));
            assert_eq!(c.ops & link != 0, row.name.as_bytes() == b"autorun", "{}: the link's ops", row.name.as_str());
        }
    }
    // The link task, and `RPCSRV.ELF`'s row where it ships (it starts with `RPC_PEER_NODE`).
    assert_eq!(holders, 1 + usize::from(azos_limits::USERSPACE_RPCSRV) + usize::from(azos_topology::builder::MCP_BRIDGE_ROW) + usize::from(azos_topology::builder::ZENOH_GW_ROW));
}

/// **A row's `ops` survives the text.** A grant with a mask is emitted as
/// `ops = N` and parses back to the same mask, and the topology comparison
/// sees it; a grant without one is emitted without the key and reads as
/// every op. A mask on a grant that names no kernel-hosted interface (a
/// task's endpoint, a file), a mask of 0 and a mask that is not a number
/// are refused at parse.
///
/// **Canary.** Drop the `ops` key from the emitter: the mask reads 0 after
/// the round trip. Drop the comparison in `first_difference`: the last
/// assertion reads `None`.
#[test]
fn a_grants_op_mask_round_trips_and_is_refused_where_it_means_nothing() {
    use azos_topology::emit::{emit_caps, first_difference};
    use azos_topology::Binding;
    let row = |caps: &str| format!("[task.A.ELF]\ncaps = [ {caps} ]\n");
    let masked = row("{ kind = \"endpoint\", target = \"linkkey\", perm = \"r\", ops = 4 }");
    let mut topo = Topology::empty();
    parse_caps(masked.as_bytes(), &mut topo).expect("a masked grant");
    let c = topo.caps_of(&topo.tasks()[0])[0];
    assert_eq!((c.perms, c.ops), (CapPerms::READ, 4));
    let mut text = String::new();
    emit_caps(&topo, &Binding::default(), &mut text).unwrap();
    assert_eq!(text.matches("ops = 4").count(), 1, "{text}");
    let mut back = Topology::empty();
    parse_caps(text.as_bytes(), &mut back).unwrap();
    assert_eq!(first_difference(&topo, &back), None);
    assert_eq!(back.caps_of(&back.tasks()[0])[0].ops, 4);

    let plain = row("{ kind = \"endpoint\", target = \"linkkey\", perm = \"r\" }");
    let mut open = Topology::empty();
    parse_caps(plain.as_bytes(), &mut open).expect("an unmasked grant");
    assert_eq!(open.caps_of(&open.tasks()[0])[0].ops, 0);
    let mut text = String::new();
    emit_caps(&open, &Binding::default(), &mut text).unwrap();
    assert!(!text.contains("ops"), "{text}");
    assert_eq!(first_difference(&topo, &open), Some("grant ops"));

    for bad in [
        "{ kind = \"endpoint\", target = \"endpoint.svc\", perm = \"r\", ops = 4 }",
        "{ kind = \"node\", target = \"/fat\", perm = \"r\", ops = 4 }",
        "{ kind = \"endpoint\", target = \"linkkey\", perm = \"r\", ops = 0 }",
        "{ kind = \"endpoint\", target = \"linkkey\", perm = \"r\", ops = \"node_key\" }",
    ] {
        let mut t = Topology::empty();
        assert!(parse_caps(row(bad).as_bytes(), &mut t).is_err(), "{bad}");
    }
}

/// The row of the VM's monitor is granted its VM and one endpoint for every
/// vCPU the pool can hold (up to what one monitor serves), so a guest with
/// more than one CPU finds an endpoint for each. Canary: grant only
/// `vcpu.0.0` again and the count is wrong.
#[test]
fn the_vmmd_row_grants_an_endpoint_for_every_vcpu_it_can_serve() {
    let t = default_minimal();
    let row = t.tasks().iter().find(|r| r.name.as_bytes() == azos_topology::builder::TASK_VMMD_IMAGE);
    assert_eq!(row.is_some(), azos_topology::builder::VMMD_ROW);
    host_needs!(azos_topology::builder::VMMD_ROW, "CONFIG_VIRT_HOSTED=y");
    let row = row.expect("the row the option adds");
    let caps = t.caps_of(row);
    let vcpus = (azos_limits::HV_MAX_VCPUS as usize).min(azos_topology::builder::VMMD_VCPUS_MAX);
    assert_eq!(caps.len(), 1 + vcpus + 2, "vm.0, a vCPU each, the VmCtl endpoint it serves, the disk tree");
    assert_eq!(caps[0].target.as_bytes(), b"vm.0");
    for k in 0..vcpus {
        let want = format!("vcpu.0.{k}");
        assert_eq!(caps[1 + k].target.as_bytes(), want.as_bytes());
        assert_eq!((caps[1 + k].kind, caps[1 + k].perms), (CapKind::Endpoint, CapPerms::READ.union(CapPerms::WRITE).union(CapPerms::EXEC)));
    }
    assert_eq!((caps[1 + vcpus].target.as_bytes(), caps[1 + vcpus].kind, caps[1 + vcpus].perms), (&b"endpoint.vmctl"[..], CapKind::Endpoint, CapPerms::READ));
    assert_eq!(caps[2 + vcpus].target.as_bytes(), b"/fat/VM");
    assert_eq!(
        row.mem_pages as u64,
        azos_topology::builder::vmmd_pages(t.guests()),
        "the monitor's own frames and the RAM of the guests the built-in topology declares (none, or the example guest)"
    );
}

/// Kconfig `HV_EXAMPLE_GUEST` (`make azos-guest`): the built-in topology
/// declares one guest, and only then. Its backends are the three an AzOS
/// kernel's virtio drivers use, its RAM the Kconfig value, its envelope the
/// `cautious` one (a NIC may reach the network, nothing physical).
/// Canary: declare it unconditionally and a default build has a guest.
#[test]
fn the_example_guest_is_declared_only_under_its_kconfig() {
    let t = default_minimal();
    assert_eq!(t.guests().len(), azos_topology::builder::EXAMPLE_GUEST_ROW as usize);
    host_needs!(azos_topology::builder::EXAMPLE_GUEST_ROW, "CONFIG_VIRT_HOSTED=y+CONFIG_HV_EXAMPLE_GUEST=y");
    let g = t.guests().first().expect("HV_EXAMPLE_GUEST: the built-in topology declares the example guest");
    assert_eq!(g.name.as_bytes(), b"azos");
    assert_eq!((g.cpus, g.mem_mib), (1, azos_limits::HV_EXAMPLE_GUEST_MEM_MIB as u32));
    let devices: Vec<&[u8]> = g.devices().iter().map(|d| d.as_bytes()).collect();
    assert_eq!(devices, [&b"virtio-console"[..], b"virtio-blk", b"virtio-net"]);
    assert_eq!(g.envelope, azos_topology::Envelope::Cautious);
}

/// The monitor's row has to hold its own frames and each guest's RAM, in
/// 4 KiB pages.
#[test]
fn the_vmmd_budget_is_its_own_frames_plus_the_ram_of_every_guest() {
    use azos_topology::GuestSpec;
    let g = |mib: u32| GuestSpec { cpus: 1, mem_mib: mib as _, ..GuestSpec::empty() };
    let own = azos_topology::builder::VMMD_MEM_PAGES as u64;
    assert_eq!(azos_topology::builder::vmmd_pages(&[]), own);
    assert_eq!(azos_topology::builder::vmmd_pages(&[g(1)]), own + 256);
    assert_eq!(azos_topology::builder::vmmd_pages(&[g(16), g(3)]), own + 19 * 256);
}
