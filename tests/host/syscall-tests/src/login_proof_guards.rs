// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// The SSH login proof: the client signature the kernel verifies, over the session id of a key exchange it witnessed.

/// The ssh-ed25519 key of a test user: the secret is the first letter of the name, 32 times.
fn ssh_seed(who: &[u8]) -> [u8; 32] {
    [who[0]; 32]
}

pub(super) fn ssh_key(who: &[u8]) -> [u8; 32] {
    azos_crypto::ed25519::public_from_seed(&ssh_seed(who))
}

fn ssh_string(v: &mut Vec<u8>, b: &[u8]) {
    v.extend((b.len() as u32).to_be_bytes());
    v.extend(b);
}

/// A proof of a login as `user`, signed by `signer`'s secret over session id `[sid; 32]`.
pub(super) fn ssh_proof(signer: &[u8], user: &[u8], sid: u8) -> [u8; wire::PROOF_BYTES] {
    ssh_proof_for(signer, user, &[sid; 32])
}

/// The same over session id `sid`: the message is the RFC 4252 section 7 one, written out here and not by the kernel's helper.
fn ssh_proof_for(signer: &[u8], user: &[u8], sid: &[u8; 32]) -> [u8; wire::PROOF_BYTES] {
    let key = ssh_key(signer);
    let mut blob = Vec::new();
    ssh_string(&mut blob, b"ssh-ed25519");
    ssh_string(&mut blob, &key);
    let mut msg = Vec::new();
    ssh_string(&mut msg, sid);
    msg.push(50);
    ssh_string(&mut msg, user);
    ssh_string(&mut msg, b"ssh-connection");
    ssh_string(&mut msg, b"publickey");
    msg.push(1);
    ssh_string(&mut msg, b"ssh-ed25519");
    ssh_string(&mut msg, &blob);
    let sig = ks::sign(&ssh_seed(signer), &msg);
    let mut proof = [0u8; wire::PROOF_BYTES];
    proof[..32].copy_from_slice(&key);
    proof[32..64].copy_from_slice(sid);
    proof[64..].copy_from_slice(&sig);
    proof
}

/// Prove after a key exchange the kernel witnessed with the proof's session id.
pub(super) fn prove(rows: &[azos_topology::types::LoginSpec<'_>], tid: u32, who: &[u8], proof: &[u8; wire::PROOF_BYTES]) -> Out<()> {
    crate::login_proof::witness(tid, proof[32..64].try_into().unwrap());
    crate::login_proof::prove_in(Some(rows), tid, &name(who), proof)
}

/// The exchange-hash input of a key exchange whose server KEXINIT (the fourth string) is `server_kexinit`; `tag` fills the rest.
fn kex_input(server_kexinit: &[u8], tag: u8) -> Vec<u8> {
    kex_input_with_client(&[tag; 300], server_kexinit, tag)
}

fn kex_input_with_client(client_kexinit: &[u8], server_kexinit: &[u8], tag: u8) -> Vec<u8> {
    let mut v = Vec::new();
    ssh_string(&mut v, b"SSH-2.0-client");
    ssh_string(&mut v, b"SSH-2.0-AzOS");
    ssh_string(&mut v, client_kexinit);
    ssh_string(&mut v, server_kexinit);
    for n in [51, 32, 32, 33] {
        ssh_string(&mut v, &vec![tag; n]);
    }
    v
}

/// A server KEXINIT payload: the message number, the cookie, then the name-lists (any bytes here).
fn server_kexinit(cookie: &[u8; wire::COOKIE_BYTES]) -> Vec<u8> {
    let mut k = vec![20];
    k.extend(cookie);
    k.extend([7; 40]);
    k
}


/// **The kernel admits a key login only on a signature it verified itself: a
/// server that says "admitted" with no proof, a bad one, one signed by another
/// key, for another user or session, a proof it showed before, or another
/// task's, is refused, recorded as a refusal, and arms no session.**
///
/// **Canary.** `login-proof-skip-canary`: the kernel takes the server's word,
/// and the first assertion is red.
#[test]
fn unproved_key_login_is_refused() {
    use azos_devif::keys::report_kind::KEY;
    let _g = serial();
    reset();
    at_second(100);
    let mark = azos_decision::total();
    let rows = table();
    let ssh = Holder::new(0, IMAGE_X, 44, CapPerms::READ.union(CapPerms::WRITE), wire::SSH_OPS);
    let other = Holder::new(0, IMAGE_X, 45, CapPerms::READ.union(CapPerms::WRITE), wire::SSH_OPS);
    let report = |tid: u32, who: &[u8]| {
        azos_sched::set_current_task_tid(tid);
        crate::keys::report_in(Some(&rows), tid, KEY, true, 0, 0, &name(who))
    };
    let grant = |tid: u32, who: &[u8]| {
        azos_sched::set_current_task_tid(tid);
        crate::keys::grant_in(Some(&rows), tid, &name(who))
    };
    let denied = Out::err(outcome::DENIED);
    assert_eq!(report(ssh.tid, b"alice"), denied, "no proof at all");
    assert_eq!(grant(ssh.tid, b"alice"), Out::err(outcome::DENIED), "and no session behind it");

    let mut bad = ssh_proof(b"alice", b"alice", 1);
    bad[100] ^= 1;
    assert_eq!(prove(&rows, ssh.tid, b"alice", &bad), denied, "a signature that does not verify");
    assert_eq!(report(ssh.tid, b"alice"), denied);
    assert_eq!(prove(&rows, ssh.tid, b"alice", &ssh_proof(b"mallory", b"alice", 2)), denied, "signed by a key alice does not list");
    assert_eq!(prove(&rows, ssh.tid, b"bob", &ssh_proof(b"alice", b"alice", 3)), denied, "alice's key is not bob's");
    assert_eq!(prove(&rows, ssh.tid, b"alice", &ssh_proof(b"alice", b"bob", 4)), denied, "a signature for the name bob is not one for alice");
    let mut moved = ssh_proof(b"alice", b"alice", 5);
    moved[32] ^= 1;
    assert_eq!(prove(&rows, ssh.tid, b"alice", &moved), denied, "another session id than the one signed");
    assert_eq!(prove(&rows, ssh.tid, b"mallory", &ssh_proof(b"mallory", b"mallory", 6)), denied, "nobody listed");
    assert_eq!(prove(&rows, ssh.tid, b"bad name!", &ssh_proof(b"alice", b"alice", 6)), Out::err(outcome::BAD_ARGUMENT));
    assert_eq!(grant(ssh.tid, b"alice"), Out::err(outcome::DENIED), "every refusal left no session");

    let good = ssh_proof(b"alice", b"alice", 7);
    assert_eq!(prove(&rows, ssh.tid, b"alice", &good), Out::ok(()));
    assert_eq!(crate::login_proof::prove_in(Some(&rows), ssh.tid, &name(b"alice"), &good), denied, "the session id was proved already");
    assert_eq!(report(ssh.tid, b"alice"), denied, "a refused proof spends the one before it");
    assert_eq!(prove(&rows, ssh.tid, b"alice", &ssh_proof(b"alice", b"alice", 8)), Out::ok(()));
    assert_eq!(report(other.tid, b"alice"), denied, "a proof is the task's that showed it");
    assert_eq!(prove(&rows, ssh.tid, b"alice", &ssh_proof(b"alice", b"alice", 9)), Out::ok(()));
    assert_eq!(report(ssh.tid, b"bob"), denied, "a proof for alice admits nobody else");
    assert_eq!(prove(&rows, ssh.tid, b"alice", &ssh_proof(b"alice", b"alice", 11)), Out::ok(()));
    assert_eq!(crate::login_proof::prove_in(Some(&rows), ssh.tid, &name(b"bad name!"), &good), Out::err(outcome::BAD_ARGUMENT));
    assert_eq!(report(ssh.tid, b"alice"), denied, "a malformed proof clears the previous admission");
    assert_eq!(prove(&rows, ssh.tid, b"alice", &ssh_proof(b"alice", b"alice", 10)), Out::ok(()));
    assert_eq!(report(ssh.tid, b"alice"), Out::ok(()));
    assert_eq!(grant(ssh.tid, b"alice"), Out::ok(1));
    assert_eq!(report(ssh.tid, b"alice"), denied, "one proof, one admission");

    let refused = login_records(mark).iter().filter(|r| r.0 == REFUSE && r.2 == [2, 0, 1]).count();
    assert_eq!(refused, 7, "each refused admission is a record");
    drop(other);
    drop(ssh);
    at_second(0);
    tidy();
}

/// **With every slot taken, a proof becomes the session in the slot it is in, and the record says what the call answered.**
///
/// Mutant `login-admitted-without-session`.
#[test]
fn proof_becomes_the_session() {
    use azos_devif::keys::report_kind::KEY;
    let _g = serial();
    reset();
    let rows = table();
    let ssh = Holder::new(0, IMAGE_X, 44, CapPerms::READ.union(CapPerms::WRITE), wire::SSH_OPS);
    assert_eq!(prove(&rows, ssh.tid, b"alice", &ssh_proof(b"alice", b"alice", 1)), Out::ok(()));
    assert!((0..7u32).all(|t| crate::login_proof::issue_cookie(200 + t).is_ok()));
    let report = |tid: u32| {
        let mark = azos_decision::total();
        let answer = crate::keys::report_in(Some(&rows), tid, KEY, true, 0, 0, &name(b"alice"));
        (answer, login_records(mark).iter().map(|r| r.0).collect::<Vec<_>>())
    };
    assert_eq!(report(207), (Out::err(outcome::DENIED), vec![REFUSE]), "a ninth task");
    assert_eq!(report(ssh.tid), (Out::ok(()), vec![ADMIT]));
    assert!(crate::login_proof::session(ssh.tid).is_some());
    assert_eq!(crate::login_proof::issue_cookie(207), Err(outcome::BUSY), "the session keeps the slot");
    drop(ssh);
    tidy();
}

/// **A login proof names the exchange hash the kernel signed itself, over an
/// input with the cookie it handed out, once: a client signature captured on an
/// earlier connection is refused, shown again, its exchange signed again, its id
/// signed with `sign`, or its input rebuilt with the old cookie.**
///
/// **Canary.** `kex-witness-skip-canary`: the replays are admitted. Keep the cookie
/// in `kex_hash`: the second `sign_kex` is served. Skip the scan's verdict: the
/// input without the cookie is signed.
#[test]
fn replayed_login_proof_is_refused() {
    use azos_devif::keys::report_kind::KEY;
    let _g = serial();
    reset();
    let rows = table();
    let rw = CapPerms::READ.union(CapPerms::WRITE);
    let ssh = Holder::new(0, IMAGE_X, 44, rw, wire::SSH_OPS);
    let other = Holder::new(0, IMAGE_X, 45, rw, wire::SSH_OPS);
    let host = ssh.client().generate([0; 2], volatile(wire::purpose::SIGN)).unwrap().value;
    let host_pk: [u8; 32] = le_bytes(&ssh.public(host).value);
    let cookie = |h: &Holder| -> [u8; wire::COOKIE_BYTES] {
        let w = h.client().kex_cookie().unwrap();
        assert!(w.is_ok(), "{w:?}");
        le_bytes(&w.value)
    };
    let kex = |input: &[u8]| -> Result<Vec<u8>, u32> {
        let buf = ssh.buffer();
        ssh.put(buf, input);
        let out = ssh.client().sign_kex(host, WireCap::<KeyBuf>::from_raw(buf), input.len() as u32).unwrap();
        if !out.is_ok() {
            return Err(out.code);
        }
        Ok(ssh.get(buf, 64))
    };
    let prove = |sid: &[u8; 32]| crate::login_proof::prove_in(Some(&rows), ssh.tid, &name(b"alice"), &ssh_proof_for(b"alice", b"alice", sid));
    let report = || {
        azos_sched::set_current_task_tid(ssh.tid);
        crate::keys::report_in(Some(&rows), ssh.tid, KEY, true, 0, 0, &name(b"alice"))
    };
    let denied = Err(outcome::DENIED);

    assert_eq!(prove(&[1; 32]), Out::err(outcome::DENIED), "a valid signature for an unwitnessed session");
    assert_eq!(kex(&kex_input(&server_kexinit(&[0; 16]), 1)), denied, "no cookie was handed out");
    let first = kex_input(&server_kexinit(&cookie(&ssh)), 1);
    let sid = azos_crypto::sha256::sha256(&first);
    let sig = kex(&first).expect("signed");
    assert!(azos_crypto::ed25519::sig_verify_message(&host_pk, sig[..].try_into().unwrap(), &sid), "the host key signed the kernel's hash");
    assert_eq!(kex(&first), denied, "the cookie was spent");
    let proof = ssh_proof_for(b"alice", b"alice", &sid);
    assert_eq!(crate::login_proof::prove_in(Some(&rows), other.tid, &name(b"alice"), &proof), Out::err(outcome::DENIED), "another task's witness");
    assert_eq!(prove(&sid), Out::ok(()));
    assert_eq!(report(), Out::ok(()));
    assert_eq!(prove(&sid), Out::err(outcome::DENIED), "the witnessed id was spent");

    let old = cookie(&ssh);
    assert!(kex(&kex_input(&server_kexinit(&cookie(&ssh)), 2)).is_ok());
    assert_eq!(prove(&sid), Out::err(outcome::DENIED), "a later exchange does not bring the old id back");
    let _ = cookie(&ssh);
    assert_eq!(kex(&kex_input(&server_kexinit(&old), 3)), denied, "an input with a cookie this task was handed before");
    let _ = cookie(&ssh);
    assert_eq!(kex(&first), denied, "the old exchange signed again");
    let _ = cookie(&ssh);
    assert_eq!(kex(&kex_input(&[20; 17], 4)), denied, "the server KEXINIT without the cookie");
    let fresh = cookie(&ssh);
    let mut client_side = kex_input(&[20; 17], 4);
    let client_kexinit = 4 + b"SSH-2.0-client".len() + 4 + b"SSH-2.0-AzOS".len() + 4;
    client_side[client_kexinit..client_kexinit + 17].copy_from_slice(&server_kexinit(&fresh)[..17]);
    assert_eq!(kex(&client_side), denied, "the cookie in the client's KEXINIT is not the server's");
    let mut incomplete = kex_input(&server_kexinit(&cookie(&ssh)), 4);
    incomplete.truncate(incomplete.len() - (4 + 33));
    assert_eq!(kex(&incomplete), denied, "the final mpint is missing");
    assert_eq!(kex(&kex_input(&server_kexinit(&cookie(&other)), 5)), denied, "another task's cookie");
    assert!(ssh.sign(host, &sid).is_ok(), "the host key still signs any 32 bytes");
    assert_eq!(prove(&sid), Out::err(outcome::DENIED), "a plain signature witnesses nothing");
    assert_eq!(report(), Out::err(outcome::DENIED));
    let closing = kex_input(&server_kexinit(&cookie(&ssh)), 6);
    assert!(kex(&closing).is_ok());
    assert_eq!(ssh.client().login_drop(1).unwrap(), Out::ok(()));
    assert_eq!(prove(&azos_crypto::sha256::sha256(&closing)), Out::err(outcome::DENIED), "closing discards an unused witness");
    let next = kex_input(&server_kexinit(&cookie(&ssh)), 7);
    assert!(kex(&next).is_ok());
    assert_eq!(prove(&azos_crypto::sha256::sha256(&next)), Out::ok(()));
    let _ = cookie(&ssh);
    assert_eq!(report(), Out::err(outcome::DENIED), "a pending proof belongs to the previous exchange");
    drop(other);
    drop(ssh);
    tidy();
}

/// `kex_cookie` needs `WRITE` and `sign_kex` `READ`, each with its mask bit (the SSH server's, not the signer's).
///
/// **Canary.** Drop the right check in `kex_cookie`: the `READ` holder gets a cookie.
#[test]
fn kex_ops_need_rights_bits() {
    let _g = serial();
    reset();
    let ro = Holder::new(0, IMAGE_X, 44, CapPerms::READ, wire::SSH_OPS);
    assert_eq!(ro.client().kex_cookie().unwrap(), Out::err(outcome::DENIED), "READ is not WRITE");
    drop(ro);
    let wo = Holder::new(0, IMAGE_X, 44, CapPerms::WRITE, wire::SSH_OPS);
    assert_eq!(wo.client().sign_kex(0, WireCap::from_raw(0), 0).unwrap(), Out::err(outcome::DENIED), "check READ before arguments");
    drop(wo);
    let signer = Holder::new(0, IMAGE_X, 44, CapPerms::READ.union(CapPerms::WRITE), SIGNER_OPS);
    assert!(signer.client().kex_cookie().is_err(), "the signer's mask has no cookie bit");
    let buf = signer.buffer();
    assert!(signer.client().sign_kex(1, WireCap::<KeyBuf>::from_raw(buf), 1).is_err(), "nor the kex signature bit");
    drop(signer);
    tidy();
}

/// The proof op over the wire: it needs `WRITE`, its mask bit, and a topology
/// that lists the user (none is loaded here, so nothing is proved).
///
/// **Canary.** Drop the right check in `login_prove`: the `READ` holder gets past it.
#[test]
fn prove_needs_write_and_bit() {
    let _g = serial();
    reset();
    let ssh = Holder::new(0, IMAGE_X, 44, CapPerms::READ.union(CapPerms::WRITE), wire::SSH_OPS);
    let buf = ssh.buffer();
    ssh.put(buf, &ssh_proof(b"alice", b"alice", 1));
    let prove = |h: &Holder| h.client().login_prove(WireCap::<KeyBuf>::from_raw(buf), name(b"alice"));
    assert_eq!(prove(&ssh).unwrap(), Out::err(outcome::DENIED), "no topology lists alice");
    drop(ssh);
    let signer = Holder::new(0, IMAGE_X, 44, CapPerms::READ.union(CapPerms::WRITE), SIGNER_OPS);
    let sbuf = signer.buffer();
    assert!(signer.client().login_prove(WireCap::<KeyBuf>::from_raw(sbuf), name(b"alice")).is_err(), "the signer's mask has no prove bit");
    drop(signer);
    let ro = Holder::new(0, IMAGE_X, 44, CapPerms::READ, wire::SSH_OPS);
    let rbuf = ro.buffer();
    assert_eq!(ro.client().login_prove(WireCap::<KeyBuf>::from_raw(rbuf), name(b"bad name!")).unwrap(), Out::err(outcome::DENIED), "check WRITE before the name");
    tidy();
}

/// **A key exchange whose input is over one page is signed and witnessed**: a
/// client KEXINIT with a long algorithm list passes, and one byte over
/// [`wire::KEX_INPUT_MAX`] is refused.
///
/// **Canary.** Set `KEX_INPUT_MAX` back to 4096: the long first exchange is refused.
#[test]
fn long_kex_input_signed_proved() {
    use azos_arch::mmu::PAGE_SIZE;
    let _g = serial();
    reset();
    let rows = table();
    let ssh = Holder::new(0, IMAGE_X, 44, CapPerms::READ.union(CapPerms::WRITE), wire::SSH_OPS);
    let host = ssh.client().generate([0; 2], volatile(wire::purpose::SIGN)).unwrap().value;
    let cookie = |h: &Holder| -> [u8; wire::COOKIE_BYTES] { le_bytes(&h.client().kex_cookie().unwrap().value) };
    let long = |client_len| kex_input_with_client(&vec![9; client_len], &server_kexinit(&cookie(&ssh)), 9);
    let sign = |input: &[u8]| {
        let buf = ssh.big_buffer(input.len().div_ceil(PAGE_SIZE));
        ssh.put(buf, input);
        ssh.client().sign_kex(host, WireCap::<KeyBuf>::from_raw(buf), input.len() as u32).unwrap()
    };
    let client_len = 20_000;
    let input = long(client_len);
    assert!(input.len() > PAGE_SIZE);
    assert!(sign(&input).is_ok(), "a first exchange over one page");
    let sid = azos_crypto::sha256::sha256(&input);
    let proof = ssh_proof_for(b"alice", b"alice", &sid);
    assert_eq!(crate::login_proof::prove_in(Some(&rows), ssh.tid, &name(b"alice"), &proof), Out::ok(()), "its hash is the session id");

    let overhead = input.len() - client_len;
    assert!(sign(&long(wire::KEX_INPUT_MAX - overhead)).is_ok(), "the bound is inclusive");
    let over = long(wire::KEX_INPUT_MAX + 1 - overhead);
    assert_eq!(sign(&over), Out::err(outcome::BAD_ARGUMENT), "one byte over the bound");
    drop(ssh);
    tidy();
}

/// **Two tasks' exchanges do not meet**: each one's cookie, witnessed hash,
/// proof and key session are its own, interleaved calls of the other change
/// none of them, a task's end clears its state alone, and when every slot is
/// taken the next task gets `BUSY` until one is freed.
///
/// **Canary.** Make `PROOFS` one slot for every task again: the first
/// task's `sign_kex` after the second's `kex_cookie` is refused.
#[test]
fn two_tasks_exchanges_are_independent() {
    use azos_devif::keys::report_kind::KEY;
    let _g = serial();
    reset();
    let rows = table();
    let rw = CapPerms::READ.union(CapPerms::WRITE);
    let a = Holder::new(0, IMAGE_X, 44, rw, wire::SSH_OPS);
    let b = Holder::new(0, IMAGE_X, 45, rw, wire::SSH_OPS);
    let host = a.client().generate([0; 2], volatile(wire::purpose::SIGN)).unwrap().value;
    let host_b = b.client().generate([0; 2], volatile(wire::purpose::SIGN)).unwrap().value;
    let cookie = |h: &Holder| -> [u8; wire::COOKIE_BYTES] { le_bytes(&h.client().kex_cookie().unwrap().value) };
    let kex = |h: &Holder, key: u32, input: &[u8]| {
        let buf = h.buffer();
        h.put(buf, input);
        h.client().sign_kex(key, WireCap::<KeyBuf>::from_raw(buf), input.len() as u32).unwrap()
    };
    let prove = |h: &Holder, sid: &[u8; 32]| crate::login_proof::prove_in(Some(&rows), h.tid, &name(b"alice"), &ssh_proof_for(b"alice", b"alice", sid));
    let report = |h: &Holder| {
        azos_sched::set_current_task_tid(h.tid);
        crate::keys::report_in(Some(&rows), h.tid, KEY, true, 0, 0, &name(b"alice"))
    };
    let ok = Out::ok(());
    let denied = Out::err(outcome::DENIED);

    let in_a = kex_input(&server_kexinit(&cookie(&a)), 1);
    let in_b = kex_input(&server_kexinit(&cookie(&b)), 2);
    assert!(kex(&a, host, &in_a).is_ok(), "b's cookie did not displace a's");
    assert!(kex(&b, host_b, &in_b).is_ok(), "a's exchange did not spend b's cookie");
    let (sid_a, sid_b) = (azos_crypto::sha256::sha256(&in_a), azos_crypto::sha256::sha256(&in_b));
    assert_eq!(prove(&b, &sid_a), denied, "a's session id is not b's witness");
    assert_eq!(prove(&a, &sid_a), ok);
    assert_eq!(prove(&b, &sid_b), ok, "a's proof did not replace b's witness");
    assert_eq!(report(&a), ok);
    assert_eq!(report(&b), ok, "b's report did not spend a's proof");
    assert!(crate::login_proof::session(a.tid).is_some() && crate::login_proof::session(b.tid).is_some(), "each task has its own session");
    assert_eq!(b.client().login_drop(1).unwrap(), ok);
    assert!(crate::login_proof::session(b.tid).is_none() && crate::login_proof::session(a.tid).is_some(), "b's drop leaves a's session");

    let in_a2 = kex_input(&server_kexinit(&cookie(&a)), 3);
    let in_b2 = kex_input(&server_kexinit(&cookie(&b)), 4);
    assert!(kex(&a, host, &in_a2).is_ok());
    crate::handlers::task_exit(b.tid);
    assert_eq!(kex(&b, host_b, &in_b2), Out::err(outcome::DENIED), "a task's end spent its cookie");
    assert_eq!(prove(&a, &azos_crypto::sha256::sha256(&in_a2)), ok, "and left a's witness");
    assert!(crate::login_proof::session(a.tid).is_some(), "and a's session");
    static SUPPRESSED: AtomicU32 = AtomicU32::new(0);
    crate::handlers::set_cap_deny_limiter(|| 0, 1, |_, count| {
        SUPPRESSED.fetch_add(count, Ordering::Relaxed);
    });
    for _ in 0..=azos_limits::CAP_DENIAL_RECORDS_PER_WINDOW {
        crate::handlers::admit_denial_record_for(a.tid, azos_abi::cap::ty::ENDPOINT.denial_code());
    }
    crate::handlers::task_exit(a.tid);
    crate::handlers::__cap_deny_limiter_clear_for_tests();
    assert_eq!(SUPPRESSED.swap(0, Ordering::Relaxed), 1, "exit flushed the pending denial");
    assert!(crate::login_proof::session(a.tid).is_none(), "a's own end closes its session");

    let results: Vec<_> = (0..9u32).map(|t| crate::login_proof::issue_cookie(200 + t).err()).collect();
    assert_eq!(results.iter().filter(|r| **r == Some(outcome::BUSY)).count(), 1, "every slot taken: the ninth task is refused");
    assert_eq!(results[8], Some(outcome::BUSY));
    crate::login_proof::end_task(200);
    assert!(crate::login_proof::issue_cookie(300).is_ok(), "a freed slot is reused");
    drop(a);
    drop(b);
    tidy();
}
