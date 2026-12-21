# Machine-checked proofs (D2)

The proof list for the safety path, one subsystem at a time, each in its own
numbered section; section 1 is the e-stop latch. Each proof runs on the shipped
Rust, pulled in with `#[path]`, never on a model of it.

Method: [Kani](https://model-checking.github.io/kani/) (bounded model
checking). Where Kani is not installed the gate runs the same statements as an
enumeration over a bounded state space, so the check is never skipped; install
with `cargo install --locked kani-verifier && cargo kani setup`.

## 1. The e-stop latch

Code: `crates/core/actuation/src/estop.rs` (`estop_activate`,
`estop_release`, `estop_release_if`, `verify_operator_release_for`).
Harnesses: `tests/host/latch-proof/src/proofs.rs`, statements in
`src/model.rs`, enumeration in `src/bounded.rs`.
Gate rows: `proof: e-stop latch`, `proof: e-stop latch canary`,
`proof: e-stop latch bounded canary`, plus the `latch-proof` host suite.

The latch word is `ESTOP_STATE`, one 64-bit atomic: bit 0 is armed, bits
1..63 are the arming number (how many latch events have landed). The release
warrant names the arming it releases and is signed over it
(`ReleaseTarget::Latch { arming }`, message `AZOS-RELEASE-v3`); the release is
one compare and swap against exactly that arming. All three ISAs have native
64-bit atomics.

| Id | Statement | Harness (Kani) | Check (host) |
|----|-----------|----------------|--------------|
| P1 | Once armed, the latch stays armed under any sequence of latch events and release attempts, except a release warrant naming the current arming (`estop_release_if`, or the authorised `estop_release`). | `latch_holds_under_any_interleaving` | `the_latch_holds_under_every_bounded_interleaving` |
| P2 | A release for another arming never clears a newer latch and leaves the word untouched. Includes a latch event landing between the release's check and its write (the host release hook `RELEASE_PROBE`), and an arming number of 2^63 or more, which names no arming. | `latch_holds_under_any_interleaving`, `release_for_an_older_arming_is_refused` | `a_release_for_an_older_arming_never_clears_a_newer_latch`, and the sequence check |
| P3 | A latch event moves the arming number by exactly +1 modulo 2^63 and sets the armed bit; a release never moves it. Strictly monotonic except the single wrap from 2^63-1 to 0, which is 292 years of one latch event per nanosecond away. | `arming_counter_is_monotonic_modulo_2_63` (every starting word, not bounded), `latch_holds_under_any_interleaving` | `the_arming_counter_is_monotonic_modulo_2_63` |
| P4 | A warrant releases at most the arming it names, and once. From any latch word: an accepted warrant clears the latch if and only if the latch is armed at exactly the signed arming, and offering the same warrant again is refused. An accepted nonce is spent: any later warrant for any target whose nonce is not strictly newer is refused; one nonce buys at most one release; with no operator key every release is refused. `ReleaseAuthority` is neither `Clone` nor `Copy` (compile-time check in `model.rs`). | `a_warrant_releases_only_the_arming_it_names_once`, `an_accepted_warrant_cannot_be_replayed`, `one_nonce_buys_one_release`, `no_key_means_no_release` | the same names in `bounded.rs`, with real Ed25519 signatures |
| P5 | A release never leaves the latch clear while a held source (`estop::Held`: the RC lost link and kill switch, the geofence, the flight failsafe) asserts its condition. A release that names the current arming clears it when no held source asserts; with one, it takes the next arming in the same compare and swap and the latch stays armed (`Release::Relatched`); a release of another arming changes nothing. | `a_release_never_clears_past_a_held_source` | `a_release_never_clears_past_a_held_source` |
| P6 | A held source no longer evaluated (no pass for longer than Kconfig `ESTOP_HELD_DEAD_MS`) keeps holding a release back, but for a warrant that names it (`ReleaseTarget::LatchPastDead`, the source's action code as the signed kind byte): that warrant clears past it (`Release::ClearedPastDead`, its own `Rule::EstopRelease` receipt); a source still evaluated, or one the warrant does not name, takes the next arming as in P5. | `a_release_goes_past_a_held_source_only_dead_and_named` | the same name, over edge evaluation stamps |
| P4+P5 | The path every warrant takes (`release_by_warrant`: the companion's `PKT_MODE` and an AZES RELEASE frame): the latch reads clear afterwards only for an accepted warrant whose nonce is above the floor, naming the arming the latch was in, with no held source asserted; a refused warrant or one for another arming leaves the latch word as it was. | `a_release_by_warrant_clears_only_its_arming_past_no_held_source` | the same name, with real Ed25519 signatures |

### Bound

* P1/P2: runs of 3 operations (Kani) or 4 (host) from any starting word
  (Kani) or 12 edge words (host), each operation a latch event, a release with
  any arming number, with or without a raced latch event, or an authorised
  release. P3 and the single-step part of P2 hold for every word.
* P4: any latch word, arming, nonce and signature (Kani); edge words, armings
  (0, 1, 2^63-1, 2^63, 2^64-1 among them) and nonces, with valid and invalid
  signatures (host).
* P5: any latch word, any arming, any one held source or none (Kani); the edge
  words with the armings around each (host).

### Assumptions

* Operations are linearised at the atomic read-modify-write on the latch word.
  Kani runs one thread. The one span in a release between its check and its
  write is covered by letting a latch event land inside the release; a lost
  update there is what the store canary breaks.
* The Ed25519 check is abstracted to "accepts or refuses" (`kani::stub` of
  `azos_crypto::ed25519::sig_verify`): the proof holds whatever a peer can
  make it answer; forging a signature is out of scope here. The host check
  uses the real verifier.
* The clock read in a release is nondeterministic.
* The proof is for a build with no durable recorder (the development build);
  with a recorder `accept_signed` adds a refusal path before the floor moves,
  which can only refuse more. Durability of the floor across a reset is not
  proved here.
* The spin lock around the key and device id is a plain cell under Kani
  (single thread); the host check uses the std mutex stand-in.
* The operator learns the arming number to sign from the kernel's log line for
  a refused request; that the number is the right one is the operator's act.

### Canaries

* `estop-latch-store-canary` replaces the compare-and-swap by a check followed
  by a plain store. A latch that lands between the two is lost and the number
  goes back. Kani fails `latch_holds_under_any_interleaving`; the enumeration
  fails `the_latch_holds_under_every_bounded_interleaving`.
* `estop-warrant-arming-canary` drops the arming from the check: the signature
  does not cover it and the warrant releases whichever arming is current. Kani
  fails `a_warrant_releases_only_the_arming_it_names_once`; the enumeration
  fails the test of the same name.
* `estop-dead-source-any-canary` releases past the named source even while
  it is still evaluated. Kani and the enumeration fail
  `a_release_goes_past_a_held_source_only_dead_and_named`.
* `estop-release-unwarranted-canary` hands the rule a warrant it never
  verified. Kani and the enumeration fail
  `a_release_by_warrant_clears_only_its_arming_past_no_held_source`.
* `estop-release-past-held-canary` makes the release read no held source: the
  latch reads clear until that source's next pass. Kani and the enumeration
  fail `a_release_never_clears_past_a_held_source`.

### Findings

Closed:

* A warrant used to be bound to no arming: an undelivered warrant stayed valid
  and released whichever arming was current when it arrived. Now it names the
  arming, is signed over it, and the compare and swap uses that arming (P4).
* The 31-bit counter wrapped after 2^31 latch events (ABA). It is 63 bits now.

Open, unchanged:

* The nonce is spent by `verify_operator_release*` before the compare-and-swap:
  a release that loses the race with a new latch burns its warrant and the
  operator must sign again. Safe direction, a liveness cost.
* A higher nonce spends every lower one that was never used.
* P5 reads each held source's condition as its last pass left it: one that
  stopped being asserted since its last pass still arms a release again (the
  safe direction); one that asserts after the release is the source's own
  next pass (`Held::fires` on a released latch). One that stopped being
  evaluated keeps holding releases back until a reboot or a warrant that
  names it (P6).
* `estop_release` (no arming) clears whichever arming is current. It exists
  only for tests and hosted builds (`cfg(any(test, not(target_os = "none")))`);
  the kernel uses `estop_release_if` alone, so P1 as stated holds for the
  kernel exactly.
* P4 is proved for the development build; the durable floor across a reset and
  signature forgery are not covered here.
* A hold warrant names no arming (it releases a device, not the latch); it is
  still single-use through the nonce.
