# Machine-checked proofs (D2)

The proof list for the safety path, one subsystem at a time, in the order
latch, gate, caps, IPC, admission arithmetic. Each proof runs on the shipped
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

The latch word is `ESTOP_STATE`: bit 0 is armed, bits 1..31 count armings.

| Id | Statement | Harness (Kani) | Check (host) |
|----|-----------|----------------|--------------|
| P1 | Once armed, the latch stays armed under any sequence of latch events and release attempts, except a release of the current arming (`estop_release_if` with `seen` equal to the word, or the authorised `estop_release`). | `latch_holds_under_any_interleaving` | `the_latch_holds_under_every_bounded_interleaving` |
| P2 | A release for an older arming never clears a newer latch and leaves the word untouched. Includes a latch event landing between the release's check and its write (the host release hook `RELEASE_PROBE`). | `latch_holds_under_any_interleaving`, `release_for_an_older_arming_is_refused` | `a_release_for_an_older_arming_never_clears_a_newer_latch`, and the sequence check |
| P3 | A latch event moves the counter by exactly +1 modulo 2^31 and sets the armed bit; a release never moves the counter. Strictly monotonic except the one wrap from 2^31-1 to 0. | `arming_counter_is_monotonic_modulo_2_31` (every starting word, not bounded), `latch_holds_under_any_interleaving` | `the_arming_counter_is_monotonic_modulo_2_31` |
| P4 | A release warrant is single-use. An accepted warrant spends its nonce: any later warrant, for any target (latch or hold) and with any signature, whose nonce is not strictly newer is refused (`BadOrReplayedProof`). One nonce buys at most one release. With no operator key every release is refused. `ReleaseAuthority` is neither `Clone` nor `Copy`, so one proof drives one release call (compile-time check in `model.rs`). | `an_accepted_warrant_cannot_be_replayed`, `one_nonce_buys_one_release`, `no_key_means_no_release` | the same names in `bounded.rs`, with real Ed25519 signatures |

### Bound

* P1/P2: runs of 3 operations (Kani) or 4 (host) from any starting word
  (Kani) or 12 edge words (host), each operation a latch event, a release with
  any `seen` word, with or without a raced latch event, or an authorised
  release. P3 and the single-step part of P2 hold for every word.
* P4: two warrants with any targets, nonces and signatures (Kani); six edge
  nonces times both targets times valid and invalid signatures (host).

### Assumptions

* Operations are linearised at the atomic read-modify-write on the latch word.
  Kani runs one thread. The only non-atomic span in a release, between
  reading `seen` and the compare-and-swap, is covered by letting a latch event
  land inside the release; a lost update there is what the canary breaks.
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
* The counter wraps after 2^31 latch events. A release whose `seen` was read
  exactly 2^31 latch events earlier would be accepted (ABA). Not reachable in
  a bounded run; at one latch event per millisecond it needs 24.8 days between
  reading the word and writing the release.

### Canary

`estop-latch-store-canary` replaces the compare-and-swap by a check followed
by a plain store. A latch that lands between the two is lost and the counter
goes back. Kani fails `latch_holds_under_any_interleaving` (P3 assertion
first); the enumeration fails `the_latch_holds_under_every_bounded_interleaving`.

### Findings (not weakened into the properties)

* A warrant is single-use only through the nonce floor. The signed message
  names the target, the robot and a nonce, not the arming: a signed warrant
  that was never delivered stays valid until a later nonce is accepted, and
  releases whichever arming is current when it arrives (the caller reads
  `seen` just before verifying, so the CAS binds the verify window only).
  The proof states exactly this; binding a warrant to an arming counter would
  need the counter in the signed message.
* The nonce is spent by `verify_operator_release*` before the compare-and-swap:
  a release that loses the race with a new latch burns its warrant and the
  operator must sign again. Safe direction, a liveness cost.
* A higher nonce spends every lower one that was never used.
* `estop_release` (no `seen`) clears whichever arming is current. It exists
  only for tests and hosted builds (`cfg(any(test, not(target_os = "none")))`)
  and the kernel uses `estop_release_if` alone.
