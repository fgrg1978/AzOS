# Rotation and revocation of the update key

The update key (`SECURE_BOOT_PUBKEY`, embedded at build time from
`tools/keys/prod_pub.bin`) signs kernel images, whole-system update manifests,
livepatches and microcode. Without a way to replace it, a compromised or
retired key means a reflash of every unit. Kconfig `KEY_ROTATION` (default n)
adds a **key set**: the embedded key plus keys added by signed records, with
key ids, a key epoch and revocation. Off, the device trusts the one embedded
key, with no set, no record file and no extra code or RAM.

Source: `crates/core/crypto/src/keyset.rs` (the set and the records, pure),
`crates/core/ota/src/trust.rs` (what a chain leads to, on or off, pure),
`crates/core/ota/src/keyset_dev.rs` (the device's set, its file and its
BOOTMETA floor), `tools/sign/keyset_record.py` (the signer).

## The set

A set holds at most `KEY_SET_MAX` entries (Kconfig, 2 to 8). Each entry is a
public key, its id (`sha256(alg || key)`, what an `RSIG` already names its
signer by), the key epoch it joined at, and whether it is revoked. The set also
holds the **key epoch floor** and the sequence number of the last record applied.

The embedded key is the genesis entry: epoch 0, floor 0, sequence 0.

A key **verifies** when it is not revoked and its epoch is at or above the
floor. A signature names its key id; the verifier finds the entry by id and
checks the signature with that key alone. The scan covers every entry and has
no early exit, so the time does not depend on which entry matched.

Formats that carry no key id (the `AZUM` update manifest) are tried against
each verifying key in turn, at most `KEY_SET_MAX` verifications. A key id in the
`AZUM` head is not done here: its head has no room, and it belongs with a
`FORMAT` bump.

Off, there is no set: the trust anchor is the embedded array, as before, and
the verifiers take it through one small trait (`azos_crypto::sig::TrustedKeys`:
find the verifying key by id, or try each) implemented by the array and by the
set. On, the anchor is `KeySet<KEY_SET_MAX>` in `azos_ota`. The set, the replay
and the record parser are compiled only with the feature.

## The records

A record is a signed change of the set. All integers are little endian.

```text
 0   4  magic "KSET"
 4   2  algorithm id (the device's)
 6   2  sig_len
 8  32  signer: the key id of the root key
40   4  seq     previous record's + 1 (the first is 1)
44   1  op      1 ADD, 2 ROTATE, 3 REVOKE, 4 RAISE
45   3  zero
48   4  epoch   ADD: the new key's epoch, at or above the floor
                ROTATE, RAISE: the new floor, above the current one
                REVOKE: zero
52   n  operand ADD, ROTATE: the public key; REVOKE: the key id; RAISE: none
52+n sig_len  signature over "azos-kset-v1\0\0\0\0" || bytes 0 .. 52+n
```

* **ADD**: the key joins at `epoch`. It must not already be in the set, revoked
  or not, and the set must have a free slot.
* **ROTATE**: ADD of the key at `epoch`, and the floor rises to `epoch` in the
  same record. Every entry below the new floor leaves the set, the signer too
  if it was one of them. This is the rotation: one signed update adds the new
  key and retires the old.
* **REVOKE**: the entry with that id stays as a tombstone and no longer
  verifies; the key cannot be added again while the tombstone is in the set
  (a floor above its epoch drops it, and a key below the floor cannot be added).
* **RAISE**: the floor rises; entries below it leave the set. The two-step
  rotation: ADD, move what the old key signed over (see below), then RAISE.

Every record is checked in this order, and any refusal leaves the set as it was:
shape and algorithm, the sequence number, the signer is the root key, its signature, then the op's own rules. A record can never leave
the set with no verifying key.

## The root key

Records are signed by one **root key**, offline and separate from the update
keys: it signs records and nothing else, and no verifying key (the embedded
genesis key included) can change the set. The device embeds the root public
key the way it embeds the update key: `ROOT_PUBKEY_PATH`, else
`tools/keys/root_pub.bin`. With no root key embedded (the file is absent: all
zeros) no record is accepted and the set stays the embedded key. A test or
development build names `tools/keys/test_root_pub.bin`, which
`tools/sign/gen_test_key.py` generates beside the test keys (git-ignored, the gate
runs it); a production root is made and kept by the fleet's owner and its
public half goes in `root_pub.bin`. This tree never holds one.

What it buys: a compromised update key can no longer rotate the owner out, add
its own successor or revoke the others; it can still sign updates until the
root revokes it. What it costs: the root's private half must be reachable
whenever a rotation or revocation is needed, and losing it means the set is
frozen at what the chain holds. The root key itself cannot be rotated by a
record (a new root is a reflash). The embedded root is not in the set, so it
is not subject to the floor or to revocation.

## Persistence and what rolls back

The device's state is the record chain, `/fat/KEYSET.REC`: the records applied,
back to back. The boot replays them from the genesis key (a pure function of
the bytes, so the host tests run it; only the file read is the device's); a record that does
not verify ends the replay (the set stands at the last good one) and is
reported. Nothing but the chain is trusted state, so a forged file adds
nothing.

What a volume writer can do is **truncate or delete the chain**, which would
bring a retired or revoked key back. BOOTMETA carries a raise-only
`min_key_epoch` (written after the chain, when a record that raises the floor
is accepted), and the floor in force is the higher of the chain's and
BOOTMETA's, as `floor::lift` does for `min_sec_epoch`: a retired key stays
retired when the chain is cut, a key added at or above the floor before the cut
still verifies, and only when none does nothing verifies (an enforced build then
steers to recovery or halts, as for any slot that does not verify). A benign
loss of the file is therefore not a brick unless every key of the set is below
the floor. A **revoke** that is truncated away is not caught by the floor; only
a rotation or a raise is. This has the same weakness as `min_sec_epoch` on the
BOOTMETA backend (CRC only, whoever can write the volume can lower it);
extending the TPM NV floor to carry the key epoch is the fix and is **not done
here**.

The floor rises when the record is accepted, not when a boot is confirmed: a
key change is independent of which slot runs, and a rolled-back slot must not
get an old key back.

## What the operator must know

* The recovery slot `KERN_R` is signed at the factory by the genesis key.
  A ROTATE or RAISE that retires that key makes slot R fail verification.
  Rotate with ADD, re-sign R with the new key, then RAISE; or re-sign R first.
* The topology key, the package signers and the index key are separate trust
  anchors; they do not use the set. Only the update key is wired: `RSIG` of a
  kernel and of a livepatch, the `AZUM` manifest and the kernel-only
  receive's signature file.
* Microcode is applied before the volume is mounted, so it is checked against
  the embedded key alone: a retired or revoked key still signs microcode
  until the unit is reflashed.
* Revocation is permanent only while the tombstone stands: a floor above the
  revoked key's epoch drops it, and the root can then add the same key bytes
  at a new epoch. Only the root can, so it is not an attack, but a key that must
  never return should be revoked, not left to the floor.

## Decision records

Every record accepted or refused, at the boot replay and when one is applied,
is a `key-rotation` decision record (`azos_decision::Rule::KeyRotation`,
security class `Update`): subject the sequence number, numbers the op, the
first eight bytes of the key id it concerns, and the new floor (accept) or the
refusal's code (refuse).

## Kconfig

* `KEY_ROTATION` (cargo feature `key-rotation`): default n; `default y if` the
  build is not `BUILD_TYPE_DEV` and the preset is robot, industrial,
  automotive, gateway, IoT/HMI or wearable, where units sit in a fleet or out
  of reach and a reflash of every unit is the cost it avoids. Depends on
  `BOOT_SLOTS` (the volume and BOOTMETA) and `OTA_SIG_MANDATORY`.
* `KEY_SET_MAX`: entries the set holds, 2 to 8, default 4.

## Tests

Host tests. `tests/host/crypto-tests` `keyset_tests` run the set: rotation,
revocation, the floor, replay and reorder, a forged signer, the capacity and the
last-key rule, the lookup among several keys, the chain replay with a truncated
tail, and the signing tool's record against the device's layout. Each rule has a
canary feature that skips it. `tests/host/ota-tests` `trust_tests` run what the
device does with it, with rotation off (the default `cargo test`: the chain is
ignored and a record refused) and on (`--features key-rotation`: the chain leads
to the set and BOOTMETA's floor holds when it is cut), and the update stager
takes the set. The kernel with the feature on type-checks on every ISA (a gate
row each); it has not been booted with it on.
