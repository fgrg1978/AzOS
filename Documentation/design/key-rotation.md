# Rotation and revocation of the update key

The update key (`SECURE_BOOT_PUBKEY`, embedded at build time from
`prod_pub.bin` in the `keys` directory of `tools`) signs kernel images, whole-system update manifests,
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

## Roles

Each entry has a role: **update** (everything above) or **module**, the keys
that sign native driver modules (`Documentation/design/az-modules.md`). The
module role's genesis entry is the embedded module key
(`azos_ota::secure_boot::MODULE_PUBKEY`). A role's keys verify for that role
only (the set as a `TrustedKeys` is its update keys; `KeySet::of(Role::Module)`
its module keys), each role has its own floor (BOOTMETA `min_key_epoch` and
`min_mod_key_epoch`), one key's bytes serve one role (`Duplicate`), and a
record changes the keys of the role it names: an update rotation retires no
module key and a module rotation none of the update keys, so the recovery
slot's rule never stops a module record. The last-key rule is the update
role's: a module role left with no key admits no module, the safe side. The
genesis value binds the embedded module key beside the update key and the
root: the module anchor rides on the same root and on the same chain.

## The records

A record is a signed change of the set. All integers are little endian.

```text
 0   4  magic "KSET"
 4   2  algorithm id (the device's)
 6   2  sig_len
 8  32  signer: the key id of the root key
40   4  seq     previous record's + 1 (the first is 1)
44   1  op      1 ADD, 2 ROTATE, 3 REVOKE, 4 RAISE
45   1  role    0 update, 1 module
46   2  format  1: this layout; any other value, 0 too, is refused (Format)
48   4  epoch   ADD: the new key's epoch, at or above the floor
                ROTATE, RAISE: the new floor, above the current one
                REVOKE: zero
52  32  prev    SHA-256 of the whole previous record (signature included);
                the first record carries the genesis value
84   n  operand ADD, ROTATE: the public key; REVOKE: the key id; RAISE: none
84+n sig_len  signature over "azos-kset-v1\0\0\0\0" || bytes 0 .. 84+n
```

**The chain is hash-linked.** `prev` is signed with the rest of the record, so a
record belongs to one place in one chain. The genesis value, the `prev` of the
first record, is SHA-256 of `"azos-kset-gen-v1" || algorithm id (2, LE) ||
embedded update key || embedded module key (32 zero bytes: none) || root public
key` (`keyset::genesis`): a record signed for a device with another embedded
update key, another module key (or none) or another root is not that device's
first record. The signer names the module key of the first record
(`keyset_record.py --module-key PUB|none`). A record from another chain, one moved to another place in the chain,
and records reordered carry a `prev` that is not the hash of the last record
applied, and are refused (`Refusal::Prev`, code 17; a record with the wrong
number is refused earlier, as `Sequence`). The domain tags are the format's major and
bytes 46..48 its layout: a later layout is refused before its length is read.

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
shape and algorithm, the sequence number, the signer is the root key, its signature, `prev` is the hash of the last record applied, then the op's own rules. A record can never leave
the set with no verifying key.

## The root key

Records are signed by one **root key**, offline and separate from the update
keys: it signs records and nothing else, and no verifying key (the embedded
genesis key included) can change the set. The device embeds the root public
key the way it embeds the update key: `ROOT_PUBKEY_PATH`, else
`root_pub.bin` in the same directory. With no root key embedded (the file is absent: all
zeros) no record is accepted and the set stays the embedded key. A test or
development build names `test_root_pub.bin` there, which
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

The device's state is the record chain, in two mirrors, `/fat/KEYSET.A` and
`/fat/KEYSET.B`: the records applied, back to back. The boot replays both from
the genesis key (a pure function of the bytes, so the host tests run it; only the
file read is the device's) and keeps the one that reaches the higher sequence
number (the first on a tie). A record that does not verify ends a replay (the set
stands at the last good one) and is reported. Nothing but the chain is trusted
state, so a forged file adds nothing.

**Writing.** A record is written whole, `good bytes of the kept mirror || record`,
to the mirror that was NOT kept. The kept one is written only after that, with the
same bytes, once the first is durable and reads back whole. A power cut at any byte
leaves one mirror whole, so the device boots on the chain it had, or on the one it
gets; the boot writes a mirror left behind again from the other (`trust::mirror_behind`).
With both level, losing either one to a bad sector loses no record: an enforced build
would otherwise find the chain below its floor and trust no key, the recovery slot's
included. When both are lost, that start ends with the reason on the screen, and a recovery medium that carries the records
(`make recovery-medium KEY_RECORDS=<file>`) gives them back to the disk ([update.md](../update.md)).

**One mirror that cannot be written.** A compromised key must be revocable on a failing
volume, so a revoke or a raise is then appended to the healthy mirror, in place: the
records before it are not rewritten, and a cut leaves a partial tail that a replay drops.
An add or a rotation is refused (`Storage`): trust that is not durable twice can wait for a
sound volume. The state is an alarm: `[KEYS] DEGRADED` on the console, a line in `ota keys`, and
0x200 in the `op` of the `key-rotation` decision record, which a boot that finds one mirror lost also
writes with `op` 0.

**Told before it is made.** Before the first write the flight recorder keeps, on the disk, the operation, the number and the
first eight bytes of the record's hash, and after the `key-rotation` record that the change is over. If the recorder cannot
keep it, an add or a rotation is refused (`Storage`); a revoke or a raise goes on, because refusing it would leave a stolen key
trusted, and the console says so. A boot that finds a change that is not over compares it with the last record of the chain and
writes a `key-change` record: made, not made, or that nobody can say (the chain is cut). A write that failed is left for that
boot too.

**Told when it is new.** A boot tells each record past the number that the machine knew before it (`key-change`, reason 8, and a
line on the console): a record that somebody with the root key put on the disk while the machine was off is in force and is
seen. The number is the TPM's floor where it holds one, else BOOTMETA's `min_key_seq`, which whoever writes the disk can raise.
The first boot of a volume tells none, and with BOOTMETA lost and no such floor nobody can say which are new. A record that the
console was applying when the power went has both this record and the one of the cut change.

A partial tail of a mirror is dropped and nothing is
appended to it: the next record goes where the good bytes end. (An earlier version truncated and rewrote
a single file; a cut in that window after a rotation left no key that verifies.)
Before a record is written, the set in force must equal what the mirrors replay to
(else the volume changed under us: `Storage`), and a record that retires a key should leave a
recovery slot that still starts: `KERN_R.SIG` signs `KERN_R.BIN`, as recovery,
with a key that stays. A record that would retire the only key it is signed with changes nothing at first
(`RecoverySlot`): the console says that recovery would not start afterwards and how to sign it again, and, where the system
that runs is signed by no key that stays either, to install one that is before the next restart. Signed again, the same
command passes. Where it cannot be, `ota keys apply <path> without-recovery` retires the key: whoever holds a stolen key and
writes the disk can sign the recovery image with it, and must not keep the key trusted that way. The recovery system then counts as
unusable and is told as such (below), and the retired key's signature on it is worth nothing. The word is
for that one record; it does not pass a record that leaves no verifying key (`LastKey`). That is asked when the record is added. A boot's replay does not ask it again: a
recovery image damaged later brings no retired key back. A boot with a retired key looks at the recovery system in
the background, and where it does not start with the keys in force it says `[KEYS] DEGRADED`, with what to
do, and writes a `key-rotation` record with 0x100 and `op` 0. A chain provisioned by copying the file
is taken as the root key signed it, and its first boot tells its records and the state of the recovery system.
With Kconfig `KEY_RETIRE_JUDGED_EACH_BOOT`, which the boot names as weaker than its level and the
separation postures do not offer, the replay applies the same rule, so a copied chain is judged at its first
boot: the replay stops at such a record, the set and the floor stay at the
record before it, and the next record is written where it stopped. Records up to
BOOTMETA's `min_key_seq` were admitted on an earlier boot and are not judged again.
With BOOTMETA lost and no TPM that holds the key floors, nothing tells which records those were:
the chain then stands as it is and only a record added is judged, or a key retired long ago would
be trusted again.
Where the recovery system did not start before the record either (`KERN_R.SIG` is missing, does not
parse, names a key the set does not trust, signs the image as an ordinary kernel, or does not match
it), the record takes nothing from it, and refused it would leave a stolen key trusted for as long as
somebody damages the slot. The key is retired, `[KEYS] DEGRADED` says that the machine has no recovery
system that starts and that `KERN_R.BIN` and `KERN_R.SIG` are to be written again from a stick, signed
as recovery (`sign_ota.py --recovery`) by a key that stays, and the `key-rotation` decision record
carries 0x100 in `op`.
With Kconfig `KEY_RETIRE_NEEDS_RECOVERY`, which the boot names as weaker than its level and the
separation postures do not offer, a build that enforces secure boot refuses it instead:
`RecoveryRole` when the image is signed as an ordinary kernel, else `RecoverySlot`. With it
`without-recovery` changes nothing: the key that signs the recovery image is not retired in any build. A record that
retires no key (an ADD) passes either way.

**Rollback.** What a volume writer can do is truncate or delete the chain.
BOOTMETA carries two raise-only numbers, written after the chain, at every accepted
record and at every boot's replay (so a chain provisioned by copying the file is
protected from its first boot): `min_key_epoch`, the floor, and `min_key_seq`, the
last record's number. The floor in force is the higher of the chain's and
BOOTMETA's, as `floor::lift` does for `min_sec_epoch`: a retired key stays retired
when the chain is cut. A chain that replays to a sequence number below
`min_key_seq` was cut, which also loses a REVOKE the floor never records: the set
it leads to is frozen (`Cut`: no record is applied, the boot says so) so the
holder of a revoked key cannot cut the chain and rotate itself into ownership.
What the frozen set verifies is what the cut chain holds: a revoked key verifies
again for UPDATES until the root restores the chain. This has the same weakness as
`min_sec_epoch` on the BOOTMETA backend (CRC only, whoever can write the volume can
lower both numbers); extending the TPM NV floor to carry them is the fix and is
**not done here**.

The floor rises when the record is accepted, not when a boot is confirmed: a
key change is independent of which slot runs, and a rolled-back slot must not
get an old key back.

## What the operator must know

* The recovery slot `KERN_R` is signed at the factory by the genesis key.
  A ROTATE, REVOKE or RAISE that retires that key makes slot R fail verification, so the console says so and changes nothing until
  R is signed again or the command is repeated with `without-recovery`; a chain copied to the volume is stopped at it only with
  `KEY_RETIRE_JUDGED_EACH_BOOT`.
  Rotate with ADD, re-sign R with the new key (`make sign-recovery`), then RAISE; or re-sign R first.
* The topology key, the package signers and the index key are separate trust
  anchors; they do not use the set. Only the update key is wired: `RSIG` of a
  kernel and of a livepatch, the `AZUM` manifest and the kernel-only
  receive's signature file.
* Microcode is applied before the volume is mounted, so it is checked against
  the embedded key alone. After the set is replayed the kernel looks again at the
  signer of the image it applied and, when the set no longer trusts it, says so
  and writes a refusal record; the patch is already in the CPU, so it is the next
  boot's check (the same one, now against the embedded key only) that is not
  changed. A revoked key therefore still signs microcode a booting unit accepts
  until the unit is reflashed or the embedded key is replaced; it is reported, not stopped.
* The ring-3 stager (`pkgd`) verifies bundles with its own embedded key, not the
  set. After a rotation `azpkg update` stages nothing signed by the new key, and
  still stages a bundle signed by the retired one; the kernel's switch, which
  does follow the set, is the gate and refuses it. Giving pkgd the set
  needs the update anchor, the root and the BOOTMETA floors in ring 3 (or a
  read-only interface of the kernel): not done.
* The genesis value binds the embedded keys and the root key, not a per-device id: two units
  built with the same embedded keys and root share a genesis, so a record chain valid for one is
  valid for the other (the fleet shares one chain by design). The device record's id (the
  topology's `DEVICE_ID`) is read after the key set is replayed, so it cannot be an input of
  the replay today; mixing it into `genesis` is one more argument when the id is available at
  that point.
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
* `KEY_RETIRE_JUDGED_EACH_BOOT`: default n; y judges the chain's newest records by the
  recovery system at each boot, not only when they are added.
* `KEY_RETIRE_NEEDS_RECOVERY`: default n; y refuses to retire a key while the recovery
  system does not start, or the key that signs it.
* `KEY_SET_MAX`: entries the set holds, 2 to 8, default 4.

## Tests

Host tests. `tests/host/crypto-tests` `keyset_tests` run the set: rotation,
revocation, the floor, replay and reorder, a forged signer, the capacity and the
last-key rule, a record spliced from another chain or another device and a reordered chain, the lookup among several keys, the chain replay with a truncated
tail, and the signing tool's record against the device's layout. Each rule has a
canary feature that skips it. `tests/host/ota-tests` `trust_tests` run what the
device does with it, with rotation off (the default `cargo test`: the chain is
ignored and a record refused) and on (`--features key-rotation`: the chain leads
to the set and BOOTMETA's floor holds when it is cut), and the update stager
takes the set. The kernel with the feature on type-checks on every ISA (a gate
row each). It boots with it on (`<isa>: key set chain, cut chain refused`,
on the three ISAs): a two-record chain on the volume is replayed and BOOTMETA
holds `min_key_seq=2`; the chain cut to one record is then said to be shorter than
BOOTMETA remembers and nothing more is applied.
