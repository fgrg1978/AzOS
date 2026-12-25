# Integrity of the durable records on the volume

> **Status:** draft
>
> **Supersedes:** none
> **Superseded by:** none

## Summary

The flight recorder's files (`/LOG/LOGnnnnn.BIN`), the `@decision` lines
`logd` writes, and the package journal (`JOURNAL.BIN`, in `/pkg` on the package volume and in `/fat/PKG` without one) are plain
files. Anyone who can write the volume, for example a host that mounts it over
USB mass storage, can append a record that looks like the kernel's. The sealed
security log (`azos_seclog`, Kconfig `SEC_LOG`) already chains the records of
the security ring and anchors the chain in a seal backend; this note proposes
extending that machinery to the three files, so a reader can tell a record the
kernel wrote from one placed on the volume afterwards. Nothing here is
implemented.

Source: `crates/core/seclog/src/lib.rs`, `crates/core/seclog/src/chain.rs`,
`crates/core/actuation/src/logger.rs`, `userspace/lib/packages/src/service.rs`.

## Motivation

- A receipt in `/LOG` is evidence of a refusal (see `crates/core/decision`,
  `ProvenanceRecord::to_compact`). The recorder writes no MAC and no chain, so a
  record appended by a volume writer decodes exactly like the kernel's.
- The seal's `sink_digest` is the running digest of the sink's declarations
  (range and classes, `chain::declaration`), not of the sink's lines. A `logd`
  line of module `@decision` is not covered by it.
- The safety refusals (`Rule::is_safety`) are not in any security class, so
  with `SEC_LOG` on they are chained nowhere; with it off (the robot and generic
  presets, small boards by default) nothing is chained.
- `JOURNAL.BIN` is appended to by ring-3 `pkgd` and by the kernel's boot-time
  apply. The kernel does not replay it, so its own view is not affected, but
  the forensic reading of package history is as trustworthy as the volume.

Source: `config/axes/Kconfig.security` (the presets), `crates/core/trace/Kconfig.trace` (`SEC_LOG`), `crates/core/decision/src/lib.rs`
(`SECURITY_RULES`, `SAFETY_RULES`).

## Detailed design

Three parts, in the order they would land.

### 1. The safety rules enter the chain

Add a security class `Safety` (`azos_seclog::Class`) and map `Rule::is_safety`
rules to it in `Rule::security_class`. The class count (`CLASSES`) grows by one;
the per-class shares of the security ring's cap apply to it as to the others.
Safety refusals are system events and are never paced, so the class would not be
a flood vector. `PRESET_ROBOT` and `PRESET_GENERIC` would select `SEC_LOG` where
the preset has the recorder (a build row `PRESET_ROBOT + SEC_LOG` holds it).

### 2. A per-boot chained MAC over the recorder's records

The recorder derives a key `K_log = HMAC-SHA256(K_seal, "azos/log/v1" || boot
anchor || nonce)`, where `K_seal` is the key the seal backend already holds for
the boot (`azos_seclog::Anchor`: the boot anchor and nonce; on a TPM the key is
an HMAC key sealed to the platform, on the forward-only backend a per-boot
random). Each file starts with a header record carrying the boot anchor, the
nonce and the chain's first value. Every `LOG_RECORD_SIZE` record the flusher
writes is folded into `t_i = HMAC(K_log, t_{i-1} || record_i)`, and one record
in N (and the last at close) is a trailer record carrying `t_i`. The compact
receipt layout (`COMPACT_VERSION` 2) has no spare byte for a per-record tag, so
the tag is a trailer kind of its own, not part of the receipt.

A verifier with the boot's anchor recomputes the chain; a record appended or
edited by a volume writer fails at the next trailer. A truncation shows as a
missing final trailer against the seal's `through` sequence, which already
commits the head of the security chain. The seal then commits the recorder's
chain value too: `Seal::sink_digest` today folds the sink's declarations; the
proposal folds `t_last` of each finished file into the same running digest, so
the seal covers the files.

### 3. `logd`'s `@decision` lines and `JOURNAL.BIN`

- `logd` writes each `@decision` line with a trailing field `mac=` computed over
  the line's text with `K_log` the same way, and folds the line digests into its
  sink declaration (`chain::declaration`), exactly as it does for `@security`.
- `JOURNAL.BIN` records appended by the kernel carry the same trailer. The
  records pkgd appends from ring 3 cannot be MACed with a kernel key, so they
  are not trusted: a package decision that has to be trustworthy goes to the
  kernel (a call that names the package authority and returns the record's id)
  and the kernel writes it, MAC included. This is also what lets `decisd` answer
  for runtime package and OTA refusals today recorded only in the file.

### Interface and cost

- New Kconfig `LOG_INTEGRITY` (depends on `SEC_LOG`); the per-trailer interval
  `LOG_MAC_INTERVAL` (records).
- One HMAC-SHA256 per record on the flusher, which already does block I/O; none
  on a producer's path. The compact receipt's five payloads are folded as five
  records.
- A verifier: extend `azos_seclog::verify` with a recorder-file mode, and a
  `seclog_row tamper` twin that appends a `COMPACT_BASE_CODE` record to a session
  file and expects the verifier to fail it.

Source: `crates/core/seclog/src/chain.rs`, `crates/core/seclog/src/verify.rs`,
`crates/core/actuation/src/logger.rs` (flusher).

## Alternatives considered

- Signing each record with an asymmetric key: a signature is 64 bytes and the
  record is 32; it would need a record kind of its own per record. The chained
  MAC amortises one tag over many records and the seal already anchors the key.
- Keeping the recorder unchained and relying on the seal alone: the seal covers
  the ring, not the files, so a file edit goes undetected.

Source: `crates/core/seclog/src/chain.rs`.

## Open questions

- Which boots have a seal backend with a key (`Backend`): the forward-only
  backend's key lives in kernel memory, so after a reset the verifier trusts the
  console transcript, as the seal does today.
- Whether the compact receipt's `session_id` (the log file serial the boot
  opened) should be replaced by the boot anchor's first bytes once the chain
  exists, so a receipt names the chain it is in.

Source: `crates/core/seclog/src/lib.rs` (`Backend`, `Anchor`).
