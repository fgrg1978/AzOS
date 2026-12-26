// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Hash chain and sealer state. The kernel pass and the host tests share it.

use crate::{canon, kind, Anchor, Backend, Envelope, Hash, Reason, Seal, CANON_MAX, CLASSES, FLAG_DIVERGED, FLAG_HARDWARE};
use azos_crypto::sha256::Sha256;

const TAG: &[u8] = b"azos/seclog/v1";
const _: () = assert!(TAG[TAG.len() - 1] == b'0' + crate::VERSION && crate::VERSION < 10);

const TAG_NONCE: &[u8] = b"azos/seclog/nonce/v1";

const TAG_FOLD: u8 = 1;
const TAG_SEAL: u8 = 2;
const TAG_DECLARATION: u8 = 3;

/// Head before the first record. `boot_anchor` and `nonce` name the boot.
pub fn genesis(boot_anchor: &Hash, nonce: u64) -> Hash {
    let mut h = Sha256::new();
    h.update(TAG);
    h.update(boot_anchor);
    h.update(&nonce.to_le_bytes());
    h.finalize()
}

/// Derive a 64-bit boot nonce from a pool draw and monotonic ticks since reset.
/// A deterministic boot that repeats both inputs repeats the nonce.
pub fn boot_nonce(pool: &[u8; 16], ticks: u64) -> u64 {
    let mut h = Sha256::new();
    h.update(TAG_NONCE);
    h.update(pool);
    h.update(&ticks.to_le_bytes());
    let d = h.finalize();
    u64::from_le_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]])
}

/// The anchor record a boot publishes; its nonce is the one the boot's [`Sealer`] must start from.
pub fn boot_anchor(backend: Backend, flags: u8, reason: Reason, counter: u64, value: Hash, pool: &[u8; 16], ticks: u64) -> Anchor {
    Anchor { backend, flags, reason, nonce: boot_nonce(pool, ticks), counter, value }
}

pub fn fold_canon(head: &Hash, canon: &[u8]) -> Hash {
    let mut h = Sha256::new();
    h.update(&[TAG_FOLD]);
    h.update(head);
    h.update(canon);
    h.finalize()
}

pub fn fold(head: &Hash, env: &Envelope, payload: &[u8]) -> Hash {
    let mut c = [0u8; CANON_MAX];
    let n = canon(env, payload, &mut c);
    fold_canon(head, &c[..n])
}

/// What a seal commits besides the boot anchor and the head.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SealNumbers {
    pub count: u32,
    pub counter: u64,
    pub through: u64,
    pub sink_lost: u64,
    pub sink_start: u64,
    pub sink_digest: Hash,
}

/// Digest of sink-loss declarations through this one. `prev` is the digest so far. This declaration is `count` records from `first`, split by `by_class`, and whether the sink is running.
pub fn declaration(prev: &Hash, first: u64, count: u64, by_class: &[u32; CLASSES], sink_alive: bool) -> Hash {
    let mut h = Sha256::new();
    h.update(&[TAG_DECLARATION]);
    h.update(prev);
    h.update(&first.to_le_bytes());
    h.update(&count.to_le_bytes());
    for c in by_class {
        h.update(&c.to_le_bytes());
    }
    h.update(&[sink_alive as u8]);
    h.finalize()
}

/// Digest a seal commits to the backend.
pub fn seal_data(boot_anchor: &Hash, nonce: u64, n: &SealNumbers, head: &Hash) -> Hash {
    let mut h = Sha256::new();
    h.update(&[TAG_SEAL]);
    h.update(boot_anchor);
    h.update(&nonce.to_le_bytes());
    h.update(&n.count.to_le_bytes());
    h.update(&n.counter.to_le_bytes());
    h.update(&n.through.to_le_bytes());
    h.update(&n.sink_lost.to_le_bytes());
    h.update(&n.sink_start.to_le_bytes());
    h.update(&n.sink_digest);
    h.update(head);
    h.finalize()
}

pub fn data_of(s: &Seal) -> Hash {
    let n = SealNumbers {
        count: s.count,
        counter: s.counter,
        through: s.through,
        sink_lost: s.sink_lost,
        sink_start: s.sink_start,
        sink_digest: s.sink_digest,
    };
    seal_data(&s.boot_anchor, s.nonce, &n, &s.head)
}

/// Value the backend holds after `anchor` is extended with `data`. TPM2_NV_Extend of a SHA-256 index.
pub fn extend(anchor: &Hash, data: &Hash) -> Hash {
    let mut h = Sha256::new();
    h.update(anchor);
    h.update(data);
    h.finalize()
}

/// Head of the records folded so far, and the value the backend holds.
#[derive(Clone, Copy, Debug)]
pub struct Sealer {
    head: Hash,
    anchor: Hash,
    boot_anchor: Hash,
    nonce: u64,
    backend: Backend,
    next: u64,
    count: u32,
    unsealed: u64,
    sink_lost: u64,
    sink_start: u64,
    sink_digest: Hash,
}

impl Sealer {
    /// `boot_anchor` is the value the backend held at boot. The first record is sequence 0.
    pub fn new(backend: Backend, boot_anchor: Hash, nonce: u64) -> Sealer {
        Sealer {
            head: genesis(&boot_anchor, nonce),
            anchor: boot_anchor,
            boot_anchor,
            nonce,
            backend,
            next: 0,
            count: 0,
            unsealed: 0,
            sink_lost: 0,
            sink_start: 0,
            sink_digest: [0; 32],
        }
    }

    pub fn next(&self) -> u64 {
        self.next
    }

    pub fn head(&self) -> Hash {
        self.head
    }

    pub fn backend(&self) -> Backend {
        self.backend
    }

    /// Anchor of the last seal, or the boot anchor when none has run.
    pub fn anchor(&self) -> Hash {
        self.anchor
    }

    pub fn nonce(&self) -> u64 {
        self.nonce
    }

    pub fn count(&self) -> u32 {
        self.count
    }

    /// Records folded since the last seal. Seal records are not counted. The pass seals only while this is non-zero.
    pub fn unsealed(&self) -> u64 {
        self.unsealed
    }

    /// Sequences from [`next`](Self::next) up to `seq` were never folded. Returns `(first, count)` to declare, or `None`. Continues at `seq`.
    pub fn skip_to(&mut self, seq: u64) -> Option<(u64, u64)> {
        let loss = (seq > self.next).then(|| (self.next, seq - self.next));
        self.next = self.next.max(seq);
        loss
    }

    /// Fold `env` and `payload` when `env.seq` is the next record. A record already before [`next`](Self::next) is not folded a second time.
    pub fn fold(&mut self, env: &Envelope, payload: &[u8]) -> bool {
        if env.seq < self.next {
            return false;
        }
        self.head = fold(&self.head, env, payload);
        self.next = env.seq + 1;
        if env.kind != kind::SEAL {
            self.unsealed += 1;
        }
        true
    }

    /// The sink lost `count` records from `first`, as a record already folded says. Later seals report it. A loss that continues the sink's start moves that start.
    pub fn sink_lost(&mut self, first: u64, count: u64, by_class: &[u32; CLASSES], sink_alive: bool) {
        self.sink_lost += count;
        self.sink_digest = declaration(&self.sink_digest, first, count, by_class, sink_alive);
        if first <= self.sink_start {
            self.sink_start = self.sink_start.max(first + count);
        }
    }

    fn numbers(&self, counter: u64) -> SealNumbers {
        SealNumbers {
            count: self.count + 1,
            counter,
            through: self.next,
            sink_lost: self.sink_lost,
            sink_start: self.sink_start,
            sink_digest: self.sink_digest,
        }
    }

    /// Digest the next seal commits. `counter` is the value after the increment, or 0 when the backend has none.
    pub fn data(&self, counter: u64) -> Hash {
        seal_data(&self.boot_anchor, self.nonce, &self.numbers(counter), &self.head)
    }

    /// Anchor the backend would hold after the next extend, at `counter`.
    pub fn expected(&self, counter: u64) -> Hash {
        extend(&self.anchor, &self.data(counter))
    }

    /// Commit a frozen candidate. Records folded while it was retried stay with the sealer.
    pub(crate) fn commit_candidate(&mut self, seal: &Seal, covered: u64) {
        self.count = seal.count;
        self.anchor = seal.anchor;
        self.unsealed -= covered;
    }

    /// `hardware` was taken at `counter` and read back as `held`, or `None` when the read failed.
    /// The anchor moves either way. A read-back other than the extend becomes the anchor and sets [`FLAG_DIVERGED`].
    pub fn seal(&mut self, hardware: bool, counter: u64, held: Option<Hash>, extra_flags: u8) -> Seal {
        let data = self.data(counter);
        let prev = self.anchor;
        let expected = extend(&prev, &data);
        let anchor = held.unwrap_or(expected);
        let mut flags = extra_flags;
        if hardware {
            flags |= FLAG_HARDWARE;
        }
        if anchor != expected {
            flags |= FLAG_DIVERGED;
        }
        self.count += 1;
        self.anchor = anchor;
        self.unsealed = 0;
        Seal {
            backend: self.backend,
            flags,
            count: self.count,
            through: self.next,
            counter,
            nonce: self.nonce,
            head: self.head,
            anchor,
            prev,
            boot_anchor: self.boot_anchor,
            sink_lost: self.sink_lost,
            sink_start: self.sink_start,
            sink_digest: self.sink_digest,
        }
    }
}
