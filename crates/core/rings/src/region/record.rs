// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One region, one overwrite ring per record source, the same [`Envelope`] on
//! every record, and one reader ([`Merge`]) that returns them in time order.
//!
//! The kernel log, the decision records, the actuation telemetry and the
//! security records each have a ring here (`azos_records` places them). The
//! kernel writes. A ring-3 sink (`logd`) maps the region read-only. Both sides
//! compile this file, so the layout is the contract.
//!
//! Little endian:
//!
//! ```text
//! region  [0..4)      magic "REC1"           [4..8)    version
//!         [8..12)     rings (u32, at most MAX_RINGS)
//!         [16..24)    ts_hz: ticks per second of the timebase clock
//!         [64..192)   ring table, MAX_RINGS x 16 bytes:
//!                     offset u32, slot bytes u32, entries u32, source u8,
//!                     format u8 (the major of the source's own record format)
//! ring    [0..8)      head (u64): records claimed so far, alone on its line
//!         [8..16)     base (u64): the first record the ring ever held (a
//!                     ring that took over from another starts past 0)
//!         [16..24)    lapped (u64): records whose producer the ring lapped mid-store
//!         [64..)      entries x slot-bytes slots
//! slot    [0..8)      stamp: 2s+1 while record s is being stored, 2s+2 once whole
//!         [8..16)     seq    (u64)  s, the record's index in its ring since boot
//!         [16..24)    ts     (u64)  in the clock `clock` names
//!         [24]        clock  (u8)   CLOCK_*
//!         [25]        source (u8)   the ring's source
//!         [26..28)    kind   (u16)  the source's own record kind
//!         [28..30)    len    (u16)  payload bytes
//!         [30]        cpu    (u8)
//!         [31]        flags  (u8)   the source's own
//!         [32..)      payload
//! ```
//!
//! Rings sit back to back after the header. In a [`Layout`] with a segment the
//! tail rings start on the segment's alignment, behind a header of their own,
//! so the segment alone opens as a region.
//!
//! The stamp protocol is [`Log`](crate::Log)'s, over bytes, with a claim many
//! CPUs can take. A producer claims index `s` with one `fetch_add` on the
//! head. An interrupt that logs over a producer it interrupted gets the next
//! index, so the path takes no lock and masks nothing. It stores the record
//! between the two stamps and does not wait. A full ring overwrites the oldest
//! record.
//!
//! The reader has `READ|MAP` and writes nothing, so it cannot touch the
//! kernel's words. It keeps a cursor per ring and takes slot `c` when the
//! stamp is `2c+2`, then reads the stamp again after the copy. A stamp that
//! moved, or a cursor behind the oldest record, is a lap. The reader jumps to
//! the oldest record still present and reports how many it lost
//! ([`Read::Lost`]). A stamp below `2c+2` while the head is past `c` means the
//! producer claimed the slot and has not finished ([`Read::Pending`]). A whole
//! slot whose envelope names a different sequence than the stamp is not record
//! `c`. It is counted and dropped ([`Read::Stale`]), and never returned as `c`.
//!
//! A producer stalled mid-store (a descheduled vCPU, a long interrupt) can
//! share its slot with the producer that lapped it. It publishes with a
//! compare-and-swap from its own odd stamp, so it never covers the lapper's.
//! The stamp does not go backwards, and the stalled record is counted in
//! [`Ring::lapped`]. That does not cover a late payload store after the lapper
//! has already published. Those bytes sit under the lapper's even stamp, and a
//! reader in that window copies a mix. Every such record is in the `lapped`
//! count, so a sink can say how many may be torn. Closing the window needs a
//! claim that can fail, the way Linux's printk ring does with per-slot
//! descriptor states.
//!
//! Payload copies race the producer, as in a seqlock. The stamp re-check drops
//! a copy that raced. On riscv64, aarch64 and x86_64 a racing byte copy only
//! returns bytes some store wrote.
//!
//! [`Merge`] keeps a cursor and the next record of each ring, and returns the
//! oldest timestamp. A tie goes to the lower ring index. A producer still
//! storing holds the merge ([`Step::Pending`]). A newer record from another
//! ring is not returned ahead of it.

use crate::version::{FormatError, Version};
use core::sync::atomic::{fence, AtomicU64, Ordering};

/// `"REC1"`, as a little-endian word.
pub const MAGIC: u32 = u32::from_le_bytes(*b"REC1");
/// Layout version ([`crate::version`]). The header word at byte 4 holds the
/// major in its low half and the minor in its high half, so the first layout's
/// word is 1.0.
pub const VERSION_OF: Version = Version::new(1, 0);
/// [`VERSION_OF`] packed into the header word.
pub const VERSION: u32 = VERSION_OF.major as u32 | (VERSION_OF.minor as u32) << 16;
/// Surface name a [`FormatError`] for this region carries.
pub const SURFACE: &str = "records";
/// Eight rings per region. A source beyond the ones below gets a region of
/// its own, not a ninth ring of this one.
pub const MAX_RINGS: usize = 8;
/// Region header, ring table included.
pub const HDR_BYTES: usize = 192;
/// Bytes before a ring's first slot. The head sits on a line of its own.
pub const RING_HDR_BYTES: usize = 64;
/// Stamp plus envelope at the front of a slot. The payload follows.
pub const ENV_BYTES: usize = 32;

const OFF_VERSION: usize = 4;
const OFF_RINGS: usize = 8;
const OFF_TS_HZ: usize = 16;
const OFF_TABLE: usize = 64;
const DESC_BYTES: usize = 16;

const S_STAMP: usize = 0;
const S_SEQ: usize = 8;
const S_TS: usize = 16;
/// Clock, source, kind, len, cpu and flags in one little-endian word, so
/// their bytes are the layout's 24..32.
const S_META: usize = 24;

const _: () = assert!(OFF_TABLE + MAX_RINGS * DESC_BYTES <= HDR_BYTES && HDR_BYTES % 64 == 0);

/// Monotonic timebase every producer stamps with. `ts_hz` is ticks per second.
pub const CLOCK_TIMEBASE: u8 = 0;

/// Set on a record stamped before the timebase was calibrated (x86_64, until
/// `timer_probe`). Its `ts` runs fast. Only the order is meaningful.
pub const FLAG_CLOCK_UNCALIBRATED: u8 = 0x80;

/// Kernel log. Every line from `kerr!` through `kprintln!`.
pub const SOURCE_KLOG: u8 = 1;
/// Decision records (`azos_decision`).
pub const SOURCE_DECISION: u8 = 2;
/// Actuation telemetry. The ordinary events from `azos_actuation::logger`.
pub const SOURCE_TELEMETRY: u8 = 3;
/// Security records, hash-chained and sealed (`azos_seclog`).
pub const SOURCE_SECURITY: u8 = 4;
/// Reserved for the security telemetry ring (`MemObj klog.tel`). This layout
/// has no producer and no ring for it. Not [`SOURCE_TELEMETRY`], which is the
/// actuation telemetry.
pub const SOURCE_SECTEL: u8 = 5;

const _: () = {
    let s = [SOURCE_KLOG, SOURCE_DECISION, SOURCE_TELEMETRY, SOURCE_SECURITY, SOURCE_SECTEL];
    let mut i = 0;
    while i < s.len() {
        let mut j = i + 1;
        while j < s.len() {
            assert!(s[i] != s[j], "two record sources share a number");
            j += 1;
        }
        assert!(s[i] != 0 && (s[i] as usize) <= MAX_RINGS);
        i += 1;
    }
    assert!(SOURCE_SECTEL == 5);
};

/// Fields every record carries, whichever source wrote it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Envelope {
    /// Index of this record in its ring since boot.
    pub seq: u64,
    pub ts: u64,
    pub clock: u8,
    pub source: u8,
    pub kind: u16,
    /// Payload length. Not the slot size.
    pub len: u16,
    pub cpu: u8,
    pub flags: u8,
}

/// One ring, as the producer lays it out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RingSpec {
    pub source: u8,
    /// Major of the source's record format. 0 means the source has none.
    /// It lives in the ring descriptor, so a reader that maps the ring alone
    /// learns it before the first record.
    pub format: u8,
    /// Slot size. [`ENV_BYTES`] plus the payload, a multiple of 8.
    pub slot_bytes: u32,
    /// Slot count. A power of two.
    pub entries: u32,
}

impl RingSpec {
    /// Payload room in one slot.
    pub const fn payload(&self) -> usize {
        self.slot_bytes as usize - ENV_BYTES
    }
    const fn bytes(&self) -> usize {
        RING_HDR_BYTES + self.entries as usize * self.slot_bytes as usize
    }
    const fn valid(&self) -> bool {
        self.slot_bytes as usize > ENV_BYTES && self.slot_bytes % 8 == 0 && self.entries.is_power_of_two()
    }
}

/// Where a region's rings lie. In order after the header, except the rings
/// from `tail` on, which form a segment of their own when there are any. The
/// segment starts on an `align` boundary with a header that describes only its
/// rings, so a mapping of the segment alone opens as a region
/// ([`Region::open`]). The region's own header still describes every ring.
#[derive(Clone, Copy, Debug)]
pub struct Layout<'a> {
    pub rings: &'a [RingSpec],
    pub tail: usize,
    pub align: usize,
}

impl<'a> Layout<'a> {
    /// Every ring in order. No segment.
    pub const fn flat(rings: &'a [RingSpec]) -> Layout<'a> {
        Layout { rings, tail: rings.len(), align: 64 }
    }

    const fn split(&self) -> bool {
        self.tail < self.rings.len()
    }

    const fn head_rings(&self) -> &'a [RingSpec] {
        self.rings.split_at(self.tail).0
    }

    /// Rings that belong to the segment. Empty when there is no segment.
    pub const fn tail_rings(&self) -> &'a [RingSpec] {
        self.rings.split_at(self.tail).1
    }

    /// Where the segment starts. A multiple of `align`.
    pub const fn tail_offset(&self) -> usize {
        let end = sequential_bytes(self.head_rings());
        if cfg!(feature = "canary-record-segment-unaligned") { end } else { end.next_multiple_of(self.align) }
    }

    /// How long the region is, segment included when there is one.
    pub const fn bytes(&self) -> usize {
        if self.split() {
            self.tail_offset() + sequential_bytes(self.tail_rings())
        } else {
            sequential_bytes(self.rings)
        }
    }

    /// Byte offset of ring `i`, counting a segment when `i` falls in it.
    pub const fn offset(&self, i: usize) -> usize {
        if i < self.tail {
            sequential_offset(self.rings, i)
        } else {
            self.tail_offset() + sequential_offset(self.tail_rings(), i - self.tail)
        }
    }

    /// The region's header, as bytes. More than [`MAX_RINGS`] rings, or a ring
    /// that is not [`RingSpec::valid`], fails the build.
    pub const fn header(&self, ts_hz: u64) -> [u8; HDR_BYTES] {
        assert!(self.rings.len() <= MAX_RINGS && self.tail <= self.rings.len());
        let mut h = [0u8; HDR_BYTES];
        put(&mut h, 0, &MAGIC.to_le_bytes());
        put(&mut h, OFF_VERSION, &VERSION.to_le_bytes());
        put(&mut h, OFF_RINGS, &(self.rings.len() as u32).to_le_bytes());
        put(&mut h, OFF_TS_HZ, &ts_hz.to_le_bytes());
        let mut i = 0;
        while i < self.rings.len() {
            let r = self.rings[i];
            assert!(r.valid());
            let d = OFF_TABLE + i * DESC_BYTES;
            put(&mut h, d, &(self.offset(i) as u32).to_le_bytes());
            put(&mut h, d + 4, &r.slot_bytes.to_le_bytes());
            put(&mut h, d + 8, &r.entries.to_le_bytes());
            h[d + 12] = r.source;
            h[d + 13] = r.format;
            i += 1;
        }
        h
    }

    /// Format `base` as this region, every ring empty. Writes this header and,
    /// when there is a segment, the segment's own.
    ///
    /// # Safety
    /// `base` is 64-aligned, writable, zeroed, [`Layout::bytes`] long, and no
    /// producer or reader uses it yet.
    pub unsafe fn format(&self, base: *mut u8, ts_hz: u64) {
        let h = self.header(ts_hz);
        // SAFETY: the caller owns the region.
        unsafe { core::ptr::copy_nonoverlapping(h.as_ptr(), base, HDR_BYTES) };
        if self.split() && !cfg!(feature = "canary-record-segment-unheaded") {
            let t = Layout::flat(self.tail_rings()).header(ts_hz);
            // SAFETY: the segment starts inside the region with room for a header.
            unsafe { core::ptr::copy_nonoverlapping(t.as_ptr(), base.add(self.tail_offset()), HDR_BYTES) };
        }
        fence(Ordering::Release);
    }
}

const fn sequential_bytes(rings: &[RingSpec]) -> usize {
    sequential_offset(rings, rings.len())
}

const fn sequential_offset(rings: &[RingSpec], i: usize) -> usize {
    let mut n = HDR_BYTES;
    let mut k = 0;
    while k < i {
        n += rings[k].bytes();
        k += 1;
    }
    n
}

/// Length of a region that holds `rings` in order, with no segment.
pub const fn region_bytes(rings: &[RingSpec]) -> usize {
    Layout::flat(rings).bytes()
}

/// Byte offset of ring `i` when `rings` sit in order, with no segment.
pub const fn ring_offset(rings: &[RingSpec], i: usize) -> usize {
    Layout::flat(rings).offset(i)
}

/// Header bytes for `rings` in order. The const form a region in `.bss` is
/// built from.
pub const fn header(rings: &[RingSpec], ts_hz: u64) -> [u8; HDR_BYTES] {
    Layout::flat(rings).header(ts_hz)
}

const fn put(h: &mut [u8; HDR_BYTES], at: usize, b: &[u8]) {
    let mut i = 0;
    while i < b.len() {
        h[at + i] = b[i];
        i += 1;
    }
}

/// Format `base` as a region of `rings` in order, every ring empty.
///
/// # Safety
/// As [`Layout::format`], for [`region_bytes`]`(rings)` bytes.
pub unsafe fn format(base: *mut u8, rings: &[RingSpec], ts_hz: u64) {
    // SAFETY: the caller's contract.
    unsafe { Layout::flat(rings).format(base, ts_hz) }
}

#[inline]
unsafe fn word(base: *const u8, off: usize) -> &'static AtomicU64 {
    // SAFETY: the caller keeps `base + off` inside a live, 8-aligned region.
    unsafe { AtomicU64::from_ptr(base.add(off) as *mut u64) }
}

#[inline]
unsafe fn read_u32(base: *const u8, off: usize) -> u32 {
    // SAFETY: as `word`.
    unsafe { core::ptr::read_volatile(base.add(off) as *const u32) }
}

/// Where one ring's head and slots sit.
#[derive(Clone, Copy)]
struct Geom {
    ring: *mut u8,
    slot_bytes: usize,
    entries: u64,
    source: u8,
    format: u8,
}

impl Geom {
    #[inline]
    fn head(&self) -> &'static AtomicU64 {
        // SAFETY: the ring's first word, inside the region.
        unsafe { word(self.ring, 0) }
    }
    #[inline]
    fn base(&self) -> &'static AtomicU64 {
        // SAFETY: the ring's second word, inside the region.
        unsafe { word(self.ring, 8) }
    }
    #[inline]
    fn lapped(&self) -> &'static AtomicU64 {
        // SAFETY: the ring's third word, inside the region.
        unsafe { word(self.ring, 16) }
    }
    #[inline]
    fn oldest(&self, head: u64) -> u64 {
        head.saturating_sub(self.entries).max(self.base().load(Ordering::Relaxed))
    }
    #[inline]
    fn slot(&self, i: u64) -> *mut u8 {
        // SAFETY: the index is masked to the ring.
        unsafe { self.ring.add(RING_HDR_BYTES + (i & (self.entries - 1)) as usize * self.slot_bytes) }
    }
}

/// Why [`Region::open`] rejected a mapping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenError {
    /// Magic is wrong, or a ring does not fit in the mapping.
    NotARegion,
    /// The major is not one this reader accepts.
    Format(FormatError),
}

/// A region whose header has been checked. The rings it holds.
#[derive(Clone, Copy)]
pub struct Region {
    base: *mut u8,
    rings: usize,
    ts_hz: u64,
}

// SAFETY: every access to the region is through atomics or under the stamp
// protocol; the pointer is to memory that lives as long as the view is used.
unsafe impl Send for Region {}
unsafe impl Sync for Region {}

impl Region {
    /// Open `len` bytes at `base`. A later minor is accepted. Anything it adds
    /// sits in bytes this layout already reserves (zero here, ignored), and an
    /// unknown source is still just a ring. A different major is refused
    /// before the ring table is read.
    ///
    /// # Safety
    /// `base` is 64-aligned and readable for `len` bytes for as long as the
    /// view (and any ring of it) is used.
    pub unsafe fn open(base: *const u8, len: usize) -> Result<Region, OpenError> {
        if len < HDR_BYTES {
            return Err(OpenError::NotARegion);
        }
        // SAFETY: inside the header.
        let (magic, version, rings) = unsafe { (read_u32(base, 0), read_u32(base, OFF_VERSION), read_u32(base, OFF_RINGS)) };
        if magic != MAGIC {
            return Err(OpenError::NotARegion);
        }
        let found = Version::new(version as u16, (version >> 16) as u16);
        if cfg!(feature = "canary-record-exact-version") && found != VERSION_OF {
            return Err(OpenError::Format(FormatError { surface: SURFACE, reader: VERSION_OF, record: found }));
        }
        if !cfg!(feature = "canary-record-any-version") {
            VERSION_OF.reads(SURFACE, found).map_err(OpenError::Format)?;
        }
        if rings as usize > MAX_RINGS {
            return Err(OpenError::NotARegion);
        }
        let r = Region { base: base as *mut u8, rings: rings as usize, ts_hz: 0 };
        for i in 0..r.rings {
            let g = r.desc(i);
            let (off, slot, entries) = (g.0 as usize, g.1 as usize, g.2);
            let spec = RingSpec { source: 0, format: 0, slot_bytes: slot as u32, entries };
            if !spec.valid() || off % 64 != 0 || off < HDR_BYTES || off.checked_add(spec.bytes()).map_or(true, |end| end > len) {
                return Err(OpenError::NotARegion);
            }
        }
        // SAFETY: inside the header.
        let ts_hz = unsafe { word(base, OFF_TS_HZ).load(Ordering::Relaxed) };
        Ok(Region { ts_hz, ..r })
    }

    fn desc(&self, i: usize) -> (u32, u32, u32, u8, u8) {
        let d = OFF_TABLE + i * DESC_BYTES;
        // SAFETY: inside the header (`i < rings <= MAX_RINGS`).
        unsafe {
            (read_u32(self.base, d), read_u32(self.base, d + 4), read_u32(self.base, d + 8), *self.base.add(d + 12), *self.base.add(d + 13))
        }
    }

    fn geom(&self, i: usize) -> Option<Geom> {
        if i >= self.rings {
            return None;
        }
        let (off, slot, entries, source, format) = self.desc(i);
        // SAFETY: `open` checked the ring lies inside the region.
        Some(Geom { ring: unsafe { self.base.add(off as usize) }, slot_bytes: slot as usize, entries: entries as u64, source, format })
    }

    pub fn rings(&self) -> usize {
        self.rings
    }
    /// Ticks per second of [`CLOCK_TIMEBASE`], from the header.
    pub fn ts_hz(&self) -> u64 {
        self.ts_hz
    }
    /// Ring `i`, for reading.
    pub fn ring(&self, i: usize) -> Option<Ring> {
        self.geom(i).map(|g| Ring { g })
    }
    /// The ring whose source is `source`, for reading.
    pub fn ring_of(&self, source: u8) -> Option<Ring> {
        (0..self.rings).find_map(|i| self.ring(i).filter(|r| r.source() == source))
    }

    /// Ring `i`, for writing.
    ///
    /// # Safety
    /// The caller owns the region. It formatted it, or built it from
    /// [`header`], so the geometry it reads back is its own.
    pub unsafe fn writer(&self, i: usize) -> Option<Writer> {
        self.geom(i).map(|g| Writer { g })
    }
}

/// A copied record, a wait, a lap, or a sequence that did not match the slot.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Read {
    /// The record at the cursor, copied out. The cursor moved past it.
    Record,
    /// Nothing newer than the cursor.
    Empty,
    /// A producer has claimed the record at the cursor and has not finished
    /// storing it. Retry. A reader that keeps seeing this may [`Ring::skip`].
    Pending,
    /// The producer lapped the reader. This many records are gone. The cursor
    /// stands at the oldest one left.
    Lost(u64),
    /// The slot was whole, but its envelope named another sequence. Dropped.
    /// The cursor moved past it.
    Stale,
}

/// A ring, for reading. It holds no cursor. The reader keeps its own.
#[derive(Clone, Copy)]
pub struct Ring {
    g: Geom,
}

// SAFETY: as `Region`: a reader only loads, through atomics or under the stamp
// protocol.
unsafe impl Send for Ring {}
unsafe impl Sync for Ring {}

impl Ring {
    /// The ring at `ring`, laid out as `spec`. For a producer reading a region
    /// whose geometry it already knows.
    ///
    /// # Safety
    /// `ring` is the start of a ring of `spec` inside a live region.
    pub const unsafe fn at(ring: *const u8, spec: RingSpec) -> Ring {
        Ring {
            g: Geom { ring: ring as *mut u8, slot_bytes: spec.slot_bytes as usize, entries: spec.entries as u64, source: spec.source, format: spec.format },
        }
    }

    pub fn source(&self) -> u8 {
        self.g.source
    }
    pub fn format(&self) -> u8 {
        self.g.format
    }
    pub fn entries(&self) -> u64 {
        self.g.entries
    }
    pub fn payload(&self) -> usize {
        self.g.slot_bytes - ENV_BYTES
    }
    pub fn head(&self) -> u64 {
        self.g.head().load(Ordering::Acquire)
    }
    pub fn oldest(&self) -> u64 {
        self.g.oldest(self.head())
    }
    /// Records whose producer was lapped mid-store. Lost, and possibly read
    /// torn. The module notes describe that window.
    pub fn lapped(&self) -> u64 {
        self.g.lapped().load(Ordering::Relaxed)
    }

    /// The record at `*cursor`. Envelope into `env`, payload into `payload`,
    /// cut at the slot's payload or at `payload.len()`.
    pub fn read(&self, cursor: &mut u64, env: &mut Envelope, payload: &mut [u8]) -> Read {
        let head = self.head();
        let c = *cursor;
        let oldest = self.g.oldest(head);
        if c < oldest {
            *cursor = oldest;
            return self.lost(oldest - c);
        }
        if c >= head {
            return Read::Empty;
        }
        let slot = self.g.slot(c);
        // SAFETY: the slot is inside the region `open` validated.
        let stamp = unsafe { word(slot, S_STAMP) };
        let want = c.wrapping_mul(2).wrapping_add(2);
        let s = stamp.load(Ordering::Acquire);
        if s < want {
            return Read::Pending;
        }
        if s > want {
            return self.overrun(cursor);
        }
        let n = payload.len().min(self.payload());
        // SAFETY: loads inside the slot; a torn copy is caught by the stamp.
        unsafe {
            env.seq = word(slot, S_SEQ).load(Ordering::Relaxed);
            env.ts = word(slot, S_TS).load(Ordering::Relaxed);
            let m = word(slot, S_META).load(Ordering::Relaxed);
            (env.clock, env.source, env.kind, env.len) = (m as u8, (m >> 8) as u8, (m >> 16) as u16, (m >> 32) as u16);
            (env.cpu, env.flags) = ((m >> 48) as u8, (m >> 56) as u8);
            core::ptr::copy_nonoverlapping(slot.add(ENV_BYTES), payload.as_mut_ptr(), n);
        }
        #[cfg(feature = "test-hook")]
        test_hook::between_copy_and_recheck(slot as usize);
        #[cfg(not(feature = "canary-no-fence"))]
        fence(Ordering::Acquire);
        #[cfg(not(feature = "canary-no-recheck"))]
        if stamp.load(Ordering::Relaxed) != want {
            return self.overrun(cursor);
        }
        #[cfg(not(feature = "canary-record-stale"))]
        if env.seq != c || env.source != self.g.source {
            *cursor = c + 1;
            return Read::Stale;
        }
        *cursor = c + 1;
        Read::Record
    }

    fn overrun(&self, cursor: &mut u64) -> Read {
        let oldest = self.oldest().max(*cursor + 1);
        let lost = oldest - *cursor;
        *cursor = oldest;
        self.lost(lost)
    }

    #[cfg_attr(feature = "canary-no-overrun", allow(unused_variables))]
    fn lost(&self, n: u64) -> Read {
        // Canary: the jump goes unreported.
        #[cfg(feature = "canary-no-overrun")]
        return Read::Empty;
        #[cfg(not(feature = "canary-no-overrun"))]
        Read::Lost(n)
    }

    /// Leave the record at `*cursor` behind. For a producer that never finished it.
    pub fn skip(&self, cursor: &mut u64) {
        *cursor += 1;
    }
}

/// A ring, for writing. Any number of producers may publish at once.
#[derive(Clone, Copy)]
pub struct Writer {
    g: Geom,
}

// SAFETY: as `Region`.
unsafe impl Send for Writer {}
unsafe impl Sync for Writer {}

/// Payload of a record being stored. Stores stop at the end of the slot.
pub struct Payload {
    at: *mut u8,
    cap: usize,
}

impl Payload {
    /// Store `b` at payload offset `off`. Cut at the end of the slot.
    #[inline]
    pub fn bytes(&mut self, off: usize, b: &[u8]) {
        if off >= self.cap {
            return;
        }
        let n = b.len().min(self.cap - off);
        // SAFETY: inside the claimed slot.
        unsafe { core::ptr::copy_nonoverlapping(b.as_ptr(), self.at.add(off), n) };
    }
    /// Store `v` at payload offset `off`. `off` must be 8-aligned. A word that
    /// would pass the end of the slot is not stored.
    #[inline]
    pub fn word(&mut self, off: usize, v: u64) {
        if off % 8 == 0 && off + 8 <= self.cap {
            // SAFETY: inside the claimed slot, aligned (slots are 8-aligned).
            unsafe { word(self.at, off).store(v, Ordering::Relaxed) };
        }
    }
    /// Store one byte at payload offset `off`. Past the slot, this does nothing.
    #[inline]
    pub fn byte(&mut self, off: usize, v: u8) {
        if off < self.cap {
            // SAFETY: inside the claimed slot.
            unsafe { core::ptr::write_volatile(self.at.add(off), v) };
        }
    }
    pub fn cap(&self) -> usize {
        self.cap
    }
}

/// Envelope fields the producer chooses. Sequence and source belong to the ring.
#[derive(Clone, Copy, Debug, Default)]
pub struct Head {
    pub ts: u64,
    pub clock: u8,
    pub kind: u16,
    pub len: u16,
    pub cpu: u8,
    pub flags: u8,
}

impl Writer {
    /// The ring at `ring`, laid out as `spec`, for writing.
    ///
    /// # Safety
    /// `ring` is the start of a ring of `spec` inside a live region the
    /// caller owns.
    pub const unsafe fn at(ring: *mut u8, spec: RingSpec) -> Writer {
        Writer { g: Geom { ring, slot_bytes: spec.slot_bytes as usize, entries: spec.entries as u64, source: spec.source, format: spec.format } }
    }

    pub fn source(&self) -> u8 {
        self.g.source
    }
    pub fn payload(&self) -> usize {
        self.g.slot_bytes - ENV_BYTES
    }
    pub fn head(&self) -> u64 {
        self.g.head().load(Ordering::Relaxed)
    }

    /// Store one record. `fill` writes the payload. Does not wait. Returns the
    /// record's sequence.
    #[inline]
    pub fn publish(&self, h: &Head, fill: impl FnOnce(&mut Payload)) -> u64 {
        let s = self.g.head().fetch_add(1, Ordering::Relaxed);
        self.store(s, s, h, fill);
        s
    }

    /// Store under claimed index `s`, with the envelope naming `seq`.
    #[inline]
    fn store(&self, s: u64, seq: u64, h: &Head, fill: impl FnOnce(&mut Payload)) {
        let slot = self.g.slot(s);
        // SAFETY: every store is inside the claimed slot.
        let stamp = unsafe { word(slot, S_STAMP) };
        let odd = s.wrapping_mul(2).wrapping_add(1);
        stamp.store(odd, Ordering::Relaxed);
        #[cfg(not(feature = "canary-no-fence"))]
        fence(Ordering::Release);
        // Clock, source, kind, length, CPU and flags go out as one store.
        let meta = h.clock as u64
            | (self.g.source as u64) << 8
            | (h.kind as u64) << 16
            | (h.len as u64) << 32
            | (h.cpu as u64) << 48
            | (h.flags as u64) << 56;
        unsafe {
            word(slot, S_SEQ).store(seq, Ordering::Relaxed);
            word(slot, S_TS).store(h.ts, Ordering::Relaxed);
            word(slot, S_META).store(meta, Ordering::Relaxed);
        }
        // SAFETY: the payload area of the claimed slot.
        fill(&mut Payload { at: unsafe { slot.add(ENV_BYTES) }, cap: self.payload() });
        // A lapper owns the slot. Its stamp stays, and this record is lost.
        if stamp.compare_exchange(odd, odd.wrapping_add(1), Ordering::Release, Ordering::Relaxed).is_err() {
            self.g.lapped().fetch_add(1, Ordering::Relaxed);
        }
    }

    /// [`publish`](Self::publish), its envelope naming the sequence before
    /// the one it takes: a record no reader may hand on as its slot's. For
    /// the gate's stale-sequence canary only.
    pub fn publish_stale(&self, h: &Head, fill: impl FnOnce(&mut Payload)) -> u64 {
        let s = self.g.head().fetch_add(1, Ordering::Relaxed);
        self.store(s, s.wrapping_sub(1), h, fill);
        s
    }

    /// Copy every record `from` still holds, under the sequence it already has,
    /// so an id handed out before the copy names the same record after it. A
    /// stale sequence is copied as it is. Records `from` no longer holds are
    /// skipped, and this ring's head starts past them. A record still being
    /// stored would leave a gap. The caller rules that out: nothing writes
    /// `from` during the copy. Returns how many were skipped.
    ///
    /// # Safety
    /// This ring is empty and nobody else writes it, and nobody writes `from`,
    /// until this returns.
    pub unsafe fn replay(&self, from: &Ring) -> u64 {
        #[cfg(not(feature = "canary-record-renumber"))]
        let first = from.oldest();
        // Canary: the copy starts its numbers at 0, as a plain re-push would.
        #[cfg(feature = "canary-record-renumber")]
        let (first, from_first) = (0, from.oldest());
        self.g.base().store(first, Ordering::Relaxed);
        self.g.head().store(first, Ordering::Relaxed);
        let mut buf = [0u8; REPLAY_PAYLOAD_MAX];
        let mut env = Envelope::default();
        #[cfg(not(feature = "canary-record-renumber"))]
        let mut c = first;
        #[cfg(feature = "canary-record-renumber")]
        let mut c = from_first;
        while c < from.head() {
            #[cfg(not(feature = "canary-record-renumber"))]
            let at = c;
            #[cfg(feature = "canary-record-renumber")]
            let at = c - from_first;
            let got = from.read(&mut c, &mut env, &mut buf);
            debug_assert!(got != Read::Pending, "nothing writes the ring being copied");
            if got == Read::Record || got == Read::Stale {
                // A stale record stays stale. It is copied under the sequence it
                // named, so readers of this ring drop and count it too.
                let h = Head { ts: env.ts, clock: env.clock, kind: env.kind, len: env.len, cpu: env.cpu, flags: env.flags };
                let n = (env.len as usize).min(buf.len());
                let seq = if got == Read::Record { at } else { env.seq };
                self.g.head().store(at + 1, Ordering::Relaxed);
                self.store(at, seq, &h, |p| p.bytes(0, &buf[..n]));
            } else {
                c = c.max(at + 1);
                self.g.head().store(at + 1, Ordering::Relaxed);
            }
        }
        fence(Ordering::Release);
        first
    }
}

/// Payload bytes [`Writer::replay`] will carry. A ring whose slots hold more
/// cannot be handed over. Its producer asserts that at build time.
pub const REPLAY_PAYLOAD_MAX: usize = 512;

/// A test hook between a reader's copy and its stamp re-check, the window a
/// racing producer would land in. Host tests only (`tests/host/rings-tests`).
/// It applies to one region. A read of another region, by another test in the
/// same process, leaves the hook alone.
#[cfg(feature = "test-hook")]
pub mod test_hook {
    use core::sync::atomic::{AtomicUsize, Ordering};
    static HOOK: AtomicUsize = AtomicUsize::new(0);
    static FROM: AtomicUsize = AtomicUsize::new(0);
    static TO: AtomicUsize = AtomicUsize::new(0);
    /// Call `f` once, on the next read of a slot in `base..base + len`.
    pub fn set(base: usize, len: usize, f: fn()) {
        FROM.store(base, Ordering::SeqCst);
        TO.store(base + len, Ordering::SeqCst);
        HOOK.store(f as usize, Ordering::SeqCst);
    }
    pub(super) fn between_copy_and_recheck(slot: usize) {
        #[cfg(not(feature = "canary-hook-any-region"))]
        if slot < FROM.load(Ordering::SeqCst) || slot >= TO.load(Ordering::SeqCst) {
            return;
        }
        #[cfg(feature = "canary-hook-any-region")]
        let _ = slot;
        let f = HOOK.swap(0, Ordering::SeqCst);
        if f != 0 {
            // SAFETY: only `set` stores here, a `fn()`.
            unsafe { core::mem::transmute::<usize, fn()>(f)() };
        }
    }
}

/// The next merged record, or why the merge did not return one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Step {
    /// The oldest record across the rings, taken from ring `ring`.
    Record { ring: usize },
    /// Nothing left in any ring.
    Empty,
    /// Ring `ring` has a producer mid-store at its cursor. Nothing comes out
    /// until that store finishes, or the reader [`Merge::skip`]s it.
    Pending { ring: usize },
    /// Ring `ring` lapped the reader. `n` records are gone.
    Lost { ring: usize, n: u64 },
    /// Ring `ring` held a record of a stale sequence. It was dropped.
    Stale { ring: usize },
}

/// The one reader of a region. One cursor per ring, and the next record of
/// each, returned oldest first. `P` is how many payload bytes are kept per
/// ring, the largest slot the reader cares about. A longer payload is cut.
#[derive(Clone, Copy)]
pub struct Merge<const P: usize> {
    region: Region,
    cursor: [u64; MAX_RINGS],
    have: [bool; MAX_RINGS],
    env: [Envelope; MAX_RINGS],
    buf: [[u8; P]; MAX_RINGS],
    lost: [u64; MAX_RINGS],
    stale: [u64; MAX_RINGS],
}

impl<const P: usize> Merge<P> {
    /// A reader of `region` that starts at the oldest record of each ring.
    pub fn oldest(region: Region) -> Self {
        let mut m = Merge {
            region,
            cursor: [0; MAX_RINGS],
            have: [false; MAX_RINGS],
            env: [Envelope::default(); MAX_RINGS],
            buf: [[0; P]; MAX_RINGS],
            lost: [0; MAX_RINGS],
            stale: [0; MAX_RINGS],
        };
        for i in 0..region.rings() {
            m.cursor[i] = region.ring(i).map_or(0, |r| r.oldest());
        }
        m
    }

    pub fn region(&self) -> &Region {
        &self.region
    }

    /// Sequence ring `ring` will hand out next, counting a record already buffered.
    pub fn cursor(&self, ring: usize) -> u64 {
        if ring >= MAX_RINGS {
            return 0;
        }
        if self.have[ring] { self.env[ring].seq } else { self.cursor[ring] }
    }

    /// Move ring `ring`'s cursor to `seq`, as a sink resuming where its files
    /// end. Drops a record that was already buffered.
    pub fn seek(&mut self, ring: usize, seq: u64) {
        if ring < self.region.rings() {
            self.cursor[ring] = seq;
            self.have[ring] = false;
        }
    }

    /// Records ring `ring` lost to laps after this reader started.
    pub fn lost(&self, ring: usize) -> u64 {
        self.lost.get(ring).copied().unwrap_or(0)
    }
    /// Records of ring `ring` dropped for a stale sequence after this reader started.
    pub fn stale(&self, ring: usize) -> u64 {
        self.stale.get(ring).copied().unwrap_or(0)
    }

    /// Leave behind the record ring `ring` is stuck on.
    pub fn skip(&mut self, ring: usize) {
        if ring < self.region.rings() && !self.have[ring] {
            self.cursor[ring] += 1;
        }
    }

    /// The oldest record not yet returned. Envelope into `env`, payload into
    /// `payload`, cut at `P` and at `payload.len()`.
    pub fn next(&mut self, env: &mut Envelope, payload: &mut [u8]) -> Step {
        for i in 0..self.region.rings() {
            if self.have[i] {
                continue;
            }
            let Some(r) = self.region.ring(i) else { continue };
            match r.read(&mut self.cursor[i], &mut self.env[i], &mut self.buf[i]) {
                Read::Record => self.have[i] = true,
                Read::Empty => {}
                // Canary: a producer mid-store reads as an empty ring.
                #[cfg(feature = "canary-record-pending-empty")]
                Read::Pending => {}
                #[cfg(not(feature = "canary-record-pending-empty"))]
                Read::Pending => return Step::Pending { ring: i },
                Read::Lost(n) => {
                    self.lost[i] += n;
                    return Step::Lost { ring: i, n };
                }
                Read::Stale => {
                    self.stale[i] += 1;
                    return Step::Stale { ring: i };
                }
            }
        }
        let mut best: Option<usize> = None;
        for i in 0..self.region.rings() {
            if !self.have[i] {
                continue;
            }
            #[cfg(feature = "canary-record-unordered")]
            if best.is_none() {
                best = Some(i);
            }
            #[cfg(not(feature = "canary-record-unordered"))]
            match best {
                Some(b) if self.env[b].ts <= self.env[i].ts => {}
                _ => best = Some(i),
            }
        }
        let Some(b) = best else { return Step::Empty };
        self.have[b] = false;
        *env = self.env[b];
        let n = payload.len().min(P);
        payload[..n].copy_from_slice(&self.buf[b][..n]);
        Step::Record { ring: b }
    }
}
