// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The same `INA219.AZ` loaded into ring 0 (`d`): `azos_azmod::Host` over
//! `ring0::Ring0` with a fake kernel whose module pool sits in the kernel
//! half and keeps a read-write or read-execute state per page, so a test
//! can say where the module ran, what was executable when, and what an
//! unload left behind.

use super::{built_hardening, module, payload, sign, verdict, EXPORTS, ISAS, WINDOW};
use azos_azmod::binding::{Binding, Slot, SLOTS};
use azos_azmod::ring0::{Kernel, Ring0};
use azos_azmod::{Host, Refusal};
use azos_crypto::sig::RsigKind;
use azos_drvkit::az::{self, grant, Grant};
use azos_relobj::Isa;
use std::collections::HashMap;

/// A kernel-half pool address, far from the ring-3 window the record binds.
const POOL: u64 = 0xffff_ffc0_4000_0000;
const SLOT_BYTES: u64 = 0x10_0000;
const PAGE: u64 = 4096;
/// Kit functions within branch reach of the pool, and out of it.
const KIT_NEAR: u64 = POOL - 0x20_0000;
const KIT_FAR: u64 = 0xffff_ffff_8000_0000;

struct FakeKernel {
    mem: Vec<u8>,
    exec: Vec<bool>,
    kit_base: u64,
    floors: HashMap<Vec<u8>, u32>,
    bound: u32,
    entered: usize,
    /// Every seal: the range and its bytes as they were made executable.
    seals: Vec<(u64, Vec<u8>)>,
    unseals: Vec<(u64, u64)>,
    /// What the kernel was built with: by default what `make az` builds a
    /// module of its ISA with.
    hardening: u8,
    /// The entry returns this.
    entry_returns: i32,
    /// The floor store cannot keep a new epoch.
    store_fails: bool,
    /// The posture stops a module whose floor was not kept.
    strict: bool,
    /// How many floors were held when the entry ran.
    floors_at_entry: usize,
}

impl FakeKernel {
    fn new(isa: Isa, kit_base: u64) -> Self {
        let n = (SLOTS as u64 * SLOT_BYTES) as usize;
        FakeKernel {
            mem: vec![0xa5; n],
            exec: vec![false; n / PAGE as usize],
            kit_base,
            floors: HashMap::new(),
            bound: 0,
            entered: 0,
            seals: Vec::new(),
            unseals: Vec::new(),
            hardening: built_hardening(isa),
            entry_returns: 0,
            store_fails: false,
            strict: false,
            floors_at_entry: usize::MAX,
        }
    }

    fn off(&self, at: u64, len: u64) -> Option<std::ops::Range<usize>> {
        let s = at.checked_sub(POOL)? as usize;
        (s + len as usize <= self.mem.len()).then_some(s..s + len as usize)
    }

    fn pages(&self, at: u64, len: u64) -> std::ops::Range<usize> {
        let r = self.off(at, len).expect("inside the pool");
        r.start / PAGE as usize..r.end.div_ceil(PAGE as usize)
    }

    fn bytes(&self, at: u64, len: u64) -> &[u8] {
        &self.mem[self.off(at, len).unwrap()]
    }

    fn any_exec(&self) -> bool {
        self.exec.iter().any(|&x| x)
    }
}

impl Kernel for FakeKernel {
    fn verify(&mut self, file: &[u8], name: &[u8]) -> Result<u32, Refusal> {
        let epoch = verdict(file)?;
        let stem = name.strip_suffix(azos_azmod::SUFFIX).ok_or(Refusal::Name)?;
        match self.floors.get(stem) {
            Some(&f) if !azos_azmod::floor_admits(f, epoch) => Err(Refusal::Rollback(epoch, f)),
            _ => Ok(epoch),
        }
    }
    fn raise_floor(&mut self, name: &[u8], epoch: u32) -> bool {
        if self.store_fails {
            return false;
        }
        let f = self.floors.entry(name.to_vec()).or_insert(0);
        *f = (*f).max(epoch);
        true
    }
    fn strict_floor(&self) -> bool {
        self.strict
    }
    fn slot(&mut self, slot: usize) -> Option<(u64, u64)> {
        (slot < SLOTS).then(|| (POOL + slot as u64 * SLOT_BYTES, SLOT_BYTES))
    }
    fn regions(&mut self, text: (u64, u64), data: (u64, u64)) -> Option<(&mut [u8], &mut [u8])> {
        let (t, d) = (self.off(text.0, text.1)?, self.off(data.0, data.1)?);
        if self.pages(text.0, text.1).chain(self.pages(data.0, data.1)).any(|p| self.exec[p]) || t.end > d.start {
            return None;
        }
        let (lo, hi) = self.mem.split_at_mut(d.start);
        Some((&mut lo[t], &mut hi[..d.len()]))
    }
    fn seal(&mut self, at: u64, len: u64) -> bool {
        assert!(at % PAGE == 0 && len % PAGE == 0, "a sealed range is whole pages");
        for p in self.pages(at, len) {
            self.exec[p] = true;
        }
        let b = self.bytes(at, len).to_vec();
        self.seals.push((at, b));
        true
    }
    fn unseal(&mut self, at: u64, len: u64) {
        for p in self.pages(at, len) {
            self.exec[p] = false;
        }
        self.unseals.push((at, len));
    }
    fn clear(&mut self, at: u64, len: u64) {
        assert!(!self.pages(at, len).any(|p| self.exec[p]), "a write to executable pages");
        let r = self.off(at, len).unwrap();
        self.mem[r].fill(0);
    }
    fn kit(&mut self, name: &[u8]) -> Option<u64> {
        az::SYMBOLS.iter().position(|s| s.name.as_bytes() == name).map(|i| self.kit_base + 16 * i as u64)
    }
    fn bind(&mut self, caps: u32, out: &mut [Grant; 4]) -> Option<usize> {
        self.bound |= caps;
        out[0] = Grant { kind: grant::I2C, handle: 1 };
        Some(1)
    }
    fn revoke(&mut self, caps: u32) {
        self.bound &= !caps;
    }
    fn enter(&mut self, _addr: u64, _grants: &[Grant]) -> i32 {
        self.entered += 1;
        self.floors_at_entry = self.floors.len();
        self.entry_returns
    }
    fn hardening(&self) -> u8 {
        self.hardening
    }
}

fn host(isa: Isa, kit_base: u64) -> Host<Ring0<FakeKernel>> {
    Host::new(Ring0::new(FakeKernel::new(isa, kit_base)), isa, az::place::KERNEL, grant::I2C, WINDOW.0, WINDOW.1, WINDOW.2)
}

/// The offset of the first kit stub in `isa`'s module text, and how many
/// stubs it has.
fn stubs_at(isa: Isa, file: &[u8]) -> (u64, usize) {
    let p = payload(file);
    let adm = azos_azmod::admit(azos_azmod::bound(&p).unwrap().1, isa, az::place::KERNEL, grant::I2C).unwrap();
    (adm.stub_offset(0).unwrap(), adm.stubs().len())
}

fn word(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

fn sext(v: u64, bits: u32) -> i64 {
    ((v << (64 - bits)) as i64) >> (64 - bits)
}

/// Where the direct stub `s` at address `va` branches.
fn direct_target(isa: Isa, s: &[u8], va: u64) -> u64 {
    match isa {
        Isa::X86_64 if s[0] == 0xe9 => (va as i64 + 5 + i32::from_le_bytes(s[1..5].try_into().unwrap()) as i64) as u64,
        Isa::X86_64 => {
            assert_eq!((&s[..2], s[10]), (&[0x49, 0xbb][..], 0xe9), "movabs r11; jmp to the retpoline");
            u64::from_le_bytes(s[2..10].try_into().unwrap())
        }
        Isa::Aarch64 if word(s, 0) == 0x5800_0050 => {
            assert_eq!(word(s, 4), 0xd61f_0200, "br x16");
            u64::from_le_bytes(s[8..16].try_into().unwrap())
        }
        Isa::Aarch64 => {
            let (adrp, add) = (word(s, 0), word(s, 4));
            assert_eq!((adrp & 0x9f00_001f, add & 0xffc0_03ff, word(s, 8)), (0x9000_0010, 0x9100_0210, 0xd61f_0200));
            let pages = sext(u64::from(((adrp >> 5) & 0x7_ffff) << 2 | (adrp >> 29) & 3), 21);
            ((va & !0xfff) as i64 + (pages << 12)) as u64 + u64::from((add >> 10) & 0xfff)
        }
        Isa::Riscv64 => {
            let (auipc, jalr) = (word(s, 0), word(s, 4));
            assert_eq!((auipc & 0xfff, jalr & 0xfffff), (0xe17, 0xe0067), "auipc t3; jalr x0, t3");
            (va as i64 + sext(u64::from(auipc & 0xffff_f000), 32) + sext(u64::from(jalr >> 20), 12)) as u64
        }
    }
}

/// The module runs in its slot of the kernel's pool, and its text there is
/// the text a ring-3 host runs, byte for byte up to the kit stubs.
/// **Canary** `ring0-bound-base-canary`.
#[test]
fn ring0_runs_in_its_pool() {
    for (name, isa) in ISAS {
        let file = module(name);
        let mut h = host(isa, KIT_NEAR);
        let r = *h.load(&file, b"INA219.AZ", &EXPORTS).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!((r.text.0, r.slot), (POOL, 0), "{name}");
        let mut ring3 = super::host(isa);
        let r3 = *ring3.load(&file, b"INA219.AZ", &EXPORTS).unwrap();
        assert_eq!(r.data.0 - r.text.0, r3.data.0 - r3.text.0, "{name}: text and data as far apart as bound");
        let n = stubs_at(isa, &file).0 as usize;
        let t3 = &ring3.platform.maps.iter().find(|m| m.0 == r3.text.0).unwrap().1;
        assert_eq!(&h.platform.kernel.bytes(r.text.0, r.text.1)[..n], &t3[..n], "{name}: the bound text");
        assert_eq!(h.platform.kernel.entered, 1);
        assert_eq!(h.platform.kernel.floors.get(&b"INA219".to_vec()), Some(&0));
    }
}

/// Every kit stub became a direct branch to the kernel's function, in reach
/// or not; riscv64 out of `auipc` reach keeps the stub through its word.
#[test]
fn ring0_kit_calls_are_direct() {
    for (name, isa) in ISAS {
        for kit in [KIT_NEAR, KIT_FAR] {
            let file = module(name);
            let mut h = host(isa, kit);
            let r = *h.load(&file, b"INA219.AZ", &EXPORTS).unwrap();
            let (at, n) = stubs_at(isa, &file);
            let text = h.platform.kernel.bytes(r.text.0, r.text.1).to_vec();
            for i in 0..n {
                let off = (at + i as u64 * 16) as usize;
                let s = &text[off..off + 16];
                if isa == Isa::Riscv64 && kit == KIT_FAR {
                    assert_eq!(word(s, 0) & 0xfff, 0xe17, "{name}: the table stub stays");
                    continue;
                }
                assert_eq!(direct_target(isa, s, r.text.0 + off as u64), kit + 16 * i as u64, "{name} {kit:#x}: stub {i}");
                if isa == Isa::X86_64 && s[0] == 0x49 {
                    let thunk = (r.text.0 as i64 + off as i64 + 15 + i32::from_le_bytes(s[11..15].try_into().unwrap()) as i64) as u64;
                    let at = (thunk - r.text.0) as usize;
                    assert!(thunk < r.text.0 + r.text.1 && text[at] == 0xe8, "{name}: the far stub enters the module's retpoline");
                }
            }
        }
    }
}

/// The text is written while read-write and not executable, then made
/// read-execute once and never written again; the data is never executable.
/// **Canary** `ring0-exec-early-canary`.
#[test]
fn ring0_text_never_wx() {
    for (name, isa) in ISAS {
        let mut h = host(isa, KIT_NEAR);
        let r = *h.load(&module(name), b"INA219.AZ", &EXPORTS).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        let k = &h.platform.kernel;
        assert_eq!(k.seals.len(), 1, "{name}: sealed once");
        assert_eq!((k.seals[0].0, k.seals[0].1.len() as u64), r.text, "{name}: the text and only it");
        assert_eq!(k.seals[0].1, k.bytes(r.text.0, r.text.1), "{name}: no write after the seal");
        assert!(k.pages(r.data.0, r.data.1).all(|p| !k.exec[p]), "{name}: data never executable");
    }
}

/// An unload takes the grants back, makes the text not executable again and
/// zeroes both regions; the slot loads again. **Canary**
/// `ring0-unload-keeps-grant-canary`.
#[test]
fn ring0_unload_revokes_all() {
    for (name, isa) in ISAS {
        let mut h = host(isa, KIT_NEAR);
        let r = *h.load(&module(name), b"INA219.AZ", &EXPORTS).unwrap();
        assert_eq!(h.platform.kernel.bound, grant::I2C);
        h.unload().unwrap();
        let k = &h.platform.kernel;
        assert_eq!(k.bound, 0, "{name}: grants taken back");
        assert!(!k.any_exec() && !h.platform.any_sealed(), "{name}: nothing executable");
        assert_eq!(k.unseals, vec![r.text], "{name}");
        assert!(k.bytes(r.text.0, r.data.0 + r.data.1 - r.text.0).iter().all(|&b| b == 0), "{name}: zeroed");
        assert!(h.load(&module(name), b"INA219.AZ", &EXPORTS).is_ok(), "{name}: loads again");
    }
}

/// A replace prepares the new module in the other slot while the old one
/// runs; a refused one leaves the old running and executable.
#[test]
fn ring0_replace_swaps_slots() {
    for (name, isa) in ISAS {
        let mut h = host(isa, KIT_NEAR);
        let old = *h.load(&module(name), b"INA219.AZ", &EXPORTS).unwrap();
        let mut bad = module(name);
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert_eq!(h.replace(&bad, b"INA219.AZ", &EXPORTS).err(), Some(Refusal::KernelRefused));
        assert_eq!(h.running(), Some(&old), "{name}");
        let new = *h.replace(&sign(&payload(&module(name)), RsigKind::Module, 1), b"INA219.AZ", &EXPORTS).unwrap();
        assert_eq!((new.slot, new.text.0), (1, POOL + SLOT_BYTES), "{name}");
        let k = &h.platform.kernel;
        assert_eq!(k.unseals, vec![old.text], "{name}: the old text is not executable");
        assert_eq!(k.floors.get(&b"INA219".to_vec()), Some(&1), "{name}");
    }
}

/// A module whose class must be linked in, or whose note does not allow the
/// kernel, is refused before anything is written. **Canary**
/// `placement-ignored-canary`.
#[test]
fn ring0_refuses_linked_only() {
    for (name, isa) in ISAS {
        let mut p = payload(&module(name));
        let d = super::note_desc(&p);
        p[d + 9] = az::place::STATIC | az::place::RING3;
        let mut h = host(isa, KIT_NEAR);
        assert!(matches!(h.load(&sign(&p, RsigKind::Module, 0), b"INA219.AZ", &EXPORTS), Err(Refusal::Placement(..))), "{name}");
        p[d + 9] = az::place::STATIC | az::place::KERNEL;
        p[d + 8] = az::class::SAFETY_READ;
        assert!(matches!(h.load(&sign(&p, RsigKind::Module, 0), b"INA219.AZ", &EXPORTS), Err(Refusal::Placement(..))), "{name}: safety-read");
        assert!(h.platform.kernel.seals.is_empty() && h.platform.kernel.mem.iter().all(|&b| b == 0xa5), "{name}: nothing written");
    }
}

/// A module whose entry is not a landing pad is refused in ring 0 (the
/// kernel calls it indirectly), even with a record bound to its text.
#[test]
fn ring0_needs_landing_pads() {
    for (name, isa) in [("aarch64", Isa::Aarch64), ("x86_64", Isa::X86_64)] {
        let p = payload(&module(name));
        let (b, obj) = azos_azmod::bound(&p).unwrap();
        let mut obj = obj.to_vec();
        // `bti c`, or `paciasp` where the module signs its returns: both are pads.
        let (pads, nop): (&[[u8; 4]], &[u8]) = if isa == Isa::X86_64 {
            (&[[0xf3, 0x0f, 0x1e, 0xfa]], &[0x0f, 0x1f, 0x40, 0x00])
        } else {
            (&[[0x5f, 0x24, 0x03, 0xd5], [0x3f, 0x23, 0x03, 0xd5]], &[0x1f, 0x20, 0x03, 0xd5])
        };
        let m = azos_relobj::Module::parse(&obj, Some(isa)).unwrap();
        let i = (0..m.section_count()).find(|&i| m.section_name(i).unwrap() == b".text.azmod_entry").expect("the entry's section");
        let at = m.section(i).unwrap().offset as usize;
        assert!(pads.iter().any(|p| obj[at..at + 4] == *p), "{name}: the entry starts with its landing pad, not {:x?}", &obj[at..at + 4]);
        obj[at..at + 4].copy_from_slice(nop);
        let mut slots = [Slot::EMPTY; SLOTS];
        for (i, s) in slots.iter_mut().enumerate() {
            let (mut t, mut d) = (vec![0u8; WINDOW.1 as usize / SLOTS], vec![0u8; WINDOW.1 as usize / SLOTS]);
            *s = azos_azmod::bind_slot(&obj, isa, WINDOW, i, &mut t, &mut d).unwrap();
        }
        let mut rebound = Binding::new(b.name(), b.page, slots).unwrap().encode().to_vec();
        rebound.extend_from_slice(&obj);
        let f = sign(&rebound, RsigKind::Module, 0);
        assert!(super::host(isa).load(&f, b"INA219.AZ", &EXPORTS).is_ok(), "{name}: bound, and ring 3 takes it");
        let mut h = host(isa, KIT_NEAR);
        assert_eq!(h.load(&f, b"INA219.AZ", &EXPORTS).err(), Some(Refusal::Entry), "{name}");
        assert!(!h.platform.kernel.any_exec(), "{name}: nothing executable");
    }
}

/// A kernel built with a defence the module was not built with refuses it
/// by name before anything is written; a ring-3 host takes the same file.
/// **Canary** `hardening-ignored-canary`.
#[test]
fn ring0_refuses_weaker_module() {
    for (name, isa) in ISAS {
        let file = module(name);
        let mut h = host(isa, KIT_NEAR);
        h.platform.kernel.hardening = az::hardening::ALL;
        let missing = az::hardening::ALL & !built_hardening(isa);
        assert_eq!(h.load(&file, b"INA219.AZ", &EXPORTS).err(), Some(Refusal::Hardening(missing)), "{name}");
        let k = &h.platform.kernel;
        assert!(k.seals.is_empty() && k.mem.iter().all(|&b| b == 0xa5) && k.entered == 0, "{name}: nothing written");
        assert!(super::host(isa).load(&file, b"INA219.AZ", &EXPORTS).is_ok(), "{name}: a ring-3 host built without defences requires none");
    }
}

/// A riscv64 kernel with Zicfilp not `n` requires landing pads, and no riscv64 module carries any: it refuses it, nothing written; with Zicfilp `n` it loads.
/// **Canary** `hardening-ignored-canary`.
#[test]
fn ring0_riscv64_has_no_pads() {
    let file = module("riscv64");
    let mut h = host(Isa::Riscv64, KIT_NEAR);
    h.platform.kernel.hardening = az::hardening::LANDING_PADS;
    assert_eq!(h.load(&file, b"INA219.AZ", &EXPORTS).err(), Some(Refusal::Hardening(az::hardening::LANDING_PADS)));
    let k = &h.platform.kernel;
    assert!(k.seals.is_empty() && k.mem.iter().all(|&b| b == 0xa5) && k.entered == 0, "nothing written");
    h.platform.kernel.hardening = 0;
    assert!(h.load(&file, b"INA219.AZ", &EXPORTS).is_ok());
}

/// The kernel raises the floor only once the module's entry returned success: none is held while the entry runs, a failed entry leaves none and unseals the text,
/// and a load that follows at a lower epoch is still admitted.
/// **Canary** `floor-before-entry-canary`.
#[test]
fn ring0_floor_follows_the_entry() {
    for (name, isa) in ISAS {
        let p = payload(&module(name));
        let mut h = host(isa, KIT_NEAR);
        h.platform.kernel.entry_returns = 1;
        assert_eq!(h.load(&sign(&p, RsigKind::Module, 4), b"INA219.AZ", &EXPORTS).err(), Some(Refusal::Entry), "{name}");
        assert!(h.platform.kernel.floors.is_empty(), "{name}: a failed entry raised nothing");
        assert!(!h.platform.kernel.seals.is_empty() && h.platform.kernel.unseals.len() == h.platform.kernel.seals.len(), "{name}: and left nothing executable");
        h.platform.kernel.entry_returns = 0;
        h.load(&sign(&p, RsigKind::Module, 2), b"INA219.AZ", &EXPORTS).unwrap();
        assert_eq!(h.platform.kernel.floors_at_entry, 0, "{name}: none held while the entry ran");
        assert_eq!(h.platform.kernel.floors.get(&b"INA219".to_vec()), Some(&2), "{name}");
    }
}

/// A floor that could not be kept stops the module in a strict posture (refused, text unsealed, grants taken back), and elsewhere lets it run with the mark set.
/// **Canary** `unkept-floor-ignored-canary`.
#[test]
fn ring0_unkept_floor_by_posture() {
    for (name, isa) in ISAS {
        let file = module(name);
        let mut h = host(isa, KIT_NEAR);
        h.platform.kernel.store_fails = true;
        h.platform.kernel.strict = true;
        assert_eq!(h.load(&file, b"INA219.AZ", &EXPORTS).err(), Some(Refusal::Floor), "{name}");
        let k = &h.platform.kernel;
        assert!(h.running().is_none() && k.bound == 0 && k.unseals.len() == k.seals.len() && !k.exec.iter().any(|&e| e), "{name}: nothing left running");
        h.platform.kernel.strict = false;
        assert!(h.load(&file, b"INA219.AZ", &EXPORTS).is_ok() && h.floor_unkept(), "{name}: runs, marked");
    }
}

/// The INA219.AZ of x86_64 with its retpoline renamed away, rebound and
/// re-signed.
fn without_retpoline() -> Vec<u8> {
    let p = payload(&module("x86_64"));
    let (b, obj) = azos_azmod::bound(&p).unwrap();
    let mut obj = obj.to_vec();
    let (from, to) = (azos_azmod::stubs::RETPOLINE_R11, b"__llvm_retpoline_r12");
    let hits: Vec<usize> = obj.windows(from.len()).enumerate().filter(|(_, w)| *w == from).map(|(i, _)| i).collect();
    assert!(!hits.is_empty(), "the object carries its retpoline");
    for i in hits {
        obj[i..i + to.len()].copy_from_slice(to);
    }
    let mut slots = [Slot::EMPTY; SLOTS];
    for (i, s) in slots.iter_mut().enumerate() {
        let (mut t, mut d) = (vec![0u8; WINDOW.1 as usize / SLOTS], vec![0u8; WINDOW.1 as usize / SLOTS]);
        *s = azos_azmod::bind_slot(&obj, Isa::X86_64, WINDOW, i, &mut t, &mut d).unwrap();
    }
    let mut rebound = Binding::new(b.name(), b.page, slots).unwrap().encode().to_vec();
    rebound.extend_from_slice(&obj);
    sign(&rebound, RsigKind::Module, 0)
}

/// A kernel that requires retpolines refuses a module whose far kit stubs
/// would branch through `r11` bare; in reach, or under a kernel without the
/// requirement, it loads.
#[test]
fn ring0_far_stub_needs_retpoline() {
    let f = without_retpoline();
    let mut h = host(Isa::X86_64, KIT_FAR);
    assert_eq!(h.load(&f, b"INA219.AZ", &EXPORTS).err(), Some(Refusal::Hardening(az::hardening::INDIRECT_THUNK)));
    assert!(!h.platform.kernel.any_exec() && h.platform.kernel.entered == 0, "nothing executable");
    assert!(host(Isa::X86_64, KIT_NEAR).load(&f, b"INA219.AZ", &EXPORTS).is_ok(), "in reach");
    let mut h = host(Isa::X86_64, KIT_FAR);
    h.platform.kernel.hardening = az::hardening::LANDING_PADS;
    assert!(h.load(&f, b"INA219.AZ", &EXPORTS).is_ok(), "no retpoline required");
}
