// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Native driver modules on the host: the real `INA219.AZ` of every ISA
//! through `azos_azmod::Host` over a fake platform that keeps every mapping
//! and grant, so a test can say what stays mapped after each step.
//!
//! The kernel's half is the fake's `verify`: it calls `azos_azmod::verify`
//! with the test module key as the module key and the test topology key as
//! another role's, the check `DOMAIN_MODULE_VERIFY` makes. A modified module
//! is re-signed with `tools/keys/test_module_priv.bin` where the test is about
//! what the signature does not cover.

#![cfg(test)]

mod placed;
mod ring0;

use azos_azmod::{Host, Platform, Refusal};
use azos_crypto::sig::{key_id, manifest_message, RsigKind, SigAlg};
use azos_drvkit::az::{self, grant, Grant};
use azos_lx_loader::Isa;
use std::path::PathBuf;

/// The window `make az` binds a module to: Kconfig's defaults of
/// AZ_MODULE_WINDOW_BASE and AZ_MODULE_WINDOW_SIZE, 4 KiB pages.
const WINDOW: (u64, u64, u64) = (0x0400_0000, 0x0200_0000, 4096);
const KIT_BASE: u64 = 0x3fff_0000;
const EXPORTS: [&[u8]; 4] = azos_devif::powermon::module::EXPORTS;

fn keys_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../tools/keys")
}

fn key(name: &str) -> [u8; 32] {
    std::fs::read(keys_dir().join(name)).unwrap_or_else(|e| panic!("tools/keys/{name}: {e} (tools/sign/gen_test_key.py)")).try_into().unwrap()
}

/// The test module key.
fn public() -> [u8; 32] {
    key("test_module_pub.bin")
}

fn seed() -> [u8; 32] {
    key("test_module_priv.bin")
}

/// The test topology key: another role's, which never signs a module.
fn topology() -> [u8; 32] {
    key("test_pub.bin")
}

/// What the kernel trusts a module by: the module key, never the topology key.
fn verdict(file: &[u8]) -> Result<u32, Refusal> {
    let (modules, topo) = (public(), topology());
    azos_azmod::verify(file, &azos_azmod::Trust { modules: &modules, others: [&topo, &[0; 32]] }).map(|v| v.0)
}

const ISAS: [(&str, Isa); 3] = [("riscv64", Isa::Riscv64), ("aarch64", Isa::Aarch64), ("x86_64", Isa::X86_64)];

fn module(isa: &str) -> Vec<u8> {
    let out = std::env::var("AZOS_OUT").expect("AZOS_OUT (the build output of `make az MOD=ina219`)");
    let p = PathBuf::from(out).join("az").join(isa).join("INA219.AZ");
    std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e} (run `make az MOD=ina219`)", p.display()))
}

fn payload(file: &[u8]) -> Vec<u8> {
    azos_azmod::split(file).expect("framing").1.to_vec()
}

/// `payload` signed with the test module key as `kind`, epoch `epoch`.
fn sign(payload: &[u8], kind: RsigKind, epoch: u32) -> Vec<u8> {
    sign_with(&seed(), &public(), payload, kind, epoch)
}

fn sign_with(seed: &[u8; 32], public: &[u8; 32], payload: &[u8], kind: RsigKind, epoch: u32) -> Vec<u8> {
    let alg = SigAlg::CONFIGURED;
    let digest = azos_crypto::sha256::sha256(payload);
    let msg = manifest_message(kind, alg, epoch, payload.len() as u32, &digest);
    let sig = azos_crypto::ed25519::sign_message(seed, &msg);
    let mut f = b"RSIG".to_vec();
    f.extend_from_slice(&alg.id().to_le_bytes());
    f.extend_from_slice(&(sig.len() as u16).to_le_bytes());
    f.extend_from_slice(&key_id(alg.id(), public));
    f.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    f.extend_from_slice(&epoch.to_le_bytes());
    f.extend_from_slice(&sig);
    f.extend_from_slice(payload);
    f
}

fn find(hay: &[u8], needle: &[u8]) -> usize {
    hay.windows(needle.len()).position(|w| w == needle).expect("pattern in the object")
}

/// What `make az` builds each ISA's object with (tools/build/az_module.py).
fn built_hardening(isa: Isa) -> u8 {
    use az::hardening::{INDIRECT_THUNK, LANDING_PADS, RETURN_SIGNED};
    match isa {
        Isa::Riscv64 => 0,
        Isa::Aarch64 => LANDING_PADS | RETURN_SIGNED,
        Isa::X86_64 => LANDING_PADS | INDIRECT_THUNK,
    }
}

/// The note's descriptor offset in `obj`.
fn note_desc(obj: &[u8]) -> usize {
    find(obj, b"AzOS\0") + 8
}

#[derive(Default)]
struct Fake {
    maps: Vec<(u64, Vec<u8>)>,
    exec: Vec<(u64, u64)>,
    bound: u32,
    entered: Vec<(u64, Vec<Grant>)>,
    tokens: u64,
    /// The kernel's rollback floors by module name, and the epoch the last
    /// verify admitted, raised into them when its text is made executable.
    floors: std::collections::HashMap<Vec<u8>, u32>,
    verified: Option<(Vec<u8>, u32)>,
}

impl Fake {
    fn mapped(&self) -> Vec<u64> {
        self.maps.iter().map(|m| m.0).collect()
    }
}

impl Platform for Fake {
    fn verify(&mut self, file: &[u8], name: &[u8]) -> Option<u64> {
        assert!(azos_azmod::is_module_name(name));
        let epoch = verdict(file).ok()?;
        let stem = name.strip_suffix(azos_azmod::SUFFIX)?.to_vec();
        if !azos_azmod::floor_admits(self.floors.get(&stem).copied().unwrap_or(0), epoch) {
            return None;
        }
        self.verified = Some((stem, epoch));
        self.tokens += 1;
        Some(self.tokens)
    }
    fn map(&mut self, at: u64, len: u64) -> bool {
        assert!(self.maps.iter().all(|(a, b)| at + len <= *a || at >= a + b.len() as u64), "overlapping map");
        self.maps.push((at, vec![0xa5; len as usize]));
        true
    }
    fn regions(&mut self, text: (u64, u64), data: (u64, u64)) -> Option<(&mut [u8], &mut [u8])> {
        let i = self.maps.iter().position(|m| m.0 == text.0)?;
        let j = self.maps.iter().position(|m| m.0 == data.0)?;
        let (lo, hi) = self.maps.split_at_mut(i.max(j));
        let (a, b) = (&mut lo[i.min(j)].1, &mut hi[0].1);
        Some(if i < j { (a.as_mut_slice(), b.as_mut_slice()) } else { (b.as_mut_slice(), a.as_mut_slice()) })
    }
    fn map_x(&mut self, token: u64, at: u64, len: u64) -> bool {
        assert_eq!(token, self.tokens, "the token of the last verify");
        self.exec.push((at, len));
        if let Some((name, epoch)) = self.verified.take() {
            let f = self.floors.entry(name).or_insert(0);
            *f = (*f).max(epoch);
        }
        true
    }
    fn unmap(&mut self, at: u64, len: u64) {
        let i = self.maps.iter().position(|m| m.0 == at).expect("unmap of a mapped region");
        assert_eq!(self.maps[i].1.len() as u64, len);
        self.maps.remove(i);
        self.exec.retain(|e| e.0 != at);
    }
    fn kit(&mut self, name: &[u8]) -> Option<u64> {
        az::SYMBOLS.iter().position(|s| s.name.as_bytes() == name).map(|i| KIT_BASE + 16 * i as u64)
    }
    fn bind(&mut self, caps: u32, out: &mut [Grant; 4]) -> Option<usize> {
        self.bound |= caps;
        out[0] = Grant { kind: grant::I2C, handle: 7 };
        Some(1)
    }
    fn revoke(&mut self, caps: u32) {
        self.bound &= !caps;
    }
    fn enter(&mut self, addr: u64, grants: &[Grant]) -> i32 {
        self.entered.push((addr, grants.to_vec()));
        0
    }
}

fn host(isa: Isa) -> Host<Fake> {
    Host::new(Fake::default(), isa, az::place::RING3, grant::I2C, WINDOW.0, WINDOW.1, WINDOW.2)
}

#[test]
fn a_signed_module_loads() {
    for (name, isa) in ISAS {
        let mut h = host(isa);
        let r = *h.load(&module(name), b"INA219.AZ", &EXPORTS).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(r.note.name(), b"INA219");
        assert_eq!((r.note.kit_major, r.note.caps), (az::ABI_MAJOR, grant::I2C));
        assert!((0..EXPORTS.len()).all(|i| r.export(i).is_some()), "{name}: every class export found");
        let f = &h.platform;
        assert_eq!(f.exec, vec![r.text], "{name}: the text, and only it, executable");
        assert!(f.mapped().contains(&r.data.0) && r.data.0 >= r.text.0 + r.text.1, "{name}: data after text");
        assert_eq!(f.entered, vec![(r.entry, vec![Grant { kind: grant::I2C, handle: 7 }])]);
        assert_eq!(f.bound, grant::I2C);
    }
}

fn word(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

fn sext(v: u64, bits: u32) -> i64 {
    ((v << (64 - bits)) as i64) >> (64 - bits)
}

/// The table word the kit stub at text offset `at` (address `va`) jumps through.
fn stub_word(isa: Isa, text: &[u8], at: usize, va: u64) -> u64 {
    match isa {
        Isa::X86_64 => {
            assert_eq!(text[at..at + 2], [0xff, 0x25], "jmp [rip+disp32]");
            (va as i64 + 6 + i32::from_le_bytes(text[at + 2..at + 6].try_into().unwrap()) as i64) as u64
        }
        Isa::Aarch64 => {
            let (adrp, ldr) = (word(text, at), word(text, at + 4));
            assert_eq!((adrp & 0x9f00_001f, ldr & 0xffc0_03ff, word(text, at + 8)), (0x9000_0010, 0xf940_0210, 0xd61f_0200));
            let pages = sext(u64::from(((adrp >> 5) & 0x7_ffff) << 2 | (adrp >> 29) & 3), 21);
            ((va & !0xfff) as i64 + (pages << 12)) as u64 + u64::from((ldr >> 10) & 0xfff) * 8
        }
        Isa::Riscv64 => {
            let (auipc, ld, jr) = (word(text, at), word(text, at + 4), word(text, at + 8));
            assert_eq!((auipc & 0xfff, ld & 0xfffff, jr), (0xe17, 0xe3e03, 0x000e_0067));
            (va as i64 + sext(u64::from(auipc & 0xffff_f000), 32) + sext(u64::from(ld >> 20), 12)) as u64
        }
    }
}

/// A call into the kit lands on its stub at the end of the text, and the
/// stub jumps through the table word that holds the host's address of that
/// function. Checked on every ISA by decoding the stub the loader wrote.
#[test]
fn kit_calls_reach_the_kit() {
    for (name, isa) in ISAS {
        let mut h = host(isa);
        let r = *h.load(&module(name), b"INA219.AZ", &EXPORTS).unwrap();
        let f = &h.platform;
        let text = &f.maps.iter().find(|m| m.0 == r.text.0).unwrap().1;
        let data = &f.maps.iter().find(|m| m.0 == r.data.0).unwrap().1;
        let i = az::SYMBOLS.iter().position(|s| s.name == "azk_i2c_write").unwrap();
        let file = module(name);
        let p = payload(&file);
        let adm = azos_azmod::admit(azos_azmod::bound(&p).unwrap().1, isa, az::place::RING3, grant::I2C).unwrap();
        let at = adm.stub_offset(i).unwrap() as usize;
        let w = stub_word(isa, text, at, r.text.0 + at as u64);
        assert!(w >= r.data.0 && w < r.data.0 + r.data.1, "{name}: the stub's word is in the module's data");
        let held = u64::from_le_bytes(data[(w - r.data.0) as usize..][..8].try_into().unwrap());
        assert_eq!(held, KIT_BASE + 16 * i as u64, "{name}: the word holds the host's azk_i2c_write");
    }
}

/// The text the host made executable is the one the signed binding record
/// names for its slot, whatever the host's kit addresses are.
#[test]
fn text_is_the_bound_one() {
    for (name, isa) in ISAS {
        let file = module(name);
        let (b, _) = azos_azmod::bound(&payload(&file)).unwrap();
        let mut h = host(isa);
        let r = *h.load(&file, b"INA219.AZ", &EXPORTS).unwrap();
        let text = &h.platform.maps.iter().find(|m| m.0 == r.text.0).unwrap().1;
        let slot = b.slot_at(r.text.0, r.text.1).expect("the slot the record names");
        assert_eq!(azos_crypto::sha256::sha256(text), slot.digest, "{name}");
        assert_eq!(b.name(), b"INA219");
    }
}

/// A module bound for another window (or another page size) is refused by
/// the host before it asks the kernel; one whose record names other text is
/// refused once relocated. **Canary** `text-unbound-canary`: the second loads.
#[test]
fn unbound_text_is_refused() {
    for (name, isa) in ISAS {
        let file = module(name);
        let mut h = Host::new(Fake::default(), isa, az::place::RING3, grant::I2C, WINDOW.0 + 0x10_0000, WINDOW.1, WINDOW.2);
        assert_eq!(h.load(&file, b"INA219.AZ", &EXPORTS).err(), Some(Refusal::Binding), "{name}: another window");
        assert!(h.platform.maps.is_empty() && h.platform.exec.is_empty(), "{name}: nothing mapped");
        let mut p = payload(&file);
        p[32 + 24] ^= 1;
        let mut h = host(isa);
        assert_eq!(h.load(&sign(&p, RsigKind::Module, 0), b"INA219.AZ", &EXPORTS).err(), Some(Refusal::Binding), "{name}: other text");
        assert!(h.platform.maps.is_empty() && h.platform.exec.is_empty(), "{name}: nothing mapped or executable");
    }
}

#[test]
fn an_unsigned_module_is_refused() {
    for (name, isa) in ISAS {
        let mut h = host(isa);
        assert_eq!(h.load(&payload(&module(name)), b"INA219.AZ", &EXPORTS).err(), Some(Refusal::KernelRefused));
        assert!(h.platform.maps.is_empty() && h.platform.bound == 0, "{name}: nothing mapped or bound");
    }
}

#[test]
fn a_tampered_module_is_refused() {
    for (name, isa) in ISAS {
        let mut f = module(name);
        let last = f.len() - 1;
        f[last] ^= 1;
        let mut h = host(isa);
        assert_eq!(h.load(&f, b"INA219.AZ", &EXPORTS).err(), Some(Refusal::KernelRefused));
        assert!(h.platform.maps.is_empty(), "{name}: nothing mapped");
    }
}

/// The kernel's check takes a module signature only: the same bytes signed
/// as a livepatch are refused.
#[test]
fn a_livepatch_signature_is_refused() {
    let p = payload(&module("riscv64"));
    assert!(verdict(&sign(&p, RsigKind::Module, 0)).is_ok());
    assert_eq!(verdict(&sign(&p, RsigKind::Livepatch, 0)).err(), Some(Refusal::BadSignature));
}

/// A module key is a key of its own: the same bytes signed with the topology
/// key are refused, and so are they when the module keys hold the topology
/// key's bytes. **Canary** `key-role-canary`.
#[test]
fn topology_signed_module_refused() {
    let p = payload(&module("riscv64"));
    let topo_seed = key("test_priv.bin");
    let by_topology = sign_with(&topo_seed, &topology(), &p, RsigKind::Module, 0);
    assert_eq!(verdict(&by_topology).err(), Some(Refusal::KeyRole));
    let topo = topology();
    let misplaced = azos_azmod::Trust { modules: &topo, others: [&topo, &[0; 32]] };
    assert_eq!(azos_azmod::verify(&by_topology, &misplaced).err(), Some(Refusal::KeyRole));
    let mut h = host(Isa::Riscv64);
    assert_eq!(h.load(&by_topology, b"INA219.AZ", &EXPORTS).err(), Some(Refusal::KernelRefused));
}

/// **Canary** `import-any-canary`: the host resolves a name outside the
/// kit's table, and the module loads.
#[test]
fn an_unknown_import_is_refused() {
    for (name, isa) in ISAS {
        let mut p = payload(&module(name));
        let at = find(&p, b"azk_i2c_read\0");
        p[at + 11] = b'x';
        let mut h = host(isa);
        assert_eq!(h.load(&sign(&p, RsigKind::Module, 0), b"INA219.AZ", &EXPORTS).err(), Some(Refusal::UnknownImport), "{name}");
        assert!(h.platform.maps.is_empty(), "{name}: nothing mapped");
    }
}

/// **Canary** `kit-major-ignored-canary`: the major is not compared.
#[test]
fn newer_kit_major_is_refused() {
    for (name, isa) in ISAS {
        let mut p = payload(&module(name));
        let d = note_desc(&p);
        p[d..d + 2].copy_from_slice(&(az::ABI_MAJOR + 1).to_le_bytes());
        let mut h = host(isa);
        assert_eq!(
            h.load(&sign(&p, RsigKind::Module, 0), b"INA219.AZ", &EXPORTS).err(),
            Some(Refusal::KitMajor(az::ABI_MAJOR + 1, az::ABI_MAJOR)),
            "{name}"
        );
    }
}

#[test]
fn newer_kit_minor_is_refused() {
    let mut p = payload(&module("aarch64"));
    let d = note_desc(&p);
    p[d + 2..d + 4].copy_from_slice(&(az::ABI_MINOR + 1).to_le_bytes());
    let mut h = host(Isa::Aarch64);
    assert_eq!(
        h.load(&sign(&p, RsigKind::Module, 0), b"INA219.AZ", &EXPORTS).err(),
        Some(Refusal::KitMinor(az::ABI_MINOR + 1, az::ABI_MINOR))
    );
}

/// A module of this kit minor, loaded by a host whose table has grown a
/// symbol since (`kit-grown-fixture`), has stubs for its own minor's symbols
/// only: the text it was bound and signed with. **Canary**
/// `kit-stubs-all-canary`.
#[test]
fn older_minor_keeps_its_text() {
    let own = az::SYMBOLS;
    for (name, isa) in ISAS {
        let file = module(name);
        let p = payload(&file);
        let adm = azos_azmod::admit(azos_azmod::bound(&p).unwrap().1, isa, az::place::RING3, grant::I2C).unwrap();
        assert_eq!((adm.note.kit_minor, adm.stubs()), (az::ABI_MINOR, own), "{name}");
        assert_eq!(adm.stub_offset(own.len()), None, "{name}: no stub past its minor's");
        let mut h = host(isa);
        h.load(&file, b"INA219.AZ", &EXPORTS).unwrap_or_else(|e| panic!("{name}: {e:?}"));
    }
}

/// The kit table's published order: a stub's index is part of every signed
/// module's text, so an entry never moves and a new one only ever follows.
#[test]
fn kit_table_is_frozen() {
    const PUBLISHED: [(&str, u16); 9] = [
        ("azk_i2c_write", 1),
        ("azk_i2c_read", 1),
        ("azk_now_us", 1),
        ("azk_log", 1),
        ("azk_abort", 1),
        ("memcpy", 1),
        ("memmove", 1),
        ("memset", 1),
        ("memcmp", 1),
    ];
    let table: Vec<(&str, u16)> = az::SYMBOLS.iter().map(|s| (s.name, s.since)).collect();
    assert_eq!(&table[..PUBLISHED.len()], &PUBLISHED[..]);
}

/// A note of kit minor 0 has no kit symbol to import: every import is
/// refused before any stub exists. **Canary** `import-since-ignored-canary`.
#[test]
fn minor_zero_imports_refused() {
    for (name, isa) in ISAS {
        let mut p = payload(&module(name));
        let d = note_desc(&p);
        p[d + 2..d + 4].copy_from_slice(&0u16.to_le_bytes());
        let obj = azos_azmod::bound(&p).unwrap().1;
        assert_eq!(azos_azmod::admit(obj, isa, az::place::RING3, grant::I2C).err(), Some(Refusal::UnknownImport), "{name}");
        let mut h = host(isa);
        assert_eq!(h.load(&sign(&p, RsigKind::Module, 0), b"INA219.AZ", &EXPORTS).err(), Some(Refusal::UnknownImport), "{name}");
        assert!(h.platform.maps.is_empty(), "{name}");
    }
}

/// The note declares what `make az` built the object with.
#[test]
fn module_declares_its_build() {
    for (name, isa) in ISAS {
        let p = payload(&module(name));
        let d = note_desc(&p);
        let note = az::Note::decode(&p[d..d + az::NOTE_DESC_LEN]).unwrap();
        assert_eq!(note.hardening, built_hardening(isa), "{name}");
    }
}

/// Byte 10 of the note is the hardening bits, byte 11 stays zero, and a bit
/// this kit does not know refuses the note.
#[test]
fn hardening_byte_round_trips() {
    let p = payload(&module("aarch64"));
    let d = note_desc(&p);
    let mut desc = p[d..d + az::NOTE_DESC_LEN].to_vec();
    for bits in 0..=az::hardening::ALL {
        desc[10] = bits;
        assert_eq!(az::Note::decode(&desc).map(|n| n.hardening), Some(bits), "{bits:#x}");
    }
    desc[10] = az::hardening::ALL + 1;
    assert_eq!(az::Note::decode(&desc), None, "unknown bit");
    desc[10] = 0;
    desc[11] = 1;
    assert_eq!(az::Note::decode(&desc), None, "byte 11");
}

/// A signed note that claims a defence this kit does not know is refused.
/// **Canary** `hardening-bits-unchecked-canary`.
#[test]
fn unknown_hardening_bit_is_refused() {
    for (name, isa) in ISAS {
        let mut p = payload(&module(name));
        let d = note_desc(&p);
        p[d + 10] |= 1 << 7;
        let mut h = host(isa);
        assert_eq!(h.load(&sign(&p, RsigKind::Module, 0), b"INA219.AZ", &EXPORTS).err(), Some(Refusal::Note), "{name}");
        assert!(h.platform.maps.is_empty(), "{name}");
    }
}

#[test]
fn a_forbidden_placement_is_refused() {
    let mut p = payload(&module("riscv64"));
    let d = note_desc(&p);
    p[d + 9] = az::place::STATIC;
    let mut h = host(Isa::Riscv64);
    let f = sign(&p, RsigKind::Module, 0);
    assert_eq!(h.load(&f, b"INA219.AZ", &EXPORTS).err(), Some(Refusal::Placement(az::class::NORMAL, az::place::STATIC)));
    p[d + 9] = az::place::RING3;
    p[d + 8] = az::class::SAFETY_READ;
    let f = sign(&p, RsigKind::Module, 0);
    assert!(matches!(h.load(&f, b"INA219.AZ", &EXPORTS), Err(Refusal::Placement(..))), "safety-read never loads");
    assert!(h.platform.maps.is_empty());
}

#[test]
fn a_renamed_module_is_refused() {
    let mut h = host(Isa::X86_64);
    assert_eq!(h.load(&module("x86_64"), b"BUZZER.AZ", &EXPORTS).err(), Some(Refusal::Name));
    assert!(h.platform.maps.is_empty());
}

#[test]
fn an_ungranted_capability_is_refused() {
    let mut h = Host::new(Fake::default(), Isa::Riscv64, az::place::RING3, 0, WINDOW.0, WINDOW.1, WINDOW.2);
    assert_eq!(h.load(&module("riscv64"), b"INA219.AZ", &EXPORTS).err(), Some(Refusal::NotGranted(grant::I2C)));
    assert!(h.platform.maps.is_empty());
}

#[test]
fn a_missing_export_is_refused() {
    let mut h = host(Isa::Riscv64);
    let wanted: [&[u8]; 2] = [b"azmod_poll", b"azmod_absent"];
    assert_eq!(h.load(&module("riscv64"), b"INA219.AZ", &wanted).err(), Some(Refusal::Entry));
    assert!(h.platform.maps.is_empty() && h.platform.exec.is_empty(), "nothing mapped or executable");
}

/// **Canary** `unload-keeps-data-canary`: the data region stays mapped.
#[test]
fn unload_frees_every_region() {
    for (name, isa) in ISAS {
        let mut h = host(isa);
        h.load(&module(name), b"INA219.AZ", &EXPORTS).unwrap();
        h.unload().unwrap();
        let f = &h.platform;
        assert!(f.maps.is_empty() && f.exec.is_empty(), "{name}: still mapped {:x?}", f.mapped());
        assert_eq!(f.bound, 0, "{name}: grants taken back");
        assert!(h.running().is_none());
        assert_eq!(h.unload().err(), Some(Refusal::Idle));
    }
}

#[test]
fn a_second_load_is_busy() {
    let mut h = host(Isa::Aarch64);
    let f = module("aarch64");
    h.load(&f, b"INA219.AZ", &EXPORTS).unwrap();
    assert_eq!(h.load(&f, b"INA219.AZ", &EXPORTS).err(), Some(Refusal::Busy));
    assert_eq!(h.platform.maps.len(), 2, "the first module's text and data only");
}

/// **Canary** `replace-unloads-first-canary`: the old module is gone before
/// the new one is judged.
#[test]
fn a_bad_replace_keeps_old() {
    for (name, isa) in ISAS {
        let mut h = host(isa);
        let good = module(name);
        let old = *h.load(&good, b"INA219.AZ", &EXPORTS).unwrap();
        let mut bad = good.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert_eq!(h.replace(&bad, b"INA219.AZ", &EXPORTS).err(), Some(Refusal::KernelRefused), "{name}");
        let mut major = payload(&good);
        let d = note_desc(&major);
        major[d] ^= 1;
        assert!(matches!(h.replace(&sign(&major, RsigKind::Module, 1), b"INA219.AZ", &EXPORTS), Err(Refusal::KitMajor(..))));
        assert_eq!(h.running(), Some(&old), "{name}: the old module still runs");
        let f = &h.platform;
        assert_eq!(f.mapped(), vec![old.text.0, old.data.0], "{name}: only the old module mapped");
        assert_eq!((f.exec.clone(), f.bound), (vec![old.text], grant::I2C), "{name}");
    }
}

#[test]
fn a_good_replace_swaps_slots() {
    for (name, isa) in ISAS {
        let mut h = host(isa);
        let old = *h.load(&module(name), b"INA219.AZ", &EXPORTS).unwrap();
        let newer = sign(&payload(&module(name)), RsigKind::Module, 1);
        let new = *h.replace(&newer, b"INA219.AZ", &EXPORTS).unwrap();
        assert_ne!(new.slot, old.slot, "{name}");
        assert_eq!(h.platform.mapped(), vec![new.text.0, new.data.0], "{name}: the old slot is free");
        assert_eq!(h.platform.entered.len(), 2, "{name}: entered once each");
        let back = *h.replace(&newer, b"INA219.AZ", &EXPORTS).unwrap();
        assert_eq!(back.slot, old.slot, "{name}: and back, at the same epoch");
    }
}

#[test]
fn auto_placement_follows_the_budget() {
    let p = payload(&module("riscv64"));
    let d = note_desc(&p);
    let note = az::Note::decode(&p[d..d + az::NOTE_DESC_LEN]).unwrap();
    // 100 ms budget, two ops: ring 3 unless an event costs over 5 ms at 10 %.
    assert_eq!(azos_azmod::auto(&note, 20_000, 10), Some(az::place::RING3));
    assert_eq!(azos_azmod::auto(&note, 6_000_000, 10), Some(az::place::KERNEL));
    let mut rt = note;
    rt.placements = az::place::RING3;
    assert_eq!(azos_azmod::auto(&rt, 6_000_000, 10), None, "a ring-0 need never falls back to ring 3");
}

/// A module's epoch may not go below the highest one that ran under its
/// name: a newer epoch raises the floor, an older one is refused by the
/// kernel and the running module stays. **Canary** `floor-ignored-canary`.
#[test]
fn rolled_back_module_is_refused() {
    for (name, isa) in ISAS {
        let p = payload(&module(name));
        let mut h = host(isa);
        let first = *h.load(&sign(&p, RsigKind::Module, 2), b"INA219.AZ", &EXPORTS).unwrap();
        assert_eq!(h.platform.floors.get(&b"INA219".to_vec()), Some(&2), "{name}");
        assert_eq!(h.replace(&sign(&p, RsigKind::Module, 1), b"INA219.AZ", &EXPORTS).err(), Some(Refusal::KernelRefused), "{name}");
        assert_eq!(h.running(), Some(&first), "{name}: the newer module still runs");
        assert!(h.replace(&sign(&p, RsigKind::Module, 2), b"INA219.AZ", &EXPORTS).is_ok(), "{name}: the same epoch again");
        assert!(h.replace(&sign(&p, RsigKind::Module, 5), b"INA219.AZ", &EXPORTS).is_ok());
        assert_eq!(h.platform.floors.get(&b"INA219".to_vec()), Some(&5), "{name}: raised by the newer one");
        assert!(!azos_azmod::floor_admits(5, 4) && azos_azmod::floor_admits(0, 0));
    }
}
