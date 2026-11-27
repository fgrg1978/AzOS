// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Allow list. A leaf this file does not name reads as zero, so a newer CPU cannot expose an MSR the monitor does not serve.
//! Leaf `0x4000_0010` is the TSC rate in kHz. The guest has nothing else to calibrate against. `LA57` stays hidden because the nested tables are 47 bits wide.

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Leaf {
    pub eax: u32,
    pub ebx: u32,
    pub ecx: u32,
    pub edx: u32,
}

impl Leaf {
    pub const ZERO: Leaf = Leaf { eax: 0, ebx: 0, ecx: 0, edx: 0 };
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Guest {
    pub vcpu: u32,
    pub vcpus: u32,
    /// Leaf `0x4000_0010` EAX, kHz. Zero means the guest calibrates by itself.
    pub tsc_khz: u32,
    /// Leaf `0x4000_0010` EBX, kHz. Zero when unknown.
    pub apic_khz: u32,
    /// The guest's `XCR0` (it is not in the VMCB; the monitor keeps it).
    pub xcr0: u64,
    /// The guest's `CR4.OSXSAVE` (mirrored in `CPUID.1:ECX[27]`).
    pub osxsave: bool,
}

/// Leaves above `0xD` read zero, so `0x15` and `0x16` are not where the TSC rate comes from.
pub const MAX_BASIC: u32 = 0xD;
pub const MAX_EXTENDED: u32 = 0x8000_0008;
pub const HV_MAX: u32 = 0x4000_0010;
/// `"AzOS"`, three times: the signature of leaf `0x4000_0000`.
pub const HV_SIGNATURE: [u32; 3] = [u32::from_le_bytes(*b"AzOS"); 3];

/// `CPUID.1:ECX` bits the guest sees if the host has them.
pub const L1_ECX_ALLOW: u32 = 1 << 0 // SSE3
    | 1 << 1 // PCLMULQDQ
    | 1 << 9 // SSSE3
    | 1 << 12 // FMA
    | 1 << 13 // CMPXCHG16B
    | 1 << 17 // PCID
    | 1 << 19 // SSE4.1
    | 1 << 20 // SSE4.2
    | 1 << 22 // MOVBE
    | 1 << 23 // POPCNT
    | 1 << 25 // AES
    | 1 << 26 // XSAVE
    | 1 << 28 // AVX
    | 1 << 29 // F16C
    | 1 << 30; // RDRAND
/// Always on: the vLAPIC serves x2APIC and TSC-deadline (AMD has no TSC-deadline timer).
pub const L1_ECX_EMULATED: u32 = 1 << 21 // x2APIC
    | 1 << 24; // TSC-deadline
/// `CPUID.1:ECX[27]`: OSXSAVE, the guest's own `CR4.OSXSAVE`.
pub const L1_ECX_OSXSAVE: u32 = 1 << 27;
/// `CPUID.1:ECX[31]`: running under a hypervisor.
pub const L1_ECX_HYPERVISOR: u32 = 1 << 31;
/// `CPUID.1:EDX` bits the guest sees if the host has them (not HTT).
pub const L1_EDX_ALLOW: u32 = 1 << 0 // FPU
    | 1 << 1 // VME
    | 1 << 2 // DE
    | 1 << 3 // PSE
    | 1 << 4 // TSC
    | 1 << 5 // MSR
    | 1 << 6 // PAE
    | 1 << 8 // CMPXCHG8B
    | 1 << 11 // SEP
    | 1 << 13 // PGE
    | 1 << 15 // CMOV
    | 1 << 16 // PAT
    | 1 << 17 // PSE-36
    | 1 << 19 // CLFSH
    | 1 << 23 // MMX
    | 1 << 24 // FXSR
    | 1 << 25 // SSE
    | 1 << 26; // SSE2
/// `CPUID.1:EDX[9]`: an on-chip APIC (the vLAPIC).
pub const L1_EDX_APIC: u32 = 1 << 9;
/// `CPUID.1:EDX[28]`: more than one logical processor.
pub const L1_EDX_HTT: u32 = 1 << 28;
/// `CPUID.(7,0):EBX` bits the guest sees if the host has them.
pub const L7_EBX_ALLOW: u32 = 1 << 0 // FSGSBASE
    | 1 << 3 // BMI1
    | 1 << 5 // AVX2
    | 1 << 7 // SMEP
    | 1 << 8 // BMI2
    | 1 << 9 // ERMS
    | 1 << 10 // INVPCID
    | 1 << 16 // AVX512F
    | 1 << 17 // AVX512DQ
    | 1 << 18 // RDSEED
    | 1 << 19 // ADX
    | 1 << 20 // SMAP
    | 1 << 21 // AVX512_IFMA
    | 1 << 23 // CLFLUSHOPT
    | 1 << 24 // CLWB
    | 1 << 28 // AVX512CD
    | 1 << 29 // SHA
    | 1 << 30 // AVX512BW
    | 1 << 31; // AVX512VL
/// `CPUID.(7,0):ECX` bits the guest sees if the host has them.
pub const L7_ECX_ALLOW: u32 = 1 << 1 // AVX512_VBMI
    | 1 << 2 // UMIP
    | 1 << 6 // AVX512_VBMI2
    | 1 << 8 // GFNI
    | 1 << 9 // VAES
    | 1 << 10 // VPCLMULQDQ
    | 1 << 11 // AVX512_VNNI
    | 1 << 12 // AVX512_BITALG
    | 1 << 14; // AVX512_VPOPCNTDQ
/// `CPUID.80000001:ECX` bits the guest sees if the host has them.
pub const E1_ECX_ALLOW: u32 = 1 << 0 // LAHF/SAHF in long mode
    | 1 << 4 // CR8 in legacy mode
    | 1 << 5 // LZCNT / ABM
    | 1 << 6 // SSE4A
    | 1 << 7 // misaligned SSE
    | 1 << 8; // PREFETCHW
/// `CPUID.80000001:EDX` bits the guest sees if the host has them.
pub const E1_EDX_ALLOW: u32 = 1 << 0
    | 1 << 1
    | 1 << 2
    | 1 << 3
    | 1 << 4
    | 1 << 5
    | 1 << 6
    | 1 << 8
    | 1 << 9
    | 1 << 11 // SYSCALL
    | 1 << 13
    | 1 << 15
    | 1 << 16
    | 1 << 17
    | 1 << 20 // NX
    | 1 << 22 // AMD MMX extensions
    | 1 << 23
    | 1 << 24
    | 1 << 26 // 1 GiB pages
    | 1 << 29; // long mode
/// `CPUID.80000007:EDX[8]`: the TSC is invariant.
pub const E7_EDX_INVARIANT_TSC: u32 = 1 << 8;

/// x87, SSE, AVX and the three AVX-512 components. No `XSAVES` supervisor state, `PKRU`, `AMX` or `CET`.
pub const XCR0_ALLOW: u64 = 0xE7;
/// Legacy region plus the `XSAVE` header.
pub const XSAVE_BASE_BYTES: u32 = 576;

fn host_max(host: &dyn Fn(u32, u32) -> Leaf) -> u32 {
    host(0, 0).eax
}

fn host_max_ext(host: &dyn Fn(u32, u32) -> Leaf) -> u32 {
    host(0x8000_0000, 0).eax
}

const fn id_bits(n: u32) -> u32 {
    if n <= 1 { 0 } else { 32 - (n - 1).leading_zeros() }
}

/// End of the highest enabled component. Size and offset come from the CPU, not from `xcr0`.
pub fn xsave_bytes(host: &dyn Fn(u32, u32) -> Leaf, xcr0: u64) -> u32 {
    let mut end = XSAVE_BASE_BYTES;
    for c in 2..8u32 {
        if xcr0 >> c & 1 != 0 {
            let l = host(0xD, c);
            end = end.max(l.ebx.saturating_add(l.eax));
        }
    }
    end
}

pub fn xcr0_supported(host: &dyn Fn(u32, u32) -> Leaf) -> u64 {
    if host_max(host) < 0xD {
        return 0x3 & XCR0_ALLOW;
    }
    let l = host(0xD, 0);
    ((l.edx as u64) << 32 | l.eax as u64) & XCR0_ALLOW
}

/// SDM vol. 1, 13.3: x87 stays on, AVX needs SSE, AVX-512 comes as a set and needs AVX.
pub fn xcr0_valid(host: &dyn Fn(u32, u32) -> Leaf, xcr0: u64) -> bool {
    let supported = xcr0_supported(host);
    let avx512 = 0xE0;
    xcr0 & !supported == 0
        && xcr0 & 1 != 0
        && (xcr0 & 4 == 0 || xcr0 & 2 != 0)
        && (xcr0 & avx512 == 0 || (xcr0 & avx512 == avx512 && xcr0 & 4 != 0))
}

pub fn answer(host: &dyn Fn(u32, u32) -> Leaf, g: &Guest, leaf: u32, sub: u32) -> Leaf {
    match leaf {
        0x4000_0000 => Leaf { eax: HV_MAX, ebx: HV_SIGNATURE[0], ecx: HV_SIGNATURE[1], edx: HV_SIGNATURE[2] },
        0x4000_0010 => Leaf { eax: g.tsc_khz, ebx: g.apic_khz, ecx: 0, edx: 0 },
        0x4000_0001..=0x4000_000F => Leaf::ZERO,
        0..=MAX_BASIC => basic(host, g, leaf, sub),
        0x8000_0000..=MAX_EXTENDED => extended(host, g, leaf),
        _ => Leaf::ZERO,
    }
}

fn basic(host: &dyn Fn(u32, u32) -> Leaf, g: &Guest, leaf: u32, sub: u32) -> Leaf {
    // A leaf the host lacks reads as zero from it; leaf 0xB is the VM's own.
    let h = if leaf <= host_max(host) { host(leaf, sub) } else { Leaf::ZERO };
    match leaf {
        0 => Leaf { eax: host_max(host).min(MAX_BASIC), ..h },
        1 => {
            let multi = g.vcpus > 1;
            Leaf {
                eax: h.eax,
                // Brand index and CLFLUSH stay the host's. The count and the initial APIC ID are the VM's.
                ebx: h.ebx & 0xFFFF | (g.vcpus.min(255) << 16) | ((g.vcpu & 0xFF) << 24),
                ecx: h.ecx & L1_ECX_ALLOW
                    | L1_ECX_EMULATED
                    | L1_ECX_HYPERVISOR
                    | if g.osxsave && h.ecx & (1 << 26) != 0 { L1_ECX_OSXSAVE } else { 0 },
                edx: h.edx & L1_EDX_ALLOW | L1_EDX_APIC | if multi { L1_EDX_HTT } else { 0 },
            }
        }
        7 => {
            if sub != 0 {
                return Leaf::ZERO;
            }
            // Sub-leaf 0 only. EDX and sub-leaves 1 and 2 are not offered.
            Leaf { eax: 0, ebx: h.ebx & L7_EBX_ALLOW, ecx: h.ecx & L7_ECX_ALLOW, edx: 0 }
        }
        0xB => {
            // One thread per core, `vcpus` cores: the topology is flat.
            let (shift, count, kind) = match sub {
                0 => (0, 1, 1),
                1 => (id_bits(g.vcpus), g.vcpus, 2),
                _ => (0, 0, 0),
            };
            Leaf { eax: shift, ebx: count, ecx: sub & 0xFF | kind << 8, edx: g.vcpu }
        }
        0xD => xsave_leaf(host, g, sub, h),
        // 2, 3, 4, 5, 6, 9, 0xA and the rest read as zero.
        _ => Leaf::ZERO,
    }
}

fn xsave_leaf(host: &dyn Fn(u32, u32) -> Leaf, g: &Guest, sub: u32, h: Leaf) -> Leaf {
    let supported = xcr0_supported(host);
    match sub {
        0 => Leaf {
            eax: supported as u32,
            // The area the guest's current XCR0 needs, and the one for everything.
            ebx: xsave_bytes(host, g.xcr0 & supported),
            ecx: xsave_bytes(host, supported),
            edx: 0,
        },
        // XSAVEOPT only: no XSAVEC, XGETBV(1) or XSAVES, so no supervisor state.
        1 => Leaf { eax: h.eax & 1, ..Leaf::ZERO },
        2..=7 if supported >> sub & 1 != 0 => Leaf { eax: h.eax, ebx: h.ebx, ecx: h.ecx & 2, edx: 0 },
        _ => Leaf::ZERO,
    }
}

fn extended(host: &dyn Fn(u32, u32) -> Leaf, g: &Guest, leaf: u32) -> Leaf {
    let max = host_max_ext(host);
    if leaf > max {
        return Leaf::ZERO;
    }
    let h = host(leaf, 0);
    match leaf {
        0x8000_0000 => Leaf { eax: max.min(MAX_EXTENDED), ..Leaf::ZERO },
        0x8000_0001 => Leaf { eax: h.eax, ebx: 0, ecx: h.ecx & E1_ECX_ALLOW, edx: h.edx & E1_EDX_ALLOW },
        // The brand string, as the host has it.
        0x8000_0002..=0x8000_0004 => h,
        // Invariant TSC only: no power-management or RAS bits.
        0x8000_0007 => Leaf { edx: h.edx & E7_EDX_INVARIANT_TSC, ..Leaf::ZERO },
        0x8000_0008 => Leaf {
            // Physical bits at most 46 (nested tables are 47 wide). Linear bits 48. AMD's ECX[7:0] is threads minus one.
            eax: (h.eax & 0xFF).min(46) | 48 << 8,
            ebx: 0,
            ecx: g.vcpus.saturating_sub(1) & 0xFF,
            edx: 0,
        },
        // 5, 6 (cache), 9, 0xA (SVM), 0x19 and 0x1F (SEV) etc.
        _ => Leaf::ZERO,
    }
}
