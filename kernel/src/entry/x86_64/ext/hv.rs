// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The probe is read-only. Firmware that locked virtualization off is recorded and the boot continues. `EFER.SVME`, or `CR4.VMXE` and `VMXON`, are set per CPU only when a guest starts, with preemption off.

use azos_arch::hv::probe::{self, Kind, Probe};
use azos_records::kprintln;

/// The probe, honouring the Kconfig choices (`n` reads nothing).
pub(crate) fn probe() -> Probe {
    use azos_arch_api::isa::x86_64 as p;
    probe::probe(p::SVM.allowed(), p::VMX.allowed())
}

/// Keep the verdict and print the `[HV]` line.
pub(crate) fn record(p: &Probe) {
    let c = p.choice();
    probe::record_set(c);
    #[cfg(feature = "hv")]
    if matches!(c.kind, Kind::Svm | Kind::Vmx) {
        host::register();
    }
    match c.kind {
        Kind::Svm => {
            let s = &p.svm_caps;
            kprintln!("[HV] svm rev {}: nested paging, {} ASIDs{}{}{}{}", s.revision, s.nasid,
                if s.nrips { ", nrip" } else { "" },
                if s.decode_assists { ", decode-assists" } else { "" },
                if s.flush_by_asid { ", flush-by-asid" } else { "" },
                if s.vmcb_clean { ", vmcb-clean" } else { "" });
        }
        Kind::Vmx => {
            let v = &p.vmx_caps;
            kprintln!("[HV] vmx rev {:#x}: EPT 4-level wb{}{}{}{}", v.revision,
                if v.ept_2m { ", 2M" } else { "" },
                if v.ept_1g { ", 1G" } else { "" },
                if v.unrestricted_guest { ", unrestricted-guest" } else { "" },
                if v.invept { ", invept" } else { "" });
        }
        Kind::None => {
            kprintln!("[HV] none: svm {}, vmx {} (no guests; the boot continues)", p.svm.name(), p.vmx.name());
        }
    }
}

/// A vCPU holds the controllers' lock for a `serve` or `before_entry`, never across `VMRUN`. A kick is noticed at the next entry.
#[cfg(feature = "hv")]
mod host {
    use alloc::vec::Vec;

    use azos_arch::hv::apic::{ApicEvent, Gp, LocalApic};
    use azos_arch::hv::vcpu::{register_host, VmHost, VmInfo};
    use azos_hv::vioapic::{deliver_all, deliver_effect, pulse_lines, Vioapic, IOAPIC_DEFAULT_BASE, IOAPIC_WINDOW};
    use azos_hv::vlapic::{timer_clock, Event, Mode, Vlapic, APIC_PAGE};
    use azos_mm::addr::{phys_to_virt, PhysAddr};
    use azos_mm::pmm;
    use azos_sync::SpinLock;

    /// The rate of the virtual APIC timer's undivided clock the guest is told
    /// (CPUID leaf `0x4000_0010`): the nearest the TSC divides into.
    const APIC_KHZ: u32 = 100_000;

    /// One VM's interrupt controllers.
    struct Controllers {
        apics: Vec<Vlapic>,
        io: Vioapic,
    }

    struct Kernel;

    static VMS: SpinLock<[Option<Controllers>; azos_hv::vm::MAX_VMS]> =
        SpinLock::new([const { None }; azos_hv::vm::MAX_VMS]);
    static KERNEL: Kernel = Kernel;
    static KERNEL_REF: &dyn VmHost = &KERNEL;

    pub(super) fn register() {
        register_host(&KERNEL_REF);
    }

    fn tsc_khz() -> u32 {
        (azos_arch::timer::tsc_hz() / 1000).min(u32::MAX as u64) as u32
    }

    fn info(vmid: u16) -> Option<VmInfo> {
        let vcpus = azos_syscall::vm::vcpus_of(vmid)?;
        let tsc = tsc_khz();
        Some(VmInfo { vcpus, tsc_khz: tsc, apic_khz: timer_clock(tsc, APIC_KHZ).1 })
    }

    fn controllers(i: &VmInfo) -> Controllers {
        let per_tick = timer_clock(i.tsc_khz, APIC_KHZ).0;
        Controllers {
            apics: (0..i.vcpus as u32).map(|k| Vlapic::new(k, k == 0, per_tick)).collect(),
            io: Vioapic::new(0, IOAPIC_DEFAULT_BASE),
        }
    }

    fn slot(vmid: u16) -> Option<usize> {
        (vmid as usize).checked_sub(1).filter(|&i| i < azos_hv::vm::MAX_VMS)
    }

    impl VmHost for Kernel {
        fn alloc_pages(&self, pages: usize) -> Option<u64> {
            let frames = (pages * 4096).div_ceil(azos_arch::PAGE_SIZE);
            let pa = pmm::alloc_contiguous_aligned(frames, azos_arch::PAGE_SIZE.max(4096)).ok()?;
            // SAFETY: frames the allocator just gave: RAM in the direct map.
            unsafe { core::ptr::write_bytes(phys_to_virt(pa.as_usize()) as *mut u8, 0, frames * azos_arch::PAGE_SIZE) };
            Some(pa.as_usize() as u64)
        }

        fn free_pages(&self, pa: u64, pages: usize) {
            for i in 0..(pages * 4096).div_ceil(azos_arch::PAGE_SIZE) {
                let _ = pmm::free_page(PhysAddr::new(pa as usize + i * azos_arch::PAGE_SIZE));
            }
        }

        fn vm_info(&self, vmid: u16) -> Option<VmInfo> {
            let i = info(vmid)?;
            let s = slot(vmid)?;
            let mut g = VMS.lock();
            g[s].get_or_insert_with(|| controllers(&i));
            Some(i)
        }

        fn reset_vm(&self, vmid: u16) -> Option<VmInfo> {
            let i = info(vmid)?;
            let s = slot(vmid)?;
            VMS.lock()[s] = Some(controllers(&i));
            Some(i)
        }

        fn with_apic(&self, vmid: u16, vcpu: u8, f: &mut dyn FnMut(&mut dyn LocalApic)) -> bool {
            let Some(s) = slot(vmid) else { return false };
            let mut g = VMS.lock();
            let Some(c) = g[s].as_mut() else { return false };
            if vcpu as usize >= c.apics.len() {
                return false;
            }
            f(&mut Port { c, idx: vcpu as usize });
            true
        }

        fn raise_lines(&self, vmid: u16, lines: u64) {
            let Some(s) = slot(vmid) else { return };
            if let Some(c) = VMS.lock()[s].as_mut() {
                pulse_lines(&mut c.apics, &mut c.io, lines);
            }
        }

        fn release_vm(&self, vmid: u16) {
            if let Some(s) = slot(vmid) {
                VMS.lock()[s] = None;
            }
        }
    }

    /// vCPU `idx`'s window onto the VM's interrupt controllers.
    struct Port<'a> {
        c: &'a mut Controllers,
        idx: usize,
    }

    impl LocalApic for Port<'_> {
        fn msr_read(&mut self, m: u32, tsc: u64) -> Result<u64, Gp> {
            self.c.apics[self.idx].msr_read(m, tsc).map_err(|_| Gp)
        }
        fn msr_write(&mut self, m: u32, v: u64, tsc: u64) -> Result<(), Gp> {
            let e = self.c.apics[self.idx].msr_write(m, v, tsc).map_err(|_| Gp)?;
            deliver_effect(&mut self.c.apics, &mut self.c.io, self.idx, e);
            Ok(())
        }
        fn tick(&mut self, tsc: u64) {
            self.c.apics[self.idx].tick(tsc)
        }
        fn pending(&self) -> Option<u8> {
            self.c.apics[self.idx].pending()
        }
        fn ack(&mut self) -> Option<u8> {
            self.c.apics[self.idx].ack()
        }
        fn take_event(&mut self) -> Option<ApicEvent> {
            self.c.apics[self.idx].take_event().map(|e| match e {
                Event::Init => ApicEvent::Init,
                Event::Startup(v) => ApicEvent::Startup(v),
                Event::Smi => ApicEvent::Smi,
                Event::Nmi => ApicEvent::Nmi,
                Event::ExtInt => ApicEvent::ExtInt,
            })
        }
        fn has_work(&self) -> bool {
            self.c.apics[self.idx].has_work()
        }
        fn next_deadline(&self) -> Option<u64> {
            self.c.apics[self.idx].next_deadline()
        }
        fn init_reset(&mut self) {
            self.c.apics[self.idx].init_reset()
        }
        fn owns_mmio(&self, gpa: u64) -> bool {
            let a = &self.c.apics[self.idx];
            let io = self.c.io.mmio_base();
            (a.mode() == Mode::XApic && gpa >= a.mmio_base() && gpa < a.mmio_base() + APIC_PAGE)
                || (gpa >= io && gpa < io + IOAPIC_WINDOW)
        }
        fn mmio_read(&mut self, gpa: u64, size: u8, tsc: u64) -> u32 {
            let io = self.c.io.mmio_base();
            if gpa >= io && gpa < io + IOAPIC_WINDOW {
                self.c.io.mmio_read(gpa, size).unwrap_or(0)
            } else {
                self.c.apics[self.idx].mmio_read(gpa, size, tsc).unwrap_or(0)
            }
        }
        fn mmio_write(&mut self, gpa: u64, size: u8, val: u32, tsc: u64) {
            let io = self.c.io.mmio_base();
            if gpa >= io && gpa < io + IOAPIC_WINDOW {
                if let Ok(msgs) = self.c.io.mmio_write(gpa, size, val) {
                    deliver_all(&mut self.c.apics, &msgs);
                }
            } else if let Ok(e) = self.c.apics[self.idx].mmio_write(gpa, size, val, tsc) {
                deliver_effect(&mut self.c.apics, &mut self.c.io, self.idx, e);
            }
        }
    }
}

/// A guest in 16-bit real mode, one VMRUN per intercepted event:
///
/// ```text
/// 0x1000  cpuid                 -> Cpuid
///         mov al, 'A'
///         mov dx, 0x3f8
///         out dx, al            -> Io(port 0x3f8, write, 1 byte), RAX and RDX through the save paths
///         mov al, [0x5000]      -> NestedFault(gpa 0x5000, not present): the host maps the page
///         mov cx, 0x10
///         rdmsr                 -> Msr(read): the MSR permission map, not the host's TSC MSR
///         hlt                   -> Halt
/// ```
///
/// The pieces it exercises are the ones a monitor needs and that only hardware
/// can confirm: EFER.SVME and VM_HSAVE_PA, the VMCB the host built passing
/// VMRUN's checks (including the policy that a guest has both permission
/// maps), nested paging built with the x86 PTE builder (a missing U/S bit is
/// a #VMEXIT on the first fetch), the I/O and MSR permission maps (every
/// port and MSR intercepted), the general registers across the stub, and the
/// exit decode. Needs QEMU TCG with
/// `-cpu max,+svm` (or any SVM machine); on a CPU without usable SVM it
/// passes without running (the `[HV]` line says why).
#[cfg(feature = "ktest")]
mod guest_test {
    use azos_arch::hv::exit::{self, Exit, IoAccess};
    use azos_arch::hv::npt::{self, GuestAccess};
    use azos_arch::hv::probe::{self, Kind};
    use azos_arch::hv::svm::{self, code, ctl, off, GuestRegs, Vmcb, IOPM_BYTES, MSRPM_BYTES};
    use azos_arch::mmu::TableMem;
    use azos_mm::addr::{phys_to_virt, PhysAddr};
    use azos_mm::pmm;

    /// The guest's program, at guest-physical 0x1000.
    const PROGRAM: [u8; 17] = [
        0x0F, 0xA2, // cpuid
        0xB0, 0x41, // mov al, 'A'
        0xBA, 0xF8, 0x03, // mov dx, 0x3f8
        0xEE, // out dx, al
        0xA0, 0x00, 0x50, // mov al, [0x5000]
        0xB9, 0x10, 0x00, // mov cx, 0x10
        0x0F, 0x32, // rdmsr
        0xF4, // hlt
    ];
    const CODE_GPA: usize = 0x1000;
    const DATA_GPA: usize = 0x5000;
    const RFLAGS_TF: u64 = 1 << 8;
    const DR6_BS: u64 = 1 << 14;

    /// Frames the test owns, returned to the PMM on drop.
    struct Frames {
        list: [usize; 24],
        n: usize,
    }

    impl Frames {
        fn page(&mut self) -> Result<usize, &'static str> {
            let pa = pmm::alloc_page().map_err(|_| "out of frames")?.as_usize();
            self.push(pa)?;
            Ok(pa)
        }
        fn push(&mut self, pa: usize) -> Result<(), &'static str> {
            *self.list.get_mut(self.n).ok_or("frame list full")? = pa;
            self.n += 1;
            Ok(())
        }
    }

    impl Drop for Frames {
        fn drop(&mut self) {
            for &pa in &self.list[..self.n] {
                let _ = pmm::free_page(PhysAddr(pa));
            }
        }
    }

    /// Nested page tables in the direct map, frames from [`Frames`].
    struct Tables<'a>(&'a mut Frames);

    impl TableMem for Tables<'_> {
        fn read(&self, table: usize, idx: usize) -> u64 {
            // SAFETY: a table frame this test allocated: RAM in the direct map.
            unsafe { core::ptr::read_volatile((phys_to_virt(table) + idx * 8) as *const u64) }
        }
        fn write(&mut self, table: usize, idx: usize, word: u64) {
            // SAFETY: as `read`; nothing else uses these frames.
            unsafe { core::ptr::write_volatile((phys_to_virt(table) + idx * 8) as *mut u64, word) }
        }
        fn alloc_table(&mut self) -> Option<usize> {
            self.0.page().ok()
        }
    }

    fn vmcb(pa: usize) -> &'static mut Vmcb {
        // SAFETY: `pa` is a page this test allocated and nothing else maps; a
        // fresh reference per phase, so no value is cached across a VMRUN.
        unsafe { &mut *(phys_to_virt(pa) as *mut Vmcb) }
    }

    /// One VMRUN that ends in an exit the guest caused; the decoded exit. A
    /// physical interrupt (the LAPIC timer in the early phase) ends a run too:
    /// by the time `svm_run` returns, GIF is set again and the host took it,
    /// so the guest is simply entered again.
    fn run(vmcb_pa: usize, host_pa: usize, nasid: u32, regs: &mut GuestRegs) -> Result<Exit, &'static str> {
        loop {
            vmcb(vmcb_pa).check(nasid).map_err(|_| "the VMCB fails the VMRUN checks")?;
            // SAFETY: SVM is enabled on this CPU by the caller; both pages are owned
            // and distinct; the test does not migrate (early phase, one CPU).
            unsafe { azos_arch::hv::hw::svm_run(vmcb_pa as u64, host_pa as u64, regs) };
            let v = vmcb(vmcb_pa);
            match exit::svm(v.rd64(off::EXIT_CODE), v.rd64(off::EXIT_INFO_1), v.rd64(off::EXIT_INFO_2)) {
                Exit::Interrupt => continue,
                e => return Ok(e),
            }
        }
    }

    struct Guest {
        fr: Frames,
        vmcb_pa: usize,
        host_pa: usize,
        data_pa: usize,
        npt_root: usize,
        levels: usize,
        nasid: u32,
    }

    /// A real-mode guest that runs `program` from `CODE_GPA`, every port and MSR intercepted, `CPUID` and `HLT` too.
    fn guest(program: &[u8]) -> Result<Guest, &'static str> {
        let mut fr = Frames { list: [0; 24], n: 0 };
        let (vmcb_pa, host_pa) = (fr.page()?, fr.page()?);
        let (code_pa, data_pa) = (fr.page()?, fr.page()?);
        let npt_root = fr.page()?;
        // SAFETY: a page this test owns.
        unsafe { core::ptr::copy_nonoverlapping(program.as_ptr(), phys_to_virt(code_pa) as *mut u8, program.len()) };
        let iopm = pmm::alloc_contiguous(IOPM_BYTES / 4096).map_err(|_| "no IOPM")?.as_usize();
        for i in 0..IOPM_BYTES / 4096 {
            fr.push(iopm + i * 4096)?;
        }
        // SAFETY: the run just allocated.
        unsafe { core::ptr::write_bytes(phys_to_virt(iopm) as *mut u8, 0xFF, IOPM_BYTES) };
        let msrpm = pmm::alloc_contiguous(MSRPM_BYTES / 4096).map_err(|_| "no MSRPM")?.as_usize();
        for i in 0..MSRPM_BYTES / 4096 {
            fr.push(msrpm + i * 4096)?;
        }
        // SAFETY: as above.
        unsafe { core::ptr::write_bytes(phys_to_virt(msrpm) as *mut u8, 0xFF, MSRPM_BYTES) };
        let nasid = super::probe().svm_caps.nasid;

        let levels = azos_arch::mmu::levels();
        npt::map(&mut Tables(&mut fr), npt_root, levels, CODE_GPA, code_pa, 0, GuestAccess::RX, false)
            .map_err(|_| "NPT map of the code page")?;

        let v = vmcb(vmcb_pa);
        v.init_real_mode(CODE_GPA as u16, 1);
        v.enable_nested_paging(npt_root as u64);
        v.set_iopm(iopm as u64);
        v.set_msrpm(msrpm as u64);
        v.or32(off::INTERCEPT_W3, svm::icpt::CPUID | svm::icpt::HLT);
        v.wr32(off::TLB_CTL, ctl::TLB_FLUSH_ALL as u32);
        Ok(Guest { fr, vmcb_pa, host_pa, data_pa, npt_root, levels, nasid })
    }

    fn body() -> Result<(), &'static str> {
        let rec = probe::record();
        if rec.kind != Kind::Svm {
            return azos_ktest::skip!("this CPU has no SVM: no guest is run");
        }
        let mut g = guest(&PROGRAM)?;
        azos_arch::hv::hw::svm_enable_this_cpu(g.host_pa as u64);
        let r = steps(g.vmcb_pa, g.host_pa, g.data_pa, g.npt_root, g.levels, g.nasid, &mut g.fr);
        azos_arch::hv::hw::svm_disable_this_cpu();
        r
    }

    fn steps(vmcb_pa: usize, host_pa: usize, data_pa: usize, npt_root: usize, levels: usize, nasid: u32,
             fr: &mut Frames)
        -> Result<(), &'static str>
    {
        if !azos_arch::hv::hw::svm_enabled_this_cpu() {
            return Err("EFER.SVME did not stick");
        }
        let mut regs = GuestRegs::default();

        if run(vmcb_pa, host_pa, nasid, &mut regs)? != Exit::Cpuid {
            return Err("step 1: expected a CPUID exit");
        }
        vmcb(vmcb_pa).wr64(off::RIP, (CODE_GPA + 2) as u64);

        match run(vmcb_pa, host_pa, nasid, &mut regs)? {
            Exit::Io(IoAccess { port: 0x3F8, write: true, size: 1, next_rip: n, .. }) if n == (CODE_GPA + 8) as u64 => {}
            _ => return Err("step 2: expected OUT 0x3f8, 1 byte, next RIP 0x1008"),
        }
        let v = vmcb(vmcb_pa);
        if v.rd64(off::RAX) & 0xFF != 0x41 {
            return Err("step 2: guest RAX did not reach the VMCB");
        }
        if regs.rdx != 0x3F8 {
            return Err("step 2: guest RDX did not reach the register block");
        }
        v.wr64(off::RIP, (CODE_GPA + 8) as u64);

        match run(vmcb_pa, host_pa, nasid, &mut regs)? {
            Exit::NestedFault(f) if f.gpa == DATA_GPA as u64 && !f.present && !f.write && f.final_translation => {}
            _ => return Err("step 3: expected a nested fault on 0x5000, page absent"),
        }
        npt::map(&mut Tables(fr), npt_root, levels, DATA_GPA, data_pa, 0, GuestAccess::RW, false)
            .map_err(|_| "NPT map of the data page")?;
        vmcb(vmcb_pa).wr32(off::TLB_CTL, ctl::TLB_DO_NOTHING as u32);

        // RDMSR is intercepted by the permission map; without MSR_PROT it would
        // have read the host's TSC MSR and gone on to the HLT. The exit leaves
        // RIP at the instruction: step over its two bytes.
        if run(vmcb_pa, host_pa, nasid, &mut regs)? != (Exit::Msr { write: false }) {
            return Err("step 4: expected an RDMSR exit");
        }
        vmcb(vmcb_pa).wr64(off::RIP, (CODE_GPA + 16) as u64);

        if run(vmcb_pa, host_pa, nasid, &mut regs)? != Exit::Halt {
            return Err("step 5: expected HLT");
        }
        if vmcb(vmcb_pa).rd64(off::EXIT_CODE) != code::HLT {
            return Err("step 5: exit code is not HLT");
        }
        // Single-step `mov al, 'A'`: its #DB exits (the exception floor), RIP past it, DR6.BS in the VMCB.
        let v = vmcb(vmcb_pa);
        v.wr64(off::RIP, (CODE_GPA + 2) as u64);
        v.wr64(off::RFLAGS, v.rd64(off::RFLAGS) | RFLAGS_TF);
        if run(vmcb_pa, host_pa, nasid, &mut regs)? != Exit::Other(code::DB) {
            return Err("step 6: expected a #DB exit");
        }
        let v = vmcb(vmcb_pa);
        if v.rd64(off::RIP) != (CODE_GPA + 4) as u64 || v.rd64(off::DR6) & DR6_BS == 0 {
            return Err("step 6: #DB exit without the trap RIP or DR6.BS");
        }
        Ok(())
    }

    azos_ktest::ktest! {
        fn hv_svm_guest_exits() {
            body()
        }
    }

    /// `INVLPGA` is #UD in real mode before its intercept is looked at, so only the host tests cover its bit.
    const PRIVILEGED: [u8; 3] = [
        0x0F, 0x33, // rdpmc
        0xCF, // iret
    ];

    fn intercept_steps(g: &Guest) -> Result<(), &'static str> {
        let mut regs = GuestRegs::default();
        let at = |n: usize| (CODE_GPA + n) as u64;
        match run(g.vmcb_pa, g.host_pa, g.nasid, &mut regs)? {
            Exit::Other(c) if c == code::RDPMC && vmcb(g.vmcb_pa).rd64(off::RIP) == at(0) => {}
            _ => return Err("step 1: expected an RDPMC exit before it runs"),
        }
        vmcb(g.vmcb_pa).wr64(off::RIP, at(2));
        vmcb(g.vmcb_pa).set_iret_intercept(true);
        match run(g.vmcb_pa, g.host_pa, g.nasid, &mut regs)? {
            Exit::Other(c) if c == code::IRET && vmcb(g.vmcb_pa).rd64(off::RIP) == at(2) => Ok(()),
            _ => Err("step 2: expected the IRET intercept's exit before it runs"),
        }
    }

    /// The intercept floor stops `RDPMC`, the NMI handler's `IRET` exits with the code the service serves, and
    /// `leave_this_cpu` (the CPU park path) clears `EFER.SVME`.
    fn intercepts() -> Result<(), &'static str> {
        use azos_arch_api::Interrupts;
        if probe::record().kind != Kind::Svm {
            return azos_ktest::skip!("this CPU has no SVM: no guest is run");
        }
        let g = guest(&PRIVILEGED)?;
        azos_arch::hv::hw::svm_enable_this_cpu(g.host_pa as u64);
        let r = intercept_steps(&g);
        let irq = azos_arch::ARCH.disable_all();
        azos_arch::hv::leave_this_cpu();
        let left = !azos_arch::hv::hw::svm_enabled_this_cpu();
        azos_arch::ARCH.restore(irq);
        r?;
        if !left {
            return Err("leave_this_cpu left EFER.SVME set");
        }
        Ok(())
    }

    azos_ktest::ktest! {
        fn hv_svm_privileged_intercepts() {
            intercepts()
        }
    }
}

/// `with_guest_fp` parks the state live on this CPU in its task area before the guest's comes in.
#[cfg(feature = "ktest")]
mod fp_test {
    use azos_arch::user_fp::{XsaveImage, AREA_BYTES};
    use azos_arch_api::{Interrupts, UserFp};

    /// `MXCSR` in the legacy region: `0xFFFF_FFFF` is not a value a save can write.
    const MXCSR: core::ops::Range<usize> = 24..28;

    fn body() -> Result<(), &'static str> {
        let mut task = XsaveImage([0xFF; AREA_BYTES]);
        let mut guest = XsaveImage([0; AREA_BYTES]);
        azos_arch::fp::init_area(&mut guest.0);
        let irq = azos_arch::ARCH.disable_all();
        let cpu = azos_arch::cpu::percpu_id();
        let before = azos_arch::ARCH.fp_live(cpu);
        if before == 0 {
            azos_arch::ARCH.fp_set_live(cpu, task.0.as_mut_ptr() as usize);
            // SAFETY: interrupts are off on this CPU; both areas are 64-aligned `AREA_BYTES` images; the host XCR0.
            unsafe { azos_arch::hv::hw::with_guest_fp(guest.0.as_mut_ptr(), azos_arch::fp::xcr0(), cpu, || {}) };
        }
        let after = azos_arch::ARCH.fp_live(cpu);
        if after != 0 && before == 0 {
            azos_arch::ARCH.fp_set_live(cpu, 0);
        }
        azos_arch::ARCH.restore(irq);
        if before != 0 {
            return Err("a task's FP state is live on a kernel thread");
        }
        if after != 0 {
            return Err("fp_live still names the task: its ring-3 return would keep the guest's registers");
        }
        if task.0[MXCSR] == [0xFF; 4] {
            return Err("the live task state was not saved to its area");
        }
        Ok(())
    }

    azos_ktest::ktest! {
        fn hv_guest_fp_parks_the_live_task_state() {
            body()
        }
    }
}

/// The production entry (`azos_arch::hv::vcpu::enter`, the function behind
/// `Hypervisor::enter`) on a real CPU: a PVH guest of one vCPU in 32-bit
/// protected mode whose program asks for what the monitor's loop and the guest
/// OS depend on, one `VMRUN` per step:
///
/// ```text
/// 0x10000  mov eax, 0x40000000
///          cpuid                 served inside enter: EBX = "AzOS"
///          mov edi, 0xD0000000
///          mov [edi], ebx        -> Exit::Mmio, value "AzOS" (the instruction is read from guest memory through the nested tables)
///          xor eax, eax
///          mov edx, 0x3f8
///          in al, dx             served inside enter: an empty bus reads 0xFF
///          mov [edi+4], eax      -> Exit::Mmio, value 0xFF
///          hlt                   -> Exit::Wait
/// ```
///
/// What only hardware confirms: `EFER.SVME` and the host-save page enabled by
/// the entry itself, the PVH start state and the intercept list passing
/// `VMRUN`, the XSAVE swap with `XCR0` around it, the register file across the
/// stub, and the nested-table walk that reads the faulting instruction. Needs
/// QEMU TCG with `-cpu EPYC-Rome,svm=on` (gate row `ktest hv enter (x86 svm)`);
/// on a CPU without usable SVM it passes without running.
#[cfg(feature = "ktest")]
mod enter_test {
    use azos_arch::hv::apic::{ApicEvent, Gp, LocalApic};
    use azos_arch::hv::probe::{self, Kind};
    use azos_arch::hv::vcpu::{self, VmHost, VmInfo};
    use azos_arch::HvImpl;
    use azos_arch_api::{Exit, GuestCtx, Hypervisor, MmioDone, StagePerms, StageTableMem};
    use azos_mm::addr::{phys_to_virt, PhysAddr};
    use azos_mm::pmm;

    const CODE_GPA: u64 = 0x1_0000;
    const DEVICE: u64 = 0xD000_0000;
    const PROGRAM: [u8; 26] = [
        0xB8, 0x00, 0x00, 0x00, 0x40, // mov eax, 0x40000000
        0x0F, 0xA2, // cpuid
        0xBF, 0x00, 0x00, 0x00, 0xD0, // mov edi, 0xD0000000
        0x89, 0x1F, // mov [edi], ebx
        0x31, 0xC0, // xor eax, eax
        0xBA, 0xF8, 0x03, 0x00, 0x00, // mov edx, 0x3f8
        0xEC, // in al, dx
        0x89, 0x47, 0x04, // mov [edi+4], eax
        0xF4, // hlt
    ];

    /// Frames from the page allocator, zeroed, read through the direct map.
    struct Frames;

    impl StageTableMem for Frames {
        fn alloc(&mut self, pages: usize) -> Option<u64> {
            KernelPages.alloc_pages(pages)
        }
        fn free(&mut self, pa: u64, pages: usize) {
            KernelPages.free_pages(pa, pages)
        }
        fn read(&self, pa: u64) -> u64 {
            // SAFETY: a table frame this test allocated: RAM in the direct map.
            unsafe { core::ptr::read_volatile(phys_to_virt(pa as usize) as *const u64) }
        }
        fn write(&mut self, pa: u64, word: u64) {
            // SAFETY: as `read`; nothing else uses these frames.
            unsafe { core::ptr::write_volatile(phys_to_virt(pa as usize) as *mut u64, word) }
        }
    }

    /// The host of the test: frames, one vCPU, and an APIC that refuses everything.
    struct KernelPages;

    impl VmHost for KernelPages {
        fn alloc_pages(&self, pages: usize) -> Option<u64> {
            let pa = pmm::alloc_contiguous_aligned(pages, 4096).ok()?;
            // SAFETY: frames just allocated, in the direct map.
            unsafe { core::ptr::write_bytes(phys_to_virt(pa.as_usize()) as *mut u8, 0, pages * 4096) };
            Some(pa.as_usize() as u64)
        }
        fn free_pages(&self, pa: u64, pages: usize) {
            for i in 0..pages {
                let _ = pmm::free_page(PhysAddr::new(pa as usize + i * 4096));
            }
        }
        fn vm_info(&self, _vmid: u16) -> Option<VmInfo> {
            Some(VmInfo { vcpus: 1, tsc_khz: 0, apic_khz: 0 })
        }
        fn reset_vm(&self, vmid: u16) -> Option<VmInfo> {
            self.vm_info(vmid)
        }
        fn with_apic(&self, _vmid: u16, vcpu: u8, f: &mut dyn FnMut(&mut dyn LocalApic)) -> bool {
            f(&mut NoApic);
            vcpu == 0
        }
        fn raise_lines(&self, _vmid: u16, _lines: u64) {}
        fn release_vm(&self, _vmid: u16) {}
    }

    struct NoApic;

    impl LocalApic for NoApic {
        fn msr_read(&mut self, _: u32, _: u64) -> Result<u64, Gp> {
            Err(Gp)
        }
        fn msr_write(&mut self, _: u32, _: u64, _: u64) -> Result<(), Gp> {
            Err(Gp)
        }
        fn tick(&mut self, _: u64) {}
        fn pending(&self) -> Option<u8> {
            None
        }
        fn ack(&mut self) -> Option<u8> {
            None
        }
        fn take_event(&mut self) -> Option<ApicEvent> {
            None
        }
        fn has_work(&self) -> bool {
            false
        }
        fn next_deadline(&self) -> Option<u64> {
            None
        }
        fn init_reset(&mut self) {}
        fn owns_mmio(&self, _: u64) -> bool {
            false
        }
        fn mmio_read(&mut self, _: u64, _: u8, _: u64) -> u32 {
            0
        }
        fn mmio_write(&mut self, _: u64, _: u8, _: u32, _: u64) {}
    }

    struct Vm {
        s2: azos_arch_api::Stage2Root,
        code: u64,
        ctx: GuestCtx,
    }

    /// One vCPU whose `program` runs at `CODE_GPA`.
    fn vm(vmid: u16, program: &[u8], mem: &mut Frames) -> Result<Vm, &'static str> {
        let s2 = HvImpl.stage2_create(mem).map_err(|_| "stage2_create")?;
        let code = mem.alloc(1).ok_or("no code frame")?;
        // SAFETY: a page this test owns.
        unsafe { core::ptr::copy_nonoverlapping(program.as_ptr(), phys_to_virt(code as usize) as *mut u8, program.len()) };
        HvImpl.stage2_map(&s2, mem, CODE_GPA, code, StagePerms::RX).map_err(|_| "stage2_map")?;
        Ok(Vm { s2, code, ctx: GuestCtx::new(s2, vmid, 0, CODE_GPA, 0) })
    }

    fn release(v: Vm, mem: &mut Frames) {
        vcpu::slots_release(&KernelPages, v.s2.root);
        HvImpl.stage2_destroy(v.s2, mem);
        mem.free(v.code, 1);
    }

    /// The next exit that is not a host interrupt.
    fn run(vm: &mut Vm) -> Exit {
        let host = KernelPages;
        let mut cpu = azos_arch::hv::hw::Hw(&host);
        loop {
            match vcpu::enter(&mut cpu, &host, &mut vm.ctx) {
                Exit::HostInterrupt => continue,
                e => return e,
            }
        }
    }

    fn body() -> Result<(), &'static str> {
        if probe::record().kind != Kind::Svm {
            return azos_ktest::skip!("this CPU has no SVM: no guest is run");
        }
        let mut mem = Frames;
        let mut g = vm(1, &PROGRAM, &mut mem)?;
        let r = (|| {
            let Exit::Mmio(a) = run(&mut g) else { return Err("step 1: expected a device store") };
            if a.gpa != DEVICE || !a.write || a.size != 4 || g.ctx.mmio_value != 0x534F_7A41 {
                return Err("step 1: the store is not [0xD0000000] <- \"AzOS\" (CPUID leaf 0x40000000, EBX)");
            }
            g.ctx.completed = Some(MmioDone { access: a, value: 0 });
            let Exit::Mmio(a) = run(&mut g) else { return Err("step 2: expected a device store") };
            if a.gpa != DEVICE + 4 || !a.write || g.ctx.mmio_value != 0xFF {
                return Err("step 2: the store is not [0xD0000004] <- 0xFF (an IN on an empty bus)");
            }
            g.ctx.completed = Some(MmioDone { access: a, value: 0 });
            if run(&mut g) != Exit::Wait {
                return Err("step 3: expected HLT to be a wait");
            }
            Ok(())
        })();
        release(g, &mut mem);
        r
    }

    azos_ktest::ktest! {
        fn hv_enter_guest() {
            body()
        }
    }

    /// Reads `DR0` to the device, adds 0x1111 to it, halts, and loops.
    const DEBUG_PROGRAM: [u8; 21] = [
        0x0F, 0x21, 0xC0, // mov eax, dr0
        0xBF, 0x00, 0x00, 0x00, 0xD0, // mov edi, 0xD0000000
        0x89, 0x07, // mov [edi], eax
        0x05, 0x11, 0x11, 0x00, 0x00, // add eax, 0x1111
        0x0F, 0x23, 0xC0, // mov dr0, eax
        0xF4, // hlt
        0xEB, 0xEB, // jmp 0
    ];

    /// One pass of the program: the `DR0` it read, then its `HLT`.
    fn pass(vm: &mut Vm) -> Result<u64, &'static str> {
        let Exit::Mmio(a) = run(vm) else { return Err("expected the DR0 store") };
        if a.gpa != DEVICE || !a.write {
            return Err("the store is not to the device");
        }
        let seen = vm.ctx.mmio_value;
        vm.ctx.completed = Some(MmioDone { access: a, value: 0 });
        if run(vm) != Exit::Wait {
            return Err("expected HLT to be a wait");
        }
        Ok(seen)
    }

    const PASSES: u64 = 64;

    /// Two VMs on one CPU: each sees only the `DR0` it wrote, as if alone.
    fn debug_body() -> Result<(), &'static str> {
        if probe::record().kind != Kind::Svm {
            return azos_ktest::skip!("this CPU has no SVM: no guest is run");
        }
        let mut mem = Frames;
        let (mut a, mut b) = (vm(1, &DEBUG_PROGRAM, &mut mem)?, vm(2, &DEBUG_PROGRAM, &mut mem)?);
        let r = (|| {
            let t0 = azos_arch::cpu::rdtsc();
            for _ in 0..PASSES {
                pass(&mut b)?;
            }
            azos_records::kprintln!("# hv: {} TSC cycles per pass of two exits, one vCPU", (azos_arch::cpu::rdtsc() - t0) / PASSES);
            if pass(&mut a)? != 0 {
                return Err("VM 1 started with the DR0 VM 2 left on the CPU");
            }
            if pass(&mut b)? != PASSES * 0x1111 {
                return Err("VM 2 did not get its own DR0 back");
            }
            if pass(&mut a)? != 0x1111 {
                return Err("VM 1 did not get its own DR0 back");
            }
            Ok(())
        })();
        for v in [a, b] {
            release(v, &mut mem);
        }
        r
    }

    azos_ktest::ktest! {
        fn hv_debug_registers_follow_the_vcpu() {
            debug_body()
        }
    }

    /// Sets `CR4.OSFXSR` and stores `CR4`, then tries `CR4.PKE`.
    const CR4_PROGRAM: [u8; 35] = [
        0xBF, 0x00, 0x00, 0x00, 0xD0, // mov edi, 0xD0000000
        0x0F, 0x20, 0xE0, // mov eax, cr4
        0x0D, 0x00, 0x02, 0x00, 0x00, // or eax, 1 << 9
        0x0F, 0x22, 0xE0, // mov cr4, eax
        0x0F, 0x20, 0xE0, // mov eax, cr4
        0x89, 0x07, // mov [edi], eax
        0x0D, 0x00, 0x00, 0x40, 0x00, // or eax, 1 << 22
        0x0F, 0x22, 0xE0, // mov cr4, eax
        0x0F, 0x20, 0xE0, // mov eax, cr4
        0x89, 0x07, // mov [edi], eax
        0xF4, // hlt
    ];

    /// On a CPU with protection keys, `CR4` writes are intercepted: a plain one is done, one that sets `PKE` is
    /// the #GP of a CPU without them (delivered through the guest's empty IDT, so it faults on the #GP gate).
    fn cr4_body() -> Result<(), &'static str> {
        if probe::record().kind != Kind::Svm {
            return azos_ktest::skip!("this CPU has no SVM: no guest is run");
        }
        if azos_arch::firmware::platform::cpuid(7, 0).2 >> azos_arch::cpu::features::bit::PKU & 1 == 0 {
            return azos_ktest::skip!("this CPU has no protection keys: CR4 writes are not intercepted");
        }
        let mut mem = Frames;
        let mut g = vm(1, &CR4_PROGRAM, &mut mem)?;
        let r = (|| {
            let Exit::Mmio(a) = run(&mut g) else { return Err("step 1: expected the CR4 store") };
            if g.ctx.mmio_value & (1 << 9) == 0 {
                return Err("step 1: the emulated CR4 write lost OSFXSR");
            }
            g.ctx.completed = Some(MmioDone { access: a, value: 0 });
            match run(&mut g) {
                Exit::Fault { gpa: 0x68, .. } => Ok(()),
                Exit::Mmio(_) if g.ctx.mmio_value & (1 << 22) != 0 => Err("step 2: the guest set CR4.PKE"),
                _ => Err("step 2: expected the #GP to fault on the guest's IDT gate 13"),
            }
        })();
        release(g, &mut mem);
        r
    }

    azos_ktest::ktest! {
        fn hv_guest_cr4_pke_is_refused() {
            cr4_body()
        }
    }
}

/// A VMX exit leaves `TR.limit` at `0x67`, below the I/O bitmap: `TR` is reloaded at once when the bitmap is on,
/// else by the next port grant. The reload marks the TSS descriptor busy again.
#[cfg(feature = "ktest")]
mod tr_test {
    use azos_arch::trap::gdt::{IO_BITMAP_BYTES, TSS_BUSY, TSS_SEL};
    use azos_arch_api::ioport::PortGrant;
    use azos_arch_api::{Interrupts, IoPorts};

    fn body() -> Result<(), &'static str> {
        if IO_BITMAP_BYTES == 0 {
            return azos_ktest::skip!("this build has no I/O bitmap");
        }
        let grant = PortGrant::new();
        grant.add(0x80, 0x80, 0).map_err(|_| "the grant is full")?;
        let none = PortGrant::new();
        let irq = azos_arch::ARCH.disable_all();
        let cpu = azos_arch::cpu::percpu_id();
        // SAFETY: this CPU's live GDT, interrupts off; only the busy bit changes, which `ltr` alone reads, and the
        // word is put back as it was.
        let (deferred, at_once) = unsafe {
            let d = (&raw mut (*azos_arch::cpu::percpu_area(cpu)).gdt).cast::<u64>().add(TSS_SEL as usize / 8);
            let before = *d;
            *d = before & !TSS_BUSY;
            azos_arch::trap::iomap::tss_limit_lost();
            azos_arch::ARCH.io_ports_load(cpu, &grant);
            let deferred = *d & TSS_BUSY != 0;
            *d &= !TSS_BUSY;
            azos_arch::trap::iomap::tss_limit_lost();
            let at_once = *d & TSS_BUSY != 0;
            azos_arch::ARCH.io_ports_load(cpu, &none);
            *d = before;
            (deferred, at_once)
        };
        azos_arch::ARCH.restore(irq);
        if !deferred {
            return Err("a port grant after a lost TSS limit did not reload TR");
        }
        if !at_once {
            return Err("a lost TSS limit with the I/O bitmap on did not reload TR at once");
        }
        Ok(())
    }

    azos_ktest::ktest! {
        fn hv_tss_limit_reloaded_before_the_io_bitmap() {
            body()
        }
    }
}

/// The exit stubs as built, from the guest's exit to the stub's `pop rbp; ret`: the GPR clear, then the RSB fill
/// guarded by `X86_USER_MIT + 3`, then the BHB loop guarded by `X86_USER_MIT + 1` whose target reads `X86_USER_MIT + 2`.
/// The VMX VM-fail path, from `vmresume` to the exit entry, runs the GPR clear too.
#[cfg(feature = "ktest")]
mod exit_stub_test {
    use azos_arch::hv::hw::azos_svm_run;
    use azos_arch::hv::vmx_hw::{azos_vmx_exit, azos_vmx_run};
    use azos_arch_api::isa::x86_64 as p;

    /// Bytes searched from a stub's start; every stub is far shorter.
    const REACH: usize = 1024;

    const CLEAR: [u8; 38] = [
        0x31, 0xC0, 0x31, 0xDB, 0x31, 0xC9, 0x31, 0xD2, 0x31, 0xF6, 0x31, 0xFF, 0x31, 0xED, 0x45, 0x31, 0xC0, 0x45, 0x31,
        0xC9, 0x45, 0x31, 0xD2, 0x45, 0x31, 0xDB, 0x45, 0x31, 0xE4, 0x45, 0x31, 0xED, 0x45, 0x31, 0xF6, 0x45, 0x31, 0xFF,
    ];
    /// After `movzx ecx, byte ptr [rip + X86_USER_MIT + 3]`: `test; jz`, two `call; int3`, `add rsp, 16; dec; jnz; lfence`.
    const FILL: [u8; 27] = [
        0x85, 0xC9, 0x74, 0x17, 0xE8, 1, 0, 0, 0, 0xCC, 0xE8, 1, 0, 0, 0, 0xCC, 0x48, 0x83, 0xC4, 0x10, 0xFF, 0xC9, 0x75,
        0xEC, 0x0F, 0xAE, 0xE8,
    ];

    fn byte(a: usize) -> u8 {
        // SAFETY: every address read is kernel text: within REACH of a stub's start, or a call target the guard vouches for.
        unsafe { *(a as *const u8) }
    }

    fn has(a: usize, b: &[u8]) -> bool {
        b.iter().enumerate().all(|(i, &x)| byte(a + i) == x)
    }

    /// The rip-relative target of the 32-bit displacement at `a`, whose instruction ends at `end`.
    fn rel(a: usize, end: usize) -> usize {
        end.wrapping_add_signed(i32::from_le_bytes([byte(a), byte(a + 1), byte(a + 2), byte(a + 3)]) as isize)
    }

    #[derive(Clone, Copy)]
    struct Seen {
        n: usize,
        at: usize,
    }

    fn find(from: usize, b: &[u8]) -> Result<usize, &'static str> {
        (from..from + REACH).find(|&a| has(a, b)).ok_or("a stub landmark is not where the stub is")
    }

    /// How often, and first where, the GPR clear, the RSB fill and the BHB loop call appear from `a` to `pop rbp; ret`
    /// or `end`.
    fn scan(mut a: usize, end: usize) -> [Seen; 3] {
        let mit = &azos_arch::ext::mitigations::X86_USER_MIT as *const _ as usize;
        let mut seen = [Seen { n: 0, at: usize::MAX }; 3];
        let mut hit = |k: usize, at: usize| {
            seen[k].n += 1;
            seen[k].at = seen[k].at.min(at);
        };
        while a < end && !has(a, &[0x5D, 0xC3]) {
            if has(a, &CLEAR) {
                hit(0, a);
                a += CLEAR.len();
            } else if has(a, &[0x0F, 0xB6, 0x0D]) && rel(a + 3, a + 7) == mit + 3 && has(a + 7, &FILL) {
                hit(1, a);
                a += 7 + FILL.len();
            } else if has(a, &[0x66, 0x83, 0x3D]) && rel(a + 3, a + 8) == mit + 1 && has(a + 7, &[0x00, 0x74, 0x05, 0xE8]) {
                let t = rel(a + 11, a + 15);
                if has(t, &[0x0F, 0xB6, 0x0D]) && rel(t + 3, t + 7) == mit + 2 {
                    hit(2, a);
                }
                a += 15;
            } else {
                a += 1;
            }
        }
        seen
    }

    /// The SVM stub from its `vmrun`, the VMX exit entry, and the VMX VM-fail path.
    fn stubs() -> Result<[[Seen; 3]; 3], &'static str> {
        let svm = find(azos_svm_run as *const () as usize, &[0x0F, 0x01, 0xD8])?;
        let exit = azos_vmx_exit as *const () as usize;
        let fail = find(azos_vmx_run as *const () as usize, &[0x0F, 0x01, 0xC3])?;
        Ok([scan(svm, svm + REACH), scan(exit, exit + REACH), scan(fail, exit)])
    }

    fn clears_guest_registers() -> Result<(), &'static str> {
        let [svm, vmx, fail] = stubs()?;
        if svm[0].n != 1 || vmx[0].n != 1 {
            return Err("an exit stub does not zero every guest GPR once");
        }
        if fail[0].n != 1 {
            return Err("the VMX VM-fail path does not zero every guest GPR once");
        }
        if [svm, vmx].iter().any(|s| s[0].at > s[1].at.min(s[2].at)) {
            return Err("an exit stub runs the RSB fill or the BHB loop before the GPR clear");
        }
        Ok(())
    }

    fn fills_the_return_stack() -> Result<(), &'static str> {
        let [svm, vmx, _] = stubs()?;
        let want = p::MIT_SPECTRE_V2.allowed() as usize;
        if svm[1].n != want {
            return Err("the SVM exit does not run the RSB fill once (X86_MIT_SPECTRE_V2 allows it)");
        }
        if vmx[1].n != want {
            return Err("the VMX exit does not run the RSB fill once (X86_MIT_SPECTRE_V2 allows it)");
        }
        if [svm, vmx].iter().any(|s| s[1].n != 0 && s[2].n != 0 && s[1].at > s[2].at) {
            return Err("an exit stub calls the BHB loop before the RSB fill");
        }
        Ok(())
    }

    fn clears_branch_history() -> Result<(), &'static str> {
        let [svm, vmx, _] = stubs()?;
        let want = p::MIT_BHI.allowed() as usize;
        if svm[2].n != want {
            return Err("the SVM exit does not run the BHB-clearing loop once (X86_MIT_BHI allows it)");
        }
        if vmx[2].n != want {
            return Err("the VMX exit does not run the BHB-clearing loop once (X86_MIT_BHI allows it)");
        }
        Ok(())
    }

    azos_ktest::ktest! {
        fn hv_exit_clears_guest_registers() {
            clears_guest_registers()
        }
    }

    azos_ktest::ktest! {
        fn hv_exit_fills_the_return_stack() {
            fills_the_return_stack()
        }
    }

    azos_ktest::ktest! {
        fn hv_exit_clears_branch_history() {
            clears_branch_history()
        }
    }
}
