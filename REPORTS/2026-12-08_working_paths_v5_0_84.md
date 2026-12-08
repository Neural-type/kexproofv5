# Working Paths Audit — v5.0.83 Log Review & v5.0.84 Updates (iPhone 15 Pro / iOS 27.0.1)

- Date: 2026-12-08
- Log source: `kexproofv5-share-20261208-153310-672.txt` (`KexProofV5 5.0.83`, `pid=2258`, `uid=501`, `iPhone16,1` / `24A446`, `xnu-13432.2.10~2/RELEASE_ARM64_T8122`)
- Comparison baseline: `WORKING/ipsw-extract-27.0.1/kernelcache.release.iphone16.bin` vs `WORKING/ipsw-extract-27.2/kernelcache.release.iphone16.bin`

---

## 1. Findings from v5.0.83 Telemetry

1. **`IOSurfaceRoot` (`Phase 1C` `race24` & `postClose`, `func 799` / `802` / `945`)**:
   - Observed in `v5.0.83`:
     - `race24=(ok=20,nr=0,inv=3,oth=1:0xfffffecc,last=0x0,rx=24,postRx=24)`
     - `postClose=(cls=0x0,pt=0x100000,lu=0x10000003,add=0x10000003,s14=0x10000003,s15=0x10000003,inUse=0->0,rx=0,rem=0x10000003)`
   - Focusing `rDelays` at `{6, 8, 9, 10, 11, 12}` us produced `oth=1:0xfffffecc` (`MIG_SERVER_DIED` / `-308`), confirming `sel=17` intersected MIG port teardown mid-dispatch, alongside `inv=3` (`MACH_SEND_INVALID_DEST`).
   - `rx=24, postRx=24` reflected shared `raceWake` usage across `padSurfs` (`16` surfaces per `ri`) rather than isolating `bSid` registrations (`rRef`).

2. **`IOGPUFamily` (`IOGPU sched_race`) & `AppleM2ScalerCSCDriver` (`IOSA flush_race`)**:
   - Observed in `v5.0.83`:
     - `IOGPU sched_race: [cls=(ok=12,inv=0,err=0:0x0), del=(ok=8,burst=8,inv=0,err=4:0xe00002c2,post=0x10000003)]`
     - `IOSA flush_race: ok=32 err=0:0x0 diag=(pre=0x0:0x200000000,post=0x0:0x200000000)`
   - `IOSA flush_race` `sel=8` (`GetDiag`) now succeeds (`0x0:0x200000000`) with the `8`-byte `structInput` buffer pointer.
   - `IOGPU sched_race` achieved `8/12` `del` overlaps (`4` `0xe00002c2`, `burst=8`), indicating `1` `sel=25` call succeeded per overlapping `del` iteration.

3. **`vm_map_remap` (`resCS`, `KPKernelMitigationProbeModule.m`)**:
   - Observed in `v5.0.83`:
     - `resCS=(mk=0x0,ovw=0x0,cp=0x0,prot=0x2,cpOvw=0x0,txt=0x0/0x2:p=0x5/0x5:ref=3->4->3->3,mm=0x0/0x0:p=0x2:e=0:ref=3->4->3->3)`
   - Stripping arm64e PAC bits on `txtPage` resolved `p=0x5/0x5` (`VM_PROT_READ | VM_PROT_EXECUTE`). `txtOvwKr` (`copy=FALSE`) returned `0x0`, replacing `txtDst` before `txtCpOvwKr` (`copy=TRUE`, `0x2` `KERN_PROTECTION_FAILURE`) ran.
   - `mm` (`PROT_READ`, `MAP_PRIVATE | MAP_RESILIENT_CODESIGN`) returned `mmProtKr=0x2` and `mmOvwKr=0x0` / `mmCpOvwKr=0x0`.

4. **`AudioConverterAC3(fill)` (`KPAudioCompressionProbeModule.m`)**:
   - Observed in `v5.0.83`: `AudioConverterAC3(fill): new=0 fill=560226676 outPkts=0` (`'!dat'`).
   - With `chbwcod=0` (`endmant = 37`), ATSC A/52 `D15` exponent coding uses `nchgrps = (37 - 1) / 3 = 12` groups per channel rather than `24`.

---

## 2. Changes Implemented in v5.0.84

- `Sources/KPIOSurfaceIOFBProbeModule.m`:
  - `Phase 1C` (`race24`): added a dedicated `padWake` Mach port (paired alloc/dealloc) for `padSurfs` so `raceWake` isolates `bSid` notifications (`rx` / `postRx`), and recorded `raceOthIdx` (`@ri`) for `oth` outcomes (`0xfffffecc`).
- `Sources/KPKernelMitigationProbeModule.m`:
  - `Phase 3C` (`resCS`): isolated `txtCpOvwKr` (`copy=TRUE` on `txtPage`) onto a fresh `lSrc`-backed `txtCpDst` with independent `txtCpRefBase -> txtCpRefPre -> txtCpRefMid -> txtCpRefPost` tracking, and added `mmRcsOvwKr` (`VM_FLAGS_FIXED | 0x4020`) on an `lSrc`-backed `mmDst2`.
- `Sources/KPIOKitSelectorAuditModule.m`:
  - `IOGPU sched_race`: added per-iteration burst depth (`maxB`), burst invalidations (`bInv`), and `sel=7` error tracking (`d7=cnt:err`).
- `Sources/KPAudioCompressionProbeModule.m`:
  - Corrected `audblk[0]` `D15` exponent group count (`12` groups for `chbwcod=0`) in `KPAC3BitWriter`.
- `control` & `Resources/Info.plist`:
  - Bumped version `5.0.83` (`83`) -> `5.0.84` (`84`).
