# Working Paths Audit — v5.0.82 Log Review & v5.0.83 Updates (iPhone 15 Pro / iOS 27.0.1)

- Date: 2026-12-08
- Log source: `kexproofv5-share-20261208-151157-380.txt` (`KexProofV5 5.0.82`, `pid=2213`, `uid=501`, `iPhone16,1` / `24A446`, `xnu-13432.2.10~2/RELEASE_ARM64_T8122`)
- Comparison baseline: `WORKING/ipsw-extract-27.0.1/kernelcache.release.iphone16.bin` vs `WORKING/ipsw-extract-27.2/kernelcache.release.iphone16.bin`

---

## 1. Findings from v5.0.82 Telemetry

1. **`IOSurfaceRoot` (`Phase 1C` `race24` & `postClose`, `func 799` / `802` / `945`)**:
   - Observed in `v5.0.82`:
     - `race24=(ok=21,nr=0,inv=1,oth=2:0xe00002c2,last=0x10000003,rx=0,postRx=0)`
     - `postClose=(cls=0x0,pt=0x100000,lu=0x10000003,add=0x10000003,s14=0x10000003,s15=0x10000003,inUse=0->0,rx=0,rem=0x10000003)`
   - Shifting `rDelays` to `{4, 6, 8, 10, 12, 16}` us hit the `stop()` / port-teardown transition (`ok=21`, `inv=1` `MACH_SEND_INVALID_DEST`, `oth=2:0xe00002c2` `kIOReturnBadArgument`), while `rx=0, postRx=0` confirms all notification entries were cleared prior to completion.
   - `pt=0x100000` (`MACH_PORT_TYPE_DEAD_NAME`) confirms synchronous send-right invalidation on `IOServiceClose(pcConn)`.

2. **`IOGPUFamily` (`IOGPU sched_race`) & `AppleM2ScalerCSCDriver` (`IOSA flush_race`)**:
   - Observed in `v5.0.82`:
     - `IOGPU sched_race: [cls=(ok=8,inv=0,err=0:0x0), del=(ok=6,burst=6,inv=0,err=2:0xe00002c2,post=0x10000003)]`
     - `IOSA flush_race: ok=32 err=0:0x0 diag=(pre=0xe00002c2:0x0,post=0xe00002c2:0x0)`
   - `IOGPU sched_race` reached `6/8` `del` overlaps with `burst=6` and `closeStagger = 2..11` us (`2/8` returned `0xe00002c2`).
   - `IOSA flush_race` `sel=8` (`GetDiag`) returned `0xe00002c2` because `sel=8` takes an `8`-byte `structInput` pointer (`&iosaDiagPtr`) rather than `structOutput`.

3. **`vm_map_remap` (`resCS`, `KPKernelMitigationProbeModule.m`)**:
   - Observed in `v5.0.82`:
     - `resCS=(mk=0x0,ovw=0x0,cp=0x0,prot=0x2,cpOvw=0x0,txt=0x1/0x1:p=0x0/0x0:ref=3->4->4->3,mm=0x0/0x0:p=0x2:e=0:ref=3->4->3->3)`
   - `txtPage` returned `p=0x0/0x0` and `txt=0x1/0x1` (`KERN_INVALID_ADDRESS`) because `&KPMitigationTextAnchor` on `arm64e` retains PAC upper bits when masked without `ptrauth_strip`.
   - `mm` (`PROT_READ`, `cur/max = 0x1/0x1`) returned `mmOvwKr=0x0` and dropped `lSrc` `ref_count` (`4 -> 3`) before `vm_deallocate`, confirming `helper_4234` (`(prot & 6) || (max_prot & 6)`) requires write or execute bits (`VM_PROT_WRITE | VM_PROT_EXECUTE`) to take the `KERN_PROTECTION_FAILURE (2)` exit.

4. **`AudioConverterAC3(fill)` (`KPAudioCompressionProbeModule.m`)**:
   - Observed in `v5.0.82`: `AudioConverterAC3(fill): new=0 fill=560226676 outPkts=0` (`0x21646174` / `'!dat'`), because `audblk[0]` requires valid non-reuse exponent strategy (`chexpstr=1` D15), `cplstre=1`, `baie=1`, and `snroffste=1` header fields rather than zeroed `audblk` bits.

---

## 2. Changes Implemented in v5.0.83

- `Sources/KPKernelMitigationProbeModule.m`:
  - `Phase 3C` (`vm_remap_ovw_perm`): added `<ptrauth.h>` and stripped function-pointer PAC bits (`ptrauth_strip((void *)&KPMitigationTextAnchor, ptrauth_key_function_pointer)`) before page alignment so `txtPage` resolves the canonical `R-X` `__TEXT` mapping (`cur/max` protection and `txtOvwKr` / `txtCpOvwKr` + 4-point `lSrc` `ref_count`).
- `Sources/KPIOKitSelectorAuditModule.m`:
  - `IOSA flush_race`: switched `sel=8` (`GetDiag`) pre/post calls to pass an `8`-byte `structInput` buffer pointer (`&iosaDiagPtr`) matching `M2Scaler ptrTraps` `s8`.
  - `IOGPU sched_race`: expanded to `24` iterations (`12` `cls`, `12` `del`) with `8`-call `sel=25` bursts and `closeStagger = 1..7` us (`((sri >> 1) & 3) * 2 + 1`).
- `Sources/KPIOSurfaceIOFBProbeModule.m`:
  - `Phase 1C` (`race24`): tightened `rDelays` to `{6, 8, 9, 10, 11, 12}` us to concentrate samples across the `8..12` us `stop()` boundary.
- `Sources/KPAudioCompressionProbeModule.m`:
  - Added `KPAC3BitWriter` (`KPAC3PutBits`) to pack a spec-compliant `1280`-byte silent `48` kHz `320` kbps stereo AC-3 frame (`audblk[0]` D15 exponent strategy + `baie`/`snroffste`, `audblk[1..5]` `EXP_REUSE`, and `KPAC3Crc16` `crc1`/`crc2`).
- `control` & `Resources/Info.plist`:
  - Bumped version `5.0.82` (`82`) -> `5.0.83` (`83`).
