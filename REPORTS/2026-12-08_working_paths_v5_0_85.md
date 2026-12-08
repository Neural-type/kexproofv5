# Working Paths Audit — v5.0.84 Log Review & v5.0.85 Updates (iPhone 15 Pro / iOS 27.0.1)

- Date: 2026-12-08
- Log source: `kexproofv5-share-20261208-154501-523.txt` (`KexProofV5 5.0.84`, `pid=2292`, `uid=501`, `iPhone16,1` / `24A446`, `xnu-13432.2.10~2/RELEASE_ARM64_T8122`)
- Comparison baseline: `WORKING/ipsw-extract-27.0.1/kernelcache.release.iphone16.bin` vs `WORKING/ipsw-extract-27.2/kernelcache.release.iphone16.bin`

---

## 1. Findings from v5.0.84 Telemetry

1. **`IOSurfaceRoot` (`Phase 1C` `race24` & `postClose`, `func 799` / `802` / `945`)**:
   - Observed in `v5.0.84`:
     - `race24=(ok=24,nr=0,inv=0,oth=0:0x0@-1,last=0x0,rx=0,postRx=0)`
     - `postClose=(cls=0x0,pt=0x100000,lu=0x10000003,add=0x10000003,s14=0x10000003,s15=0x10000003,inUse=0->0,rx=0,rem=0x10000003)`
   - Dedicated `padWake` isolated `raceWake` cleanly (`rx=0, postRx=0`), while `rDelays = {6, 8, 9, 10, 11, 12}` us completed `24/24` before MIG port invalidation (`0x10000003`).

2. **`IOGPUFamily` (`IOGPU sched_race`) & `AppleM2ScalerCSCDriver` (`IOSA flush_race`)**:
   - Observed in `v5.0.84`:
     - `IOGPU sched_race: [cls=(ok=10,inv=2,err=0:0x0), del=(ok=8,burst=8,maxB=1,bInv=7,inv=0,err=4:0xe00002bc,d7=0:0x0,post=0x10000003)]`
     - `IOSA flush_race: ok=32 err=0:0x0 diag=(pre=0x0:0x200000000,post=0x0:0x200000000)`
   - `del` recorded `4` `0xe00002bc` responses on `qbi=0` and `8` single-call `qbi=0` successes (`maxB=1`), while `IOServiceClose(sConn)` immediately following `sel=7` invalidated `sConn` for `qbi=1..7` (`bInv=7`).

3. **`vm_map_remap` (`resCS`, `KPKernelMitigationProbeModule.m`)**:
   - Observed in `v5.0.84`:
     - `resCS=(mk=0x0,ovw=0x0,cp=0x0,prot=0x2,cpOvw=0x0,txt=0x0:p=0x5/0x5:ref=3->4->3->3,txtCp=0x0:ref=3->4->3->3,mm=0x0/0x0:p=0x2:e=0:rcs=0x0:ref=3->4->3->3)`
   - Both `txtOvwKr` (`copy=FALSE`) and `txtCpOvwKr` (`copy=TRUE`) used `VM_FLAGS_FIXED | 0x4000` (without `0x20` `VM_FLAGS_RESILIENT_CODESIGN`), while `mmRcsOvwKr` (`VM_FLAGS_FIXED | 0x4020`) used `mm` (`PROT_READ` only).

4. **`AudioConverterAC3(fill)` (`KPAudioCompressionProbeModule.m`)**:
   - Observed in `v5.0.84`: `AudioConverterAC3(fill): new=0 fill=560226676 outPkts=0` (`'!dat'`).
   - ATSC A/52 `2/0` (`acmod=2`, `cplinu=0`) requires `rematstr` (`1` bit, plus `rematflg[0..3]` when set) before `chexpstr`, `frmsizecod=0x1a` (`640` words = `1280` bytes, vs `0x1c` = `1536` bytes), `24` D15 exponent groups (`endmant=73` for `chbwcod=0`) with `gainrng` emitted after each channel's exponents and zero-delta code `62` (`dexps[0]=15`), and `crc1` computed as the prefix residue so `crc16(frame[2..799]) == 0`.

---

## 2. Changes Implemented in v5.0.85

- `Sources/KPAudioCompressionProbeModule.m`:
  - Added `KPAC3Crc1Prefix`, switched `frmsizecod` to `0x1a` (`1280` bytes), added `rematstr`/`rematflg` bits for `acmod=2`, fixed D15 exponent group count (`24` groups, `dexps[0]=15`, `62` zero-delta code, `gainrng` after exponents), and verified clean decode (`ffmpeg_rc=0`).
- `Sources/KPKernelMitigationProbeModule.m`:
  - `Phase 3C` (`resCS`): added `txtRcsOvwKr` (`copy=FALSE`) and `txtRcsCpKr` (`copy=TRUE`) using `VM_FLAGS_FIXED | 0x4020` (`OVERWRITE | RESILIENT_CODESIGN`) with `txtPage` (`p=0x5/0x5`) onto isolated `lSrc`-backed mappings with 4-point `ref_count` tracking.
- `Sources/KPIOKitSelectorAuditModule.m`:
  - `IOGPU sched_race`: added `delGaps = {0, 2, 4, 8}` us between `sel=7` and `IOServiceClose(sConn)` plus `bErr` tracking so burst `qbi=1..7` probe post-`sel=7` state prior to port close.
- `Sources/KPIOSurfaceIOFBProbeModule.m`:
  - `Phase 1C` (`race24`): shifted `rDelays` to `{8, 10, 12, 14, 16, 18}` us to straddle the `stop()` -> MIG teardown window.
- `control` & `Resources/Info.plist`:
  - Bumped version `5.0.84` (`84`) -> `5.0.85` (`85`).
