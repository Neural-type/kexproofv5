# Working Paths Audit — v5.0.85 Log Review & v5.0.86 Updates (iPhone 15 Pro / iOS 27.0.1)

- Date: 2026-12-08
- Log source: `kexproofv5-share-20261208-155638-974.txt` (`KexProofV5 5.0.85`, `pid=2330`, `uid=501`, `iPhone16,1` / `24A446`, `xnu-13432.2.10~2/RELEASE_ARM64_T8122`)
- Comparison baseline: `WORKING/ipsw-extract-27.0.1` vs `WORKING/ipsw-extract-27.2`

---

## 1. Findings from v5.0.85 Telemetry

1. **`AudioConverterAC3(fill)` (`KPAudioCompressionProbeModule.m`)**:
   - Observed in `v5.0.85`: `AudioConverterAC3(fill): new=0 fill=0 outPkts=1248`.
   - ATSC A/52 `2/0` frame packing (`frmsizecod=0x1a`, `rematstr`, `24` D15 exponent groups, `gainrng`, `crc1` prefix) decoded cleanly with `fill=0`.

2. **`IOSurfaceRoot` (`Phase 1C` `race24`, `#799` / `#802` / `#945`)**:
   - Observed in `v5.0.85`: `race24=(ok=16,nr=0,inv=6,oth=2:0xe00002c2@15,last=0x10000003,rx=0,postRx=0)`.
   - Widening `rDelays` to `{8, 10, 12, 14, 16, 18}` us placed `ri=15` (`14` us) on the `stop()` teardown boundary where `sel=17` returned `0xe00002c2` (`kIOReturnBadArgument`) prior to Mach port invalidation (`0x10000003`).

3. **`IOGPUFamily` (`IOGPU sched_race`)**:
   - Observed in `v5.0.85`: `cls=(ok=12,inv=0,err=0:0x0), del=(ok=7,burst=7,maxB=1,bInv=0,bErr=89,inv=0,err=5:0xe00002c2,d7=0:0x0,post=0x10000003)`.
   - Staggering `delGaps` `{0, 2, 4, 8}` us after `sel=7` produced `bInv=0, bErr=89` (`sel=7` succeeded cleanly and subsequent `sel=25` calls returned non-port errors while `sConn` stayed open).

4. **`vm_map_remap` (`resCS`, `KPKernelMitigationProbeModule.m`)**:
   - Observed in `v5.0.85`: `txt=0x0`, `txtCp=0x0`, `txtRcs=0x0`, `txtRcsCp=0x0`, `mm=0x0/0x0`, `rcs=0x0`, all showing balanced `ref=3->4->3->3`.

---

## 2. Changes Implemented in v5.0.86

- `Sources/KPIOSurfaceIOFBProbeModule.m`:
  - `Phase 1C` (`race24`): centered `rDelays` at `{11, 12, 13, 14, 15, 16}` us around the `14` us `0xe00002c2` teardown window and added per-slot `ok/inv/oth` breakdown (`slots=[...]`).
- `Sources/KPIOKitSelectorAuditModule.m`:
  - `IOGPU sched_race`: added `srDelBurstFirstErr` reporting (`bErr=%d:0x%x`) and an isolated `cqDel` (`sel=25` burst vs `sel=7` without `IOServiceClose`) sub-probe.
  - Added `AppleKeyStore t=0` container reachability and negative-control gate probe (`open`, `sel=0/2/10/147`).
- `Sources/KPAudioCompressionProbeModule.m`:
  - Added in-memory `CGPDFShadingType5` probe (`DeviceGray` `1`-component control vs `2`-function `/Function [6 0 R 7 0 R]` mismatch) rendered to a `16x16` `CGBitmapContext`.
- `control` & `Resources/Info.plist`:
  - Bumped version `5.0.85` (`85`) -> `5.0.86` (`86`).
