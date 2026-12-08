# Working Paths Audit — v5.0.88 Log Review & v5.0.89 Updates (iPhone 15 Pro / iOS 27.0.1)

- Date: 2026-12-08
- Log source: `kexproofv5-share-20261208-182630-202.txt` (`KexProofV5 5.0.88`, `pid=2474`, `uid=501`, `iPhone16,1` / `24A446`, `xnu-13432.2.10~2/RELEASE_ARM64_T8122`)
- Comparison baseline: `blacktop/ipsw-diffs` (`27.0 -> 27.0.1 -> 27.2 -> 27.2.1 -> 27.3`)

---

## 1. Findings from v5.0.88 Telemetry

1. **`IOSurfaceRoot` (`Phase 1B` `race24`)**:
   - Observed in `v5.0.88`: `race24=(ok=3,nr=0,inv=32,oth=1:0xe00002c2@12,slots=[1/4/1,1/5/0,0/6/0,1/5/0,0/6/0,0/6/0],last=0x10000003,rx=0,postRx=0)`.
   - Slot 0 (`14` us) hit `0xe00002c2` (`kIOReturnBadArgument`) during client teardown (`v5.0.87` hit `0xfffffecc` at `16` us), confirming an active teardown race window between `12` us and `17` us; no post-close async notifications fired (`rx=0, postRx=0`).

2. **`IOGPU` (`sched_race` / `MTLResidencySet`)**:
   - Observed in `v5.0.88`: `mapRace=(ok=8,err=0:0x0,s9=0:0x0,nzSt=6:0xa)`, `MTLResidencySet(AGXG16PFamilyResidencySet): err=none sz=(32768->16384)`.
   - `blacktop/ipsw-diffs` `27.2 -> 27.3` (`com.apple.iokit.IOGPUFamily.md`) adds `disable_partial_evict` (`"Disable residency-set reclaim mitigations: demand full-teardown instead of partial evict(bytes), and skip the collector's per-group grace"`) and `"Evicted member not found in main set"` in `IOGPUGroupMemory::evict` / `IOGPUScheduler::freeToWireSysMemoryStrictLRU`. On `27.0.1` (`162.11.0.0.0`), the partial-evict and per-group grace path is active.

3. **`IOSurfaceAccelerator` / `AppleM2ScalerCSCDriver`**:
   - Observed in `v5.0.88`:
     - `IOSA 27.3`: `bins=[1(256)=0x0,2(256)=0xe00002c2,4(256)=0xe00002c2,8(256)=0xe00002c2,1(257)=0x0,1(258)=0x0,1(512)=0x0,1(1025)=0x0,1(2049)=0x0,1+max=0x0]`.
     - `M2Scaler ptrTraps`: `s4=(def=0xe00002c2,hits=[v(9x32)/h(15x32)=0x0],guard4k=0x0,max16x64=0xe00002c2,xfer=0x0)`.
   - `HistogramBinMode=1` returned `0x0` even with `2049` `NSNumber` entries (`2/4/8` returned `0xe00002c2`), and `sel[4]` (`SetCustomFilter`) returned `0x0` with `1024` bytes before an unmapped guard page (`< 1536` bytes total for `v9x32 + h15x32`).
   - `blacktop/ipsw-diffs` `27.2 -> 27.3` (`com.apple.driver.AppleM2ScalerCSCDriver.md`) adds `"Comm API outbound size %u exceeds max %zu"`, `"HCU API bad buffer"`, `"received zero-size TransformSurfaceData"`, and `plane %d region offset + yOffset` / `tile data offset` bounds checks.

4. **`AppleKeyStore` (`t=0..8`)**:
   - Observed in `v5.0.88`: `open=0x0 uc=[t0=0x0..t8=0x0]`, `hits=[0(0)=0x0(oc=4),1(0)=0x0(oc=4),16(0)=0x0(oc=4),54(0)=0xe00002e6(oc=4)]`.
   - All 9 `ucTypes` open cleanly under `uid=501`, and selectors `0`, `1`, `16`, `54` respond.

5. **Kernel `fileSnap` & `NECP` (`27.3` diffs)**:
   - Observed in `v5.0.88`: `fileSnap4pLazy` retained readable `0x44` on page 3 after `ftruncate(ps)` (`entCp=(0x0,0x0,0x0:44)`), while `fileSnapOvermapEOF(1p->4p)` returned `0x1` on page 1.
   - `27.3b2` kernel diff adds `"Attempted fault on a copy of a file beyond snapshotted file size via vm_fault_page"` and `27.3` `KDK.md` adds `platform_binary` caching to `necp_fd_data` plus resolve-registration preservation across interface-property drops.

---

## 2. Changes Implemented in v5.0.89

- `Sources/KPIOKitSelectorAuditModule.m`:
  - **`MTLResidencySet` evict:** added 32-buffer `MTLResidencySet` commit/partial-removal/reference-drop probe plus `IOGPU` `sel[29,32,33,34,41,42]` dispatch using the active `sel[28]` token.
  - **`IOSA 27.3` & `M2Scaler`:** added `HistogramBinMode={0,3,5}` and `NSData` (`uint32_t` array) `HistogramPixelBins` checks, broadened `IOSurfaceAccelerator` cstring scan (`Transform`/`Filter`/`ASE`/`HDR`), and narrowed `sel[4]` (`SetCustomFilter`) guard-page tail checks to `{1024, 512, 128, 16}` bytes.
  - **`AppleKeyStore` (`4C`):** logged `gOut[0..1]` for `sel 0/1/16`, expanded `t=0` selector sweep (`0..159`) across `1..4` scalars and `{4..256}`-byte structs, and added `t=1..4` `0..63` selector sweep.
- `Sources/KPIOSurfaceIOFBProbeModule.m`:
  - Shifted `race24` delay grid to `{12, 13, 14, 15, 16, 17}` us and added an 18-iteration `sel=35` event-port vs `IOServiceClose` race (`12..17` us).
- `Sources/KPKernelMitigationProbeModule.m`:
  - Added `Phase 2C.6d` `fileSnapBeyondCopy(2p->4p)` (`vm_remap(COPY)` before `ftruncate(ps)` followed by `vm_read_overwrite`, `mlock`, and `pipe` `write` `vm_fault_page` fault checks).
  - Added `necp_27_3` resolve-preservation (`action=4 -> 5 -> 4 -> 17`) probe with mismatched `ifindex` TLV.
- `control` & `Resources/Info.plist`:
  - Bumped version `5.0.88` (`88`) -> `5.0.89` (`89`).
