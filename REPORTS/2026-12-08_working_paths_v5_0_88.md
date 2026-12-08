# Working Paths Audit — v5.0.87 Log Review & v5.0.88 Updates (iPhone 15 Pro / iOS 27.0.1)

- Date: 2026-12-08
- Log source: `kexproofv5-share-20261208-165125-021.txt` (`KexProofV5 5.0.87`, `pid=2395`, `uid=501`, `iPhone16,1` / `24A446`, `xnu-13432.2.10~2/RELEASE_ARM64_T8122`)
- Comparison baseline: `blacktop/ipsw-diffs` (`27.0` -> `27.2b1` -> `27.2.1` -> `27.3`) & `27.0.1`/`27.2` kernelcache strings

---

## 1. Findings from v5.0.87 Telemetry

1. **`IOSurfaceRoot` (`Phase 1C` `race24`)**:
   - Observed in `v5.0.87`: `race24=(ok=15,nr=0,inv=8,oth=1:0xfffffecc@11,slots=[4/0/0,4/0/0,2/2/0,3/1/0,2/2/0,0/3/1],last=0x10000003,rx=0,postRx=0)`.
   - Slot 5 (`16` us) hit `0xfffffecc` (`MIG_SERVER_DIED`), placing the active teardown transition between `15` us and `19` us (`0/3/1` at `16` us vs `2/2/0` at `15` us).

2. **`IOGPU` (`sched_race` / `mapRace`)**:
   - Observed in `v5.0.87`: `cls=(ok=12,inv=0,err=0:0x0), del=(ok=9,burst=9,maxB=1,bInv=0,bErr=87:0xe00002c2,inv=0,err=3:0xe00002c2,d7=0:0x0,post=0x10000003), cqDel=(ok=7,burst=7,err=57:0xe00002c2), mapRace=(ok=8,err=0:0x0,s9=0:0x0,nzSt=2:0xa)`.
   - `mapRace` completed cleanly (`nzSt=2:0xa` when `sel=9` deleted the resource ahead of `sel=25` `UpdateMappings`).

3. **`IOSurfaceAccelerator` / `AppleM2ScalerCSCDriver`**:
   - Observed in `v5.0.87`:
     - `IOSA 27.3`: `bins=[1(256)=0x0,2(256)=0xe00002c2,4(256)=0xe00002c2,8(256)=0xe00002c2,1(257)=0x0,1+max=0x0]`, `nv12Off=0x0(htpc=0x0,edge=0x0,over=0xe00002c2)`.
     - `M2Scaler ptrTraps`: `s8=(0x0,nz=9230,w=[0x0,0x2,0x7d,0x3,0x0,0x1000040])` (`GetDiag` reachable on `27.0.1`, debug-gated in `27.3`), `s4=(...,guard4k=0x0,...)`.
   - `1(257)` passed `257` boundary edges (`256` bins) with `0x0`; upper-bound rejection threshold (`>256` bins) and sub-`1536`-byte `SetCustomFilter` guard tail remain to be mapped.
   - `nv12Off` `edge` (`28672` + `4096` = `32768`) succeeded (`0x0`) and `over` (`28800` + `4096` > `32768`) rejected (`0xe00002c2`).

4. **`AppleKeyStore` & `CGPDFShadingType5` & `XPC`**:
   - `AppleKeyStore t=0`: `open=0x0 sel0=0x0 sel2=0xe00002c1 sel10=0xe00002c2 sel147=0xe00002c1` (service opens under `uid=501` container; full `0..159` selector map pending).
   - `CGPDFShadingType5`: `ctrl=(p=1,nz=256,px0=0xff808080) mismatch=(p=1,nz=256,px0=0xff808080)` (clean).
   - `com.apple.mobileassetd`: `sb=0 TIMEOUT` on generic `kp_probe=status` ping (while `MAAssetQuery` succeeds); `com.apple.revisiond` `getFileIdSweep` returned valid file IDs for docIDs `3, 5, 10, 11`.

---

## 2. Changes Implemented in v5.0.88

- `Sources/KPIOSurfaceIOFBProbeModule.m`:
  - Expanded `race24` to `36` iterations across `{14, 15, 16, 17, 18, 19}` us (`6` per slot) centered on the `16` us `0xfffffecc` (`MIG_SERVER_DIED`) boundary.
- `Sources/KPIOKitSelectorAuditModule.m`:
  - `IOSA 27.3` `bins`: added `258`, `512`, `1025`, and `2049` `HistogramPixelBins` sizes to locate the `Histogram bin count (%d) exceeds maximum (%d)` cutoff.
  - `M2Scaler ptrTraps` `s4`: reduced `pTail` to `1024` bytes before the unmapped guard page (below the `1536`-byte `v9x32+h15x32` coefficient requirement).
  - `AppleKeyStore t=0` (`4C`): added `ucType 0..8` open sweep, `mapMemory 0..2`, and selector `0..159` (`0`-arg / `1`-scalar / `16`B-struct) scan.
- `Sources/KPXPCDaemonProbeModule.m`:
  - Added `com.apple.mobileassetd` `queryMetaData` (`AssetType=com.apple.MobileAsset.Font7`) schema probe.
  - Extended `GS docIDProbe` to include docIDs `3, 5, 10, 11` from `getFileIdSweep`.
- `control` & `Resources/Info.plist`:
  - Bumped version `5.0.87` (`87`) -> `5.0.88` (`88`).
