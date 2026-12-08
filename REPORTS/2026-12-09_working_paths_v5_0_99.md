# Working Paths Audit — v5.0.98 Log Review & v5.0.99 Updates (iPhone 15 Pro / iOS 27.0.1)

- Date: 2026-12-09
- Log source: `kexproofv5-share-20261209-000553-495.txt` (`KexProofV5 5.0.98`, `pid=3149`, `uid=501`, `iPhone16,1` / `24A446`, `xnu-13432.2.10~2/RELEASE_ARM64_T8122`)
- Comparison baseline: `blacktop/ipsw-diffs` (`27.0` -> `27.0.1` -> `27.2` -> `27.2.1` -> `27.3`)

---

## 1. Findings from v5.0.98 Telemetry

1. **`IOSurfaceRoot` (`sel[35]` & `race24`)**:
   - Observed in `v5.0.98`: `race24=(ok=19,nr=0,inv=11,oth=6:0xe00002c2@11,slots=[4/0/2,5/0/1,4/2/0,3/2/1,2/3/1,1/4/1])` across `12..17` us delays, showing the transition from `ok` (`4/0`, `5/0`) to `inv` (`1/4`).
   - `sel35` race reported `race=1/0/0:0x0(lu=1:0xe00002c2,cn=0,ko=1,slots=[1/0/0,...],sync=e00002c2/e00002c2)`: `IOSurfaceCreate` succeeded (`cn=0`), but cross-connection `sel[4]` (`lookup_surface`) failed (`0xe00002c2`) on non-global surfaces in `23/24` runs and `evSyncConn`, whereas `surf32` (with `IOSurfaceIsGlobal=@YES`) succeeded (`lu4=0x0`).
   - `v5.0.99` sets `IOSurfaceIsGlobal=@YES` on `evRProps` for `evRSurf` and `evSyncSurf` so `sel[4]` binds cleanly across all `24` iterations (`0..10` us).

2. **`IOGPU` (`ev36_race`)**:
   - Observed in `v5.0.98`: `ev36_race=(sig=6/nz=0:0x0,wCls=6/nz=6:0x2,wDea=6/nz=6:0xa,wLive=1:0x2,sw=6/nz=6:0x2,w0=0:0x0)`.
   - `w0` (`WaitForEvent(0)`) returned `0x0` immediately; `sw` combined `swCls` (`e36i=20..22`) and `swDea` (`23..25`) under one counter, masking whether `swDea` also yielded `0x2` or `0xa`.
   - `v5.0.99` splits `sw` into `swCls` (close-only) and `swDea` (dealloc-only) counters.

3. **`AppleM2ScalerCSCDriver` (`sel[1]` 432B descriptor)**:
   - Observed in `v5.0.98`: `offs=[p@0x0+0x4=0x0,t1.s1=0x0,t2.s1=0x0,t3.s1=0x0,t4.s1=0x0]` — `sel[1]` returned `KERN_SUCCESS` (`0x0`) across `ucType=0..4` when `srcSid` is at `+0x00` and `dstSid` is at `+0x04` (with `0x48..0x74` geometry).
   - `v5.0.99` adds `blit=0x...(w0=...,oob=...,prg=...)` to test whether `sel[1]` writes pixels from `liveSurf` (`0x5a`) to `dstS1`, how it handles OOB geometry (`4096x4096`), and how it behaves on `kIOSurfacePurgeableEmpty` surfaces.

4. **`NECP` (`necp_client_action` raw sweep)**:
   - Observed in `v5.0.98`: `raw=[a16(16)=0(0),a25(16)=-1(80),a26(16)=0(0)]`.
   - `v5.0.99` checks returned output bytes (`nz` / `chg`) for actions `16`, `25`, and `26` across `{0, 16, 32, 64, 128}`B buffers.

---

## 2. Changes Implemented in v5.0.99

- `Sources/KPIOSurfaceIOFBProbeModule.m`:
  - Added `IOSurfaceIsGlobal=@YES` (`evRProps`) for `sel[35]` close-race and `evSyncSurf` surfaces.
- `Sources/KPIOKitSelectorAuditModule.m`:
  - Split `IOGPU` `ev36_race` `sw` into `swCls` and `swDea`.
  - Added `M2Scaler` `sel[1]` pixel-blit readback (`w0`), OOB geometry (`oob`), and purgeable (`prg`) checks on `{srcSid@0, dstSid@4}`.
- `Sources/KPKernelMitigationProbeModule.m`:
  - Extended `necp_client_action` `{16, 25, 26}` sweep across `0..128`B buffers with output-byte change tracking.
- `control` & `Resources/Info.plist`:
  - Bumped version `5.0.98` (`98`) -> `5.0.99` (`99`).
