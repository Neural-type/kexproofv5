# Working Paths Audit — v5.0.85 Log Review & v5.0.87 Updates (iPhone 15 Pro / iOS 27.0.1)

- Date: 2026-12-08
- Log source: `kexproofv5-share-20261208-155638-974.txt` (`KexProofV5 5.0.85`, `pid=2330`, `uid=501`, `iPhone16,1` / `24A446`, `xnu-13432.2.10~2/RELEASE_ARM64_T8122`)
- Comparison baseline: `blacktop/ipsw-diffs` (`27.0` -> `27.2b1` -> `27.3`) & Apple advisories `149230` / `149715`

---

## 1. Status Against Target Pipeline (`27.0.1` / `uid=501` Container)

1. **Completed / Verified Surfaces (Baseline Established):**
   - **Device & entitlement posture:** `uid=501`, `container` sandbox, `get-task-allow=1`, no private entitlements.
   - **Reachable IOKit UserClients (`OPEN_OK`):** `IOSurfaceRoot` (`t=0`), `IOMobileFramebuffer` (`t=0..8`), `IOGPU` (`t=1`), `AGXAccelerator` (`t=1`), `IOHIDEventService` (`t=2`), `AppleM2ScalerCSCDriver` (`t=0..8`), `AppleJPEGDriver` (`t=0..8`).
   - **Blocked IOKit UserClients (`0xe00002e2`):** `AppleSPUHIDDevice`, `AppleMobileFileIntegrity`, `IOPMrootDomain`, `H11ANEIn` (`0xe00002c7`), `AppleAVE2Driver` (`0xe00002bd`).
   - **Reachable XPC (`sb=0`):** `com.apple.revisiond` (full `GSProtocol` NSXPC live), `com.apple.containermanagerd`, `com.apple.coremedia.mediaplaybackd.bytestream.xpc`, `com.apple.securityd`, `com.apple.tccd`.
   - **Blocked XPC (`sb=1`):** `com.apple.linkd.registry`, `com.apple.linkd.extension`, `com.apple.aned`, `com.apple.fileproviderd`, `com.apple.mediaanalysisd`.
   - **Verified clean / guarded in `v5.0.85`:** `AudioConverterAC3(fill)` (`fill=0`), `IOSA flush_race` (`32/32 ok`), `vm_map_remap` `resCS` (`txtRcs=0x0` balanced `ref=3->4->3->3`), `fileSnap` (`27.3b2` snapshot cases), `necp` / `uipc`.

2. **Active Open Surfaces Under Narrowing (`v5.0.86` + `v5.0.87`):**
   - `IOSurfaceRoot` `race24` (`v5.0.85`: `oth=2:0xe00002c2@15` at `14` us; `v5.0.86` narrows `11..16` us with per-slot stats — pending run).
   - `IOGPU` `sched_race` (`v5.0.85`: `bErr=89`; `v5.0.86` adds `cqDel` & `bErr` code; `v5.0.87` adds `mapRace` `sel=25` `cmd_id=16` vs `sel=9`).
   - `AppleM2ScalerCSCDriver` / `IOSurfaceAccelerator` (`v5.0.87` adds `257`-bin `HistogramPixelBins` & exact-edge/over-edge `420v` `PlaneOffset` bounds from `27.2->27.3` diff).
   - `AppleKeyStore` & `CGPDFShadingType5` (`v5.0.86` — pending run).

---

## 2. Changes Implemented in v5.0.87

- `Sources/KPIOKitSelectorAuditModule.m`:
  - `IOGPU sched_race`: added `mapRace` sub-probe racing `sel=25` (`cmd_id=16` `UpdateMappings`) against `sel=9` (resource deletion) on an isolated `IOGPU t=1` connection with notification status tracking.
  - `IOSA 27.3`: added `1(257)` `HistogramPixelBins` upper-bound check and `nv12Off` `edge`/`over` (`PlaneOffset=28672` vs `28800` inside `32768`-byte `420v` surface).
- `control` & `Resources/Info.plist`:
  - Bumped version `5.0.86` (`86`) -> `5.0.87` (`87`).
