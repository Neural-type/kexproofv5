# Working Paths Audit — v5.0.92 Log Review & v5.0.93 Updates (iPhone 15 Pro / iOS 27.0.1)

- Date: 2026-12-08
- Log source: `kexproofv5-share-20261208-212344-483.txt` (`KexProofV5 5.0.92`, `pid=2655`, `uid=501`, `iPhone16,1` / `24A446`, `xnu-13432.2.10~2/RELEASE_ARM64_T8122`)
- Comparison baseline: `blacktop/ipsw-diffs` (`27.0` -> `27.0.1` -> `27.2` -> `27.2.1` -> `27.3`)

---

## 1. Findings from v5.0.92 Telemetry

1. **`IOSurfaceRoot` (`sel[35]` & `race24`)**:
   - Observed in `v5.0.92`: `sel35=(k0=0x0:0x10c1b/t=0x10000/r=1->1/eq=0,k1=0x0:0x9083/t=0x10000/r=1,k2=0x0,km=0x1ff,kz=0xe00002c2,race=0/0/18:0xe00002c2)`.
   - `sel[35]` returned distinct Mach send rights (`eq=0`) across `kind=0..8` (`km=0x1ff`), while `race=0/0/18:0xe00002c2` showed `IOServiceClose` always finished before `sel[35]` entered when the delay was placed on the `sel[35]` thread.
   - `race24` recorded `ok=11, inv=22, oth=3:0xe00002c2@9`.

2. **`IOGPU` (`MTLResidencySet` & `sched_race`)**:
   - Observed in `v5.0.92`: `MTLResidencySet(AGXG16PFamilyResidencySet)` exposed ivars including `_groupRef`, `_hashTable`, `_currentGeneration`, `_expiredGeneration`, `_evictsImmediately`, and `_info`. `rsels=[s42=0xe00002c9]` returned `0xe00002c9` with `{g28e1[0], g28e1[1]}`.
   - `IOGPU sched_race` recorded `del=(ok=9,burst=9,maxB=1,bInv=0,bErr=87:0xe00002c2,inv=0,err=3:0xe00002d7,d7=0:0x0,post=0x10000003)` and `mapRace=(ok=8,err=0:0x0,s9=0:0x0,nzSt=2:0xa)`.

3. **`AppleM2ScalerCSCDriver` (`sel[4]` & `IOSA Comm`)**:
   - Observed in `v5.0.92`: `s4=(...,guard=[1k=0x0,...,0=0x0,null=0x0,unm=0x0],xfer=(def=0x0,null=0x0,unm=0x0,t0=0x0))` and `commEx=[d0=EX(NSInvalidArgumentException),aData=0xe00002c2,dEmpty=0x0,aEmpty=0x0]`.
   - `fTransfer` ran on the `IOSurfaceAccelerator` client rather than `m2C5` directly, so `sel[1]` on `m2C5` was not yet tested right after `sel[4]` `null`/`0x1000` writes.

4. **`AppleKeyStore` (`4C`)**:
   - Observed in `v5.0.92`: `s31=(0x0,o=186,nz=178,q=[0x75050c1930b78131,0x78c1100464697575])` (`186` bytes DER-encoded structure).

5. **Kernel (`fileSnapPreFaultZero`, `necp_ep`) & `GenerationalStorage` (`revisiond`)**:
   - `fileSnapPreFaultZero(tr0=0)`: `rem=0x0 p0=(0x0:0x61) p1=(0x0:0x62) ml=0(0) pipe=16(0)`.
   - `necp_ep`: `post4=123(0:0b7600000010100000003c2f6e6199ce)` (`123` bytes returned by `action=4` after `connect()`).
   - `GS docIDProbe(dev=0x100000c)`: `docid=3` returned `GSLibraryErrorDomain` error `6` while `5/10/11` returned error `1`.

---

## 2. Changes Implemented in v5.0.93

- `Sources/KPIOSurfaceIOFBProbeModule.m`:
  - Extended `sel[35]` `kind` sweep to `0..31` (`km`), added `mach_port_get_attributes(MACH_PORT_LIMITS_INFO)` and zero-byte `mach_msg` send check on `evOut0`, tracked `mach_port_type` across `CFRelease(surf)` and `IOServiceClose(conn)`, and moved the `0..5` us stagger onto the `IOServiceClose` thread in the `sel[35]` race.
- `Sources/KPIOKitSelectorAuditModule.m`:
  - `MTLResidencySet`: added `sel[42]` input-shape sweep (`0..4` scalars + `8..64`B structs) and `setEvictsImmediately:YES` + `removeAllAllocations` + `commit` while an active `MTLCommandBuffer` is pending on `MTLCommandQueue`.
  - `IOGPU mapRace`: expanded to `24` iterations (`0..5` us stagger) with paired `cmd_id=16` (`UpdateMappings`) + `cmd_id=17` (`CopyBuffer`) against `sel[9]` (`delete_resource`).
  - `M2Scaler` & `IOSA`: tested `sel[1]` (`432`B) directly on `m2C5` right after `sel[4]` (`coeffPtr=valid/NULL/0x1000`), and swept `IOSA Comm` `NSArray<NSData *>` lengths `{16, 64, 128, 256, 512, 1024, 4096}`.
  - `AppleKeyStore` (`4C`): swept `sel[31]` scalar values `1..4` and mixed `1sc+st4` on `{0, 1, 16, 17, 31, 35, 54}` across `ucType=1..8`.
- `Sources/KPKernelMitigationProbeModule.m`:
  - Added `pfPunch` (unfaulted `F_NOCACHE` `MAP_PRIVATE` -> `vm_remap(COPY=TRUE)` -> `F_PUNCHHOLE` on page 1 -> `vm_read_overwrite` + `pipe`).
  - Added TLV tag/length parser for `necp` `post4` (`123`B result), `dlsym` checks for `necp_session_open`/`necp_match_policy`, and `action=27..35` probe.
- `Sources/KPXPCDaemonProbeModule.m`:
  - Added `fh+docid_3` to `permStorageOpenForHandle` boundary matrix and `listAdditionsUnderPath` on `/private/var/mobile/.DocumentRevisions-V100/PerUID/501/3` and `/private/var/mobile/.DocumentRevisions-V100/staging`.
- `control` & `Resources/Info.plist`:
  - Bumped version `5.0.92` (`92`) -> `5.0.93` (`93`).
