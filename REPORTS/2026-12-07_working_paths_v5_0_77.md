# Working Paths Audit — v5.0.76 Log Review & v5.0.77 Updates (iPhone 15 Pro / iOS 27.0.1)

- Date: 2026-12-07
- Log source: `kexproofv5-share-20261207-204027-259.txt` (`KexProofV5 5.0.76`, `pid=1588`, `uid=501`, `iPhone16,1` / `24A446`, `xnu-13432.2.10~2/RELEASE_ARM64_T8122`)
- Comparison baseline: `WORKING/ipsw-extract-27.0.1/kernelcache.release.iphone16.bin` vs `WORKING/ipsw-extract-27.2/kernelcache.release.iphone16.bin`

---

## 1. Findings from v5.0.76 Telemetry & 27.0.1 vs 27.2 Disassembly

1. **`IOSurfaceRoot` (`Phase 1C`, `old#799` `0xfffffff00a0253c0`, `old#801` `0xfffffff00a0255c0`, `old#802` `0xfffffff00a025634`, `stop()` `0xfffffff00a02a5ac`)**:
   - Observed in `v5.0.76`: `race24=(ok=24,nr=0,inv=0,oth=0:0x0,last=0x0,rx=0,postRx=0)`.
   - All `24` concurrent `sel=17` registrations succeeded with `0x0` when retaining an extra send right on `rConn`, confirming `0xe00002d8` (`[uc+0xf1]`) is absent on `27.0.1`.
   - Disassembly of `0xfffffff00a012ba0 -> 0xfffffff00a012cb0 -> 0xfffffff00a0255c0 -> 0xfffffff00a02f218` shows `old#801` is dispatched when `IOSurface` `useCount` transitions `1 -> 0` and checks `0xfffffff00a02eb9c(uc, surfID)` before sending the Mach notification.
   - Why `race24` recorded `rx=0, postRx=0` while `wakePort` recorded `rx=(cnt=2)`: `race24` passed `rIn[2] = 0x2ULL` (instead of `0x99aabbccddeeff00ULL` used in `wakePort`) and only drove userspace `IOSurfaceIncrementUseCount` / `DecrementUseCount` without calling `sel=14`/`15` on `srConn`.

2. **`vm_map_remap` (`old#2990` `0xfffffff00a8a8a14` -> `new#2995` `0xfffffff00a8f1244`, `+216B`)**:
   - Observed in `v5.0.76`: `rmSrc=(0x0,40=0x4,49=0x4)`.
   - Disassembly of `0xfffffff00a8a8b04..8b08` (`27.0.1`) shows why `rmSrc40Kr` and `f49Kr` returned `KERN_INVALID_ARGUMENT (0x4)`: `vm_map_remap` rejects `flags & 0x40` (`VM_FLAGS_RESILIENT_MEDIA`) whenever `copy == FALSE`.
   - Disassembly of `27.2` (`0xfffffff00a8f1774..0a8f1920`) confirms that when `0xfffffff00a8a7b88` (`0xfffffff00a8f03b8`) returns non-zero with `VM_FLAGS_OVERWRITE (0x4000)` active, `27.2` frees the overwritten destination entry list stored at `[sp+0x70]` (`0xfffffff00a952d58` / `0xfffffff00a94e590`), whereas `27.0.1` (`0xfffffff00a8a8f34..8f4c`) skips releasing `[sp+0x70]`.
   - Helper `0xfffffff00a8a43a4` inspects `vme_flags & 0x400000` (`RESILIENT_MEDIA` bit 22) inside the `vm_map_copy_t` source entries; `v5.0.76` only tested `rmTarget` as source with `copy=FALSE`, not `copy=TRUE` over a shared `IOSurface` destination (`rmDst`).

3. **`IOGPUFamily` (`IOGPU sched_race`, `old#1040` `0xfffffff009d50580`, `old#956` `0xfffffff009d4c580`)**:
   - Observed in `v5.0.76`: `IOGPU sched_race: [ok=6,inv=0,err=6:0xe00002c2]`.
   - The `6` `0xe00002c2` (`kIOReturnBadArgument`) returns came exclusively from the `6` odd iterations (`sri & 1`) where `sel=7` (`deleteCommandQueue`) removed `sCqId` before `sel=25` looked it up, while all `6` even iterations (`IOServiceClose` only) succeeded (`ok=6`).

4. **APFS `F_PUNCHHOLE` (`old#1003`) & Multicast (`igmp` / `mld6`)**:
   - Observed in `v5.0.76`: `fileSnapPunchHole(cmd=99): basic=(0/0,b=[0xaa,0x00,0xaa]) eof=(0/0,sz=32768,b1=0x00) race16=(ok=16,einval=0,oth=0,vmBad=0)` and `mcast=[v4=0(0)/0(0):s1/b1/c16/r24,v6=0(0)/0(0):g1/s1/c16/r24]`.
   - All `16` concurrent punch-hole iterations and `24` concurrent multicast join/drop iterations completed cleanly without device panic or `EINVAL`.

---

## 2. Changes Implemented in v5.0.77

- `Sources/KPKernelMitigationProbeModule.m`:
  - `Phase 3C` (`vm_remap_ovw_perm`): backed `rmDst` with a shared `vm_remap(..., copy=FALSE)` of `IOSurface`-backed `lSrc`, added `copy=TRUE` probes (`rmSrcCpKr` with `VM_FLAGS_FIXED | 0x4000` and `rmSrc40CpKr` with `VM_FLAGS_FIXED | 0x4000 | 0x40`) using faulted `rmTarget` as source, and recorded `lSrc` `ref_count` (`rmDstRefPre -> rmDstRefPost`) around the overwrite checks.
- `Sources/KPIOSurfaceIOFBProbeModule.m`:
  - `Phase 1C` (`race24`): matched `rIn[2] = 0x99aabbccddeeff00ULL` to the working `wakePort` registration, added `sel=14`/`sel=15` (`srConn` on `bSid`) inside the `race24` worker and in the post-close `postRx` verification path.
- `Sources/KPIOKitSelectorAuditModule.m`:
  - Split `IOGPU sched_race` reporting into `cls=(ok,inv,err)` (`IOServiceClose` only) and `del=(ok,inv,err)` (`sel=7` + `IOServiceClose`), and increased `sel=25` submission burst to `3` back-to-back `kc_sleep2` calls per iteration.
- `control` & `Resources/Info.plist`:
  - Bumped version `5.0.76` (`76`) -> `5.0.77` (`77`).
