# Working Paths Audit — v5.0.75 Log Review & v5.0.76 Updates (iPhone 15 Pro / iOS 27.0.1)

- Date: 2026-12-07
- Log source: `kexproofv5-share-20261207-201433-196.txt` (`KexProofV5 5.0.75`, `pid=1551`, `uid=501`, `iPhone16,1` / `24A446`, `xnu-13432.2.10~2/RELEASE_ARM64_T8122`)
- Comparison baseline: local `27.0.1` vs `27.2` (`kernelcache.release.iphone16.bin`, `WORKING/DIFF27-FULL-KEXTS.md`, `WORKING/diff27/full/by-kext/`)

---

## 1. Findings from v5.0.75 Telemetry & 27.0.1 vs 27.2 Disassembly

1. **`IOSurfaceRoot` (`Phase 1C`, `old#799` `0xfffffff00a0253c0`, `old#802` `0xfffffff00a025634`)**:
   - Observed in `v5.0.75`: `race24=(ok=23,nr=0,inv=1,oth=0:0x0,last=0x0,rx=0,postRx=0)`.
   - Retaining an extra Mach send right on `rConn` reduced `MACH_SEND_INVALID_DEST` (`inv`) from `3/8` (`v5.0.74`) to `1/24`, with `ok=23` and `nr=0` (`0xe00002d8` absent in `27.0.1`).
   - `rx=0, postRx=0` occurred because `probeSurfB` state transitions ran sequentially after `dispatch_group_wait` / `IOServiceClose` had completed `stop()`.

2. **`vm_map_remap` (`old#2990` `0xfffffff00a8a8a14` -> `new#2995` `0xfffffff00a8f1244`, `+216B`)**:
   - Observed in `v5.0.75`: `perm=(alloc=0x4,ovw=0xdead,ref=3->0)`, `rlim=(rc=-1/22)`, `resMed=(mk=0x0,o1=0x0,o16=0x0,ref=3->4->4)`, `anon=(o1=0x0,o16=0x0,ref=1->2->2)`, `resCS=(mk=0x0,ovw=0x0)`.
   - Disassembly of `mach_vm_remap_external` (`0xfffffff00a903c78`), `0xfffffff00a8a4234`, and `0xfffffff00a8a7b88` explains why `o1=0x0`:
     - `mach_vm_remap_external` masks user flags with `0x4069` (`FIXED=0x1`, `0x8`, `RESILIENT_CODESIGN=0x20`, `RESILIENT_MEDIA=0x40`, `OVERWRITE=0x4000`) and XORs `0x100001`.
     - `0xfffffff00a8a4234` inspects entries inside the source `vm_map_copy_t`, not the destination entry (`rmTarget`). In `v5.0.75`, `rmTarget` was passed as destination while `lSrc` / `anonSrc` were passed as source.

3. **Multicast Membership & Refcount (`igmp_flush_relq` `old#8199`, `in_joingroup` `old#8280`, `in6m_remref` `old#9571`, `mld_timeout` `old#9642`, `mli_remref` `old#9645`, `mld_flush_relq` `old#9648`)**:
   - Observed in `v5.0.75`: `mcast=[v4=0(0)/0(0):s1/c16,v6=0(0)/0(0):g1/c16]` — all IPv4/IPv6 multicast join, source-membership, leave, and close paths execute from `uid=501`.
   - Disassembly of `igmp_flush_relq` (`0xfffffff00ab501d0` vs `0xfffffff00ab9a5d4`), `mld_flush_relq` (`0xfffffff00ac499c8` vs `0xfffffff00ac94760`), and `in6m_remref` (`0xfffffff00ac3d4e4`, `1492B` -> `0xfffffff00ac88108`, `476B`):
     - `27.0.1` calls `inm_remref(inm, 0)` / `in6m_remref(in6m, 0)` before releasing the `inm`/`in6m` lock (`casa`) and links onto `relq`.
     - `27.2` releases the `inm`/`in6m` lock (`casl`) prior to `remref` and rewrites `in6m_remref` around `in6m_in_dtle`, `in6m_dtlecnt`, `in6m_nrelecnt`, and `IFD_ATTACHED` / `IFD_TRASHED` state checks.

4. **APFS `F_PUNCHHOLE` (`com.apple.filesystems.apfs` `old#1003` `0xfffffff00a5f32bc` -> `new#1005` `0xfffffff00a63bdbc`, `-84B`)**:
   - Caller check (`0xfffffff00a6199e0..9ae0`) confirms `old#1003` is reached directly from `fcntl(fd, F_PUNCHHOLE (99), &fp)` on writable files in the app container (`tmpfs=(apfs)`).
   - Disassembly `27.0.1` vs `27.2`:
     - `27.0.1` calls `ubc_msync` (`0xfffffff00a6c1a14`) before acquiring `[inode + 0xa0]`, skips `ubc_getsize`, compares `fp_offset` against `dstream->size` (`[dstream + 0]`), and rounds `fp_end` up to `blksize` when `fp_end >= dstream->size`.
     - `27.2` reads `file_size` (`0xfffffff00a61ccb4`), clamps `fp_end` to `file_size`, moves `ubc_msync(..., 0x1d)` after the `file_size` check, and verifies `dstream != NULL && dstream->size == file_size` under `[inode + 0xa0]` (`EINVAL` on mismatch).

5. **`IOGPUFamily` (`old#1040` `0xfffffff009d50580` -> `new#1040` `0xfffffff009d99470`, `+32B`)**:
   - Located in `IOGPUScheduler`; `27.0.1` iterates workqueue state `[x20 + 0x15c]` calling `[x20 + 0x28]` vtable slot `+0x100` without acquiring lock `[x20 + 0x1a8]` (`0xfffffff009d99494..4e4` in `27.2`).
   - Reachable via `IOGPU` `t=1` (`AGXDeviceUserClient`, `OPEN_OK`) command queue creation (`sel=6`), submission (`sel=25`), deletion (`sel=7`), and `IOServiceClose`.

---

## 2. Changes Implemented in v5.0.76

- `Sources/KPIOSurfaceIOFBProbeModule.m`:
  - Added a concurrent `probeSurfB` transition worker (`IOSurfaceIncrementUseCount` / `DecrementUseCount` / `SetPurgeable`) gated onto the same `race24` synchronization barrier as `sel=17` and `IOServiceClose`.
- `Sources/KPKernelMitigationProbeModule.m`:
  - Added `<stdatomic.h>` import.
  - `Phase 2C.9` (`fileSnapPunchHole`): added `fcntl(fd, F_PUNCHHOLE (99), &fp)` checks for aligned hole creation, past-EOF shrink/punch (`dstream` vs `file_size`), and `16`x concurrent `F_PUNCHHOLE` vs `ftruncate` / `pwrite` with safe `vm_read_overwrite` verification on `MAP_PRIVATE`.
  - `Phase 3C` (`vm_remap_ovw_perm`): added `rmSrc` (using faulted `RESILIENT_MEDIA` mapping `rmTarget` as source with `0x4001` and `0x4041`) and `0x4049` flag mask checks.
  - `Phase 3D` (`mcast`): added IPv4 `IP_BLOCK_SOURCE` / `IP_UNBLOCK_SOURCE`, IPv6 `MCAST_JOIN_SOURCE_GROUP` / `MCAST_LEAVE_SOURCE_GROUP` (guarded with `#ifdef`), and `24`x 2-thread shared-group join/drop/close concurrency checks (`mc4RaceOk`, `mc6RaceOk`) on `lo0`.
- `Sources/KPIOKitSelectorAuditModule.m`:
  - Added `<stdatomic.h>` import and bounded `12`x `IOGPU sched_race` submitting `kc_sleep2` (`sel=25`) concurrently against `sel=7` / `IOServiceClose` (with retained send right) on isolated `IOGPU` `t=1` connections.
- `control` & `Resources/Info.plist`:
  - Bumped version `5.0.75` (`75`) -> `5.0.76` (`76`).
