# Working Paths Audit — v5.0.78 Log Review & v5.0.79 Updates (iPhone 15 Pro / iOS 27.0.1)

- Date: 2026-12-08
- Log source: `kexproofv5-share-20261207-232849-605.txt` (`KexProofV5 5.0.78`, `pid=1763`, `uid=501`, `iPhone16,1` / `24A446`, `xnu-13432.2.10~2/RELEASE_ARM64_T8122`)
- Comparison baseline: `WORKING/ipsw-extract-27.0.1/kernelcache.release.iphone16.bin` vs `WORKING/ipsw-extract-27.2/kernelcache.release.iphone16.bin`

---

## 1. Findings from v5.0.78 Telemetry & Static Verification

1. **`IOGPUFamily` (`IOGPU sched_race`, `old#1040` -> `new#1040`)**:
   - Observed in `v5.0.78`: `cls=(ok=6,inv=0,err=0:0x0), del=(ok=3,inv=0,err=3:0xe00002c2)`.
   - Balancing the dispatch delay shifted `del` from `0/6` (`v5.0.77`) to `3/6` `0x0` (`ok=3`, `err=3:0xe00002c2`), confirming active `sel=25` / `sel=7` + `IOServiceClose` concurrency overlap.

2. **`IOSurfaceRoot` (`Phase 1C`, `old#799`, `old#801`, `old#802`, `stop()`)**:
   - Observed in `v5.0.78`: `race24=(ok=24,nr=0,inv=0,oth=0:0x0,last=0x0,rx=0,postRx=0)`.
   - Disassembly of `old#801` (`0xfffffff00a0255c0`), `0xfffffff00a02f218`, `0xfffffff00a02eb9c`, and `stop()` (`0xfffffff00a02a5ac`) shows why `postRx=0`: `stop()` runs `0xfffffff00a024380` (clearing client surface records in `uc+0x108`) before `#802` removes notification nodes. If `sel=17` runs after `stop()`, `0xfffffff00a02eb9c` returns `0` unless the retained connection re-binds the surface via `sel=4`.

3. **`vm_map_remap` (`old#2990` -> `new#2995`)**:
   - Observed in `v5.0.78`: `rmSrc=(0x0,40=0x4,49=0x4,cp=0x0,cp40=0x0,ref=4->3)` and `rmBig=(ak=0x0,ovw=0x0,ref=4->3)`.
   - Disassembly of `helper_4608` (`0xfffffff00a8a4608`), `helper_4234` (`0xfffffff00a8a4234`), and `helper_7b88` (`0xfffffff00a8a7b88`) confirms:
     - The `0x7fffc001` `KERN_NO_SPACE (3)` check in `helper_4608` applies only when `pmap == kernel_pmap`; user `pmap` skips it and `vm_map_remap` sets `0x800` so `RLIMIT_AS` is bypassed (`w20 = 0`).
     - With `w20 = 0` and `w21 = 1` in `helper_4234`, reachable non-zero return paths from userspace are `[vm_map + 0xd8] != 0` (`0x438c`), `vme_flags & 0x400000` (`RESILIENT_MEDIA`) with `[obj + 0x75] & 0x10 == 0` (`0x43a4`), and `vme_flags & 0x200000` (`RESILIENT_CODESIGN`) with writable/executable protection (`0x45bc`).

4. **`AppleM2ScalerCSCDriver` / `IOSurfaceAccelerator` & `AudioToolbox`**:
   - `IOSurfaceAccelerator` + `M2Scaler` selectors (`sel=4`, `sel=7`, `sel=8`, `sel=9`, `sel=11`) all operate cleanly from `uid=501` in `container`, enabling direct `TransferSurface` concurrency checks for `arenaReturnPage` / `flush` (`old#953` / `old#958`) alongside `AudioConverterNew` codec reachability (`AC3`, `EAC3`, `AAC`) for `IOAudioCodecs`.

---

## 2. Changes Implemented in v5.0.79

- `Sources/KPIOSurfaceIOFBProbeModule.m`:
  - `Phase 1C`: added `postClose=(cls,lu,add,rx)` verification on a retained `IOSurfaceRootUserClient` connection (`IOServiceClose` -> `sel=4` -> `sel=17` -> `sel=14/15` + `mach_msg` receive) to measure post-`stop()` binding and notification delivery in `27.0.1`.
- `Sources/KPIOKitSelectorAuditModule.m`:
  - Expanded `IOGPU sched_race` to `16` iterations (`4`x `sel=25` burst per iteration, tracking `burst` successes and post-`sel=7` `sel=25` status `post`).
  - Added bounded `16x` concurrent `IOSurfaceAcceleratorTransferSurface` check (`IOSA flush_race`) on a shared `IOSurfaceAccelerator` handle to exercise `M2Scaler` `flush` / `arenaReturnPage`.
- `Sources/KPKernelMitigationProbeModule.m`:
  - `Phase 3C` (`vm_remap_ovw_perm`): added `RESILIENT_CODESIGN (0x20)` `copy=TRUE` (`cp`), `vm_protect(..., VM_PROT_READ | VM_PROT_WRITE)` (`prot`), and `VM_FLAGS_FIXED | 0x4000` (`cpOvw`) checks.
- `Sources/KPAudioCompressionProbeModule.m`:
  - Linked `<AudioToolbox/AudioToolbox.h>` and added `AudioConverterNew(->PCM)` reachability telemetry for `AC3`, `EAC3`, and `AAC`.
- `control` & `Resources/Info.plist`:
  - Bumped version `5.0.78` (`78`) -> `5.0.79` (`79`).
