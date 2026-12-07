# Working Paths Audit — v5.0.77 Log Review & v5.0.78 Updates (iPhone 15 Pro / iOS 27.0.1)

- Date: 2026-12-07
- Log source: `kexproofv5-share-20261207-222321-014.txt` (`KexProofV5 5.0.77`, `pid=1705`, `uid=501`, `iPhone16,1` / `24A446`, `xnu-13432.2.10~2/RELEASE_ARM64_T8122`)
- Comparison baseline: `WORKING/ipsw-extract-27.0.1/kernelcache.release.iphone16.bin` vs `WORKING/ipsw-extract-27.2/kernelcache.release.iphone16.bin`

---

## 1. Findings from v5.0.77 Telemetry & 27.0.1 vs 27.2 Disassembly

1. **`vm_map_remap` (`old#2990` `0xfffffff00a8a8a14` -> `new#2995` `0xfffffff00a8f1244`, `+216B`)**:
   - Observed in `v5.0.77`: `rmSrc=(0x0,40=0x4,49=0x4,cp=0x0,cp40=0x0,ref=4->3)`.
   - `rmTarget` had already been overwritten by `lSrc` and `anonSrc` before the `rmSrc` probe ran, clearing `RESILIENT_MEDIA` (`0x400000`) on `rmTarget`; `ref=4->3` reflected `rmDst` dropping its `lSrc` reference when `rmSrcKr` (`0x0`) overwrote `rmDst` with `rmTarget`.
   - Disassembly of `27.0.1` `0xfffffff00a8a8f14..8f4c`, `0xfffffff00a8a7b88`, `0xfffffff00a8a4234`, and `0xfffffff00a8a4608` shows:
     - `vm_map_remap` sets `x4 |= 0x800` before calling `0xfffffff00a8a7b88`, which skips the `RLIMIT_AS` check in `0xfffffff00a8a483c` (`tst w3, #0x1800`) and sets `w21 = 1` in `0xfffffff00a8a4264` (`0x830 < 0x2000`).
     - In `0xfffffff00a8a4608` (`0xfffffff00a8a4630..4640` -> `0x4960`), a source range with `size >= 0x7fffc001` in a non-kernel `pmap` returns `KERN_NO_SPACE (3)` after `vm_map_remap` (`0xfffffff00a8a8d48`) has already moved overwritten destination entries onto `[sp+0x70]`.
     - In `27.0.1` (`0xfffffff00a8a8f34..8f4c`), a non-zero return from `0xfffffff00a8a7b88` frees the source `vm_map_copy` and exits without releasing `[sp+0x70]`, whereas `27.2` (`0xfffffff00a8f1798..1920`) frees `[sp+0x70]` when `VM_FLAGS_OVERWRITE` is active.

2. **`IOSurfaceRoot` (`Phase 1C`, `old#799` `0xfffffff00a0253c0`, `old#801` `0xfffffff00a0255c0`, `stop()` `0xfffffff00a02a5ac`)**:
   - Observed in `v5.0.77`: `race24=(ok=24,nr=0,inv=0,oth=0:0x0,last=0x0,rx=0,postRx=0)`.
   - The `race24` worker invoked `sel=14`/`sel=15` on `srConn` (which had not bound `bSid` via `sel=4`) rather than on `rConn` (which bound `bSid` and registered `sel=17`).

3. **`IOGPUFamily` (`IOGPU sched_race`, `old#1040` `0xfffffff009d50580` -> `new#1040` `0xfffffff009d99470`)**:
   - Observed in `v5.0.77`: `cls=(ok=6,inv=0,err=0:0x0), del=(ok=0,inv=0,err=6:0xe00002c2)`.
   - On all `6` odd iterations (`sri & 1`), `(sri & 3)` is `1` or `3`, so the `if ((sri & 3) == 2) usleep(1)` branch on the `sel=7` thread never executed and `sel=7` consistently ran before the worker thread entered `sel=25`.

---

## 2. Changes Implemented in v5.0.78

- `Sources/KPKernelMitigationProbeModule.m`:
  - `Phase 3C` (`vm_remap_ovw_perm`): added a dedicated, uncorrupted `RESILIENT_MEDIA (0x40)` source mapping `rmFresh` for `rmSrc`, and added `rmBig` (`0x80000000` sparse untouched `vm_allocate` source overwritten onto `rmBigDst` whose head pages are backed by `lSrc`) to measure `helper_4608` `KERN_NO_SPACE (3)` overwrite-list `ref_count` retention (`rmBigRefPre -> rmBigRefPost`).
- `Sources/KPIOSurfaceIOFBProbeModule.m`:
  - `Phase 1C` (`race24`): bound `bSid` on `srConn` via `sel=4` and added `sel=14`/`sel=15` calls on `rConn` inside the `race24` transition worker.
- `Sources/KPIOKitSelectorAuditModule.m`:
  - `IOGPU sched_race`: balanced thread scheduling delay using `((sri >> 1) & 1)` on the `sel=7` thread vs `(sri & 3) == 0 || (sri & 3) == 1` on the `sel=25` thread so `sel=25` overlaps `sel=7` + `IOServiceClose` on odd iterations.
- `control` & `Resources/Info.plist`:
  - Bumped version `5.0.77` (`77`) -> `5.0.78` (`78`).
