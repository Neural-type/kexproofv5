# Working Paths Audit — v5.0.74 Log Review & v5.0.75 Updates (iPhone 15 Pro / iOS 27.0.1)

- Date: 2026-12-07
- Log source: `kexproofv5-share-20261207-192346-415.txt` (`KexProofV5 5.0.74`, `iPhone16,1` / `24A446`, `xnu-13432.2.10~2/RELEASE_ARM64_T8122`)
- Comparison baseline: local `27.0.1` (`kernelcache.release.iphone16.bin`) vs `27.2` binary function diffs (`WORKING/DIFF27-FULL-KEXTS.md`, `WORKING/diff27/`)

---

## 1. Findings from v5.0.74 Telemetry & 27.0.1 vs 27.2 Disassembly

1. **`vm_map_remap` (`old#2990` `0xfffffff00a8a8a14` -> `new#2995` `0xfffffff00a8f1244`, `+216B`)**:
   - Observed in `v5.0.74`: `vm_remap_ovw_perm: perm=(alloc=0x4,ovw=0xdead,ref=3->0) rlim=(rc=-1/22,ovw=0xdead,ref->3) tmpfs=(apfs)`.
   - Disassembly check (`0xfffffff00a8a8f30..8f4c`, helper `0xfffffff00a8a7b88`): when `0xfffffff00a8a7b88` fails with `VM_FLAGS_OVERWRITE (0x4000)` active, the `27.0.1` exit path skips releasing the temporary entry at `[sp+0x70]` (which holds an extra object/submap reference added at `0xfffffff00a8a3f64` -> `0xfffffff00a907e30`).
   - Why `v5.0.74` returned early before entering the target cleanup branch:
     - `VM_FLAGS_PERMANENT` constant was passed as `0x10000` instead of `0x100000` (which is still rejected on `vm_allocate` with `KERN_INVALID_ARGUMENT = 0x4`).
     - `setrlimit(RLIMIT_AS)` failed (`rc=-1/22`), and flag `0x800` / `VM_FLAGS_OVERWRITE` skips the `RLIMIT_AS` branch at `0xfffffff00a8a483c`.
     - Disassembly of `0xfffffff00a8a8e4c` + `0xfffffff00a8a43a4` shows an executable reachable condition from app space: calling `vm_remap` with `VM_FLAGS_RESILIENT_MEDIA (0x40)` and `copy=TRUE` on an untouched `vm_allocate` page (`vme_object == NULL`) sets entry bit `22` (`0x400000`); faulting that target region binds an anonymous `vm_object` (`[obj+0x75] & 0x10 == 0`), causing a subsequent `vm_remap(..., VM_FLAGS_FIXED | 0x4000)` overwrite into that target to return `4` inside `0xfffffff00a8a7b88` (`0xfffffff00a8a450c`).
   - Also verified `VM_FLAGS_RESILIENT_CODESIGN (0x20)` target overwrite path (`resCS`).

2. **`IOSurfaceRoot` Teardown / Notification Concurrency (`old#799` `0xfffffff00a0253c0`, `old#802` `0xfffffff00a025634`, `old#945` `0xfffffff00a02a5ac`)**:
   - Observed in `v5.0.74`: `race8=(ok=5,nr=0,oth=3:0x10000003,last=0x0,rx=0,postRx=0)`.
   - `27.0.1` `stop()` omits the `[uc+0xf1]` gate and removes nodes at the end (`0x2a65c`).
   - `oth=3:0x10000003` (`MACH_SEND_INVALID_DEST`) happened because `io->serviceClose(rConn)` dropped the process's sole local Mach send right before the worker block dispatched external method `sel=17`.

3. **`IOMobileFramebuffer` / `IOMobileGraphicsFamily-DCP` (`old#120` `0xfffffff009e62b24` -> `new#120` `0xfffffff009eabdf8`)**:
   - Observed in `v5.0.74`: `IOFB sel85=[0x16=(0xe00002c7,sh=0xe00002bc),...,0x3a=(0xe00002bc,sh=0xe00002bc)]`.
   - Disassembly confirmed `27.0.1` already checks `block_size` (`cmp x26, x10; b.lo 0xe00002bc`), matching `sh=0xe00002bc` in device telemetry; the `+192B` `27.2` change only adds `IOLog` diagnostics.

4. **`tmpfs` / `apfs` Boundary (`old#13` `0xfffffff00a780964`)**:
   - Disassembly shows `cmp x8, x28; b.hs` already present at `0xfffffff00a780d28` in `27.0.1`, and `statfs` in app container resolves to `apfs` (`tmpfs=(apfs)`).

5. **Multicast Socket Membership (`IGMP` / `in_mcast` / `MLD6`: `old#8199` `0xfffffff00ab501d0`, `old#8280` `0xfffffff00ab61de4`, `old#9648` `0xfffffff00ac499c8`)**:
   - Observed in `v5.0.74`: `mcast=[v4=0(0)/0(0),v6=0(0)/0(0)]`, confirming multicast join/drop succeeds from `uid=501`.
   - `27.2` adds `inm_in_dtle` (`[+0x51]`) and `inm_dtlecnt` (`[+0x74]` / `[+0x84]`) bounds checks plus state guards (`[+0x18] & 1`).

6. **Other Verified Open `27.0.1` vs `27.2` Diffs Noted for Future Instrumentation**:
   - `IOGPUFamily old#1040` (`0xfffffff009d50580`): iterates `[x20+0x15c]` without locking `[x20+0x1a8]`.
   - `AppleM2ScalerCSCDriver old#958` (`0xfffffff008f5354c`, `arenaReturnPage`): deferred flush guard at `[x20+0x534]`.

---

## 2. Changes Implemented in v5.0.75

- `Sources/KPIOSurfaceIOFBProbeModule.m`:
  - Upgraded `race8` -> `race24` in `IOSurfaceRoot notify(sel17/18)`: retains an extra send right (`mach_port_mod_refs(..., MACH_PORT_RIGHT_SEND, 1)`) so `IOServiceClose` executes kernel teardown without first invalidating the local port name (`0x10000003`), synchronizes caller and worker with an `<stdatomic.h>` `gate` plus `0..3us` stagger, releases the retained send right after `dispatch_group_wait`, tracks `raceInvDest`, and drains `24` initial/post messages (`rx`/`postRx`).
- `Sources/KPKernelMitigationProbeModule.m`:
  - `Phase 3C` (`vm_remap_ovw_perm`): fixed `VM_FLAGS_PERMANENT` constant to `0x100000` (`vm_allocate` + `vm_deallocate`); added `resMed` (`vm_remap` with `VM_FLAGS_RESILIENT_MEDIA` `0x40` + `copy=TRUE` on untouched page -> fault -> 16x `VM_FLAGS_FIXED | 0x4000` measuring `refPre -> refRm1 -> refRm16` on `IOSurface` source and `anonRefPre -> anonRef1 -> anonRef16` on touched anonymous source) and `resCS` (`0x20`) target overwrite checks.
  - `Phase 3D` (`necp_ep` `mcast`): added IPv4 `IP_ADD_SOURCE_MEMBERSHIP` / `IP_DROP_SOURCE_MEMBERSHIP` (`mc4SrcOk`), IPv6 `MCAST_JOIN_GROUP` / `MCAST_LEAVE_GROUP` on `lo0` (`mc6GrpOk`), and 16x IPv4/IPv6 multicast join/close churn (`mc4ChurnOk`, `mc6ChurnOk`).
- `control` & `Resources/Info.plist`: bumped version `5.0.74` (`74`) -> `5.0.75` (`75`).
