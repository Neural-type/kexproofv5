# Working Paths Audit — v5.0.79 Log Review & v5.0.80 Updates (iPhone 15 Pro / iOS 27.0.1)

- Date: 2026-12-08
- Log source: `kexproofv5-share-20261208-135128-366.txt` (`KexProofV5 5.0.79`, `pid=2069`, `uid=501`, `iPhone16,1` / `24A446`, `xnu-13432.2.10~2/RELEASE_ARM64_T8122`)
- Comparison baseline: `WORKING/ipsw-extract-27.0.1/kernelcache.release.iphone16.bin` vs `WORKING/ipsw-extract-27.2/kernelcache.release.iphone16.bin`

---

## 1. Findings from v5.0.79 Telemetry & Static Verification

1. **`vm_map_remap` (`old#2990` `0xfffffff00a8a8a14` -> `new#2995` `0xfffffff00a8f1244`)**:
   - Observed in `v5.0.79`: `rmBig=(ak=0x0,ovw=0x0,ref=4->3)` and `resCS=(mk=0x0,ovw=0x0,cp=0x0,prot=0x2,cpOvw=0x0)`.
   - Disassembly of `helper_4608` (`0xfffffff00a8a4608`), `helper_4234` (`0xfffffff00a8a4234`), `helper_7b88` (`0xfffffff00a8a7b88`), and `fn_3f64` (`0xfffffff00a8a3f64`) -> `fn_907e30` (`0xfffffff00a907e30`) confirms:
     - `helper_4608` skips `RLIMIT_AS` (`0x483c`: `tst w3, #0x1800`) and restricts the `0x7fffc001` `KERN_NO_SPACE (3)` exit (`0x462c`) to `pmap == kernel_pmap`, explaining why `rmBig` (`0x80000000`) returned `0x0`.
     - When `VM_FLAGS_OVERWRITE (0x4000)` is active, `fn_3f64` calls `fn_907e30` to extract the overwritten destination entry/object onto stack slot `[sp+0x70]`. If `helper_7b88` -> `helper_4234` then returns non-zero (`KERN_PROTECTION_FAILURE (2)` or `KERN_INVALID_ARGUMENT (4)`), `27.0.1` (`0x8f30..8f4c`) exits without cleaning `[sp+0x70]`, whereas `27.2` (`0x1798..1920`) disposes `[sp+0x70]` and releases `[sp+0x88]` (`vm_object_deallocate`).
     - In `v5.0.79`, `resCS` created `rcsCpTarget` with `vm_remap(..., 0x20)` which clamped `cur_protection` and `max_protection` to `VM_PROT_READ (1)` (`0x8e24..8e48`), so `rcsCpOvwKr` returned `0x0` instead of hitting `helper_4234` `0x45bc..45ec` (`KERN_PROTECTION_FAILURE (2)` on `RESILIENT_CODESIGN` with `(prot & 6) || (max_prot & 6)`).

2. **`IOSurfaceRoot` (`Phase 1C`, `old#799`/`old#802`/`stop()`)**:
   - Observed in `v5.0.79`: `race24=(ok=24,nr=0,inv=0,oth=0:0x0,last=0x0,rx=0,postRx=0)` and `postClose=(cls=0x0,lu=0x10000003,add=0x10000003,rx=0)`.
   - `IOServiceClose` destroys the MIG port right immediately (`0x10000003` sequentially), while in `race24` a single-surface `rConn` completed `stop()` faster than `sel=17`'s dispatch latency (`ok=24` before `#802`).

3. **`IOGPUFamily` (`IOGPU sched_race` & `spill_iso`)**:
   - Observed in `v5.0.79`: `del=(ok=4,burst=4,inv=0,err=4:0xe00002c2,post=0x10000003)` and `spill_iso=[spill_w10_wrap=0x0(st=0x0/0x3,tail=0x58), spill_w1_wrap=0x0(st=0x0/0x3,tail=0x58)]`.
   - `AGXChannel::allocateSpillBufferData` (`old#425` -> `new#426`) discriminating inputs (`field_2c = 0x40000000`, `field_30 = 0x7fffff80`) and broader `sched_race` delay steps (`0..40 us`) were not yet covered.

4. **`necp_set_socket_resolver_signature_from_parameters` (`old#7399` -> `new#7407`) & `AudioConverterNew`**:
   - Disassembly of `new#7407` (`0xfffffff00ab06468`) confirms `0xcb` TLV parsing and replacement of `[socket + 0x208]` (`so_resolver_signature`) when re-binding a socket's NECP client UUID.
   - `AudioConverterNew(->PCM)` returned `0` for `AC3`, `EAC3`, and `AAC`; `AudioConverterFillComplexBuffer` was not yet executed to observe `AC3` decode behavior.

---

## 2. Changes Implemented in v5.0.80

- `Sources/KPKernelMitigationProbeModule.m`:
  - `Phase 3C` (`vm_remap_ovw_perm`): added `txt` (`R-X` `__TEXT` page) and `mm` (`mmap(..., PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_RESILIENT_CODESIGN)`) overwrite checks (`copy=FALSE` and `copy=TRUE`) onto an `IOSurface`-backed `txtDst` mapping (`lSrc`), measuring return codes and `lSrc` `ref_count` (`txtRefPre -> txtRefPost`).
  - `Phase 3D` (`necp`): added `SO_NECP_CLIENTUUID` re-bind across two `0xcb` clients (`cid` -> `cid2`) on the connected TCP socket.
- `Sources/KPIOSurfaceIOFBProbeModule.m`:
  - `Phase 1C` (`race24`): pre-populated each `rConn` with `16` distinct `IOSurface` bindings (`sel=4`) and `16` notify registrations (`sel=17`) to widen `stop()` teardown duration, swept `sel=17` worker delay across `{0, 2, 5, 10, 20, 40}` us, and added `4` replacement `IOSurfaceRoot` UC opens after join.
- `Sources/KPIOKitSelectorAuditModule.m`:
  - Expanded `IOGPU spill_iso` with `spill_f2c_40m` (`f28=15, f2c=0x40000000, cnt15=0x10d`) and `spill_f30_wrap` (`f28=15, f30=0x7fffff80, cnt15=0x100`).
  - Swept `IOGPU sched_race` worker delays across `{0, 2, 5, 10, 20, 40}` us.
- `Sources/KPAudioCompressionProbeModule.m`:
  - Added bounded `AudioConverterFillComplexBuffer` probe (`KPAC3InputDataProc`, 1 synthetic `AC3` frame -> `PCM`).
- `control` & `Resources/Info.plist`:
  - Bumped version `5.0.79` (`79`) -> `5.0.80` (`80`).
