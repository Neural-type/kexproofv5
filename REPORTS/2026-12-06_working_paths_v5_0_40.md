# KexProofV5 v5.0.40 — Offline 27.0.1→27.2 Analysis & Boundary Probes

Date: 2026-12-06  
Target Baseline: iPhone 15 Pro (`iOS 27.0.1` / `24A446` / `xnu-13432.2.10~2`), host-resident `WORKING\ipsw-extract-27.0.1\kernelcache.release.iphone16.bin` (73 MB kept on host only, not bundled into `KexProofV5/Resources`).

## 1. Offline Diff & Disassembly Findings (27.0.1 vs 27.2)

### 1.1 IOSurface (`IOSurfaceRootUserClient` & `IOSurface` Notifications)
- **Async Notification Lifecycle**:
  - `IOSurfaceRootUserClient` `sel=17` (`fn=883`, `structIn=24`, `qwords[2]=1`) requires a valid `asyncWakePort` (`[args+0x10]`) and tail-calls `fn=799` (`add_registration`). `fn=974` provides an equivalent wrapper (`x3=uc; x0=[uc+0xe8]; b fn=799`).
  - `sel=18` (`fn=884`, `structIn=24`) and `fn=975` call `fn=800` (`remove_registration`).
  - `fn=801` dispatches Mach notifications via `0xfffffff00a02f218 -> 0xfffffff00a02eb9c -> 0xfffffff00a03933c -> 0xfffffff00af65b88` (`notify_send`).
- **27.0.1 vs 27.2 Close Guard**:
  - On `27.0.1`, `fn=945` (`clientClose`) clears `[uc+0xf0]` and runs cleanup before calling `fn=802`, without setting `[uc+0xf1] = 1`.
  - On `27.2`, `fn=802` sets `[uc+0xf1] = 1` under the `[IOSurfaceRoot+0x150]` lock, `fn=945` calls `fn=802` first, and `fn=799` checks `[uc+0xf1] & 1` and returns `0xe00002d8` (`kIOReturnNotReady`).

### 1.2 AppleM2ScalerCSCDriver / IOSurfaceAccelerator
- **Direct UserClient Pointer-Taking Traps (`kernelcache.release.iphone16.bin`)**:
  - Prior `5.0.39` selector sweeps rejected `sel=7, 8, 9` because those selectors validate **64-bit userspace buffer pointers** inside `structIn` via `IOMemoryDescriptor::withAddressRange` rather than scalar/surface IDs:
    - `sel=7` (`GetHistogram`): 8-byte `structIn` containing `ptrHistBuf`, mapped for `[uc+0x148]` bytes.
    - `sel=8` (`GetDiag`): 8-byte `structIn` containing `ptrDiagBuf`, mapped for `(w8 + w9) * 0x7c + 0x20` bytes (debug-gated in `27.3`).
    - `sel=9`: 16-byte `structIn` `{ ptrIn432, ptrOut24 }` (432-byte input struct, 24-byte output struct).
    - `sel=4` (`SetCustomFilter`): 32-byte `structIn` validating `{ f0, hTaps, hPhases, mode, vTaps, vPhases, coeffPtr }` and reading `(hTaps * hPhases + vTaps * vPhases) * 2` bytes from `coeffPtr`.
    - `sel=10`: 24-byte `structIn` writing `idx < 4` to `[uc+0x160]` and `{ q1, q2 }` to `[uc+0x168..0x178]` (consumed by `sel=1` and `sel=9`).
    - `sel=11`: 664-byte `structOut` capability structure.
- **Framework Safety**:
  - Direct framework calls (`IOSurfaceAcceleratorGetDiag`, `IOSurfaceAcceleratorSetProperties`, `IOSurfaceAcceleratorGetHistogram`) remain **presence-checked only (`dlsym`)** because unverified C wrapper prototypes corrupted `_xzm_xzone_malloc_freelist_outlined` in `v5.0.38`.
  - `HCU API` (`0xfffffff009036480..0xfffffff009036a78`, `0xfffffff009077e80`) and `CommApi` string tables were verified in both `27.0.1` and `27.2`.

### 1.3 XNU VM (`27.0.1` vs `27.2`)
- Key `com.apple.kernel` diff targets:
  - `2838->2841` (`memory_object.c`, `+512B`)
  - `2850->2853` (`vm_fault()`, `+112B`)
  - `2861->2865` (`vm_fault_page()`, `-948B`, removed `"External objects are not implemented for CoW."`)
  - `2954->2959` (`vm_map.c`)
  - `11955/11969/11997/20509` (`ubc_subr.c`)

## 2. Changes Implemented in v5.0.40

- **`Sources/KPSoftSymbols.h`**:
  - Added `KPIOConnectCallAsyncMethodFn` (`IOConnectCallAsyncMethod`) and `KPIOConnectCallAsyncStructMethodFn` (`IOConnectCallAsyncStructMethod`) to `KPIOKitAPI` and loaded them via `dlsym`.
- **`Sources/KPIOSurfaceIOFBProbeModule.m`**:
  - Added **Phase 1C (`IOSurfaceRoot notify(sel17/18)`)**: verifies `nullWake` on `sel=17`, registers `wakePort` + `nRef[2]` via `IOConnectCallAsyncStructMethod`, tests duplicate registration, drives `IOSurfaceIncrementUseCount`/`DecrementUseCount` and `IOSurfaceSetPurgeable` transitions while draining `wakePort` via `mach_msg`, verifies `sel=18` removal and duplicate removal, and checks clean `serviceClose` lifecycle isolation on a second connection `srConnB`.
- **`Sources/KPIOKitSelectorAuditModule.m`**:
  - Added **`M2Scaler ptrTraps`**: dumps first 24 non-zero u32 words from `sel=11` (`caps32`), tests `sel=10` (`idx=0` vs `idx=4`), `sel=9` zeroed + populated geometry `{64x64}`, `sel=8` (64 KiB `diagBuf`), `sel=7` (16 KiB `histBuf`), `sel=4` (32B custom filter with 2048B `int16_t` buffer), and `CommApi` extra shapes (`d0`, `aData`, `dEmpty`, `aEmpty`).
- **`Sources/KPKernelMitigationProbeModule.m`**:
  - Added **Phase 2C.8** VM/vnode_pager boundary checks:
    - `fileSnapEvictBeforeFault`: `F_NOCACHE` `MAP_PRIVATE` -> `ftruncate(0)` + `fsync` + `msync(MS_INVALIDATE)` + `madvise(MADV_DONTNEED)` before fault -> `unlink` -> 4x `0xEE` fill files -> `pipe()` (`copyin`) + `vm_read_overwrite`.
    - `fileSnapTruncRegrow`: `F_NOCACHE` `MAP_PRIVATE` (`PROT_READ`) -> `ftruncate(0)` -> `ftruncate(2*ps)` -> `pwrite(0xDD)` -> `fsync` -> `msync(MS_INVALIDATE)` before fault -> `vm_read_overwrite` + `vm_remap(VM_INHERIT_COPY)`.
    - `fileSnapCowProtect`: `PROT_READ` `MAP_PRIVATE` + `ftruncate(0)` -> `vm_protect(RW)` vs `vm_protect(RW | VM_PROT_COPY)` -> `vm_write` (`0xCC`) + `vm_read_overwrite` + `vm_remap(VM_INHERIT_COPY)` + `mach_make_memory_entry_64(MAP_MEM_VM_COPY)`.
- **Version Metadata**:
  - Updated `Resources/Info.plist` (`CFBundleShortVersionString` = `5.0.40`, `CFBundleVersion` = `40`) and `control` (`Version: 5.0.40`).

## 3. Build & Verification Notes
- Host environment is Windows without Apple iOS SDK / Theos toolchain; compilation, codesigning, and symbol verification run on `macos-15` via `.github/workflows/arm64e.yml`.
