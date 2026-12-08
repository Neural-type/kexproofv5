# Working Paths Audit — v5.0.90 Crash Triage & v5.0.91 Fix (iPhone 15 Pro / iOS 27.0.1)

- Date: 2026-12-08
- Crash logs pulled via USB (`pymobiledevice3`):
  - `KexProofV5-2026-12-08-200342.ips` (`pid=2575`, `5.0.90` build `90`)
  - `KexProofV5-2026-12-08-200347.ips` (`pid=2579`, `5.0.90` build `90`)
  - `KexProofV5-2026-12-08-200354.ips` (`pid=2581`, `5.0.90` build `90`)
- Device: `iPhone16,1`, `iOS 27.0.1` (`24A446`)

---

## 1. Crash Root Cause (v5.0.90)

- Faulting queue: `com.stealth.kexproofv5.audit`
- Exception: `EXC_BAD_ACCESS` (`SIGSEGV`, `KERN_INVALID_ADDRESS` inside `libobjc.A.dylib` `objc_retain + 16`), called from `KexProofV5 + 0x5067c` (`lr - base = 329340`).
- Register and instruction analysis (`0x50654..0x5067c` in `KexProofV5`):
  - `x19` = `deleteImportCookieDataForVolumeAtURL:`, `x20` = `storeImportCookieData:forVolumeURL:error:`.
  - `0x50654` zeroed `[sp, #0x820]` (`NSError *ckErr = nil;`) and `0x50658` passed `&ckErr` in `x4` to `objc_msgSend(mgr3, storeImportCookieData:forVolumeURL:error:, ckData, xpcURL, &ckErr)`.
  - On return, `0x50674` loaded `*(&ckErr)` from `[sp, #0x820]` and `0x50678` called `objc_retain`, faulting on the `isa` dereference of the returned `NSError *` (`x0` held a dangling/invalid pointer written by `GSStorageManager`).
- Because `KPXPCDaemonProbeModule` executes before `KPIOSurfaceIOFBProbeModule`, `KPIOKitSelectorAuditModule`, and `KPKernelMitigationProbeModule`, `Run All Probes` terminated before emitting `v5.0.90` telemetry for `sel[35]` refs, `MTLResidencySet` queue attach, `M2Scaler` sub-16B guard, `AppleKeyStore` `uc5..8` / mixed shapes, `fileSnapTruncZeroCopy`, and `necp` `lo0`.

---

## 2. Changes Implemented in v5.0.91

- `Sources/KPXPCDaemonProbeModule.m`:
  - Reverted the `error:` out-parameter in `GSStorageManager -storeImportCookieData:forVolumeURL:error:` from `&ckErr` to `NULL` so ARC `objc_retain` is not invoked on the invalid/dangling pointer written by `GenerationalStorage`.
  - Added a `NULL`-error check on `/private/var/mobile` (`volRootURL`) alongside `xpcURL` and used `BOOL` return signature for `deleteImportCookieDataForVolumeAtURL:`.
- `control` & `Resources/Info.plist`:
  - Bumped version `5.0.90` (`90`) -> `5.0.91` (`91`).
