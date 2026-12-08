# Working Paths Audit — v5.0.93 Crash Triage & v5.0.94 Fix (iPhone 15 Pro / iOS 27.0.1)

- Date: 2026-12-08
- Crash logs pulled via USB (`pymobiledevice3`):
  - `KexProofV5-2026-12-08-220347.ips` (`5.0.93` build `93`)
  - `KexProofV5-2026-12-08-220526.ips` (`5.0.93` build `93`)
  - `KexProofV5-2026-12-08-220533.ips` (`5.0.93` build `93`)
- Device: `iPhone16,1`, `iOS 27.0.1` (`24A446`)

---

## 1. Crash Root Cause (v5.0.93)

- Faulting queue: `com.stealth.kexproofv5.audit`
- Exception: `EXC_GUARD` (`GUARD_TYPE_MACH_PORT`, `INVALID_OPTIONS`, `codes: 0x0000000009c00000, 0x8000010500000011`, `INVALID_OPTIONS on mach port 0`).
- Call stack: `mach_msg2_trap` <- `mach_msg` <- `KexProofV5 + 0x2911c` (immediately after `0x290ec` loading `msgh_id = 0x4b5035`).
- Source site: `Sources/KPIOSurfaceIOFBProbeModule.m` `sel[35]` probe (`mach_msg(&pingHdr, MACH_SEND_MSG | MACH_SEND_TIMEOUT, ...)` to `evOut0` with `timeout = 0`).
- Because `KPIOSurfaceIOFBProbeModule` executes before `KPIOKitSelectorAuditModule` and `KPKernelMitigationProbeModule`, the `EXC_GUARD` termination prevented `v5.0.93` from emitting telemetry for `sel[35]` port lifecycle/race, `MTLResidencySet` `evictsImmediately`/`sel[42]`, `IOGPU` `mapRace24`, `M2Scaler` `sel[4]->sel[1]` & `CommApi`, `pfPunch`, and `necp_hi`.

---

## 2. Changes Implemented in v5.0.94

- `Sources/KPIOSurfaceIOFBProbeModule.m`:
  - Removed the raw `mach_msg` send on `sel[35]` `evOut0` (`0x4b5035`) that triggered `EXC_GUARD` `INVALID_OPTIONS`.
  - Replaced it with read-only `dlsym(RTLD_DEFAULT, "mach_port_kernel_object")` (`koKr`, `koType`, `koAddr`) alongside `mach_port_get_attributes(MACH_PORT_LIMITS_INFO)`.
  - Added live `KPLog` breadcrumbs before `sel[35]` metadata/lifecycle and `sel[35]` close race.
- `Sources/KPIOKitSelectorAuditModule.m`:
  - Added live `KPLog` breadcrumbs before `MTLResidencySet` `evictsImmediately`, `IOGPU` `mapRace24`, and `IOSA` `CommApi` sweep.
- `Sources/KPXPCDaemonProbeModule.m`:
  - Added `fh+docid_2` and `fh+docid_4` to `permStorageOpenForHandle` to bracket `docid=3` (`GSLibraryErrorDomain` error `6`).
- `Sources/KPKernelMitigationProbeModule.m`:
  - Added live `KPLog` breadcrumb before `fileSnapPunchHole` `pfPunch`.
- `control` & `Resources/Info.plist`:
  - Bumped version `5.0.93` (`93`) -> `5.0.94` (`94`).
