# Working Paths Audit — v5.0.97 Log Review & v5.0.98 Updates (iPhone 15 Pro / iOS 27.0.1)

- Date: 2026-12-08
- Log source: `kexproofv5-share-20261208-232017-936.txt` (`KexProofV5 5.0.97`, `pid=2886`, `uid=501`, `iPhone16,1` / `24A446`, `xnu-13432.2.10~2/RELEASE_ARM64_T8122`)
- Comparison baseline: `blacktop/ipsw-diffs` (`27.0` -> `27.0.1` -> `27.2` -> `27.2.1` -> `27.3`)

---

## 1. Findings from v5.0.97 Telemetry

1. **`IOSurfaceRoot` (`sel[35]` & `race24`)**:
   - Observed in `v5.0.97`: `race=10/0/8:0xe00002c2(lu=10:0xe00002c2,ko=10,sync=0/0)`.
   - Every iteration where `sel[4]` succeeded (`10/18`), `sel[35]` also completed cleanly before `IOServiceClose` (`10..200` us was outside the `<5` us teardown window measured in `race24`: `slots=[5/1/0,2/4/0,1/5/0,0/6/0,0/6/0,0/6/0]`).
   - `v5.0.98` tightens `sel[35]` race delays to `{0, 1, 2, 3, 5, 10}` us over `24` iterations, skips `sel[35]` when `sel[4]` fails, and logs per-slot `(ok, inv, oth)` plus `IOSurfaceCreate` null count (`cn`).

2. **`IOGPU` (`ev36_race`)**:
   - Observed in `v5.0.97`: `ev36_race=(sig=6/nz=0:0x0,wCls=6/nz=6:0x2,wDea=6/nz=6:0xa,wLive=1:0x2)`.
   - Closing the `IOSurfaceRoot` client (`wCls`) left `WaitForEvent(val=10)` returning `0x2` (same as `wLive` `val=10`), whereas deallocating the Mach port (`wDea`) immediately yielded `0xa`.
   - `v5.0.98` adds `sw` (`WaitForEvent(10)` + `SignalEvent(10)` in the same command buffer raced against close/dealloc at `0..20` us) and `w0` (`WaitForEvent(0)` close/dealloc).

3. **`AppleM2ScalerCSCDriver` (`sel[1]` / `sel[6]` & `IOSA CommApi`)**:
   - Observed in `v5.0.97`: `sel[0..10]` sweep returned `0xe00002c2`/`0xe00002c7` for scalar/null-struct shapes; `IOSA CommApi` returned `EX(NSInvalidArgumentException)` for `@{@"0": d64}`, `0xe00002c2` for array-of-`NSData`, and `0x0` for empty `{}` / `[]`.
   - `v5.0.98` probes `sel[1]` (`432`B in) with `{4, 8, 64, 432, 664}`B `structOut`, `sel[6]` (`4008`B in) with `u32[0]=1` + `64`B `structOut`, and `IOSA Comm` dictionary key variants (`@0`, `In`/`Out`, `Data`/`Type`/`Size`).

4. **`NECP` (`necp_client_action` `post4`)**:
   - Observed in `v5.0.97`: `vals=(t7=0xc3,t8=0x100000000,t103=0)`, `ag=[t6=-1(50),t12=-1(22),t13=-1(22),t14=-1(22),t15=-1(22),t20=-1(1)]`.
   - `v5.0.98` sweeps `necp_client_action` `3..35` with raw `agentUuid`-prefilled `{16, 24, 32, 64}`B buffers on connected `cid2` to detect non-`EINVAL`/`ENOTSUP`/`EPERM`/`ENOENT`/`ENETDOWN` handlers.

---

## 2. Changes Implemented in v5.0.98

- `Sources/KPIOSurfaceIOFBProbeModule.m`:
  - Tightened `sel[35]` close-race window to `{0, 1, 2, 3, 5, 10}` us over `24` runs with per-slot counters (`slots=[...]`), `cn` tracking, and `sel[4]` pre-check.
- `Sources/KPIOKitSelectorAuditModule.m`:
  - Extended `IOGPU` `ev36_race` with `sw` (`WaitForEvent` + `SignalEvent` race) and `w0` (`val=0` close/dealloc).
  - Probed `M2Scaler` `sel[1]` (`structOut` `4..664`B), `sel[6]` (`u32[0]=1` + `structOut`), and `IOSA Comm` structured keys (`dNum`, `dInOut`, `dData`).
- `Sources/KPKernelMitigationProbeModule.m`:
  - Added raw `agentUuid`-prefilled `16..64`B `necp_client_action` `3..35` sweep on connected `cid2`.
- `control` & `Resources/Info.plist`:
  - Bumped version `5.0.97` (`97`) -> `5.0.98` (`98`).
