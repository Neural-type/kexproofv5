# Working Paths Audit — v5.0.95 Log Review & v5.0.96 Updates (iPhone 15 Pro / iOS 27.0.1)

- Date: 2026-12-08
- Log source: `kexproofv5-share-20261208-225527-339.txt` (`KexProofV5 5.0.95`, `pid=2771`, `uid=501`, `iPhone16,1` / `24A446`, `xnu-13432.2.10~2/RELEASE_ARM64_T8122`)
- Comparison baseline: `blacktop/ipsw-diffs` (`27.0` -> `27.0.1` -> `27.2` -> `27.2.1` -> `27.3`)

---

## 1. Findings from v5.0.95 Telemetry

1. **`IOSurfaceRoot` (`sel[35]` & `sel[36]` & `race24`)**:
   - Observed in `v5.0.95`: `c35=(lu=0x0,call=0x0,p=0x1427b,life=0x10000->0x10000->0x10000,rc=1)` and `s36=(kr=0x0,p=0x143f3,id=0x112308038,life=0x10000->0x10000,rc=1,ko=0x0:t=27)`.
   - Both `sel[35]` (`p=0x1427b`) and `sel[36]` (`p=0x143f3`, `id=0x112308038`) returned live `type=27` kernel-object send rights (`0x10000`) that stayed `0x10000` (`rc=1`) after `CFRelease(surf)` and `IOServiceClose(conn)`.
   - `sel[35]` `race=0/0/18:0xe00002c2` still closed within `0..5` us before `sel[35]` entered; `v5.0.96` expands the close delay window to `10..200` us and logs `sel[4]` success count (`lu`) plus a synchronous `sel[4]->sel[35]` baseline on `evSyncConn`.
   - `race24` recorded `ok=16, inv=13, oth=7:0xfffffecc@11`, reproducing `MIG_SERVER_DIED` across slots `0..5`.

2. **`IOGPU` (`ev36_race` & `sched_race`)**:
   - Observed in `v5.0.95`: `ev36_race=(ok=12,nz=0:0x0)` (with `cmd_id=3` `SignalEvent`) and `mapRace=(ok=24,err=0:0x0,s9=0:0x0,nzSt=9:0xa)`.
   - `v5.0.96` splits `ev36_race` across `cmd_id=3` (`SignalEvent`) and `cmd_id=4` (`WaitForEvent`) with `0..80` us stagger.

3. **`AppleM2ScalerCSCDriver` (`sel[1]` 432B descriptor)**:
   - Observed in `v5.0.95`: `s1(432=0xe00002f0,...,offs=[none])` returned `0xe00002f0` (`kIOReturnNotFound`) across single-offset `liveSid` scans because `sel[1]` looks up both a source and destination `IOSurfaceID`.
   - `v5.0.96` scans `(liveSid, dstS1Id)` pairs across strides `{4, 8, 12, 16, 20, 24, 32, 48, 64}` plus a full `432`B `liveSid` fill baseline.

4. **`GenerationalStorage` (`revisiond`) & `NECP` (`post4`)**:
   - `NSXPC(nil-open /etc/hosts)` and `NSXPC(nil-open /private/var/db/timezone/zoneinfo/UTC)` returned `GSLibraryErrorDomain error 1 (Instance id 0/1 does not exist)`, confirming `permOpen(num=nil, err=none)` did not allocate a storage instance.
   - `necp_ep` `post4` returned `123` bytes containing outer TLV `11:118` and inner `16:16` UUID (`cb1f85ac...`). `v5.0.96` parses the inner TLV chain inside `tag=11` and probes `necp_client_action` commands `{6, 12, 13, 14, 15, 20}` with the extracted UUID.

---

## 2. Changes Implemented in v5.0.96

- `Sources/KPIOSurfaceIOFBProbeModule.m`:
  - Widened `sel[35]` close-race delay window to `{10, 20, 40, 80, 120, 200}` us, tracked `sel[4]` bind count (`evLuOk`), and added `evSyncConn` baseline verification.
- `Sources/KPIOKitSelectorAuditModule.m`:
  - Extended `IOGPU` `ev36_race` to compare `cmd_id=3` (`SignalEvent`) vs `cmd_id=4` (`WaitForEvent`) across `0..80` us.
  - Extended `M2Scaler` `sel[1]` scan to dual-surface `(srcSid, dstSid)` pairs across strides `4..64` and a full-buffer `liveSid` fill check.
- `Sources/KPKernelMitigationProbeModule.m`:
  - Added inner TLV parser for `necp` `post4` (`tag=11`, `118`B) and probed `necp_client_action` `{6, 12, 13, 14, 15, 20}` with the extracted `tag=16` UUID.
- `control` & `Resources/Info.plist`:
  - Bumped version `5.0.95` (`95`) -> `5.0.96` (`96`).
