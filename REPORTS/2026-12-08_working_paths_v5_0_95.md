# Working Paths Audit — v5.0.94 Log Review & v5.0.95 Updates (iPhone 15 Pro / iOS 27.0.1)

- Date: 2026-12-08
- Log source: `kexproofv5-share-20261208-222820-177.txt` (`KexProofV5 5.0.94`, `pid=2729`, `uid=501`, `iPhone16,1` / `24A446`, `xnu-13432.2.10~2/RELEASE_ARM64_T8122`)
- Comparison baseline: `blacktop/ipsw-diffs` (`27.0` -> `27.0.1` -> `27.2` -> `27.2.1` -> `27.3`)

---

## 1. Findings from v5.0.94 Telemetry

1. **`IOSurfaceRoot` (`sel[35]` & `sel[36]` & `race24`)**:
   - Observed in `v5.0.94`: `sel35=(k0=0x0:0x14913/t=0x10000/r=1->1/eq=0,k1=0x0:0x10c93/t=0x10000/r=1,k2=0x0,km=0xffffffff,attr=0x11:q=0,ko=0x0:t=27/a=0x0,life=0x0->0x0->0x0,kz=0xe00002c2,race=0/0/18:0xe00002c2)`.
   - `mach_port_kernel_object` succeeded (`0x0`) on `sel[35]` port `0x14913` (`type=27`), confirming it is a live kernel object send right (`t=0x10000`), while `MACH_PORT_LIMITS_INFO` returned `0x11` (`KERN_INVALID_RIGHT`, expected on send-only rights).
   - `conn35` (`life=0x0->0x0->0x0`) and `evConn` (`race=0/0/18:0xe00002c2`) both returned `kIOReturnBadArgument` (`0xe00002c2`) because the fresh connections had not bound the `IOSurfaceID` via `sel[4]` (`lookup_surface`) prior to `sel[35]`.
   - `race24` recorded `ok=13, inv=17, oth=6:0xfffffecc@15`, confirming `MIG_SERVER_DIED` across `0..5` us close-vs-async-register slots (`postClose` remained `0x10000003`).

2. **`IOGPU` (`MTLResidencySet`, `cmd_type=6`, `mapRace24`)**:
   - Observed in `v5.0.94`: `MTLResidencySet evict: q=1 imm=1 sz=(2097152->1048576) k28=(0x0:0x7a1c1be8,0x0:0x7a1c1be9) rsels=[s42=0xe00002c9]` (`imm=1` completed cleanly with active `MTLCommandBuffer`).
   - `IOGPU cmd_type2` + `kernel_cmds`: all `18` `kc_*` kernel commands and `27` `c2_*` commands completed cleanly (`ev26` `sel[36]` returned `0x0:0x11753/id=0x10edb4028`).
   - `IOGPU mapRace24` recorded `ok=24, err=0:0x0, s9=0:0x0, nzSt=16:0xa` (completion status `0xa` on `16/24` raced `UpdateMappings`+`CopyMappings` vs `sel[9]` `delete_resource` submissions).

3. **`AppleM2ScalerCSCDriver` (`sel[1]`, `sel[4]`, `IOSA CommApi`)**:
   - Observed in `v5.0.94`: `M2Scaler s1(432=0xe00002f0,fresh=0xe00002f0,post=0xe00002f0,null=0xe00002f0,unm=0xe00002f0,nz=0)` returned `kIOReturnNotFound` (`0xe00002f0`) because the `432`B descriptor had `0` in its `IOSurfaceID` slots.
   - `IOSA CommApi` returned `0xe00002c2` for `NSArray<NSData *>` (`16..4096`B) and `0x0` for empty `dict`/`array`.

4. **Kernel (`fileSnapPunchHole`, `necp_ep`) & `GenerationalStorage` (`revisiond`)**:
   - `fileSnapPunchHole pfPunch=(rc=0/0,rem=0x0,p0=0x0:0x61,p1=0x0:0x00,pipe=16/0)`: `F_PUNCHHOLE` zeroed page `1` cleanly through unfaulted `MAP_PRIVATE` + `vm_remap(COPY=TRUE)`.
   - `necp_ep`: `post4=123(0:0b760000001010000000a7d74c705e92,tlv=[11:118])` returned a `118`-byte tag `11` TLV payload after TCP `connect()`.
   - `revisiond`: `permOpen(fh+docid_1..5,10)` returned `err=2 (invalid path)`, whereas `permOpen(etc_hosts+ownDoc)` and `permOpen(tz+ownDoc/docid_5)` returned `num=nil err=none`. `replaceWithStgDirSym` moved a staged symlink directory (`/etc/hosts`) into `PerUID/501/2eb/com.apple.documentversions/...` (`symLs=0`, `open=0`).

---

## 2. Changes Implemented in v5.0.95

- `Sources/KPIOSurfaceIOFBProbeModule.m`:
  - Bound `sid35`/`realSid` via `sel[4]` (`lookup_surface`) on `conn35` and `evConn` prior to `sel[35]` so lifecycle (`life`) and `0..5` us close race (`race`) execute against active user-client surface handles.
  - Added `sel[36]` (`IOSurfaceSharedEvent`) port lifecycle and `mach_port_kernel_object` check across `IOServiceClose`.
- `Sources/KPIOKitSelectorAuditModule.m`:
  - Added `ev36_race`: `12`-iteration `0..5` us race between `IOServiceClose` + `mach_port_deallocate` on `sel[36]` shared-event port and `IOGPU` `cmd_id=3` (`SignalEvent`).
  - Added `M2Scaler sel[1]` `4`-byte stride scan (`0x00..0x180`) placing `liveSid` into the `432`B descriptor (with and without geometry) to map the surface-ID field offset.
- `Sources/KPXPCDaemonProbeModule.m`:
  - Added follow-up `listAdditionsOfStorage(rem=0/1)` probes after `permOpen` on `/etc/hosts` and `/private/var/db/timezone/zoneinfo/UTC` where `permOpen` returned `num=nil err=none`.
- `Sources/KPKernelMitigationProbeModule.m`:
  - Added hex dump of `necp` `post4` (`tag=11`, `118`B body) and probed `necp_client_action` `{8, 10, 11, 16, 18}` post-connect.
- `control` & `Resources/Info.plist`:
  - Bumped version `5.0.94` (`94`) -> `5.0.95` (`95`).
