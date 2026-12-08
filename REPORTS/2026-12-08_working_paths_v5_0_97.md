# Working Paths Audit — v5.0.96 Log Review & v5.0.97 Updates (iPhone 15 Pro / iOS 27.0.1)

- Date: 2026-12-08
- Log source: `kexproofv5-share-20261208-230522-335.txt` (`KexProofV5 5.0.96`, `pid=2806`, `uid=501`, `iPhone16,1` / `24A446`, `xnu-13432.2.10~2/RELEASE_ARM64_T8122`)
- Comparison baseline: `blacktop/ipsw-diffs` (`27.0` -> `27.0.1` -> `27.2` -> `27.2.1` -> `27.3`)

---

## 1. Findings from v5.0.96 Telemetry

1. **`IOSurfaceRoot` (`sel[35]` & `sel[36]` & `race24`)**:
   - Observed in `v5.0.96`: `c35=(lu=0x0,call=0x0,p=0x11583,life=0x10000->0x10000->0x10000,rc=1)`, `s36=(kr=0x0,p=0x1147b,id=0x10eac0038,life=0x10000->0x10000,rc=1,ko=0x0:t=27)`, `race=0/0/18:0xe00002c2(lu=0:0xe00002c2,sync=e00002c2/e00002c2)`.
   - Both `evConn` and `evSyncConn` returned `0xe00002c2` on `sel[4]` (`lookup_surface`) when re-looking up `realSid` (`probeSurf`), whereas `surf35` (`c35`) and `surf32` (`post-lu4`) succeeded (`lu=0x0`). `v5.0.97` allocates a fresh `IOSurfaceRef` per race iteration and for `evSyncConn` so `sel[4]` binds cleanly (`lu4=0x0`) and checks `mach_port_kernel_object` on any raced `sel[35]` port.
   - `race24` recorded `ok=19, inv=13, oth=4:0xfffffecc@5` across slots `0..5`.

2. **`IOGPU` (`ev36_race` `cmd_id=4` `WaitForEvent`)**:
   - Observed in `v5.0.96`: `ev36_race=(sig=6/nz=0:0x0,wait=6/nz=6:0x2)` — `cmd_id=4` (`WaitForEvent`) yielded `status=0x2` across all `6` raced submissions (`0..80` us), while synchronous `kc_wait4` on a live port returned `st=0x0/0x0`.
   - `v5.0.97` isolates `IOServiceClose(ev36Conn)` (`wCls`), `mach_port_deallocate(pt36)` (`wDea`), and a live-port control (`wLive`, `val=10` and `val=0`) to separate timeout/bad-port status from user-client teardown.

3. **`AppleM2ScalerCSCDriver` (`sel[1]` & `sel[0..10]`)**:
   - Observed in `v5.0.96`: `s1(432=0xe00002f0,...,offs=[fill0=0xe00002f0,fill1=0xe00002f0])` returned `kIOReturnNotFound` (`0xe00002f0`) even for `null` and full-buffer fills, indicating `sel[1]` requires prior client/surface setup or a different selector.
   - `v5.0.97` sweeps `sel[0..10]` across `0..4` scalar inputs and `{0, 8, 64, 664}` outputs plus `ucType=1..4` for `sel[1]`.

4. **`NECP` (`necp_ep` `post4` inner TLVs)**:
   - Observed in `v5.0.96`: `post4=123(...,in=[16:16,7:4,8:8,103:4,200:28,201:28],ag=[c6=-1(50),c12=-1(22),c13=-1(22),c14=-1(22),c15=-1(22),c20=-1(1)])`.
   - `v5.0.97` decodes `tag=7`, `tag=8`, and `tag=103` and supplies TLV-wrapped `{tag=16, tag=8, tag=103}` inputs to `necp_client_action` `{6, 12, 13, 14, 15, 20}`.

---

## 2. Changes Implemented in v5.0.97

- `Sources/KPIOSurfaceIOFBProbeModule.m`:
  - Bound fresh `IOSurfaceRef` handles in the `sel[35]` close race and `evSyncConn` baseline (`lu=0x0`), and added `mach_port_kernel_object` verification (`ko=%d`) on raced `sel[35]` ports.
- `Sources/KPIOKitSelectorAuditModule.m`:
  - Split `IOGPU` `ev36_race` into `sig`, `wCls` (`IOServiceClose` only), `wDea` (`mach_port_deallocate` only), and `wLive` (unclosed control).
  - Added `M2Scaler` `sel[0..10]` scalar/struct signature sweep and `ucType=1..4` `sel[1]` check.
- `Sources/KPKernelMitigationProbeModule.m`:
  - Decoded `necp_ep` `post4` inner TLVs (`t7`, `t8`, `t103`) and tested TLV-framed `{16, 8, 103}` payloads on `necp_client_action` `{6, 12, 13, 14, 15, 20}`.
- `control` & `Resources/Info.plist`:
  - Bumped version `5.0.96` (`96`) -> `5.0.97` (`97`).
