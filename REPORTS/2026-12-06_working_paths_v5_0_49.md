# KexProofV5 v5.0.49 — Live Telemetry (5.0.48) & Offline 27.0.1 vs 27.2 Analysis

**Device / Target:** iPhone 15 Pro (`iPhone16,1`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`  
**Posture:** `uid=501` app container (`get-task-allow=1`, `increased-memory-limit=1`, no private entitlements)  
**Baseline Run Log:** `kexproofv5-share-20261206-195808-601.txt` (`5.0.48`, `pid=1326`, 11 modules completed)

---

## 1. Key Observations from `5.0.48` Device Run

1. **IOGPU Command Queue & Resource Pipeline:**
   - `sel[6]` (`s_new_command_queue`, `1040B`) -> `0x0`, `qid=1`
   - `sel[14]` (`s_new_notification_queue`) -> `0x0`, `nq=1`, `shm=0x1127f8000`
   - `sel[24]` (`s_set_notification_queue`) -> `0x0`
   - `sel[8]` (`s_new_resource`, `t=0x82`, `in=104`, `out=4096`) -> `0x0`, `rid=1`
   - `sel[25]` (`s_submit_command_buffers`, `sz=64`) -> `0x0`, `nq=[0x5005, 0x28000001b8, 0x18]`
   - **Root Cause Identified Offline:** `5.0.48` left `segShm` zeroed (`numSegments = 0`), causing `IOGPUCommandQueue` `fn#1642` (`0xfffffff009d6678c`) to terminate before entering `IOGPUCommandQueue::processKernelCommands` or `AGXCmdQ_vt_a8` (`0xfffffff008342460`).

2. **AppleM2ScalerCSCDriver (`sel[4]` `SetCustomFilter`):**
   - `5.0.48` returned `0x0` (`KERN_SUCCESS`) on `v(9x32)/h(15x32)`.
   - `sel[1]` (`0xfffffff008f8f1a0`) returned `0xe00002f0` on both `m2C5` and `m2CFresh`; disassembly (`0xfffffff008fd7410`) shows `IOMemoryDescriptor::writeBytes` from `[x1+0x150]` with size `[x1+0x148]` checked against object state at `[x0+0x158]` / `[x0+0x15c]`.

3. **IOSurfaceRootUserClient:**
   - `sel[4]` (`lookup_surface`) returned `0x0` (`lu4=0x0`), while prior `sel[38]`, `sel[41]`, `sel[30]` checks ran on unbound `srConn` before `realSid` binding.

---

## 2. Offline Binary Findings (`27.0.1` vs `27.2`)

1. **`IOGPUCommandQueue::submitCommandBuffers` (`fn#1642`, `0xfffffff009d6678c`):**
   - Expects `cbIn` (`64B`): `+0x00=cmdShmId`, `+0x04=segShmId`, `+0x08=kernShmId`.
   - Reads `IOGPUSegmentListHeader` from `segShm`: `+0x00=listID`, `+0x08=numSegments` (`>= 1`), segment entry `+0x10`: `+0x08` (`seg[6]=cmdStart`), `+0x0c` (`seg[7]=cmdEnd`), `+0x10` (`seg[8]=kernEnd`), `+0x1c` (`seg[11]=resourceGroupCount`).

2. **`AGXG16P` Command Parsing (`AGXCmdQ_vt_a8` `0xfffffff008342460` & `AGXParser` `0xfffffff0083962b4`):**
   - Outer header `8B` at `cmdShm + cmdStart`: `{ 0x10000, 0 }`.
   - `AGXParser` descriptor `0xc0B` at `cmdShm + cmdStart + 8`: `desc+0x9c = cmd_data_bytes`, `desc+0xa0 = cmd_type`.
   - Required payload sizes observed: `cmd_type = 1` (`0xfffffff0083b0798`) requires `0x9a8` bytes; `cmd_type = 2` (`0xfffffff008353efc`) requires `0x488` bytes before entering `fn#527` and its descriptor validator at `0xfffffff008346938` (`[x25+0xb4]` -> `0xfffffff00833bff4`, `[x25+0xc8]` -> `0xfffffff00833c1a4`, and `0xfffffff0083477b0`).

3. **`AGXInternalResource::makeGPUMapping` (`27.0.1` `fn#425` `0xfffffff008336530` -> `27.2` `fn#426` `0xfffffff00834a5d8`, `+252B`):**
   - In `27.0.1`, `fn#425` accumulates weighted page counts across indices `1..15` using 32-bit `w10` (`madd w10, w5, w1, w10`) without 64-bit multiplication overflow checks prior to comparing against `allocSize`.
   - In `27.2`, `fn#426` switches the accumulation to 64-bit `x11` with `umulh` + `adds x11, x11, x17; b.hs`.
   - Callers of `fn#425` in `27.0.1`: `fn#531` (from `fn#528`, `cmd_type=3`), `fn#537` (from `fn#527`, `cmd_type=2`), `fn#539` (from `fn#526`, `cmd_type=1`).

4. **`AppleM2ScalerCSCDriver::SetCustomFilter` (`27.0.1` `0xfffffff008f8ed44` + `fn#2839` `0xfffffff008f8e2a8`):**
   - `SetCustomFilter` computes `w21 = (hTaps * hPhases + vTaps * vPhases) * 2` (`1536` for `v(9x32)/h(15x32)`).
   - `fn#2839` scales `x2` by `4` (`ubfiz x20, x2, #2, #0x20` = `6144` bytes) prior to copying from `coeffPtr`.

---

## 3. Changes in `v5.0.49`

1. **`Sources/KPIOKitSelectorAuditModule.m`:**
   - **`IOGPU deep`:** Populate `segShm` (`IOGPUSegmentListHeader`: `listID=1`, `numSegments=1`, `cmdStart=0`, `cmdEnd=kEnd`) for `cmd_id=1` (24B) and `AGX cmd_id=0x10000` (`cmd_type` `{0, 1, 2, 3, 6, 7}` with `0x9a8B` for type `1` and `0x488B` for type `2`), capturing notification queue words (`nqM` after marker and `nq` after AGX batch).
   - **`M2Scaler ptrTraps`:** Verify `sel[4]` copy-in size boundary (`4KB` mapped page with unmapped guard tail vs `6144B` `v(9x32)/h(15x32)`), check `16x64` max dimensions, and run `IOSurfaceAcceleratorTransferSurface` on a `128x128` BGRA destination after filter setup.
2. **`Sources/KPIOSurfaceIOFBProbeModule.m`:**
   - **`IOSurfaceRoot notify`:** Re-probe `sel[38]`, `sel[41]`, `sel[30]`, and `sel[36]` on `srConn` immediately after `sel[4]` (`luKr=0x0`) binds `realSid`.
3. **Version Bump:** `control` (`5.0.49`), `Resources/Info.plist` (`5.0.49` / `49`).
