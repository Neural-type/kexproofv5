# Working Paths Audit — v5.0.80 Log Review & v5.0.81 Updates (iPhone 15 Pro / iOS 27.0.1)

- Date: 2026-12-08
- Log source: `kexproofv5-share-20261208-141005-491.txt` (`KexProofV5 5.0.80`, `pid=2111`, `uid=501`, `iPhone16,1` / `24A446`, `xnu-13432.2.10~2/RELEASE_ARM64_T8122`)
- Comparison baseline: `WORKING/ipsw-extract-27.0.1/kernelcache.release.iphone16.bin` vs `WORKING/ipsw-extract-27.2/kernelcache.release.iphone16.bin`

---

## 1. Findings from v5.0.80 Telemetry & Static Verification

1. **`IOSurfaceRoot` (`Phase 1C` `postClose` & `race24`, `func 799` / `801` / `802` / `945`)**:
   - Observed in `v5.0.80`:
     - `race24=(ok=17,nr=0,inv=7,oth=0:0x0,last=0x10000003,rx=0,postRx=0)`
     - `postClose=(cls=0x0,lu=0x10000003,add=0x10000003,rx=0)`
   - Verified in `27.0.1` vs `27.2` (`WORKING/diff27/iosurface-changed-disasm.txt`, `WORKING/iosurface27/expanded-27.0.1.txt`):
     - In `27.2`, `func 802` (`0xfffffff00a06db14`) sets `[uc + 0xf1] = 1` under `[sr + 0x150]` and `func 799` (`0xfffffff00a06d890`) rejects `sel=17` with `0xe00002d8` (`kIOReturnNotReady`) when `[uc + 0xf1] & 1`.
     - In `27.0.1`, `func 945` (`stop()`, `0xfffffff00a02a5ac`) clears `[uc + 0xf0] = 0`, removes client surfaces (`0xfffffff00a024380`), and calls `func 802` (`0xfffffff00a025634`) without setting `[uc + 0xf1]`. Sequentially after `IOServiceClose(pcConn)` returns, the IPC send right is dead-named (`0x10000003`), while `race24` overlaps `sel=17` concurrently with `stop()` (`ok=17/24`, `inv=7/24`).
     - `func 802` has only one direct caller (`func 945` at `0xfffffff00a02a65c`), gated on `ldrb w8, [x0, #0xf0]; tbz w8, #0`. Once `[uc + 0xf0]` is cleared by `stop()`, dropping the retained send right does not re-enter `func 802` (`IOSurfaceRootUserClient` inherits `IOUserClient::free`).
     - In `v5.0.80`, `postClose` reused `probeSurf` (`realSid=245`) without logging `sel=14`/`sel=15` return codes (`rx=0`), and `race24` delays `{0, 2, 5, 10, 20, 40}` us pushed `7/24` iterations past port invalidation (`0x10000003`).

2. **`vm_map_remap` (`old#2990` `0xfffffff00a8a8a14` -> `new#2995` `0xfffffff00a8f1244`, `+216B`)**:
   - Observed in `v5.0.80`:
     - `rmSrc=(0x0,40=0x4,49=0x4,cp=0x0,cp40=0x0,ref=4->3)`
     - `resCS=(mk=0x0,ovw=0x0,cp=0x0,prot=0x2,cpOvw=0x0,txt=0x1/0x1,mm=0xdead/0xdead,ref=4->3)`
   - Disassembly of `27.0.1` (`0xfffffff00a8a3f64`, `0xfffffff00a8a4234`, `0xfffffff00a8a7b88`, `0xfffffff00a8a8e20..8f68`, `0xfffffff00a907e30`) vs `27.2` (`0xfffffff00a8f1740..1920`, `0xfffffff00a952d58`, `0xfffffff00a94e590`) confirms:
     - When `helper_7b88` (`0xfffffff00a8a7b88`) returns non-zero (`KERN_INVALID_ARGUMENT = 4` on `RESILIENT_MEDIA` via `0x43a4..0x43d0`, or `KERN_PROTECTION_FAILURE = 2` on `RESILIENT_CODESIGN` via `0x45bc..0x45ec`), `27.0.1` jumps from `0xfffffff00a8a8f34` to `0xfffffff00a8a8b78`, bypassing overwrite reservation/entry cleanup (`0xfffffff00a952d58` / `0xfffffff00a94e590` added in `27.2` `0xfffffff00a8f1798..1920`).
     - In `v5.0.80`, `rmSrcKr` (`0x0`) overwrote `rmDst` with `rmFresh` before `rmSrc40Kr` (`0x4`) ran (so `lSrc` was no longer mapped at `rmDst`, and `rmFresh` `ref_count` was not tracked), while `resCS` passed `dlsym(RTLD_DEFAULT, "malloc")` (dyld shared cache submap -> `0x1` `KERN_INVALID_ADDRESS`) and `mmap(..., PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_RESILIENT_CODESIGN, exeFd, 0)` (`MAP_FAILED` -> `0xdead`).

3. **`IOGPUFamily` (`old#1040` `0xfffffff009d50580` -> `new#1040` `0xfffffff009d99470`, `+32B` & `spill_iso`)**:
   - Observed in `v5.0.80`:
     - `IOGPU spill_iso: [spill_w10_wrap=0x0(st=0x0/0x3,tail=0x58), spill_w1_wrap=0x0(st=0x0/0x3,tail=0x58), spill_f2c_40m=0x0(st=0x0/0x3,tail=0x58), spill_f30_wrap=0x0(st=0x0/0x3,tail=0x58)]`
     - `IOGPU sched_race: [cls=(ok=7,inv=1,err=0:0x0), del=(ok=1,burst=1,inv=0,err=7:0xe00002c2,post=0x10000003)]`
   - Disassembly of `old#1040` confirms unlocked `[x20 + 0x15c]` workqueue draining (`[x20 + 0x28] + 0x100`) in `27.0.1` vs `[x20 + 0x1a8]` locking in `27.2`. In `v5.0.80`, `del` missed overlap `7/8` times (`0xe00002c2`) because worker `srDelays` (`0..40` us) exceeded `sel=7` completion time.

4. **`AudioConverterAC3(fill)` (`KPAudioCompressionProbeModule.m`)**:
   - Observed in `v5.0.80`: `AudioConverterAC3(fill): new=0 fill=0 outPkts=0` because `KPAC3InputDataProc` did not populate `*outDataPacketDescription` for the compressed `kAudioFormatAC3` input packet.

---

## 2. Changes Implemented in v5.0.81

- `Sources/KPIOSurfaceIOFBProbeModule.m`:
  - `Phase 1C` (`postClose`): allocated a dedicated, unused `pcSurf` (`useCount == 0`), recorded `pc14Kr`, `pc15Kr`, `pcInUsePre -> pcInUsePost`, and `pcRemKr`, while keeping `sel=18` cleanup prior to `mach_port_deallocate(pcConn)`.
  - `Phase 1C` (`race24`): tightened worker stagger `rDelays` to `{0, 1, 2, 3, 5, 10}` us to focus inside the `<10` us pre-invalidation window.
- `Sources/KPKernelMitigationProbeModule.m`:
  - `Phase 3C` (`vm_remap_ovw_perm`): added a dedicated `rmDst40` mapped to `lSrc` so `rmSrc40Kr` (`0x4`) and `f49Kr` (`0x4`) execute against intact `lSrc` backing, and tracked `rm40RefPre -> rm40RefPost` and `rmFreshRefPre -> rmFreshRefPost`.
  - `Phase 3C` (`resCS`): replaced `dlsym(..., "malloc")` with an in-binary `__TEXT` function anchor (`KPMitigationTextAnchor`), changed `mmap` flags to `PROT_READ | MAP_PRIVATE | MAP_RESILIENT_CODESIGN`, isolated `mmDst` from `txtDst`, and recorded `mmErr` (`errno`) plus separate `txtRef` and `mmRef` counts.
- `Sources/KPIOKitSelectorAuditModule.m`:
  - `IOGPU sched_race`: tightened `srDelays` to `{0, 0, 1, 1, 2, 3}` us against a `0..6` us `sel=7` stagger to increase `sel=25` / `sel=7` overlap.
- `Sources/KPAudioCompressionProbeModule.m`:
  - Populated `AudioStreamPacketDescription` (`mDataByteSize = sizeof(ctx->frame)`) in `KPAC3InputDataProc`.
- `control` & `Resources/Info.plist`:
  - Bumped version `5.0.80` (`80`) -> `5.0.81` (`81`).
