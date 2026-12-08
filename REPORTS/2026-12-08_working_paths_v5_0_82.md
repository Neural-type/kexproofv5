# Working Paths Audit — v5.0.81 Log Review & v5.0.82 Updates (iPhone 15 Pro / iOS 27.0.1)

- Date: 2026-12-08
- Log source: `kexproofv5-share-20261208-143638-193.txt` (`KexProofV5 5.0.81`, `pid=2163`, `uid=501`, `iPhone16,1` / `24A446`, `xnu-13432.2.10~2/RELEASE_ARM64_T8122`)
- Comparison baseline: `WORKING/ipsw-extract-27.0.1/kernelcache.release.iphone16.bin` vs `WORKING/ipsw-extract-27.2/kernelcache.release.iphone16.bin`

---

## 1. Findings from v5.0.81 Telemetry & Static Verification

1. **`IOSurfaceRoot` (`Phase 1C` `race24` & `postClose`, `func 799` / `801` / `802` / `945`)**:
   - Observed in `v5.0.81`:
     - `race24=(ok=24,nr=0,inv=0,oth=0:0x0,last=0x0,rx=24,postRx=24)`
     - `postClose=(cls=0x0,lu=0x10000003,add=0x10000003,s14=0x10000003,s15=0x10000003,inUse=0->0,rx=0,rem=0x10000003)`
   - Tightening `rDelays` to `{0, 1, 2, 3, 5, 10}` us caused all `24/24` `sel=17` registrations to complete prior to `IOServiceClose` port teardown (`rx=24, postRx=24`), whereas `v5.0.80` (`{0, 2, 5, 10, 20, 40}` us) spanned the boundary (`ok=17, inv=7`).
   - Sequentially after `IOServiceClose(pcConn)`, the retained send right transitions to `MACH_PORT_TYPE_DEAD_NAME` (`0x10000003` across `sel=4`, `sel=17`, `sel=14`, `sel=15`, `sel=18`).

2. **`IOGPUFamily` (`IOGPU sched_race`, `old#1040` `0xfffffff009d50580` -> `new#1040` `0xfffffff009d99470`)**:
   - Observed in `v5.0.81`:
     - `cls=(ok=8,inv=0,err=0:0x0), del=(ok=3,burst=3,inv=0,err=5:0xe00002c2,post=0x10000003)`
   - Tightening `srDelays` increased `sel=25` / `sel=7` overlap from `1/8` (`v5.0.80`) to `3/8` (`v5.0.81`).

3. **`vm_map_remap` (`old#2990` `0xfffffff00a8a8a14` -> `new#2995` `0xfffffff00a8f1244`, `+216B`)**:
   - Observed in `v5.0.81`:
     - `rmSrc=(0x0,40=0x4,49=0x4,cp=0x0,cp40=0x0,ref=4->3,l40=4->4,fr=1->2)`
     - `rmBig=(ak=0x0,ovw=0x0,ref=4->3)`
     - `resCS=(mk=0x0,ovw=0x0,cp=0x0,prot=0x2,cpOvw=0x0,txt=0x1/0x1:ref=4->3,mm=0x0/0x0:e=0:ref=4->3)`
   - Disassembly of `old#2990` (`0xfffffff00a8a8b08..8b0c`, `0xfffffff00a8a8e48..8e78`) and `helper_4234` (`0xfffffff00a8a4234..45e0`) confirms:
     - `0x4` on `rmSrc40Kr` (`copy=FALSE`, `0x40`) exits early at `0xfffffff00a8a8b0c` prior to `fn_907e30` (`[sp+0x70]`).
     - In `v5.0.81`, `txt` (`txtPage`) returned `0x1` (`KERN_INVALID_ADDRESS`), `mm` (`mmap(..., PROT_READ, MAP_PRIVATE | MAP_RESILIENT_CODESIGN)`) succeeded (`e=0`) and returned `0x0` (`PROT_READ` omits `VM_PROT_WRITE | VM_PROT_EXECUTE` checked at `0xfffffff00a8a45c0`), and `txtRefPost` / `mmRefPost` / `rmBigRefPost` were queried *after* `vm_deallocate`, masking the pre-dealloc `lSrc` `ref_count`.

4. **`AudioConverterAC3(fill)` (`KPAudioCompressionProbeModule.m`)**:
   - Observed in `v5.0.81`: `AudioConverterAC3(fill): new=0 fill=560226676 outPkts=0` (`0x21646174` / `'!dat'`).
   - `frmsizecod=0x1c` at 48 kHz corresponds to `640` 16-bit words (`1280` bytes) rather than `1536` bytes, and `crc1` / `crc2` / `bsid` / `acmod` were zeroed.

---

## 2. Changes Implemented in v5.0.82

- `Sources/KPIOSurfaceIOFBProbeModule.m`:
  - `Phase 1C` (`race24`): shifted `rDelays` to `{4, 6, 8, 10, 12, 16}` us to bracket the `10..20` us `stop()` / port-teardown boundary.
  - `Phase 1C` (`postClose`): added `mach_port_type(mach_task_self(), pcConn, &pcPt)` (`pt=0x%x`) to record `MACH_PORT_TYPE_DEAD_NAME` after `IOServiceClose`.
- `Sources/KPIOKitSelectorAuditModule.m`:
  - `IOGPU sched_race`: increased `sel=25` burst to `6` calls per iteration and adjusted `closeStagger` to `((sri >> 1) & 3) * 3 + 2` us (`2..11` us) on `del` iterations.
  - `IOSA flush_race`: added pre/post `AppleM2ScalerCSCDriver` `sel=8` (`GetDiag`) status and first-word capture around the `32` concurrent transfers.
- `Sources/KPKernelMitigationProbeModule.m`:
  - `Phase 3C` (`vm_remap_ovw_perm`): added `vm_region_64` protection inspection on `txtPage` (`p=cur/max`), `vm_protect(..., VM_PROT_READ | VM_PROT_WRITE)` on `mm`, and full 4-point `lSrc` `ref_count` tracking (`base -> pre -> mid(pre-dealloc) -> post(post-dealloc)`) for `txt`, `mm`, and `rmBig` (`pre -> mid -> post`).
- `Sources/KPAudioCompressionProbeModule.m`:
  - Constructed a `1280`-byte `48` kHz `320` kbps stereo AC-3 frame (`frmsizecod=0x1c`, `bsid=8`, `acmod=2`) with valid `KPAC3Crc16` (`0x8005`) `crc1` and `crc2` fields and matching `frameBytes = 1280`.
- `control` & `Resources/Info.plist`:
  - Bumped version `5.0.81` (`81`) -> `5.0.82` (`82`).
