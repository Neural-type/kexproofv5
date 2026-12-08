# Working Paths Audit — v5.0.91 Log Review & v5.0.92 Updates (iPhone 15 Pro / iOS 27.0.1)

- Date: 2026-12-08
- Log source: `kexproofv5-share-20261208-201931-790.txt` (`KexProofV5 5.0.91`, `pid=2597`, `uid=501`, `iPhone16,1` / `24A446`, `xnu-13432.2.10~2/RELEASE_ARM64_T8122`)
- Comparison baseline: `blacktop/ipsw-diffs` (`27.0` -> `27.0.1` -> `27.2` -> `27.2.1` -> `27.3`)

---

## 1. Findings from v5.0.91 Telemetry

1. **`IOSurfaceRoot` (`race24` & `sel[35]`)**:
   - Observed in `v5.0.91`: `race24=(ok=17,nr=0,inv=14,oth=5:0xfffffecc@10,slots=[5/1/0,4/1/1,4/2/0,2/3/1,1/3/2,1/4/1],last=0x10000003,rx=0,postRx=0)`.
   - `0xfffffecc` (`MIG_SERVER_DIED`) occurred across slots `1, 3, 4, 5` (`15..19` us).
   - `sel35`: `k0=0x0:0x1480b/t=0x10000/r=1`, `k1=0x0:0x1480f/t=0x10000/r=1`, `k2=0x0`, `kz=0xe00002c2`, `race=0/0/18:0xe00002c2`. All `18` `12..17` us calls returned `0xe00002c2` after `IOServiceClose` completed.

2. **`IOGPU` (`MTLResidencySet` evict)**:
   - Observed in `v5.0.91`: `MTLResidencySet evict: q=1 sz=(2097152->1048576) k28=(0x0:0x741b155e,0x0:0x741b155f) rsels=[s42=0xe00002c9]`.
   - Binding `rSet2` to `MTLCommandQueue` and committing a `MTLCommandBuffer` completed (`q=1`), while `sel[42]` returned `0xe00002c9`.

3. **`AppleM2ScalerCSCDriver` (`sel[4]` & `IOSA`)**:
   - Observed in `v5.0.91`: `M2Scaler ptrTraps`: `s4=(def=0xe00002c2,hits=[v(9x32)/h(15x32)=0x0],guard=[1k=0x0,512=0x0,128=0x0,16=0x0,8=0x0,4=0x0,0=0x0,null=0x0,unm=0x0],max16x64=0xe00002c2,xfer=0x0)`.
   - `sel[4]` accepted `coeffPtr=0` (`null`) and `coeffPtr=0x1000` (`unm`) with `0x0`, showing `sel[4]` either defers coefficient reads until `TransferSurface` or does not dereference `coeffPtr` in the `sel[4]` handler itself.

4. **`AppleKeyStore` (`4C`)**:
   - Observed in `v5.0.91`: `hits=[0(0)=0x0(oc=4), 1(0)=0x0(oc=4), 16(0)=0x0(oc=4), 17(st4)=0xe00002f0(o=256), 31(1sc+st4)=0x0(o=186), 35(st4)=0xe00002f0(o=256), 54(0)=0xe00002e6(oc=4)]`.
   - `ucHits` returned `t1..t8` selectors `{0, 1, 16, 54}` cleanly across `ucType 1..8`.

5. **Kernel `fileSnapTruncZeroCopy` & `necp_ep` `n27_3` & `GenerationalStorage`**:
   - `fileSnapTruncZeroCopy(tr0=0)`: `p0=(0x0:0x61) p1=(0x0:0x62) pipe0=16(0)` (pages were already faulted by `fileSnapBeyondCopy`).
   - `necp_ep` `n27_3`: `add=0,r1=79,u=-1(13),r2=79,eq=1,fl=0(0),loFl=0(0)` (`action=5` returned `EACCES`, `lo0` and `reqIf=999` both succeeded `action=17`).
   - `GS storeImportCookie`: `fileOk=0 volOk=0` with `NULL` error pointer (crash resolved).

---

## 2. Changes Implemented in v5.0.92

- `Sources/KPIOSurfaceIOFBProbeModule.m`:
  - `sel[35]` Mach port checks: hold `k0`, `k0b`, `k1`, `k2` simultaneously to test port coalescing (`eq=0/1`), sweep `kind=0..8` bitmask (`km`), and tighten the `sel[35]` vs `IOServiceClose` race delay to `0..5` us.
- `Sources/KPIOKitSelectorAuditModule.m`:
  - `MTLResidencySet`: log class hierarchy ivar names/types alongside methods.
  - `M2Scaler sel[4]`: run `TransferSurface` (`64x64 -> 128x128`) immediately after `sel[4]` with `pTail` (`0`B before guard page), `coeffPtr=0` (`null`), and `coeffPtr=0x1000` (`unm`) to test whether coefficient copy-in occurs during transfer.
  - `AppleKeyStore` (`4C`): record `sel[31]` (`1sc+st4`) output size, non-zero byte count, and leading 16 bytes.
- `Sources/KPKernelMitigationProbeModule.m`:
  - Added `fileSnapPreFaultZero`: fresh 2-page `F_NOCACHE` file -> `MAP_PRIVATE` (`4` pages) -> `vm_remap(COPY=TRUE)` -> immediate `ftruncate(0)` prior to any fault, followed by `vm_read_overwrite`, `mlock`, and `pipe` `write`.
- `control` & `Resources/Info.plist`:
  - Bumped version `5.0.91` (`91`) -> `5.0.92` (`92`).
