# Working Paths Audit — v5.0.89 Log Review & v5.0.90 Updates (iPhone 15 Pro / iOS 27.0.1)

- Date: 2026-12-08
- Log source: `kexproofv5-share-20261208-190256-574.txt` (`KexProofV5 5.0.89`, `pid=2517`, `uid=501`, `iPhone16,1` / `24A446`, `xnu-13432.2.10~2/RELEASE_ARM64_T8122`)
- Comparison baseline: `blacktop/ipsw-diffs` (`27.0 -> 27.0.1 -> 27.2 -> 27.2.1 -> 27.3`)

---

## 1. Findings from v5.0.89 Telemetry

1. **`IOSurfaceRoot` (`race24` & `sel[35]`)**:
   - Observed in `v5.0.89`: `race24=(ok=13,nr=0,inv=17,oth=6:0xe00002c2@5,slots=[5/0/1,2/1/3,3/3/0,2/4/0,1/4/1,0/5/1],last=0x10000003,rx=0,postRx=0)`.
   - `0xe00002c2` (`kIOReturnBadArgument`) recurred across every delay bucket (`12..17` us), and `sel[35]` returned two distinct Mach send rights (`k0=0x0:0x14d23/t=0x10000`, `k1=0x0:0x14d33/t=0x10000`) while `sel[35]` vs `IOServiceClose` hit `race=0/1/17:0xe00002c2`.

2. **`IOGPU` (`MTLResidencySet` evict)**:
   - Observed in `v5.0.89`: `MTLResidencySet(AGXG16PFamilyResidencySet): err=none sz=(32768->16384)`, `MTLResidencySet evict: sz=(2097152->1048576) k28=(0x0:0x7119f7e9,0x0:0x7119f7ea) rsels=[s42=0xe00002c9]`.
   - `rSet2` was committed and partially removed without being bound to `MTLCommandQueue` (`addResidencySet:` + command buffer commit), so `s42` returned `0xe00002c9`.

3. **`IOSurfaceAccelerator` / `AppleM2ScalerCSCDriver` (`sel[4]` & `HistogramBinMode`)**:
   - Observed in `v5.0.89`: `IOSA 27.3`: `m0/m3/m5(256)=0xe00002c2`, `d2(256..2049)=EX(NSInvalidArgumentException)` (`HistogramPixelBins` expects `NSArray<NSNumber *>`).
   - `M2Scaler ptrTraps`: `s4=(def=0xe00002c2,hits=[v(9x32)/h(15x32)=0x0],guard=[1k=0x0,512=0x0,128=0x0,16=0x0],max16x64=0xe00002c2,xfer=0x0)`. Even `16` bytes before an unmapped guard page returned `0x0`, indicating `sel[4]` reads fewer than `16` bytes or defers reading `coeffPtr`.

4. **`AppleKeyStore` (`4C`)**:
   - Observed in `v5.0.89`: `t=0` `hits=[0(0)=0x0(oc=4),1(0)=0x0(oc=4),16(0)=0x0(oc=4),17(st4)=0xe00002f0(o=256),35(st4)=0xe00002f0(o=256),54(0)=0xe00002e6(oc=4)]`; `ucHits` matched `t1..t4` selectors `0, 1, 16, 54`.

5. **Kernel `fileSnapBeyondCopy` & `necp_27_3` & `GenerationalStorage`**:
   - `fileSnapBeyondCopy(2p->4p,tr1=0)` returned `p1=(0x0:0x62)` and `ml1=0(0) pipe=16(0)` after `ftruncate(ps)`.
   - `necp_27_3`: `n27_3=[add=0,r1=79,u=-1,r2=79,fl=0(0)]`.
   - `GS storeImportCookie`: returned `ok=0` (`NSError *` was omitted).

---

## 2. Changes Implemented in v5.0.90

- `Sources/KPIOSurfaceIOFBProbeModule.m`:
  - Added `mach_port_get_refs` inspection on `sel[35]` `k0`/`k1` send rights plus `arg1=2` and `sid=0` calls.
- `Sources/KPIOKitSelectorAuditModule.m`:
  - **`MTLResidencySet` evict:** bound `rSet2` to `MTLCommandQueue` via `addResidencySet:` and committed a `MTLCommandBuffer` before partial allocation removal and `sel[29,32,33,34,41,42]` dispatch, followed by `removeResidencySet:`.
  - **`IOSA` & `M2Scaler sel[4]`:** logged `dlsym` presence for `IOSurfaceAcceleratorSetCustomFilter` and narrowed `sel[4]` copy-in boundary checks to `{1024, 512, 128, 16, 8, 4, 0}` bytes before the guard page plus `coeffPtr=0` and `coeffPtr=0x1000`.
  - **`AppleKeyStore` (`4C`):** extended `ucHits` sweep to `ucType=1..8` and added mixed scalar+struct (`1..2` scalars + `4/16/32/64`B struct) probes for `t=0` selectors `0..159`.
- `Sources/KPXPCDaemonProbeModule.m`:
  - Captured and logged `NSError *` (`domain` and `code`) from `GSStorageManager storeImportCookieData:forVolumeURL:error:`.
- `Sources/KPKernelMitigationProbeModule.m`:
  - Added `fileSnapTruncZeroCopy` (`ftruncate(0)` after `MAP_PRIVATE` + `vm_remap(COPY=TRUE)`) checking `vm_read_overwrite` and `pipe` `write` on `p0`/`p1`.
  - Logged `errno` for `necp` `action=5`, byte equality (`rBuf1` vs `rBuf2`), and `action=17` with `lo0` `ifindex`.
- `control` & `Resources/Info.plist`:
  - Bumped version `5.0.89` (`89`) -> `5.0.90` (`90`).
