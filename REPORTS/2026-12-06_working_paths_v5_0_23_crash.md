# KexProofV5 (5.0.23) — Анализ падений по USB-логам, телеметрия и сборка `5.0.24`

- **Дата отчёта:** 2026-12-06
- **Источники (USB `00008130-000E255A0C92001C`):**
  - Краш-логи:
    - `out/crashlogs/KexProofV5-2026-12-06-070406.ips` (`bug_type=309`, `app_version=5.0.23`, `build=23`, `pid=738`, `2026-12-06 07:04:06.3289 +0300`)
    - `out/crashlogs/KexProofV5-2026-12-06-121037.ips` (`bug_type=309`, `app_version=5.0.23`, `build=23`, `pid=823`, `2026-12-06 12:10:37.3777 +0300`)
  - Контейнерные логи (`Documents`):
    - `out/devicelogs/kexproofv5-live.log` (завершён `09:10:37 +0000`, все 11 модулей отработали перед падением `CA DispatchGroup`)
    - `out/devicelogs/kexproofv5-prev-20261206-121032.log` (прерванный прогон `07:04:03` до `IOFB`)
    - `out/devicelogs/kexproofv5-v5.xpc.daemons-20261206-121037-085.txt`
    - `out/devicelogs/kexproofv5-v5.iokit.selectors-20261206-121037-185.txt`
    - `out/devicelogs/kexproofv5-v5.kernel.mitigations-20261206-121037-198.txt`
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`, `uid=501`.

---

## 1. Причины сбоев в `5.0.23`

### 1.1 Исключение `NSXPCInterface` в `v5.xpc.daemons` (`Sources/KPXPCDaemonProbeModule.m`)
- В `kexproofv5-v5.xpc.daemons-20261206-121037-085.txt` зафиксировано:
  - `VERDICT: EXCEPTION (*** -[NSXPCInterface replyBlockSignatureForSelector:]: Selector permanentStorageClose: has no reply block.)`
- **Причина:** в `5.0.23` в массив `extraSels` был добавлен односторонний селектор `permanentStorageClose:` (без reply-блока). Вызов `replyBlockSignatureForSelector:` внутри `repSigDesc` возбуждал `NSInvalidArgumentException`, прерывая `v5.xpc.daemons` до завершения проверок `GSProtocol` (изолированных `list`/`get`/`createAddition` и граничных кейсов) и `CoreMedia` `FigNSXPC`.

### 1.2 Падение `CoreAnimation` (`SIGSEGV` / `KERN_INVALID_ADDRESS`) после `v5.iokit.selectors`
- **Краш 1 (`07:04:06`, `pid=738`):**
  - Поток `0` (`com.apple.main-thread`): `EXC_BAD_ACCESS` (`KERN_INVALID_ADDRESS at 0x000000011384800c`) в `buffer_size_matches(CABackingStoreBuffer*, ...)` (`CABackingStoreUpdate_`), на границе `CoreAnimation 113838000-113848000` -> `GAP OF 0x3b8000 BYTES`, пока поток `7` (`com.stealth.kexproofv5.audit`) находился в `IOFB t=0` (`0xf1d0` -> `IOConnectCallMethod`).
- **Краш 2 (`12:10:37`, `pid=823`):**
  - Поток `5` (`CA DispatchGroup`): `EXC_BAD_ACCESS` (`KERN_INVALID_ADDRESS at 0x0000000110b2c000`) в `CA::Render::release_shmem_bitmap + 8` (`CABackingStoreCollect_`), внутри `GAP OF 0x18000 BYTES` (`0x110b24000-0x110b3c000`) между `CoreAnimation 110b18000-110b24000 [48K]` и `CoreAnimation 110b3c000-110b50000 [80K]`.
  - По логу `kexproofv5-v5.iokit.selectors-20261206-121037-185.txt` именно в диапазоне `0x110b18000..0x110b3c000` выделялись и освобождались разделяемые области `IOGPU sel[12]` (`0x110b18000`, `0x110b1c000`, `0x110b20000`, `s12Mat`, `s12Flags`, `postClose=0x110b38000`).
- **Дефект в `Sources/KPIOKitSelectorAuditModule.m`:**
  - В секциях `s12Mat`, `s12Flags` и `postClose` (`closeSurv`) всё ещё использовался сырой `vm_deallocate(mach_task_self(), addr, region_size)` с размером из `vm_region_64` (без освобождения слота драйвера через `IOGPU sel[13]` и без проверки `obj_id` / точного размера `reqSize`).
  - Дополнительно выделения в `s12Res` (`(1,0)`, `(21,0)`, `(21,1)`) и `s12Probe` (`inspect`) оставались незакрытыми до `IOServiceClose(gpuConn)`, а `shProbe` передавал в `KPDeallocateIfSameObj` размер `ssz` от `vm_region_64` вместо `0x4000`.

---

## 2. Подтверждённые результаты `5.0.23` (`v5.iokit.selectors` и `v5.kernel.mitigations`)

Из `kexproofv5-v5.iokit.selectors-20261206-121037-185.txt` (прогон `12:10:37`):
1. **`IOGPU t=1` (`AGXAcceleratorG16P`):**
   - `IOGPU sel28/41 cycle`: `a=[0x5,0x1b078577]->41idx(0x0,0x0)`, `b=[0x6,0x1b078578]->41tok(0x0,0x0)`, `c=[0x7,0x1b078579]`, `oob=0x0`, `cross=0x0`, `sel34(sh=0xe00002c2,hi=0xe00002c2,sid=0xe00002c2)`.
   - `IOGPU extShapes`: `[8(st104)=0xe00002be(sc=0,st=128)] | sel8(z=0xe00002be,tok=0xe00002be) sel32idx=0xe00002c2 sel33idx=0xe00002c1`.
   - `IOGPU ucTypes(0..64)`: открываются `t1=0x0(add=0xe00002c7)` и `t33=0x0(add=0xe00002c7)`.
   - `Metal`: `postSel28=0x0[0x8,0x1c0785c7] post32=0xe00002c2 post42=0xe00002c9 postMap16=[none]`.
   - `IOConnectAddClient(gpu<->sr)`: `gpu2sr=0xe00002c7 sr2gpu=0xe00002c7`.
2. **`AppleM2ScalerCSCDriver t=0`:**
   - `sel11=0x0(sz=664,q=[0xe000400000013,0x101010101010101,...])`
   - `sel9=[8=0xe00002c2,16=0xe00002bd,32=0xe00002c2,64=0xe00002c2,128=0xe00002c2,256=0xe00002c2,512=0xe00002c2]` — селектор `9` принимает 16-байтную структуру (`0xe00002bd` = параметр/формат).
3. **`v5.kernel.mitigations` (`multiPage64k`):**
   - `multiPage64k: mk=0x0 map=0x0 dn=0x0 can=0x0 mc=[87,85,87,87] bytes=[11,22,33,44]` — выборочный `DONTNEED` на 2-й странице 64 KiB `IOSurface` + `MAP_MEM_VM_SHARE` сохраняет все 4 страницы и данные согласованными.

---

## 3. Исправления в `5.0.24`

1. **`Sources/KPXPCDaemonProbeModule.m` (`v5.xpc.daemons`):**
   - Блок `repSigDesc` обёрнут в `@try / @catch (NSException *)`, чтобы односторонние селекторы без reply-блока (`permanentStorageClose:`) не обрывали выполнение модуля, позволяя полностью прогнать изолированные пробы `GSProtocol` и аудит `CoreMedia` (`com.apple.coremedia.mediaplaybackd.bytestream.xpc`).
2. **`Sources/KPIOKitSelectorAuditModule.m` (`v5.iokit.selectors`):**
   - Добавлен единый помощник `KPReleaseIOGPUShmem(...)`: сначала вызывает `IOGPU sel[13]` (`hi = handle >> 32`), затем при сохранении исходного `obj_id` освобождает строго запрошенный `reqSize` через `KPDeallocateIfSameObj`.
   - На `KPReleaseIOGPUShmem` и `KPDeallocateIfSameObj(..., 0x4000, ...)` переведены `s12Res`, `s12Probe`, `s12Mat`, `s12Flags`, `shProbe` и `closeSurv` (без сырого `vm_deallocate` с размером `vm_region_64`).
3. **`control` и `Resources/Info.plist`:** версия обновлена до `5.0.24` (`24`).
