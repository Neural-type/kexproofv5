# KexProofV5 (5.0.30) — Результаты полного прогона на iOS 27.0.1 и план `5.0.31`

- **Дата отчёта:** 2026-12-06
- **Источник лога:** `kexproofv5-share-20261206-133619-556.txt` (`5.0.30`, все 11 из 11 модулей завершены без падений и таймаутов)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`, `uid=501`, `pid=942`

---

## 1. Подтверждённые результаты прогона `5.0.30`

### 1.1 `XNU VM` — `Phase 2C` (`File-Copy Snapshot Boundary`, `27.3b2 vmo_snapshot_policy`)
- После записи двух страниц (`0xA1`, `0xB2`) и создания отображений `MAP_PRIVATE` (фолтилась только страница 0), `vm_remap(..., VM_INHERIT_COPY)` и `mach_make_memory_entry_64(MAP_MEM_VM_SHARE / MAP_MEM_VM_COPY)` + `vm_map`:
  - `ftruncate(sfd, 16384)`:
    - `sh` (`MAP_SHARED`): `rd=0x1:0x00` (`KERN_INVALID_ADDRESS` за новым EOF — граница соблюдена).
    - `priv` (`MAP_PRIVATE`), `remap` (`VM_INHERIT_COPY`) и `entryCopy`: все три вернули **`rd=0x0:0xb2`** на второй странице (`mc=07,85` / `07,c5`), то есть чтение нефолченной до усечения страницы за новым EOF прошло без ошибки.
  - `ftruncate(sfd, 0)` (`fileSnapVmCopy`):
    - `MAP_MEM_VM_COPY` (`mapF` с `copy=FALSE`, `mapT` с `copy=TRUE`) и `rem0` (`vm_remap`) вернули **`rd=0x0:0xb2`** на странице за нулевым EOF.
- Для разделения эффекта резидентного кэша страницы 1 и отложенного `vm_fault_page` за EOF в `5.0.31` добавляется `Phase 2C.3` с `F_NOCACHE` + `fsync` и `ftruncate(0)` как до, так и после `vm_remap`.

### 1.2 `com.apple.revisiond` (`NSXPC GSProtocol`, `sb=0`, `CVE-2026-112487`)
- **Изолированные `NSXPCConnection` с настройкой `setClasses:` до `resume`:**
  - `NSXPC(iso extHeld) listUnderPath:` по `PerUID/501/113`, `com.apple.documentversions`, `staging/501-942-TqZNE3BD`, `PerUID/501/112` на живом соединении (`nx=LIVE`) стабильно вернул `GSLibraryErrorDomain error 6 - caller doesn't have read access to requested location` (подтверждён отказ при активном расширении без сбоя соединения).
  - `NSXPC(iso mergeInfo dict)` и `str` вернули `XPCERR(4097)` при `nx=LIVE`, а `NSXPC(iso mergeInfo data)` с произвольными байтами вернул `ok=0 err=GSLibraryErrorDomain error 1 - Invalid plist value received` — то есть `mergeAdditionInfoValueInStorage:` ожидает именно `NSData` с сериализованным plist-словарём.
- **Свип `getFileIdForDocumentId:onDevice:reply:`:**
  - `1=0(0,2)`, `2=0(0,2)`, **`10=81633(1790111468,0)`**, `274=3204557(1796553373,0)`, `275=3204574(1796553373,0)` — `docid=10` разрешился в реальный inode (`fid=81633`).
- **`replaceDocumentWithContentsOfAddition:` (`replaceWithStgDirSym`):**
  - Вернул `ok=1 err=none`, но проверка `lstat(xpcProbePath)` показала `docLs=-1`, поскольку `GenerationalStorage` удаляет расширение `.txt` (аналогично `docURL=kp5_gs_probe2` в `replaceWithRegFile`). В `5.0.31` проверяется `[xpcStore documentURL]` и путь без расширения.

### 1.3 `IOSurfaceAccelerator.framework` и `AppleM2ScalerCSCDriver` (`OPEN_OK`, `t=0..8`)
- `IOSurfaceAcceleratorTransformSurface`: `transform=0x0`
- `Histogram`: `ok=0x0`, `oob(OffsetX=60,Width=32)=0xe00002c2`
- `extraOpts` (`BorderFillX/Y`, `Sharpener`, `DitherControl`, `ZeroFill`, `UnwireSurfaceKey`): `0x0`
- `420v` (`NV12` <-> `BGRA`): `nv12=(toBgra:0x0,fromBgra:0x0,tr:0x0)`
- `scaleOpt` + `createOpt`: `0x0`
- `AppleM2ScalerCSCDriver` `m2Acc=(s7:0x1, s9:0xe00002bd)` — `sel[7]` с `accId` возвращает `0x1`, а `sel[9]` с 16-байтной парой возвращает `0xe00002bd`.

### 1.4 `IOGPU` (`t=1`) и `CoreMedia` (`sb=0`)
- `IOGPU t=1`: `sel[28]` / `sel[41]` / `sel[12]` / `sel[13]` штатно работают; `sel[34]` возвращает `0xe00002c1`, `sel[42]` — `0xe00002c9`, `sel[8]` — `0xe00002be` (`sz=128`).
- `CoreMedia`: `FigXPCRemoteClientCreate` разрешён в `CoreMedia` (`0x1a06e001a3dea7dc`), `FigByteStreamCreateRemote` не найден в `CoreMedia` (в `5.0.31` проверяется `MediaToolbox`).

---

## 2. Что добавлено в `5.0.31`

1. **`Sources/KPKernelMitigationProbeModule.m` (`v5.kernel.mitigations`):**
   - `Phase 2C.3` (`fileSnapNoCache`): `F_NOCACHE` + `fsync` + переоткрытие `O_RDONLY`, `mmap(MAP_PRIVATE)` и `vm_remap(VM_INHERIT_COPY)` до и после `ftruncate(tfd2, 0)` с фиксацией `mincore` и `vm_read_overwrite`.
2. **`Sources/KPXPCDaemonProbeModule.m` (`v5.xpc.daemons`):**
   - Передача валидных `NSPropertyListBinaryFormat_v1_0` и `NSPropertyListXMLFormat_v1_0` данных в `mergeAdditionInfoValueInStorage:`.
   - Проверка `[xpcStore documentURL]` и пути без `.txt` после `replaceDocumentWithContentsOfAddition:` для staged-директории с симлинком `sym_hosts -> /etc/hosts`.
   - Расширенный свип `getFileIdForDocumentId:` (`1..11` + собственные `docid`) и поиск `FigByteStreamCreateRemote` в `MediaToolbox.framework`.
3. **`Sources/KPSoftSymbols.h` и `Sources/KPIOKitSelectorAuditModule.m` (`v5.iokit.selectors`):**
   - Добавлены `IOConnectSetCFProperties`, `IOConnectSetCFProperty` и `IORegistryEntrySetCFProperties`.
   - Пробы `IOSurfaceAcceleratorSetProperties`, `IOSurfaceAcceleratorGetDiag`, `IOSurfaceAcceleratorGetHistogram`, `IOSurfaceAcceleratorBlitSurface`, `IOSurfaceAcceleratorTransferSurfaceWithSwap`.
   - Граничные пробы `HistogramBinMode` (`0, 2, 4, 256, 512`), `420v` со смещением плоскостей (`4096`, `16384`) внутри 64 KiB, `IORegistryEntryCreateCFProperties` + `IOConnectSetCFProperties` на `IOGPU` и `AppleM2ScalerCSCDriver`, а также `sel[7]`/`sel[9]` с 664-байтной конфигурацией из `sel[11]`.
4. **`control` и `Resources/Info.plist`:** обновление версии до `5.0.31` (`31`).
