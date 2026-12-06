# KexProofV5 (5.0.32) — Результаты прогона на iOS 27.0.1 и сборка `5.0.33`

- **Дата отчёта:** 2026-12-06
- **Источник лога:** `kexproofv5-share-20261206-135451-483.txt` (`5.0.32`, `pid=984`, `uid=501`, `10` из `11` модулей завершились без ошибок; в модуле `8` `v5.iokit.selectors` поймано Objective-C исключение `NSInvalidArgumentException`)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`

---

## 1. Подтверждённые результаты прогона `5.0.32`

### 1.1 `XNU VM` — `Phase 2C.3` (`fileSnapNoCache`, `27.3b2 vmo_snapshot_policy`)
- `fileSnapNoCache(trunc0=0, mcPre=00,00, mcPost=c5,c5): priv=(0x0:0xb2) remPre=(0x0,rd=0x0:0xb2) remPost=(0x0,rd=0x0:0xb2)`:
  - Перед `vm_remap` обе страницы отображения `mmap(MAP_PRIVATE)` на файле с `F_NOCACHE` + `fsync` + переоткрытии `O_RDONLY` не были резидентными (`mcPre=00,00`).
  - После `vm_remap(..., VM_INHERIT_COPY)` и `ftruncate(tfd2, 0)` обе страницы стали резидентными/изменёнными в `mincore` (`mcPost=c5,c5`), а чтение второй страницы за нулевым EOF прошло с `0x0:0xb2` как на исходном `MAP_PRIVATE` (`priv`), так и на `remPre` и `remPost`.
  - Для строгого разделения эффекта предварительного копирования при `vm_remap` и чистого отложенного фолта за EOF в `5.0.33` добавлен `Phase 2C.4` (`fileSnapPureLazy`), где `ftruncate(0)` выполняется до любого `vm_remap` и чтения.

### 1.2 `com.apple.revisiond` (`NSXPC GSProtocol`, `sb=0`)
- **`mergeAdditionInfoValueInStorage:` + `getAdditionInStorage:` (`readback`):**
  - `NSXPC(iso mergeInfo binPlist): ok=1 err=none readback=(info={ cr = 0; ns = "com.apple.documentversions"; o = 1; sID = 290; sz = 24; u = ".../kp5_stg_reg_984"; } err=none) (nx=LIVE)`.
  - Оба формата plist (`binPlist`, `xmlPlist`) принимаются с `ok=1`, тогда как `dict` и `str` отклоняются разрывом прокси `XPCERR(4097)`.
- **`permStorageOpenForHandle:` граничные пробы (`iso-opt0`):**
  - `fh+docid_minus1`, `fh+docid_1`, `fh+docid_5`, `fh+docid_10` отклоняются с `GSLibraryErrorDomain error 2 - invalid path`.
  - `etc_hosts+ownDoc` вернул `num=nil d1=0 d2=0 err=none (nx=LIVE)` — при несовпадении тома (`/etc/hosts` на корневом томе vs `docid=290` на `/private/var`) `revisiond` не выдаёт `sid` и не возвращает ошибку.
- **`getFileIdForDocumentId:onDevice:reply:`:**
  - `1=0(0,2)`, `2=0(0,2)`, `3=0(0,2)`, `5=81628(1790111468,0)`, `10=81633(1790111468,0)`, `11=81634(1790111468,0)`, `289=3205614(1796554487,0)`, `290=3205631(1796554488,0)`.
- **`GS replaceWithStgDirSym`:**
  - `ok=1 err=none docLs=-1 curDoc=kp5_gs_xpc_probe_984(ls=0,m=040755) symLs=0(m=0120755,rl=/etc/hosts,open=0)`.

### 1.3 Исключение в модуле `8` (`v5.iokit.selectors`)
- После завершения всех свитпов `targets[]` (последняя запись лога — `IOMobileFramebuffer t=8`) модуль прервался с исключением:
  - `EXCEPTION in module v5.iokit.selectors: -[__NSCFNumber count]: unrecognized selector sent to instance 0xaaebf030fe748b9e`
- В результате не дошли до печати секции `Connected IOSurface -> IOKit Selector Correlation`, `IOSurfaceAccelerator 27.3`, `M2Scaler`, `AppleJPEGDriver` и `IOConnectAddClient`.
- Наиболее вероятный источник — вызовы `IORegistryEntryCreateCFProperties` (без проверки класса возвращённого CF-объекта перед `-count`) либо передача числовых значений (`@1`, `@(cv)`, `@255`) для одного из новых ключей `IOSurfaceAccelerator` (`Comm`, `hwFlags`, `HistogramMaxPixelValue`) в `IOSurfaceAcceleratorTransferSurface`.

---

## 2. Что изменено в `5.0.33`

1. **`Sources/KPIOKitSelectorAuditModule.m` (`v5.iokit.selectors`):**
   - Добавлена проверка `[... isKindOfClass:NSDictionary.class]` / `NSArray.class` перед вызовом `count` для результатов `IORegistryEntryCreateCFProperties` (`gpuPropsRef`, `m2P`).
   - Новые вызовы `IOSurfaceAcceleratorTransferSurface` для `Comm` (`0..3`), `hwFlags` и `HistogramBinMode` + `HistogramMaxPixelValue` изолированы в отдельные блоки `@try/@catch`, чтобы точно зафиксировать источник `NSInvalidArgumentException` и не прерывать остальной аудит модуля.
2. **`Sources/KPKernelMitigationProbeModule.m` (`v5.kernel.mitigations`):**
   - Добавлена фаза `Phase 2C.4` (`fileSnapPureLazy`): `F_NOCACHE` + `fsync` + `O_RDONLY`, `mmap(MAP_PRIVATE)` и `mmap(MAP_SHARED)`, затем `ftruncate(tfd3, 0)` **до** любых обращений и `vm_remap`, с замерами `mincore` на каждом шаге и последующим `vm_read_overwrite` + пост-усечённым `vm_remap`.
3. **`Sources/KPXPCDaemonProbeModule.m` (`v5.xpc.daemons`):**
   - В `NSXPC(iso-get)` передаётся реальное имя созданной записи `qRegName` (`kp5_stg_reg_<pid>`) вместо несуществующего имени.
   - В `permStorageOpen` добавлены проверки на том же томе `/private/var` (`dev=0x1000009`): дескриптор `/private/var/mobile/Library/Preferences/.GlobalPreferences.plist` в паре с `ownDoc`, `docid=5` и `docid=10`.
4. **`control` и `Resources/Info.plist`:** версия обновлена до `5.0.33` (`33`).
