# KexProofV5 (5.0.28) — Результаты полного прогона на iOS 27.0.1 и план `5.0.29`

- **Дата отчёта:** 2026-12-06
- **Источник лога:** `kexproofv5-share-20261206-131225-355.txt` (`5.0.28`, все 11 из 11 модулей завершены без падений и таймаутов)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`, `uid=501`, `pid=913`

---

## 1. Подтверждённые результаты прогона `5.0.28`

### 1.1 `com.apple.revisiond` (`NSXPC GSProtocol`, `sb=0`, `CVE-2026-112487`)
- **Исправление падения `5.0.27` подтверждено:** `GS storeImportCookie: ok=0` завершился без сбоя; проверка `method_getTypeEncoding` + `NSMethodSignature` + `objc_msgSend(..., NULL)` устранила обращение к невалидному `isa` в `objc_retain`.
- **Поведение операций на `docid=262` (`PerUID/501/106/`):**
  - `NSXPC(same-nx sid=1) setOptions(t=Q): ok=1 err=none` — прямой RPC `setAdditionOptionsInStorage:` отработал успешно.
  - `NSXPC(same-nx sid=1) listAdditions: cnt=2 d1=0 d2=0 st=N err=none` — подтвердил наличие 2 записей, оставшихся от нештатно прерванного прогона `5.0.27` (поэтому `createAdditionInStorage:` получил ошибку существования одноимённой записи).
  - `NSXPC(same-nx sid=1) getOne('kp5_stg_reg_add')` вернул `XPCERR(4101)` — в `openIface` не были зарегистрированы `setClasses:` для reply-аргументов `getAdditionInStorage:andNameSpace:named:completionHandler:`.
  - `NSXPC(same-nx sid=1) mergeInfo(t=@)` вернул `XPCERR(4097)` — в `openIface` не были зарегистрированы разрешённые классы для входного аргумента `value:` (`argumentIndex:3 ofReply:NO`).
  - `NSXPC(iso-opt0) listUnderPath:` для `Library/Caches`, `PerUID/501` и `Library/Preferences` стабильно отклоняется с `GSLibraryErrorDomain error 6 - caller doesn't have read access to requested location`.

### 1.2 `IOSurfaceAccelerator.framework` и `AppleM2ScalerCSCDriver` (`OPEN_OK`, `t=0..8`)
- **`IOSurfaceAccelerator.framework` (`tid=130`):**
  - `IOSurfaceAcceleratorCreate` -> `0x0`, `IOSurfaceAcceleratorGetID` -> `0x0 (0x1)`.
  - `IOSurfaceAcceleratorTransferSurface` вернул **`0x0`** (`kIOReturnSuccess`) для `bgra` (`64x64 -> 64x64`), `scale` (`64x64 -> 128x128`) и `opt` (`kIOSurfaceAcceleratorSymmetricTransformKey = 1`), а для `2vuy -> BGRA` вернул `0xe00002c7`.
  - Разрешены 10 функций (`GetTypeID`, `Create`, `GetID`, `GetServiceObject`, `TransferSurface`, `TransferSurfaceWithSwap`, `TransformSurface`, `BlitSurface`, `GetHistogram`, `GetDiag`) и 16 ключей опций (`HistogramBinMode`, `HistogramOffsetX/Y`, `HistogramWidth/Height`, `BorderFillX/Y`, `ZeroFill`, `UnwireSurfaceKey` и др.).
- **`AppleM2ScalerCSCDriver` (`t=0`):**
  - Подтверждены `sel[5]=0x0(out=0x1)`, `sel[11]=0x0(sz=664)`, `sel[7](st8)=0x1`, `sel[9](st16)=0xe00002bd`.
  - По `blacktop/ipsw-diffs` (`27.0 -> 27.2` и `27.2 -> 27.3` `24C5037i -> 24C5049d`): именно в `AppleM2ScalerCSCDriver` (`IOSurfaceAccelerator_kexts`) добавлены проверки границ плоскостей и тайлов (`validateBufferRegions`, `Plane %u tile-data offset`, `region offset + yOffset`), проверки `Histogram bin count (%ld)`, ограничения `Comm API` (`Comm API type %d in wrong slot %d`), а также отключение `GetDiag` (`get_iosaDiag_gated`) и `setProperties` как debug-only (которые на `27.0.1` ещё открыты).
- **Двусторонняя матрица `IOConnectAddClient`:** `AppleM2ScalerCSCDriver`, `IOMobileFramebuffer`, `AppleJPEGDriver` <-> `IOSurfaceRoot` возвращают `0xe00002c7`.

### 1.3 `XNU VM` и `sb=0` XPC-демоны
- **`v5.kernel.mitigations`:** подтверждены `extRemap(copy=1)` (`COW_ISOLATED`), `extRemap(copy=0, SHARE)` (`SHARED_ALIAS`), `mlockPurge`, `namedZwp` и `multiPage64k`. По `ipsw-diffs` (`27.3` `24C5037i -> 24C5049d`) в `com.apple.kernel` добавлена проверка `vmo_snapshot_policy` (`Attempted fault on a copy of a file beyond snapshotted file size via vm_fault_page`).
- **`sb=0` XPC-демоны:** `com.apple.coremedia.mediaplaybackd.bytestream.xpc` (`FigNSXPCConnection` + `.ProcessStateMonitorEndpoint`, `.Token=291`), `com.apple.containermanagerd` (`ReplyErrorExtended`), `com.apple.mobileassetd` (`MAAssetQuery(Font7): count=535`), `com.apple.securityd` (`NSOSStatusErrorDomain -50`), `com.apple.tccd` (`count=0`).

---

## 2. Что добавлено в `5.0.29`

1. **`Sources/KPXPCDaemonProbeModule.m` (`v5.xpc.daemons`):**
   - Уникальные имена тестового файла и дополнений по PID (`kp5_gs_xpc_probe_<pid>.txt`, `kp5_stg_reg_<pid>`, `kp5_stg_dir_<pid>`) + очистка через `removeAllAdditionsForNamespaces:completionHandler:`, чтобы `createAdditionInStorage:` каждый прогон создавал свежие записи и выдавал `cd2` (`com.apple.revisiond.revision`).
   - В `openIface` добавлены `setClasses:` для `getAdditionInStorage:` (`reply` 0/1/2), `createAdditionInStorage:` (`creationInfo:`) и `mergeAdditionInfoValueInStorage:` (`value:`), а при `d2=0` от `permStorageOpen` используется токен `cd2` из `createAdditionInStorage:` для проверки `listAdditionsUnderPath:` по `PerUID/501/<hex>` и `liveStgPfx`.
   - Для `CoreMedia` добавлена проверка `dladdr` символов `FigXPCRemoteClientCreate` и `FigByteStreamCreateRemote`.
2. **`Sources/KPIOKitSelectorAuditModule.m` (`v5.iokit.selectors`):**
   - Свип `AppleM2ScalerCSCDriver` `ucType=1..8` по селекторам `0..15` (`8..2048` байт), проверка `sel[9]` с выходными буферами `16..2048` байт и дамп ненулевых полей `sel[11]` (`664` B).
   - Расширенные пробы `IOSurfaceAccelerator.framework` (`27.2`/`27.3` diff-цели): `IOSurfaceAcceleratorTransformSurface`, `Histogram*` опции (`ok` vs `oob`), `BorderFillX/Y` + `Sharpener` + `DitherControl` + `ZeroFill` + `UnwireSurfaceKey`, планарная поверхность `420v` (`kIOSurfacePlaneInfo`) туда и обратно с `BGRA`, а также `IOSurfaceAcceleratorCreate` с ненулевым словарём свойств.
3. **`Sources/KPKernelMitigationProbeModule.m` (`v5.kernel.mitigations`):**
   - Новый **Phase 2C (`File-Copy Snapshot Boundary`)** по диффу `27.3b2` (`vmo_snapshot_policy`): `mmap(MAP_PRIVATE)` + `vm_remap(VM_INHERIT_COPY)` + `mach_make_memory_entry_64(MAP_MEM_VM_COPY)` для 2-страничного файла, последующий `ftruncate` до 1 страницы и безопасная проверка второй страницы через `mincore` и `vm_read_overwrite` (без риска `SIGBUS`).
4. **`control` и `Resources/Info.plist`:** обновление версии до `5.0.29` (`29`).
