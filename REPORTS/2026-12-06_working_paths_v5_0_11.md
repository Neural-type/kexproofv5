# KexProofV5 (5.0.11) — Результаты прогона на iOS 27.0.1 и обновление `5.0.12`

- **Дата отчёта:** 2026-12-06
- **Источник лога:** `kexproofv5-share-20261206-045419-951.txt` (`5.0.11`, `01:54:06–01:54:19 UTC` / `04:54:06–04:54:19`, все 11 из 11 модулей завершены без падений и таймаутов)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`, `hw.pagesize=16384`, RAM `8054767616`
- **Контекст:** `pid=956`, `uid=501`, `euid=501`, `csflags=0x22003305` (`valid=1`, `get_task_allow=1`, `platform=0`)

---

## 1. Ключевые результаты прогона `5.0.11`

### 1.1 `com.apple.revisiond` и `GenerationalStorage` (`v5.xpc.daemons`) — главный практический результат
- **Сохранение символической ссылки внутри каталога добавления (`dirInnerSymlinkProbe`):**
  - В каталоге `staging` (`/private/var/mobile/.DocumentRevisions-V100/staging/501-956-MPVnesaN/...`) была создана символическая ссылка `inner_sym.txt`, после чего `createAdditionStagedAtURL:creationInfo:completionHandler:` успешно создал добавление `kp_sym_dir` в `/private/var/mobile/.DocumentRevisions-V100/PerUID/501/c0/com.apple.documentversions/kp_sym_dir`.
  - `lstat()` целевого элемента внутри постоянного хранилища подтвердил: `GS dirInnerSymlinkProbe=OK(inner_ls=0,mode=0120755,sz=107)` — демон `com.apple.revisiond` сохранил `S_IFLNK` (`0120755`) без разыменования и без ошибки.
  - При замене самого staging-узла ссылкой (`stagedSymlinkProbe`) `revisiond` вернул `GSLibraryErrorDomain error 2 - Unable to open ...`, то есть корень staging открывается с проверкой типа/пути, но вложенные симлинки внутри staging-каталога переносятся в `PerUID/501/...` как есть.
- **`sbExt` и права `addMeta`:**
  - `addMeta` вернул 231-байтный токен `sandboxExtension` с классом `com.apple.revisiond.revision` для `/private/var/mobile/.DocumentRevisions-V100/PerUID/501/c0.`, каталог `kp_add1` (`mode=040500, uid=501, sz=21`), `children=[kp_item.txt]`.
  - `replaceDocumentWithContentsOfAddition:` отработал с `YES` (`kp_prev1`), `prepareAdditionCreationWithItemAtURL:byMoving:NO` вернул staging-путь в `MPVnesaN/RV1kuw8j/kp_prep1`.
- **Полный дамп `GSProtocol` (`26` методов):** получены точные ObjC type encodings для всех required и optional методов (`isPermanentStorageSupportedForHandle:reply:`, `permanentStorageIDForHandle:reply:`, `permanentStoragePrefixForHandle:reply:`, `getFileIdForDocumentId:onDevice:reply:`, `listAdditionsUnderPath:...`, `stagingPrefixForDevice:volumeUUID:reply:`).

### 1.2 Прочие `sb=0` XPC-сервисы (`v5.xpc.daemons`)
- **`com.apple.coremedia.mediaplaybackd.bytestream.xpc`:**
  - Запрос `op=ping` и `MessageType=Ping` на основной сервис стабильно возвращает `.ProcessStateMonitorEndpoint => <endpoint>`, `.ErrorReturn => -16151`, `.Token => 296`.
  - Первый вызов `subEndpoint [kp_probe=ping]` вернул тот же словарь, а второй `subEndpoint [MessageType=Ping]` на том же endpoint завершился `Connection interrupted`.
  - `CoreMedia.framework` загружен (`1030` классов, `FigXPCRemoteClientCreate` найден, `FigRemoteOperationSenderCreate` отсутствует).
- **`com.apple.securityd` (`sb=0`) и `com.apple.tccd` (`sb=0`):**
  - `SecItemCopyMatching` возвращает `-25300` (`errSecItemNotFound`), прямое XPC `operation=SecItemCopyMatching` отвечает `NSOSStatusErrorDomain code=-50`.
  - `tccd` принимает словари без разрыва соединения (возвращает пустой dict).

### 1.3 `IOKit` UserClients и `Metal` (`v5.iokit.selectors`, `v5.iosurface.iofb`)
- **`IOGPU t=1` / `AGXAccelerator t=1` (`AGXAcceleratorG16P`):**
  - `Metal.framework` создаёт `AGXG16Device`, `MTLCommandQueue` и `MTLTexture` поверх `IOSurface`, при этом глобальный счётчик `IOGPU t=1 sel[28]` инкрементируется (`[0x1, 0x1a0d11c5]` -> `[0x2, 0x1a0d11c6]` -> `[0x3, 0x1a0d11eb]`).
  - `sel[41]` принимает `in1=0` и `in1=sid` с возвратом `0x0`, `sel[34]` возвращает `0xe00002c1` (`NotPrivileged`). `mapMemory(0..4)` возвращает `[none]` до отправки команд.
- **`IOSurfaceRoot t=0`:**
  - `sel[19]` (`st64` с `sid`) -> `0x0`, `sel[30]` -> `0xe00002c1`, `sel[36]` -> `0xe00002bd(sc=2)`, `sel[37]` -> `0xe00002bf`, `mapMemory(0..4)` -> `0xe00002c2`.
  - `sel[32]` даёт 16 КБ shared-регион (`sm=5, prot=0x1/0`), все 2048 qword-слотов нулевые.
- **`IOMobileFramebuffer t=0` и `AppleM2ScalerCSCDriver t=0`:**
  - `IOFB t=0` `sel[12,13,19,22,31,33,49,51]` возвращают `0x0` (при `in1=0`); `M2Scaler t=0` `sel[5]` возвращает `out=0x1`, `sel[11]` — `664`-байтную структуру возможностей.

### 1.4 Граница VM (`v5.kernel.mitigations`)
- **`aliasChain`:** `VM_BEHAVIOR_REUSABLE` (`0x0`), `VM_BEHAVIOR_CAN_REUSE` (`0x0`), `mlock` (`0`) и `VM_BEHAVIOR_ZERO_WIRED_PAGES` (`0x0`) выполняются на shared-алиасах без сброса `shAddr`/`sBase` (`0xa1`).
- **`IOSurfaceSetPurgeable(kIOSurfacePurgeableEmpty)`:** снижает `pages_resident` с `1` до `0` и обнуляет байты (`sh:0x00`), `vm_purgable_control(GET_STATE)` переходит `0 -> 2 -> 0` при возврате в `NonVolatile`. Значение `mincore=0x87` в `5.0.11` зафиксировано уже после чтения `shAddr[8]` (которое повторно подгрузило страницу).

---

## 2. Что добавлено в сборку `5.0.12`

1. **`KPXPCDaemonProbeModule.m` (`v5.xpc.daemons`):**
   - `GS sbExtConsume`: тест `sandbox_extension_consume` / `sandbox_extension_release` на 231-байтном токене `sbExt` с проверкой `access()` и списка файлов в `addURL` и `PerUID/501/...`.
   - `GS stagedRegFileProbe`: проверка `rmdir(stURL)` + обычный файл; расширение `GS dirInnerSymlinkProbe` с внешней ссылкой `/etc/hosts`, `readlink()`, вызовом **`replaceDocumentWithContentsOfAddition:`** на каталоге с симлинками и проверкой **`prepareAdditionCreationWithItemAtURL:byMoving:YES`** на каталоге с симлинком.
   - Прямые `NSXPCConnection` вызовы `GSProtocol` (`isPermanentStorageSupportedForHandle:reply:`, `permanentStorageIDForHandle:reply:`, `permanentStoragePrefixForHandle:reply:`) с реальным `NSFileHandle`.
   - Изолированный тест `mediaplaybackd freshSub [MessageType=Ping first]` на свежем endpoint.
2. **`KPIOKitSelectorAuditModule.m` (`v5.iokit.selectors`):**
   - Расширенный sweep многоскалярных (`2..4`) и многоразмерных структурных (`16..256` байт) входов на `IOGPU t=1` и `IOSurfaceRoot t=0` (пропуская `sel[1]`).
   - Реальный запуск `MTLCommandQueue` -> `MTLCommandBuffer` -> `MTLBlitCommandEncoder` (`fillBuffer` + `commit` + `waitUntilCompleted`) со сверкой счётчика `IOGPU sel[28]`.
3. **`KPKernelMitigationProbeModule.m` (`v5.kernel.mitigations`):**
   - Замер `mincore()` строго **до** и **после** чтения `shAddr[8]` при `IOSurfaceSetPurgeable(Empty)`.
   - Тест **`mlockPurge`**: удержание `mlock(shAddr)` **во время** `IOSurfaceSetPurgeable(Empty)` и `vm_purgable_control(VM_PURGABLE_SET_STATE, VM_PURGABLE_EMPTY)`.
   - Тест **`parent_handle`** (`mach_make_memory_entry_64` от `shEntry`) и флага **`MAP_MEM_PURGABLE` (`0x100000`)**.
