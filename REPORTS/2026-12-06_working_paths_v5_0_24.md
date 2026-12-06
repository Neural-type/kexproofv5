# KexProofV5 (5.0.24) — Результаты полного прогона на iOS 27.0.1 и план `5.0.25`

- **Дата отчёта:** 2026-12-06
- **Источник лога:** `kexproofv5-share-20261206-123022-366.txt` (`5.0.24`, все 11 из 11 модулей завершены без падений и таймаутов)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`, `hw.pagesize=16384`, RAM `8054767616`
- **Контекст:** `pid=857`, `uid=501`, `euid=501`, `csflags=0x22003305` (`valid=1`, `get_task_allow=1`, `platform=0`)

---

## 1. Подтверждённые результаты прогона `5.0.24`

### 1.1 Стабильность прогона (исправления `5.0.24`)
- **`v5.xpc.daemons`:** обёртка `repSigDesc` в `@try/@catch` устранила исключение на одностороннем селекторе `permanentStorageClose:` (`r=none(NSInvalidArgumentException)`), модуль дошёл до `VERDICT: XPC_MATRIX_COMPLETE`.
- **`v5.iokit.selectors`:** единое освобождение через `KPReleaseIOGPUShmem` (`IOGPU sel[13]` + `KPDeallocateIfSameObj` со строгим размером `reqSize`) устранило падение `CoreAnimation` (`CABackingStoreUpdate_` / `release_shmem_bitmap`), модуль дошёл до `VERDICT: IOKIT_SELECTORS_MAPPED`.

### 1.2 `com.apple.revisiond` и `NSXPC GSProtocol` (`v5.xpc.daemons`, `sb=0`)
- **Точные сигнатуры reply-блоков `GSProtocol` (из `extraSigs`):**
  - `permanentStorageOpenForHandle:withRemoteID:andDocumentID:reply:`: `v48@0:8@16Q24@32@?40` -> reply `v@?@"NSNumber"@"NSData"@"NSData"@"NSError"` (4 аргумента).
  - `createAdditionInStorage:stagedFileDescriptor:creationInfo:completionHandler:`: `v48@0:8q16@24@32@?40` -> reply `v@?@"NSDictionary"@"NSData"@"NSData"@"NSError"` (4 аргумента).
  - `listAdditionsOfStorage:nameSpace:withOptions:withoutOptions:andEnumerationState:completionHandler:`: `v64@0:8q16@24Q32Q40@48@?56` -> reply `v@?@"NSArray"@"NSData"@"NSData"@@"NSError"` (**5 аргументов**, включая два `NSData` до enumeration state).
  - `getAdditionsInStorage:andNameSpace:named:completionHandler:`: `v48@0:8q16@24@32@?40` -> reply `v@?@"NSArray"@"NSData"@"NSData"@"NSError"` (**4 аргумента**).
  - `listAdditionsUnderPath:withNameSpace:withOptions:withoutOptions:andEnumerationState:completionHandler:`: `v64@0:8@16@24Q32Q40@48@?56` -> reply `v@?@"NSArray"@@"NSError"` (3 аргумента).
- **Причины ошибок в `5.0.24`:**
  - `NSXPC(iso-list)` и `NSXPC(iso-get)` получили `XPCERR(4097)` при живом соединении `(nx=LIVE)`, потому что в коде `5.0.24` передавался 3-аргументный reply-блок вместо 5-аргументного (`list`) и 4-аргументного (`get`).
  - `NSXPC(same-nx-direct) createAddition` вернул `GSLibraryErrorDomain error 1 - Instance id 236 does not exist for <GSClient 857>`, так как `permanentStorageOpen` вызывался с `withRemoteID:0ULL`, а `createAdditionInStorage:` принимает клиентский `remoteID` / активный идентификатор экземпляра (или требует ненулевой `withRemoteID`).
- **Подтверждённая выдача sandbox-расширений от `revisiond` (`opt=0`, `uid=501`):**
  - `stagingPrefix(NSUUID)` вернул `pfx=/private/var/mobile/.DocumentRevisions-V100/staging/501-857-ZzGbH38W` и `extLen=241` (`sandbox_extension_consume` `h=7`, доступ `rw=(-1->0)`).
  - `permStorageOpen` вернул `num=236` и `d2` длиной `231` байт (`sandbox_extension_consume` `h=6`, расширение `com.apple.revisiond.revision` на `/private/var/mobile/.DocumentRevisions-V100/PerUID/501/ec`).
  - `listAdditionsUnderPath:` для `Library/Caches`, `PerUID/501` и `Library/Preferences` отклоняется с `GSLibraryErrorDomain error 6 - caller doesn't have read access to requested location`.

### 1.3 Достижимые XPC-демоны (`sb=0`) помимо `revisiond`
- **`com.apple.coremedia.mediaplaybackd.bytestream.xpc`:** возвращает живой словарь с `.ProcessStateMonitorEndpoint => <endpoint>`, `.Token = 291`, `.ErrorReturn = -16151`. В `CoreMedia` присутствуют `FigXPCRemoteClientCreate`, `FigByteStreamCreateRemote`, `FigRemoteOperationSenderCreate`, `FigNSXPCConnection`.
- **`com.apple.containermanagerd`:** активный ответ (`ErrorType=72`, `ErrorCategory=3`); `container_query` разрешает только собственный `cls=1` (bundle) и `cls=2` (data) и отклоняет сторонние `bundleID` с `NOT_ENTITLED_FOR_OPERATION (55)`.
- **`com.apple.tccd` / `com.apple.securityd` / `com.apple.mobileassetd`:** `tccd` отвечает пустым словарём на `{service: "TCCAccessCopyInformation"}`, `securityd` отвечает `NSOSStatusErrorDomain -50`, `MAAssetQuery(Font7)` возвращает `535` записей каталога без локальных URL.

### 1.4 Доступные IOKit UserClients (`uid=501`, `OPEN_OK`)
- **`IOGPU` / `AGXAccelerator` (`AGXAcceleratorG16P`):**
  - Открываются **`ucType=1`** (`0x0`) и **`ucType=33`** (`0x0`).
  - На `t=1`: `sel[12]`/`sel[13]` управляют shmem-слотами (алиасы переживают `sel[13]` и `IOServiceClose`, повторное выделение создаёт новый `vm_object`), `sel[28]`/`sel[41]` выделяют/освобождают токены (`0x1..0x7`, после работы `Metal` счётчик вырос до `0x7`), `sel[8]`, `sel[32]`, `sel[33]`, `sel[34]`, `sel[42]`, `sel[54]` принимают/проверяют структуры.
  - На `t=33`: селекторы, `IOConnectMapMemory` и `IOConnectAddClient(t1 -> t33)` ещё не просканированы.
- **`IOMobileFramebuffer` (`AppleCLCD2`):**
  - Открываются `ucType=0..8` (`0x0`). Безопасные селекторы `t=0`: `14, 50, 53, 72, 81` (`0x0`); дополнительные структурированные/скалярные попадания: `3, 6, 15, 20, 23, 78`.
- **`AppleM2ScalerCSCDriver`:**
  - Открываются `ucType=0..4` (`0x0`). `sel[11]` возвращает 664-байтную структуру конфигурации (`0xe000400000013`), `sel[7]` (`st8`) возвращает `0x1`, `sel[9]` (`st16`) возвращает `0xe00002bd` (`kIOReturnNoMemory`).
- **`AppleJPEGDriver`:**
  - Открываются `ucType=0..8` (`0x0`). При пустом входе все `0..255` возвращают `0xe00002c2` (`kIOReturnBadArgument`), что указывает на предварительную проверку размера/скаляров в `externalMethod`.

### 1.5 Ядро / VM (`v5.kernel.mitigations`)
- Подтверждена целостность `extRemap(copy=1)` (`COW_ISOLATED`), `extRemap(copy=0, SHARE)` (`SHARED_ALIAS`), `namedZwp` и `multiPage64k` (`mc=[87,85,87,87]`, `bytes=[11,22,33,44]`).

---

## 2. Что добавлено в `5.0.25`

1. **`Sources/KPXPCDaemonProbeModule.m` (`v5.xpc.daemons`):**
   - Исправлены сигнатуры reply-блоков `getAdditionsInStorage` (4 аргумента) и `listAdditionsOfStorage` (5 аргументов) в изолированных `NSXPCConnection`-пробах.
   - Добавлена инспекция `GSPermanentStorage` (ivars/remoteID) и тест `permanentStorageOpenForHandle:withRemoteID:andDocumentID:reply:` с ненулевым `withRemoteID` (`1ULL`) + вызов `createAdditionInStorage:`, `listAdditionsOfStorage:`, `getAdditionsInStorage:` и `permanentStorageClose:` с `remoteID` vs `num`.
   - Добавлен аудит `com.apple.coremedia.mediaplaybackd.bytestream.xpc` (проба полученного `.ProcessStateMonitorEndpoint` + проверка `FigXPCRemoteClientCreate` / `FigByteStreamCreateRemote` / `FigNSXPCConnection`).
2. **`Sources/KPIOKitSelectorAuditModule.m` (`v5.iokit.selectors`):**
   - Полный скан `IOGPU ucType=33`: `sweepWithWatchdog` (`0..63`), `IOConnectMapMemory` (`0..16`) и двусторонний `IOConnectAddClient` (`t1 <-> t33`, `t33 <-> IOSurfaceRoot`).
   - Расширенная проба `IOGPU t=1` селекторов `8, 32, 33, 34, 42, 54` с подстановкой `shHandle`, `shHi`, `sel[28]` токена и `liveSid`.
   - Пробы `AppleM2ScalerCSCDriver` (`t=0..4` `mapMemory`, `sel[9]` с ненулевыми 16B/32B структурами, `addClient(m2 <-> sr)`), `IOMobileFramebuffer` (`t=0..8` `mapMemory`, `addClient(iofb <-> sr)`) и `AppleJPEGDriver` (свип размеров структур `16..512B` и скаляров для поиска не-`0x2c2` селекторов).
3. **`control` и `Resources/Info.plist`:** обновление версии до `5.0.25` (`25`).
