# KexProofV5 (5.0.3 -> 5.0.4) — Результаты прогона на iOS 27.0.1 (iPhone 15 Pro)

- **Дата отчёта:** 2026-12-06
- **Источники логов:**
  - `kexproofv5-share-20261206-032938-878.txt` (`5.0.3`, `03:25:34`, модули `device.info` .. `v5.iosurface.iofb`)
  - `kexproofv5-share-20261206-033012-923.txt` (`5.0.3`, `03:29:52`, модули `v5.audio.compress`, `v5.ane.interface`, `v5.kernel.mitigations`)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`, `hw.pagesize=16384`, RAM `8054767616`
- **Контекст:** `uid=501`, `euid=501`, `csflags=0x22003305` (`valid=1`, `get_task_allow=1`, `platform=0`)

---

## 1. Почему зависла проба `v5.iokit.selectors` в v5.0.3

- В `kexproofv5-share-20261206-032938-878.txt` модуль `v5.iosurface.iofb` завершился в `03:25:37-847`, после чего очередь перешла на `KPIOKitSelectorAuditModule` (`v5.iokit.selectors`).
- Причина зависания: в `v5.0.3` на каждый селектор с ответом `0xe00002c2` (`kIOReturnBadArgument`) выполнялся синхронный перебор шести форматов `shapes[]`, включая `{0, 0}` (`0` скаляров, `0` байт структуры, `0` входов). Вызов `{0, 0}` на `IOSurfaceRoot`, `IOMobileFramebuffer` или `IOHIDEventService` прошёл проверку `IOExternalMethodDispatch` и вошёл в блокирующий метод ядра (ожидание события / vsync / блокировки) без таймаута и промежуточного вывода в `KPLog`.
- В ручном прогоне (`03:29:52`) три оставшихся модуля (`v5.audio.compress`, `v5.ane.interface`, `v5.kernel.mitigations`) отработали за ~2 секунды.

### Исправление в v5.0.4 (`KPIOKitSelectorAuditModule.m`)
1. Каждая пара `(service, ucType)` выполняется под сторожевым таймером (`1800ms`) с фиксацией последнего `(sel, shape)`. При блокировке метод сразу возвращает диагностическую строку с точным индексом `sel` и переходит к следующему драйверу.
2. Пошаговый вывод каждого драйвера пишется в `KPLog.shared` сразу по завершении.
3. Из автоматического перебора исключён формат `{0, 0}`, вызывающий блокирующие методы ожидания без аргументов.

---

## 2. Подтверждённые рабочие каналы и границы (v5.0.3)

### 2.1 `com.apple.revisiond` и `GenerationalStorage.framework` (`v5.xpc.daemons`, `CVE-2026-112487`)
- `GenerationalStorage.framework` загружен из `uid=501` (`GSStorageManager=0x27a997e18`).
- Перечислены 11 классов (`GSAddition`, `GSDaemonProxySync`, `GSStagingPrefix`, `GSPermanentStorage`, `GSTemporaryStorage`, `GSStorageManager` и др.) и 6 протоколов (`GSProtocol`, `GSAdditionStoring`, `GSAdditionStoringPrivate`, `GSLibraryProtocol` и др.).
- Реальный вызов `[GSStorageManager manager]` -> `permanentStorageForItemAtURL:allocateIfNone:NO` на файле внутри контейнера вернул осмысленный ответ демона `revisiond`:
  `GSLibraryErrorDomain error 7 - no storage for .../tmp/kp5_gs_probe.txt`.
- Замечание по имени селектора: фактический метод на `GSStorageManager` называется `isPermanentStorageSupportedAtURL:error:`, а протокол `NSXPCConnection` — `GSProtocol` (а не `GSDaemonProtocol`).
- **Обновление в v5.0.4:** добавлен дамп методов `GSProtocol`, `GSLibraryProtocol`, `GSAdditionStoring`, `GSDaemonProxySync`, а также тесты `isPermanentStorageSupportedAtURL:error:`, `mayPermanentStorageBeSupportedAtURL:error:`, `permanentStorageForItemAtURL:allocateIfNone:YES`, `temporaryStorageForItemAtURL:locatedAtURL:error:` с очисткой.

### 2.2 `com.apple.containermanagerd` (`v5.xpc.daemons`)
- `[MCMAppDataContainer containerWithIdentifier:@"com.stealth.kexproofv5.ZK3K3TZ6JR" error:]` успешно вернул живой объект `MCMAppDataContainer (2)` с UUID и `persona: DB5F0E27-8C27-4C65-B6F5-666EB4C578B4`.
- **Обновление в v5.0.4:** добавлена проверка прямого C-API `container_query_create` / `container_query_set_class(2)` / `container_query_get_single_result` / `container_get_path` из `libsystem_containermanager.dylib`.

### 2.3 VM CoW и External-Object Boundary (`v5.kernel.mitigations`, `CVE-2026-112576`)
- `surfEntry(RW): make=0x0 mapCow=0x0 | make(VM_COPY)=0x0` — создание `RW` memory entry от `IOSurface` и `vm_map(..., copy=TRUE)` прошли с `KERN_SUCCESS`, как и `MAP_MEM_VM_COPY`.
- `extRemap(copy=1)` вернул `kr=0x0 (cur=0x3 max=0x3)`, `share_mode=2`, `ref_count=1`.
- Тест записи в `extRemap` (`pre=0x42 postRemap=0x77 postSurf=0x42`) подтвердил `COW_ISOLATED` на пути `vm_remap(copy=1)`.
- **Обновление в v5.0.4:** добавлена проверка изоляции записи для `rwMappedCow` (`mach_make_memory_entry_64(RW)` + `vm_map(copy=1)`) и `cpEntry` (`MAP_MEM_VM_COPY` + `vm_map(copy=0)`).

### 2.4 `IOSurface` и `IOMobileFramebuffer` (`v5.iosurface.iofb`)
- `nested(RO->RW)`, `crossHandle(RW->lookupRO)`, `machPortAlias(RW->RW)` и `concurrent2x200` все завершились с `0x0` (`seed=5->5`, `useCount=0->0`).
- `IOMobileFramebuffer`: открываются все `type=0..8`; 50 циклов `open/close` на `type=0..2` прошли `50/50` (`lastErr=0x0`).

### 2.5 Закрытые направления (подтверждено на устройстве)
- `H11ANEIn` (`t=0..2`): `0xe00002c7` (`kIOReturnUnsupported`), `AppleH16ANEInterface` / `AppleH11ANEInterface`: `NOT_FOUND`, `com.apple.aned`: `sb=1`.
- `com.apple.linkd.*`, `com.apple.fileproviderd`, `com.apple.mediaanalysisd`: `sb=1` (заблокированы песочницей `container`).
- `IOHIDEventService` `t=0,1,3,4`: `0xe00002c2`; открывается только `t=2` (`AppleARMPMUPowerSensor`).
