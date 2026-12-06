# KexProofV5 (5.0.4 -> 5.0.5) — Результаты прогона на iOS 27.0.1 (iPhone 15 Pro)

- **Дата отчёта:** 2026-12-06
- **Источник лога:** `kexproofv5-share-20261206-034021-967.txt` (`5.0.4`, `03:40:21`, все 11 модулей завершены без зависаний)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`, `hw.pagesize=16384`, RAM `8054767616`
- **Контекст:** `uid=501`, `euid=501`, `pid=865`, `csflags=0x22003305` (`valid=1`, `get_task_allow=1`, `platform=0`)

---

## 1. Карта IOKit UserClient и селекторов (`v5.iokit.selectors`)

Сторожевой таймер (`1800ms`) отработал штатно, ни один драйвер не заблокировал очередь.

| Сервис | `ucType` | Класс сервиса | Диапазон | `0xe00002c7` (неподдерж.) | Активные (`0xe00002c2` / `0x0`) | Геттеры `0x0` без входов |
|---|---|---|---|---|---|---|
| `IOGPU` | `1` | `AGXAcceleratorG16P` | `0..63` | `8` (`56..63`) | `56` (`0..55`) | — |
| `AGXAccelerator` | `1` | `AGXAcceleratorG16P` | `0..63` | `8` (`56..63`) | `56` (`0..55`) | — |
| `AppleM2ScalerCSCDriver` | `0` | `AppleM2ScalerCSCDriver` | `0..31` | `20` (`12..31`) | `12` (`0..11`) | `sel 5 (sc=1,st=0)`, `sel 11 (0x0: sc=15,st=664)` |
| `IOSurfaceRoot` | `0` | `IOSurfaceRoot` | `0..127` | `0` | `128` (`0..127`, таблица `>127`) | `sel 32 (sc=1,st=0)` |
| `AppleJPEGDriver` | `0` | `AppleJPEGDriver` | `0..127` | `0` | `128` (`0..127`, таблица `>127`) | — |
| `IOHIDEventService` | `2` | `AppleARMPMUPowerSensor` | `0..127` | `0` | `128` (`0..127`, таблица `>127`) | — |
| `IOMobileFramebuffer` | `0` | `AppleCLCD2` | `0..127` | `0` | `128` (`0..127`, таблица `>127`) | `4,7,8(sc=2),18,25,77,80,82,91,92,98` |
| `IOMobileFramebuffer` | `1` | `AppleCLCD2` | `0..63` | `0` | `64` (`0..63`, таблица `>63`) | `4,7,8(sc=2),18,25` |
| `IOMobileFramebuffer` | `2` | `AppleCLCD2` | `0..63` | `0` | `64` (`0..63`, таблица `>63`) | `4,7,8(sc=2),18,25` |

### Выводы по IOKit для v5.0.5
1. У `IOSurfaceRoot`, `IOMobileFramebuffer`, `AppleJPEGDriver` и `IOHIDEventService` таблицы методов больше `127` — в `v5.0.5` диапазон расширяется до `255` для фиксации точной границы `0xe00002c7`.
2. В `v5.iosurface.iofb` подтверждены открываемыми дополнительные `ucType`: `IOMobileFramebuffer` (`t=3..8`), `AppleM2ScalerCSCDriver` (`t=1..8`), `AppleJPEGDriver` (`t=1..8`). В `v5.0.5` добавляем селекторный аудит для `t=1..2` (`M2Scaler`, `AppleJPEG`) и `t=3..4` (`IOFB`).
3. Для найденных геттеров (`M2Scaler` `sel 5, 11`, `IOSurfaceRoot` `sel 32`, `IOFB` `4,7,8,18,25,77,80,82,91,92,98`) в `v5.0.5` выводятся фактические значения скаляров/заголовка структуры и проверяется реакция `IOSurfaceRoot sel 32` на создание/блокировку `IOSurface`.

---

## 2. XPC, `GenerationalStorage` и `libsystem_containermanager` (`v5.xpc.daemons`)

1. **`com.apple.revisiond` (`sb=0`, `CVE-2026-112487`):**
   - `GSStorageManager` подтвердил полную доступность в контейнере:
     - `isPermanentStorageSupportedAtURL:` -> `YES`, `mayPermanentStorageBeSupportedAtURL:` -> `YES`
     - `permanentStorageForItemAtURL:allocateIfNone:YES` -> `<GSPermanentStorage docid:184>` (`err=none`)
     - `NSXPCConnection` по протоколу `GSProtocol` (опции `0` и `4096`) -> `LIVE`.
   - Вызов `temporaryStorageForItemAtURL:locatedAtURL:` с передачей файла вместо родительского каталога вернул отказ FS (`couldn't be saved in the folder "tmp"`). В `v5.0.5` передаётся каталог `NSTemporaryDirectory()` и проверяется полный цикл `stagingURLforCreatingAdditionWithError:` / `additionsWithNames:inNameSpace:` + очистка `deallocateDocumentIDOfItemAtURL:`.
2. **`com.apple.containermanagerd` (`sb=0`):**
   - `[MCMAppDataContainer containerWithIdentifier:...]` вернул живой объект контейнера с `persona: DB5F0E27-8C27-4C65-B6F5-666EB4C578B4`.
   - Прямой C-вызов `container_query_create(2)` + `container_query_get_single_result` вернул `res=0x12cabca00`, но `container_get_path(res) == <nil>`. В `v5.0.5` проверяются `container_query_set_identifiers`, `container_query_operation_set_flags`, `container_query_get_last_error`, `container_get_error_description`, `container_get_identifier` и результаты по классам `1..14`.
3. **Расширение карты `sb=0` сервисов:**
   - В `v5.0.5` добавляется матрица проверки `mach-lookup` + XPC-пинга для дополнительных системных демонов (`com.apple.lsd.modifydb`, `com.apple.CoreAuthentication.daemon`, `com.apple.tccd`, `com.apple.nesessionmanager`, `com.apple.symptomsd`, `com.apple.analyticsd`, `com.apple.pasteboard.pasted`).

---

## 3. VM CoW и граница external-object (`v5.kernel.mitigations`, `CVE-2026-112576`)

- `extRemap(copy=1)` на базе `IOSurface`: `kr=0x0 (cur=0x3 max=0x3)`, `sm=2 ref=1`, при записи `0x77` получено `postSurf=0x42` (**`COW_ISOLATED`**).
- `rwEntryCowWrite` (`mach_make_memory_entry_64(RW)` + `vm_map(copy=1)`): при записи `0x88` получено `postSurf=0x42` (**`COW_ISOLATED`**), `sm=2 ref=1`.
- `cpEntryWrite` (`MAP_MEM_VM_COPY` + `vm_map(copy=0, RW)`): `mapKr=0x11` (`KERN_INVALID_RIGHT`), маппинг отклонён ядром.
- **План на v5.0.5:** проверить `MAP_MEM_VM_COPY` с `vm_map(copy=0, R/R)` и `vm_map(copy=1, RW/RW)`, `MAP_MEM_VM_SHARE` (`0x400000`), `vm_remap(copy=0, VM_INHERIT_SHARE)` для `IOSurface`, а также `vm_behavior_set(VM_BEHAVIOR_DONTNEED)` и `IOSurfaceSetPurgeable(Empty)` на алиас-хендлах (`IOSurfaceLookup` / `IOSurfaceLookupFromMachPort`).
