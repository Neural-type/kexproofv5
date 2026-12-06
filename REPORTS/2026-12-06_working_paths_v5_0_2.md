# KexProofV5 (5.0.2) — Рабочие пути и дельта на iOS 27.0.1 (iPhone 15 Pro)

- **Дата отчёта:** 2026-12-06
- **Источник лога:** `kexproofv5-share-20261206-031155-533.txt` (`2026-12-06 00:11:55 +0000`, версия `5.0.2`)
- **Устройство:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), RAM `8054767616` байт, CPU `6`, `hw.pagesize=16384`
- **Система и ядро:** iOS `27.0.1` (`24A446`), `Darwin Kernel Version 27.0.0`, `xnu-13432.2.10~2/RELEASE_ARM64_T8122`
- **Контекст выполнения:** `pid=828`, `uid=501`, `euid=501`, `csflags=0x22003305` (`valid=1`, `get_task_allow=1`, `platform=0`)

---

## 1. Ключевые результаты прогона v5.0.2 (`03:11:55`)

### 1.1 IOKit-селекторы (`v5.iokit.selectors`)

1. **`IOGPU` (`t=1`) и `AGXAccelerator` (`t=1`):**
   - Оба резолвятся в `AGXAcceleratorG16P` (`AGXG16Device`, `AGXMetalG16P_B0`).
   - В диапазоне `0..63` ровно **56 активных селекторов (`0..55`)** и `8` неподдерживаемых (`0xe00002c7`, `56..63`). Граница таблицы методов определена точно.
2. **`AppleM2ScalerCSCDriver` (`t=0`):**
   - В диапазоне `0..31` ровно **12 селекторов (`0..11`)** и `20` неподдерживаемых (`0xe00002c7`).
   - **Селектор `11` вернул `0x00000000` (`KERN_SUCCESS`)** с `sc=15, st=664` (15 скалярных выходов и 664 байта структуры) без входных аргументов.
3. **`IOSurfaceRoot` (`t=0`), `IOMobileFramebuffer` (`t=0..2`), `IOHIDEventService` (`t=2`), `AppleJPEGDriver` (`t=0`):**
   - Все проверенные индексы (`0..63` или `0..31`) вернули `0xe00002c2` (`kIOReturnBadArgument`), а `0xe00002c7` (`kIOReturnUnsupported`) = `0`.
   - Причина: (а) таблицы селекторов этих драйверов длиннее `63` (или `31` для `AppleJPEGDriver`), (б) проба передавала `outScalarCnt=15, outStructCnt=4095`, поэтому `IOExternalMethodDispatch` отсекал геттеры с другими выходными размерами до входа в обработчик.
   - Наблюдение по `IOObjectCopyClass(conn)`: на 27.0.1 возвращает пустую строку для connect-порта.

### 1.2 IOSurface Lock & Concurrency (`v5.iosurface.iofb`, `CVE-2026-112477`)

- `IOSurfaceCreate(id=51, allocSize=16384)` -> `0x0`.
- `nested(RO->RW)`: `ro=0x0`, `rw=0x0`, `purgeWhileLocked=0x0` — вложенный `IOSurfaceLock` (`RO`, затем `RW`) и вызов `IOSurfaceSetPurgeable(KeepCurrent)` при удержанной блокировке оба прошли с `0x0`.
- `crossHandle(RW->lookupRO)`: `rw=0x0`, `aliasRo=0x0` — `IOSurfaceLock(RW)` на исходном хендле и `IOSurfaceLock(RO)` на алиас-хендле из `IOSurfaceLookup(sid)` оба вернули `0x0`.
- `concurrent2x200`: `lockErr=0`, `unlockErr=0`, `seed=3->3`, `useCount=0->0`.

### 1.3 VM CoW / External-Object Boundary (`v5.kernel.mitigations`, `CVE-2026-112576`)

- `surfEntry: make=0x0(sz=16384)` — `mach_make_memory_entry_64(..., VM_PROT_READ, ...)` для памяти `IOSurface` успешно создал memory entry.
- `mapCow=0x11` (`KERN_INVALID_RIGHT`) — `vm_map(..., memEntry, copy=TRUE, cur=R, max=RW, VM_INHERIT_COPY)` отклонился, так как entry создан только с `VM_PROT_READ` при запросе `max=RW`.
- `extRemap=0x0(cur=0x3 max=0x3)` — `vm_remap(..., sBase, copy=TRUE, ..., VM_INHERIT_COPY)` успешно перемапил `IOSurface` с правами `R/W` (`0x3/0x3`).
- `regionExt: kr=0x0 share_mode=2 ref_count=1 pages_res=1 prot=0x3` — `share_mode=2` (`SM_PRIVATE`), требуется проверить реальную CoW-изоляцию при записи в `extRemap`.

### 1.4 XPC & `revisiond` / `containermanagerd` / `mediaplaybackd` (`v5.xpc.daemons`)

- **`com.apple.revisiond` (`sb=0`, `CVE-2026-112487`):**
  - `GenerationalStorage.framework` загружен (`GSStorageManager=0x27a997e18`).
  - `NSXPCConnection` с `com.apple.revisiond` при `options=0` и `options=4096` (`NSXPCConnectionPrivileged`) остался `LIVE`.
  - Однако `NSProtocolFromString(@"GSDaemonProtocol")` вернул `nil`, из-за чего реального RPC-вызова через `NSXPCConnection` не произошло — нужно перечислить протоколы/методы `GenerationalStorage` через `objc/runtime.h` и выполнить штатный вызов `GSStorageManager` в пределах песочницы.
- **`com.apple.containermanagerd` (`sb=0`):**
  - На `Command=0, 1, 2` возвращает структурированный `ReplyErrorExtended { ErrorType=72, ErrorCategory=3, ErrorPOSIXErrno=0 }`.
- **`com.apple.coremedia.mediaplaybackd.bytestream.xpc` (`sb=0`):**
  - На `{op: "ping"}` выдаёт `.Token = 296`, `.ErrorReturn = -16151` и `.ProcessStateMonitorEndpoint => <endpoint>`; подключение через `xpc_connection_create_from_endpoint` к `.ProcessStateMonitorEndpoint` и отправка `{kp_probe: "ping"}` вернула аналогичный словарь.

---

## 2. Приоритетные задачи для следующей сборки (`v5.0.3`)

1. **`KPIOKitSelectorAuditModule`:**
   - Расширить `maxSel` до `127` для `IOSurfaceRoot`, `IOMobileFramebuffer`, `IOHIDEventService`, `AppleJPEGDriver`, чтобы найти точные границы таблиц (`0xe00002c7`).
   - Добавить безопасный перебор выходных форматов без входных данных (`(0,0)`, `(1,0)`, `(2,0)`, `(0,4096)`) для выявления всех read-only селекторов с ответом `0x0`.
2. **`KPIOSurfaceIOFBProbeModule`:**
   - Углубить `Phase 1B` (`CVE-2026-112477`): проверка `IOSurfaceSetPurgeable` (`Volatile` / `Empty` / `NonVolatile`) под активной блокировкой и через алиас из `IOSurfaceLookupFromMachPort`.
   - Добавить проверку жизненного цикла `open/close` для `IOMobileFramebuffer` (`t=0..2`, `CVE-2026-112459`).
3. **`KPKernelMitigationProbeModule`:**
   - В `Phase 2B` (`CVE-2026-112576`): проверить `mach_make_memory_entry_64` с `VM_PROT_READ | VM_PROT_WRITE` и `MAP_MEM_VM_COPY`, а также протестировать реальную изоляцию записи в `extRemap` (запись `0x77` в `extRemap` и чтение исходного `IOSurface`).
4. **`KPXPCDaemonProbeModule`:**
   - Снять список классов, протоколов и селекторов `GenerationalStorage.framework` (`GSStorageManager`, `GSDaemon*`) через `<objc/runtime.h>`.
   - Проверить реальный вызов `[GSStorageManager manager]` для тестового файла внутри собственного контейнера (`NSTemporaryDirectory()`), чтобы подтвердить живой канал `revisiond` из `container`.
   - Проверить символы `libsystem_containermanager.dylib` (`container_query_create` и др.) для `containermanagerd`.
