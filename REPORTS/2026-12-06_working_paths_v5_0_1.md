# KexProofV5 (5.0.1) — Рабочие пути на iOS 27.0.1 (iPhone 15 Pro)

- **Дата отчёта:** 2026-12-06
- **Источник лога:** `kexproofv5-share-20261206-030133-790.txt` (`2026-12-06 00:01:33 +0000`, версия `5.0.1`)
- **Устройство:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), RAM `8054767616` байт, CPU `6`, `hw.pagesize=16384`
- **Система и ядро:** iOS `27.0.1` (`24A446`), `Darwin Kernel Version 27.0.0`, `xnu-13432.2.10~2/RELEASE_ARM64_T8122`
- **Контекст выполнения:** `pid=821`, `uid=501`, `euid=501`, `csflags=0x22003305` (`valid=1`, `get_task_allow=1`, `platform=0`)

---

## 1. Дельта относительно предыдущего прогона (`02:29:31` → `03:01:33`)

1. **Уточнён перебор `ucType` в `v5.sandbox.surface` (`open_iokit_clients=19`):**
   - `IOGPU` открылся на `ucType=1` (`conn=0x6873`), хотя на `ucType=0` давал `0xe00002c7`.
   - `AGXAccelerator` открылся на `ucType=1` (`conn=0x3d4b`), хотя на `ucType=0` давал `0xe00002c7`.
   - `IOHIDEventService` открылся на `ucType=2` (`conn=0x68a3`), хотя `ucType=0` давал `0xe00002c2`, а `sandbox_check` для `IOHIDEventServiceFastPathUserClient` возвращал `DENIED(1)`.
2. **Расширенный скан `ucType=0..8` в `v5.iosurface.iofb`:**
   - `IOMobileFramebuffer`, `AppleM2ScalerCSCDriver` и `AppleJPEGDriver` успешно открываются для всех проверенных типов `0..8`.
   - `IOSurfaceRoot` открывается только на `ucType=0` (`t=1..8` отсекаются `0xe00002c7`).
3. **Исправлена диагностика `v5.container.boundary`:**
   - Ложный вердикт устранён: `system_baseline_readable=2`, `container_paths_readable=0`, итоговый статус `VERDICT: CONTAINER_ISOLATED_BASELINE`.
4. **Получены полные ответы XPC (`260` символов) и ответы на schema-пробы `sb=0`.**

---

## 2. Подтверждённые рабочие пути (прямой доступ из `uid=501`, профиль `container`)

### 2.1 Ядерная и драйверная поверхность (IOKit + XNU)

| Путь / компонент | Результат в логе 5.0.1 | Связанный дифф / CVE (27.0 → 27.2) | Статус и направление |
|---|---|---|---|
| `IOHIDEventService` (`ucType=2`) | `OPEN_OK [t=2(0x68a3)]` | `SANDBOX/Collection/container.md`: в `27.2` переносится под TCC `kTCCServiceMotionSensors` | **Рабочий прямой путь (специфичен для ≤ 27.0.1)**; проверить доступные селекторы `ucType=2` |
| `IOGPU` (`ucType=1`) | `OPEN_OK [t=1(0x6873)]` | Семейство AGX/GPU | **Рабочий прямой путь**; перечислить селекторы и shared-память `ucType=1` |
| `AGXAccelerator` (`ucType=1`) | `OPEN_OK [t=1(0x3d4b)]` | Семейство AGX | **Рабочий прямой путь**; перечислить селекторы `ucType=1` |
| `IOSurfaceRoot` (`ucType=0`) | `OPEN_OK [t=0(0x651b)]`, `sel[0]=0xe00002c2`; `IOSurfaceCreate` (`id=173`), `lockRO/RW=0x0`, `machPort=0x8e63`, `purgeKr=0x0` | `com.apple.iokit.IOSurface` (`402.8.0 → 403.1.0`, 2 функции): `CVE-2026-112477` | **Рабочий прямой путь (приоритет №1 для IOKit)**; аудит селекторов `0..60` и гонок блокировок / состояния `IOSurface` |
| `IOMobileFramebuffer` (`ucType=0..8`) | `OPEN_OK` для всех `t=0..8` (`0x2107..0x8ec3`), `sel[0]=0xe00002c2` | `IOMobileGraphicsFamily` (`UserClient::stop`, `Legacy::start`): `CVE-2026-112459` | **Рабочий прямой путь**; аудит жизненного цикла `open/close` и селекторов для `ucType=0..8` |
| `AppleM2ScalerCSCDriver` (`ucType=0..8`) | `OPEN_OK` для всех `t=0..8`, `sel[0]=0xe00002c7` | Дополнительная поверхность медиадрайвера | **Рабочий прямой путь**; перечислить валидные селекторы `0..60` |
| `AppleJPEGDriver` (`ucType=0..8`) | `OPEN_OK` для всех `t=0..8`, `sel[0]=0xe00002c2` | Дополнительная поверхность медиадрайвера | **Рабочий прямой путь**; перечислить валидные селекторы `0..60` |
| XNU VM CoW / `vm_remap` | `vm_allocate=OK`, `prot_ro=0x0`, `cow_remap=0x0`, `shared_remap=0x0`, `region64=0x0` | CoW external objects (`CVE-2026-112576`), `vm_sk_deferred.c` | **Рабочий прямой путь**; проверка граничных сценариев CoW external objects |
| Mach OOL Ports | `ool_ports_send(4xNULL) -> kr=0x0` | Межпортовые дескрипторы XNU | **Рабочий базовый примитив** (учитывать изоляцию `kalloc_type` на A17 Pro) |
| `libcompression` (LZ4) | `enc=147 dec=512 match=YES` | `com.apple.kec.Compression` (`3` функции): `CVE-2026-113910` | **Рабочий прямой путь** (проверить, уходит ли нужный путь в ядерный kext или остаётся в userspace) |

### 2.2 Достижимые XPC-сервисы (`sb=0`)

| Сервис | `sb` | Ответ на пробы | Вывод |
|---|---|---|---|
| `com.apple.coremedia.mediaplaybackd.bytestream.xpc` | `0` | На `{kp_probe: "status"}` и `{op: "ping"}` вернул словарь с `.ProcessStateMonitorEndpoint => <endpoint>`, `.ErrorReturn => -16151`, `.Token => 296` | **Самый информативный XPC-узел**: реально обрабатывает запросы из `container`, выдаёт XPC endpoint и токен сессии |
| `com.apple.containermanagerd` | `0` | На `{kp_probe: "status"}` и `{Command: 0}` вернул `ReplyErrorExtended` (`ErrorType=72`, `ErrorCategory=...`) | **Активный парсер XPC**: принимает сообщения от `container` и возвращает расширенную ошибку протокола |
| `com.apple.securityd` | `0` | Вернул словарь `error -> { userinfo: <69 bytes> }` | **Активный парсер XPC**: принимает и разбирает словарь |
| `com.apple.revisiond` | `0` | `Connection interrupted` на пустые пробы `{kp_probe: "status"}`, `{command: "status"}`, `{GSMessageType: 0}` | Lookup разрешён песочницей (`sb=0`), но демон рвёт соединение на произвольных словарях; требуется проверка через реальный клиентский протокол `GenerationalStorage` / `NSXPCConnection` (дифф `CVE-2026-112487`) |
| `com.apple.lsd.mapdb` | `0` | `Connection interrupted` | Lookup разрешён (`sb=0`), рвёт соединение на тестовом словаре |
| `com.apple.mobileassetd` | `0` | `TIMEOUT` | Lookup разрешён (`sb=0`), ответа на тестовый словарь за 1.2 с нет |

---

## 3. Закрытые пути (исключены для прямого вызова из `uid=501` `container`)

1. **ANE-вектор (`CVE-2026-112696`, `CVE-2026-84494`):**
   - `H11ANEIn` на всех проверенных `ucType=0..16` вернул `0xe00002c7` (`kIOReturnUnsupported`).
   - `AppleH16ANEInterface` и `AppleH11ANEInterface` — `NOT_FOUND`.
   - `com.apple.aned` — `sb=1`, `Connection invalid`.
   - `com.apple.private.ane.allow-set-client-hints` отсутствует (`<absent/stripped>`).
   - **Итог:** без системного перехода ANE-драйвер и демон недоступны.
2. **AVE2-драйвер (`AppleAVE2Driver`):**
   - `ucType=0` дал `0xe00002bd` (`kIOReturnNoMemory`), а `ucType=1..5` вернули `0xe00002e2` (`kIOReturnNotPermitted`).
   - **Итог:** закрыт политикой доступа.
3. **Привилегированные IOKit-сервисы:**
   - `AppleSPUHIDDevice`, `AppleMobileFileIntegrity`, `IOPMrootDomain` — `0xe00002e2` (`kIOReturnNotPermitted`).
4. **Закрытые XPC-демоны (`sb=1`, `Connection invalid`):**
   - `com.apple.linkd.registry` и `com.apple.linkd.extension` (`CVE-2026-112692`, `CVE-2026-113963`).
   - `com.apple.fileproviderd` (`CVE-2026-113896`).
   - `com.apple.mediaanalysisd` (`CVE-2026-113915`).
   - `com.apple.aned`.
5. **Межконтейнерный обход (`worse_query`):**
   - Право `com.apple.security.application-groups` отсутствует (`<absent>`).
   - Все 5 родительских каталогов контейнеров (`/var/containers/Data/System`, `/var/containers/Shared/SystemGroup`, `/var/mobile/Containers/Data/Application`, `/var/mobile/Containers/Shared/AppGroup`, `/var/mobile/Containers/Data/PluginKitPlugin`) дают `open=Operation not permitted(1)`.

---

## 4. Технические наблюдения по модулям `KexProofV5`

1. В `v5.iosurface.iofb` для всех 4 открытых сервисов напечаталось `ucClass=<none> bundle=<none>`, так как `IORegistryEntryCreateCFProperty(svc, CFSTR("IOUserClientClass"), ...)` на 27.0.1 не содержит этого ключа на корневом объекте сервиса при мульти-типовом `newUserClient`.
2. В `v5.audio.compress` проверялся только `IOHIDEventService` с `ucType=0` (`0xe00002c2`), тогда как `v5.sandbox.surface` уже подтвердил открытие на `ucType=2` (`0x68a3`).

---

## 5. Следующие приоритетные шаги

1. **IOKit-свип селекторов на открытых клиентах:**
   - Просканировать валидные номера внешних методов (`selector 0..64`) на `IOSurfaceRoot` (`t=0`), `IOMobileFramebuffer` (`t=0..8`), `IOHIDEventService` (`t=2`), `IOGPU` (`t=1`), `AGXAccelerator` (`t=1`), `AppleM2ScalerCSCDriver` (`t=0..8`), `AppleJPEGDriver` (`t=0..8`) с безопасным логированием кодов `IOReturn` (отделяя `0xe00002c7`/`kIOReturnUnsupported` от `0xe00002c2`/`kIOReturnBadArgument` и `0x0`).
2. **Углубление приоритетных ядерных целей из одного приложения:**
   - **`IOSurfaceRoot` (`CVE-2026-112477`)** и **`IOMobileFramebuffer` (`CVE-2026-112459`)** — проверка граничных состояний открытых методов и конкурентного доступа к `IOSurface` lock/unlock.
   - **`IOHIDEventService` (`ucType=2`)** — выяснить класс создаваемого клиента и набор принимаемых методов, пока в `27.0.1` ещё нет TCC-блокировки `kTCCServiceMotionSensors`.
   - **`vm_remap` CoW (`CVE-2026-112576`)** — проверка поведения внешних объектов CoW.
3. **Аудит живого XPC-перехода:**
   - Проверить реальные клиентские сообщения `com.apple.coremedia.mediaplaybackd.bytestream.xpc` (учитывая возвращённый `.ProcessStateMonitorEndpoint` и `.Token`), `com.apple.containermanagerd` и `NSXPCConnection` для `com.apple.revisiond` (`GenerationalStorage`).
