# KexProofV5 (5.0.25) — Результаты полного прогона на iOS 27.0.1 и план `5.0.26`

- **Дата отчёта:** 2026-12-06
- **Источник лога:** `kexproofv5-share-20261206-123921-476.txt` (`5.0.25`, все 11 из 11 модулей завершены без падений и таймаутов)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`, `uid=501`, `pid=866`

---

## 1. Подтверждённые результаты прогона `5.0.25`

### 1.1 `com.apple.revisiond` (`NSXPC GSProtocol`, `sb=0`, `CVE-2026-112487`)
- **Точные сигнатуры reply-блоков подтверждены:**
  - `NSXPC(iso-list) rem=2 num=247: cnt=0 d1=0 d2=231 st=N err=none (nx=LIVE)`
  - `NSXPC(iso-get) rem=2 num=247: cnt=0 d1=0 d2=231 err=none (nx=LIVE)`
  - Изолированные вызовы `listAdditionsOfStorage:` (5 аргументов reply) и `getAdditionsInStorage:` (4 аргумента reply) больше не падают с `XPCERR(4097)` и возвращают `err=none` + 231-байтный токен `d2`.
- **Ключ сессии экземпляра в `revisiond` подтверждён:**
  - `permStorageOpen(rem=1)` вернул `num=247` и `d2` длиной `231` байт (`com.apple.revisiond.revision` на `/private/var/mobile/.DocumentRevisions-V100/PerUID/501/f7`).
  - `NSXPC(same-nx sid=1) createAddition('kp5_direct_add')` принял `sid=1` (`remoteID`) и вернул `d2=231` и `GSLibraryErrorDomain error 2 - not a staged path`, потому что тестовый файл `kp5_nsxpc_stage.txt` лежал в `Library/Caches`, а не внутри staging-директории `revisiond`.
  - `NSXPC(same-nx sid=247)` отклонён с `Instance id 247 does not exist for <GSClient 866>` — то есть идентификатором экземпляра для клиентских RPC служит переданный клиентом `withRemoteID`.
- **Вывод для `5.0.26`:** Теперь известны и точные сигнатуры reply-блоков, и правильный `remoteID`. Для прямого вызова `createAdditionInStorage:stagedFileDescriptor:creationInfo:completionHandler:` нужно предварительно получить `stagingPrefixForDevice:volumeUUID:reply:`, активировать его `sandbox_extension_consume`, создать файл/директорию внутри `/private/var/mobile/.DocumentRevisions-V100/staging/...` и передать его дескриптор в `createAdditionInStorage:`.

### 1.2 `com.apple.coremedia.mediaplaybackd.bytestream.xpc` (`sb=0`)
- Пробы `.Operation`, `.Function`, `.Opcode`, `Function`, `Operation` с `.ObjectID=1` вернули одинаковый ответ инициализации с `.ProcessStateMonitorEndpoint => <endpoint>`, `.Token = 291`, `.ErrorReturn = -16151`.
- Простые словари `MessageType=Ping` на основном и суб-эндпоинте закрываются (`Connection interrupted`) или игнорируются: протокол `FigXPCRemoteClient` / `FigByteStream` использует сериализацию `CoreMedia` / `MediaToolbox`.

### 1.3 `IOKit` UserClients (`v5.iokit.selectors`)
- **`IOGPU ucType=33`:** открывается (`0x0`), но `IOConnectAddClient(1<->33)=0xe00002c7`, `map=[none]`, `sel(0..63)=[none]` — пустой клиент без селекторов и маппингов.
- **`IOGPU t=1` (`AGXAcceleratorG16P`):** `sel[12]`/`sel[13]` и `sel[28]`/`sel[41]` работают штатно; `sel[42]` с shmem/токеном вернул `0xe00002c9`, `sel[33]` — `0xe00002c1`, `sel[54]` — `0xe00002c2`.
- **`IOSurfaceRoot t=0`:** `map=[none]`, `sel[30]=0xe00002c1`, `sel[36]=0xe00002bd`, `sel[32]=(0x0, nz=0)`, `sel[37]=0xe00002bf`, `rich=[none]`.
- **`IOMobileFramebuffer t=0..2`:** `map=[none]`, безопасные селекторы `t=0`: `14, 50, 53, 72, 81` (`0x0`); `t=1,2` `scalarHits=[20, 23, 50, 53]`.
- **`AppleM2ScalerCSCDriver t=0`:** `sel[11]=0x0(sz=664)`, `sel[5](st64)=0x0(out=0x1)`, `sel[7](st8)=0x1`, `sel[9](st16)=0xe00002bd` (`kIOReturnNoMemory`).
- **`AppleJPEGDriver t=0,1`:** `map=[none]`, при синтетических буферах `8..512B` все `0..31` возвращают `0xe00002c2`/`0xe00002c7`.

---

## 2. Новые ориентиры из `blacktop/ipsw-diffs` (`27.0 -> 27.2` и `27.2 -> 27.3b1`)

1. **`AppleM2ScalerCSCDriver` / `IOSurfaceAccelerator.framework` (`OPEN_OK`, `t=0..8`):**
   - В `27_0 -> 27_2_24B5084k`, `27_2 -> 27_2_24B5110a` и `27_2 -> 27_3_24C5037i` в `AppleM2ScalerCSCDriver.md` (`IOSurfaceAccelerator_kexts`) добавлено множество проверок границ и управления очередями:
     - `PIODMA command` / `arena` освобождение (`reclaimed %u PIODMA command(s)`, `deferring arena release during flush`, `arenaReturnPage`),
     - `Histogram bin count (%ld) exceeds maximum (%d)`,
     - проверки смещений плоскостей и тайлов (`Plane %u tile-data offset`, `region offset + yOffset`, `HCU API entry header`, `Comm API outbound size`).
   - Так как `AppleM2ScalerCSCDriver` открывается с `0x0` прямо из контейнера (`uid=501`), в `5.0.26` подключаем аудит через `/System/Library/PrivateFrameworks/IOSurfaceAccelerator.framework/IOSurfaceAccelerator` (`IOSurfaceAcceleratorCreate`, `TransformSurface`, `GetHistogram`, `GetID`) для получения валидных структур драйвера.
2. **`com.apple.revisiond` (`sb=0`, `CVE-2026-112487`):**
   - Проверка полного цикла `stagingPrefix` -> `createAdditionInStorage:` с файлом и директорией с симлинком внутри staging, далее `getAdditionInStorage:`, `setAdditionOptionsInStorage:`, `mergeAdditionInfoValueInStorage:` и `storeImportCookieData:`.
3. **Дополнительные `sb=0` XPC-сервисы и `CoreMedia`:**
   - Проверка `FigXPCRemoteClientCreate` / `FigByteStreamCreateRemote` и `sb=0` сервисов из `container.md` (`com.apple.CARenderServer`, `com.apple.cache_delete`, `com.apple.diagnosticd`, `com.apple.mediaremoted.xpc`, `com.apple.appledepthd`).

---

## 3. Что добавляется в `5.0.26`

1. **`Sources/KPXPCDaemonProbeModule.m`:**
   - Реальный staging-тест `createAdditionInStorage:` по `NSXPC GSProtocol` внутри полученного `stagingPrefix` (с активированным `sandbox_extension_consume`) для файла и директории с симлинком + `getAdditionInStorage:`, `setAdditionOptionsInStorage:`, `mergeAdditionInfoValueInStorage:`, `storeImportCookieData:` и очистка.
   - Интроспекция `FigXPCRemoteClientCreate` / `FigByteStreamCreateRemote` (`CoreMedia` / `MediaToolbox`) и матрица дополнительных `sb=0` сервисов (`CARenderServer`, `cache_delete`, `diagnosticd`, `mediaremoted.xpc`, `appledepthd`).
2. **`Sources/KPIOKitSelectorAuditModule.m`:**
   - Аудит `IOSurfaceAccelerator.framework` + `AppleM2ScalerCSCDriver` (создание `IOSurfaceAcceleratorRef`, безопасный `TransformSurface` между двумя `16384` B `IOSurfaceRef`, `GetHistogram`, тест `sel[7]`/`sel[9]` после `sel[5]`).
   - Проверка `AppleJPEG.framework` (`dlopen` + экспорты) и дополнительные safe-проверки `IOMobileFramebuffer` `t=1..8`.
3. **`control` и `Resources/Info.plist`:** обновление версии до `5.0.26` (`26`).
