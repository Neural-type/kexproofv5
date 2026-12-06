# KexProofV5 (5.0.21) — Результаты прогона на iOS 27.0.1 и изменения `5.0.22`

- **Дата отчёта:** 2026-12-06
- **Источник лога:** `kexproofv5-share-20261206-063758-223.txt` (`5.0.21`, все 11 из 11 модулей завершены без падений и таймаутов)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`, `hw.pagesize=16384`, RAM `8054767616`
- **Контекст:** `pid=718`, `uid=501`, `euid=501`, `csflags=0x22003305` (`valid=1`, `get_task_allow=1`, `platform=0`)

---

## 1. Подтверждённые результаты прогона `5.0.21`

### 1.1 `IOGPU t=1` (`AGXAcceleratorG16P` / `AGXDeviceUserClient`) — слоты `sel[12]`/`sel[13]`, `closeAlias` и `sel[28]`/`sel[41]`
- **Повторное использование слота `sel[13]` -> `sel[12]` (`reuseHi=0x17`):**
  - `IOGPU sel13 lifecycle: h=0x1700004000(hi=0x17) ... s13=(0x0,dup=0xe00002c2) postVa=(ex=0,ref=0) postAlias=(mapEx=1,ref=3,b0=0xa5 | remEx=1,ref=3,b0=0xa5,b1=0x5b) reuseHi=0x17(kr=0x0,ref=2,sameObj=0/0,b=[0x00,0x00],b2=00/00)`.
  - При повторном выделении индекса `0x17` ядро создаёт новый `vm_object` (`sameObj=0/0`), не пересекающийся с выжившими алиасами предыдущего объекта (`b2=00/00`).
- **Межклиентская изоляция `sel[13]` и `closeAlias`:**
  - `IOGPU crossConn sel13(hi=0x17): kr=0xe00002c2 stillMapped=1` — `sel[13]` строго привязан к своему `user client`.
  - `IOGPU closeAlias: c1Hi=0x1 c1Alive=1 alKr=0x0(b0=0x3c) -> c2Hi=0x1(sameObj=0,b0=0x00)` — после `IOServiceClose(c1Conn)` маппинг `c1Va` остаётся в адресном пространстве процесса (`c1Alive=1`), а новое соединение `c2Conn` получает чистый объект (`sameObj=0`).
- **Связка `sel[28]` -> `sel[34]`/`sel[41]`/`sel[32]`/`sel[33]`:**
  - `IOGPU sel28->34/41: tok=[0x3,0x150526ef] next=0x0[0x4,0x150526f0] s34=(id=0xe00002c2,ix=0xe00002c2) s41=(id=0x0,ix=0x0,2sc=0xe00002c2) s32=0xe00002c2 s33=0xe00002c1`.
  - `sel[28]` последовательно выдаёт пару `[idx, tokId]` (`0x3 -> 0x4`, после Metal `0x5`), а `sel[41]` принимает `1` входной скаляр и возвращает `0x0` как для `tId`, так и для `tIdx`.

### 1.2 `com.apple.revisiond` и `GenerationalStorage` (`v5.xpc.daemons`)
- **`stagingPrefixForDevice:volumeUUID:reply:` (`opt=0`, изолированный `NSXPCConnection`):**
  - При передаче `NSUUID` тома: `pfx=/private/var/mobile/.DocumentRevisions-V100/staging/501-718-N2DMEo3l extLen=241 h=7 rw=(-1->0) err=none (nx=LIVE)`.
  - При передаче `NSData` вместо `NSUUID`: `XPCERR(NSCocoaErrorDomain:4097)` (строгая проверка класса `NSUUID`).
- **`permanentStorageOpenForHandle:withRemoteID:andDocumentID:reply:` (`opt=0`, изолированный `NSXPCConnection`):**
  - `num=226 d1=0 d2=231 err=none (nx=LIVE)` — `revisiond` открывает постоянное хранилище по `NSFileHandle` + `GSDocumentIdentifier` и возвращает числовой идентификатор `num=226` и `d2` длиной `231` байт.
- **Сравнение `opt=0` и `opt=4096` (`NSXPCConnectionPrivileged`):**
  - Оба режима показывают идентичную доступность `isPermSup`, `permID`, `permPrefix`, `getFileId` и `stagingPrefix`.

### 1.3 Граница VM (`v5.kernel.mitigations`)
- `namedZwp=(mk=0x0,sh=0x0/0x0,ml=0,emp=0x0,zwp=0x0,mc=0x85,b0=0xe2,shB0=0xe2,shGet=0x0:2,nv=0x0)` (`shGet=0x0:2`) — связка `MAP_MEM_NAMED_CREATE | MAP_MEM_PURGABLE` + `MAP_MEM_VM_SHARE` + `mlock` + `VM_PURGABLE_EMPTY` + `VM_BEHAVIOR_ZERO_WIRED_PAGES` + `munlock` сохраняет согласованность данных и состояния на обоих отображениях.

---

## 2. Что добавлено в `5.0.22`

1. **`Sources/KPXPCDaemonProbeModule.m` (`v5.xpc.daemons`):**
   - Проверка `d2` (`231` байт) из `permanentStorageOpenForHandle:withRemoteID:andDocumentID:reply:` через `sandbox_extension_consume` и `access`.
   - Тесты `GSProtocol` в рамках активной сессии после `permanentStorageOpen` (`listAdditionsOfStorage:...`, `getAdditionsInStorage:...`, `createAdditionInStorage:...` с проверкой нормализации/валидации имени, `permanentStorageClose:`), включая проверку соседнего `storageID`.
   - Граничные пробы `permanentStorageOpen` (несовпадающий `GSDocumentIdentifier` с собственным `NSFileHandle` и базовый системный файл `/etc/hosts` с собственным `GSDocumentIdentifier`), а также `listAdditionsUnderPath:` для собственного каталога кеша, `PerUID/501` и системных путей.
   - Расширенный аудит символов и классов `CoreMedia` / `MediaToolbox` для сервиса `com.apple.coremedia.mediaplaybackd.bytestream.xpc`.
2. **`Sources/KPIOKitSelectorAuditModule.m` (`v5.iokit.selectors`):**
   - Проверка цикла переиспользования/двойного освобождения `sel[28]` + `sel[41]` (повторный вызов `sel[41](idx)`, `sel[41](tok)`, выход за границы `0xffff`, межклиентский вызов `crossConn`) и проверка `sel[34]` со значениями `shHandle`, `shHi`, `liveSid`.
   - Проверка доступности записи в `c1Va` после `IOServiceClose(c1Conn)` и видимости через алиас `c1Al`.
   - Сравнение селекторов и `mapMemory` для `IOMobileFramebuffer` `ucType=1, 2` и `IOHIDEventService` `ucType=2`.
3. **`Sources/KPKernelMitigationProbeModule.m` (`v5.kernel.mitigations`):**
   - Многостраничная (`64 KiB`) проба `IOSurface` + `MAP_MEM_VM_SHARE` с выборочным применением `VM_BEHAVIOR_DONTNEED` и `VM_BEHAVIOR_CAN_REUSE` по отдельным страницам.
4. **`control` и `Resources/Info.plist`:** версия обновлена до `5.0.22` (`22`).
