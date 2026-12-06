# KexProofV5 (5.0.12) — Результаты прогона на iOS 27.0.1 и обновление `5.0.13`

- **Дата отчёта:** 2026-12-06
- **Источник лога:** `kexproofv5-share-20261206-050408-812.txt` (`5.0.12`, `02:03:56–02:04:08 UTC` / `05:03:56–05:04:08`, все 11 из 11 модулей завершены без падений и таймаутов)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`, `hw.pagesize=16384`, RAM `8054767616`
- **Контекст:** `pid=971`, `uid=501`, `euid=501`, `csflags=0x22003305` (`valid=1`, `get_task_allow=1`, `platform=0`)

---

## 1. Ключевые результаты прогона `5.0.12`

### 1.1 `com.apple.revisiond` и `GenerationalStorage` (`v5.xpc.daemons`)
- **`sbExtConsume` и права в `PerUID/501`:**
  - `addMeta` выдал 231-байтный NUL-терминированный токен `com.apple.revisiond.revision` для `/private/var/mobile/.DocumentRevisions-V100/PerUID/501/c1.`, `sandbox_extension_consume` вернул валидный handle `h=2` (`nul=1`).
  - Каталог добавления `kp_add1` имеет права `mode=040500, uid=501` (только чтение/обход без `W_OK`), поэтому `access(..., R_OK|W_OK)` возвращал `-1` до и после consume (`acc=(-1->-1)`), тогда как листинг `children=[kp_item.txt]` работал (`items=(1->1)`).
- **Симлинки в staging и `replaceDocumentWithContentsOfAddition:`:**
  - `stagedRegFileProbe=OK(ls=0,mode=0100444,sz=15)` — при `rmdir(stURL)` + создании обычного файла `revisiond` принимает файл в `PerUID/501` с правами `0100444`.
  - `dirInnerSymlinkProbe=OK(inner_ls=0,mode=0120755,sz=107 | ext_ls=0,ext_mode=0120755,readlink=/etc/hosts)` (`mkExt=0`) — вложенная внешняя символическая ссылка на `/etc/hosts` внутри staging-каталога переносится в постоянное хранилище с сохранением `S_IFLNK` (`0120755`) и целевого пути `/etc/hosts`.
  - Вызов `replaceDocumentWithContentsOfAddition:` с этим каталогом (`symDirAdd`) вернул `YES (err=none)`, но последующий `lstat(probeFile)` вернул `-1` (`docLs=-1(mode=00)`).
  - `prepareAdditionCreationWithItemAtURL:byMoving:YES` успешно переместил каталог с внешней ссылкой `/etc/hosts` в `/private/var/mobile/.DocumentRevisions-V100/staging/501-971-x2V9ReMM/WGeN1fpA/kp_prep_mv` (`symLs=0(mode=0120755)`).
- **Прямой `NSXPCConnection` по `GSProtocol`:**
  - В `5.0.12` вызовы `isPermanentStorageSupportedForHandle:reply:`, `permanentStorageIDForHandle:reply:` и `permanentStoragePrefixForHandle:reply:` были пропущены из-за проверки `[proxy respondsToSelector:]` на `NSProxy`, не отражающей методы удалённого протокола `NSXPCInterface`.

### 1.2 `IOKit` UserClients и `Metal` (`v5.iokit.selectors`)
- **`IOGPU t=1` (`AGXAcceleratorG16P`) — новые рабочие селекторы из расширенного sweep:**
  - `richHits=[8(st96)=0xe00002be(sc=0,st=128), 12(2sc)=0x0(sc=0,st=16), 32(2sc)=0xe00002c1(sc=0,st=0), 33(2sc)=0xe00002c1(sc=0,st=0), 42(2sc)=0xe00002c9(sc=2,st=0), 54(2sc)=0xe00002e2(sc=1,st=0)]`.
  - Селектор **`12`** при передаче 2 скаляров вернул **`0x0` (`kIOReturnSuccess`)** и `16`-байтную выходную структуру; селектор **`8`** принял `96`-байтную структуру (ожидает `128`-байтный выход); селектор **`42`** вернул `0xe00002c9` с `2` выходными скалярами.
  - **`Metal.framework`:** `AGXG16Device` + `MTLCommandQueue` + `IOSurface`-текстура (`ioTex=1`) + `MTLBlitCommandEncoder` (`fillBuffer` + `commit` + `waitUntilCompleted`) завершились со статусом `cmd=1(st=4)` (`MTLCommandBufferStatusCompleted`), а счётчик `IOGPU sel[28]` последовательно вырос `[0x1, 0x1b0ddcbb]` -> `[0x2, 0x1b0ddcbc]` -> `[0x3, 0x1c0ddd06]`.

### 1.3 Граница VM (`v5.kernel.mitigations`)
- **`purgableState` и точный тайминг `mincore()`:**
  - `IOSurfaceSetPurgeable(kIOSurfacePurgeableEmpty)` очистил резидентную страницу: до первого чтения `mincore` показал **`mcPre=0x80`** (бит `MINCORE_INCORE=0x1` сброшен), а после чтения `shAddr[8]` (`0x00`) — **`mcPost=0x87`**.
- **`mlockPurge` и `MAP_MEM_PURGABLE` (`0x100000`):**
  - При удержании `mlock(shAddr)` вызов `IOSurfaceSetPurgeable(Empty)` вернул **`0x0` (`KERN_SUCCESS`)**, но страница осталась резидентной с исходным байтом (`res=1, mc=0x87, b9=0xb3`), а прямой `vm_purgable_control(SET_STATE, EMPTY)` вернул **`0x2` (`KERN_PROTECTION_FAILURE`)**.
  - `mach_make_memory_entry_64` с флагом `MAP_MEM_PURGABLE (0x100000)` на `sBase` вернул **`0x0` (`KERN_SUCCESS`)**, тогда как `parent_handle=shEntry` вернул `0x4` (`KERN_INVALID_ARGUMENT`).

---

## 2. Что добавлено в сборку `5.0.13`

1. **`KPXPCDaemonProbeModule.m` (`v5.xpc.daemons`):**
   - Проверка `GS sbExtConsume` разделена на `R_OK`, `R_OK|W_OK`, прямой `open(kp_item.txt, O_RDONLY)` и `access(perUidDir, R_OK)` с фиксацией `errno`.
   - Для `GS replaceWithSymDir` добавлено логирование `errno` при `lstat(probeFile)`, проверка `pres2.url`, поиск остаточных `kp5_gs_probe*` в `tmp` и вызов `createAdditionStagedAtURL:` для `prepMoveURL` (`prepareAdditionCreationWithItemAtURL:byMoving:YES`).
   - В `NSXPC GSProtocol` проверка `[proxy respondsToSelector:]` заменена на `protocol_getMethodDescription` + `objc_msgSend`; добавлены вызовы `isPermanentStorageSupportedForHandle:reply:`, `permanentStorageIDForHandle:reply:`, `permanentStoragePrefixForHandle:reply:`, `getFileIdForDocumentId:onDevice:reply:` и `stagingPrefixForDevice:volumeUUID:reply:`.
2. **`KPIOKitSelectorAuditModule.m` (`v5.iokit.selectors`):**
   - Дамп выходных значений `IOGPU t=1` для `sel[12]` (набор 2-скалярных аргументов), `sel[8]` (`st96 -> st128`) и `sel[42]` (`2sc -> 2sc`).
   - Расширенный sweep `IOGPU ucType 0..24` с `IOConnectAddClient`, перечисление дочерних узлов `AGXAcceleratorG16P` (`IORegistryEntryGetChildIterator`), `MTLSharedEvent`, а также `IOConnectMapMemory64(0..16)` после исполнения `Metal` command buffer.
   - Rich-sweep скаляров/структур (`2..4` sc, `st16..256` с `liveSid`) и `mapMemory` для `IOMobileFramebuffer t=0` (`0..105`) и `AppleM2ScalerCSCDriver t=0` (`0..16`).
3. **`KPKernelMitigationProbeModule.m` (`v5.kernel.mitigations`):**
   - Замер состояния страницы после `munlock(shAddr)` (`res`, `mincore`, `b9` и `old`-состояние при возврате `IOSurfaceSetPurgeable(NonVolatile)`).
   - Проверка `vm_map()` для `MAP_MEM_PURGABLE (0x100000)` entry (`share_mode`, `ref_count`, `vm_purgable_control`), комбинации `MAP_MEM_VM_SHARE | MAP_MEM_PURGABLE` (`0x500000`) и `vm_allocate(VM_FLAGS_PURGABLE)` + `vm_remap`.
