# KexProofV5 (5.0.5 -> 5.0.6) — Результаты прогона на iOS 27.0.1 (iPhone 15 Pro)

- **Дата отчёта:** 2026-12-06
- **Источник лога:** `kexproofv5-share-20261206-034651-939.txt` (`5.0.5`, `03:46:43`, все 11 модулей завершены без таймаутов)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`, `hw.pagesize=16384`, RAM `8054767616`
- **Контекст:** `uid=501`, `euid=501`, `pid=873`, `csflags=0x22003305` (`valid=1`, `get_task_allow=1`, `platform=0`)

---

## 1. Карта IOKit UserClient, геттеров и границ селекторов (`v5.iokit.selectors`, `v5.iosurface.iofb`)

1. **Значения 0-аргументных геттеров:**
   - `IOSurfaceRoot t=0`: `sel[32]` вернул 1 скаляр `0x1044c8000` (одинаковый до, во время и после создания `IOSurface`: `pre=0x1044c8000`, `withSurf=0x1044c8000`, `post=0x1044c8000`). В `5.0.6` проверяем через `vm_region_64`, к какому VM-региону относится этот адрес, а также опрашиваем `IOConnectMapMemory` на открытых клиентах.
   - `IOMobileFramebuffer` (`AppleCLCD2`):
     - `t=0..4`: `sel[4]` выдаёт последовательные значения `0xb, 0xc, 0xd, 0xe, 0xf` (идентификатор/слот клиентского подключения); `sel[7]=0x1`; `sel[8]=[0x1000, 0x870]`.
     - `t=0`: дополнительно доступны `sel[77]=[0x562fd91b44]`, `sel[80]=[0xffffffffffffffff]`, `sel[82]=[0x7]`, `sel[18,25,91,92,98]=[0x0]`. В `5.0.6` проверяем монотонность `sel[77]` во времени и опрашиваем `t=5..8`.
   - `AppleM2ScalerCSCDriver t=0,1,2`: точная граница таблицы методов `0..11` (`12..31` -> `0xe00002c7`); `sel[5]=[0x1]`, `sel[11]` возвращает 15 скаляров и `664`-байтную структуру (`0x0`).
   - `IOGPU t=1` и `AGXAccelerator t=1` (`AGXAcceleratorG16P`): граница таблицы `0..55` (`56..63` -> `0xe00002c7`). В `5.0.6` включаем перебор геттеров для `IOGPU t=1` и `AGXAccelerator t=1`.
2. **Расширенный диапазон `0..255`:**
   - `IOSurfaceRoot t=0`, `AppleJPEGDriver t=0`, `IOHIDEventService t=2` и `IOMobileFramebuffer t=0` вернули `0` ошибок `0xe00002c7` на всём диапазоне `0..255`. В `5.0.6` проверяем граничные индексы (`256, 512, 1024, 4096`), чтобы отделить большую таблицу диспетчера от проверки аргументов до проверки границ селектора.
3. **`IOSurface` Purgeable / Lock:**
   - `IOSurfaceSetPurgeable(kIOSurfacePurgeableEmpty)` -> `kr=0x0 (old=0)`, последующий `IOSurfaceLookup` + `IOSurfaceLock(RO)` и `IOSurfaceGetBaseAddress` также вернули `0x0` и прежний базовый адрес `0x112a80000`.

---

## 2. XPC-поверхность (`v5.xpc.daemons`)

1. **`com.apple.revisiond` (`sb=0`, `GenerationalStorage.framework`):**
   - `permanentStorageForItemAtURL:allocateIfNone:YES` успешно создал запись `<GSPermanentStorage docid:185>` в `revisiond`.
   - `stagingURLforCreatingAdditionWithError:` вернул реальный путь в системном staging-каталоге:
     `/private/var/mobile/.DocumentRevisions-V100/staging/501-873-dubLt0BB/LFuDD1dD` (`err=none`).
   - `temporaryStorageForItemAtURL:locatedAtURL:` с каталогом `NSTemporaryDirectory()` прошёл с `err=none`.
   - `deallocateDocumentIDOfItemAtURL:` вернул `GSLibraryErrorDomain error 2 - GSChflags(..., -40) failed`.
   - **План на 5.0.6:** проверить `lstat`/`access` на `stagingURL` и его каталоге до очистки, цикл `prepareAdditionCreationWithItemAtURL:` -> `createAdditionStagedAtURL:` -> `enumeratorForAdditionsInNameSpace:` -> `removeAllAdditionsForNamespaces:`, а также `st_flags` файла через `stat()`.
2. **`com.apple.containermanagerd` (`sb=0`, `libsystem_containermanager`):**
   - `container_query(class=2)` вернул указатель на объект контейнера `id=com.stealth.kexproofv5.ZK3K3TZ6JR`, но `path=<nil>`.
   - **План на 5.0.6:** проверить `container_query_operation_set_flags` (`0x1`, `0x2`, `0x3`), `container_query_iterate_results_sync`, `container_get_class` / `container_get_uid` / `container_is_transient`, а также запросы по классам `1..14` и стороннему bundle ID.
3. **Матрица `sb=0` демонов:**
   - Подтверждены `sb=0`: `revisiond`, `containermanagerd`, `coremedia.mediaplaybackd.bytestream.xpc` (`Token=296`, `ErrorReturn=-16151`, `.ProcessStateMonitorEndpoint`), `lsd.mapdb`, `securityd` (`NSOSStatusErrorDomain -50`), `CoreAuthentication.daemon`, `tccd` (пустой `{}` reply), `nesessionmanager`, `symptomsd`, `analyticsd` (`"not entitled"`), `pasteboard.pasted`, `mobileassetd` (`TIMEOUT`).
   - `sb=1` (заблокировано песочницей `container`): `linkd.registry`, `linkd.extension`, `aned`, `fileproviderd`, `mediaanalysisd`, `lsd.modifydb`.

---

## 3. VM CoW и граница external-object (`v5.kernel.mitigations`)

- `extRemap(copy=0, VM_INHERIT_SHARE)` подтвердил **`SHARED_ALIAS`** (`kr=0x0`, `cur=0x3 max=0x3`, запись по смещению `1` отразилась в `IOSurface`: `byte1_surf=0x55`); `vm_behavior_set(VM_BEHAVIOR_DONTNEED)` вернул `0x0`.
- `extRemap(copy=1)` и `rwEntryCowWrite` (`mach_make_memory_entry_64(RW)` + `vm_map(copy=1)`) изолированы (**`COW_ISOLATED`**).
- `MAP_MEM_VM_COPY` с правами `VM_PROT_READ`: `ro(copy=0)=0x0`, `rw(copy=1)=0x11` (`KERN_INVALID_RIGHT`), `vm_share(MAP_MEM_VM_SHARE)`: `make=0x0, map=0x0`.
- **План на 5.0.6:** проверить `MAP_MEM_VM_COPY` с правами `VM_PROT_READ | VM_PROT_WRITE` (`0x200003`), тест записи через `MAP_MEM_VM_SHARE` и `vm_remap(copy=1)` поверх него, а также 2-страничный `IOSurface` (`32768` байт) со смещением входа в `mach_make_memory_entry_64` и `VM_BEHAVIOR_ZERO_WIRED_PAGES`.
