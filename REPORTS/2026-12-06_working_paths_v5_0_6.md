# KexProofV5 (5.0.6) — Результаты прогона на iOS 27.0.1 (iPhone 15 Pro)

- **Дата отчёта:** 2026-12-06
- **Источник лога:** `kexproofv5-share-20261206-035520-042.txt` (`5.0.6`, `03:55:13`, все 11 модулей завершены без таймаутов)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`, `hw.pagesize=16384`, RAM `8054767616`
- **Контекст:** `uid=501`, `euid=501`, `pid=882`, `csflags=0x22003305` (`valid=1`, `get_task_allow=1`, `platform=0`)

---

## 1. IOKit UserClient, геттеры и `IOConnectMapMemory` (`v5.iosurface.iofb`, `v5.iokit.selectors`)

1. **`IOSurfaceRoot t=0` (`sel[32]`):**
   - `sel[32]` стабильно возвращает один и тот же адрес `0x100984000` (до, во время и после создания `IOSurface`).
   - Проверка `vm_region_64`: `base=0x100984000`, `sz=0x4000` (16 КБ), `prot=0x1` (`VM_PROT_READ`), `external_pager=0`, `share_mode=5` (`SM_TRUESHARED`), первые два qword `[0x0, 0x0]`.
   - **План на 5.0.7:** просканировать всю 16-КБ страницу `sel[32]` (2048 qword-слотов) при активном/заблокированном `IOSurface`, а также выполнить 1-скалярный (`sid = 0x7FFFFFFF`) и 2-скалярный (`[0, 0]`) проход селекторов `0..47` на `IOSurfaceRoot t=0` для определения точных сигнатур методов.

2. **`IOMobileFramebuffer` (`AppleCLCD2`, `t=0..8`):**
   - Все 9 типов (`0..8`) открываются (`OPEN_OK`), `sel[4]` выдаёт последовательные слоты `0x10..0x18`, `sel[7]=0x1`, `sel[8]=[0x1000, 0x870]`.
   - `t=0 sel[77]` монотонно растёт во времени: `0x590907ecec -> 0x59090c8b94` (`diff=302760` за 10 мс).

3. **`IOGPU t=1` и `AGXAccelerator t=1` (`AGXAcceleratorG16P`):**
   - Точная граница таблицы селекторов `0..55` (`56..63 -> 0xe00002c7`).
   - 0-аргументные геттеры: `sel[0]` (`st:64B`), `sel[1]` (`st:64B`), `sel[23]=[0x0]`, `sel[28]=[0x1, 0x1408d7d5]` (`IOGPU`) / `[0x1, 0x1408d7d9]` (`AGXAccelerator`).

4. **`AppleM2ScalerCSCDriver t=0..4`:**
   - Точная граница таблицы `0..11` (`12..31 -> 0xe00002c7`) одинакова для всех `t=0..4`; `sel[5]=[0x1]`, `sel[11]` (`sc=15, st=664`) -> `0x0`.

5. **Высокие селекторы и `IOConnectMapMemory`:**
   - `IOSurfaceRoot`, `AppleJPEGDriver`, `IOHIDEventService` (`t=2`, `AppleARMPMUPowerSensor`) и `IOMobileFramebuffer` на `hiSel=[256, 512, 1024, 4096]` вернули `0xe00002c2` (`kIOReturnBadArgument`) вместо `0xe00002c7`, то есть проверка аргументов/формата в их `externalMethod` выполняется до отсечения по индексу.
   - `IOConnectMapMemory(..., mtype=0..4)` на открытых клиентах не вернул отображений по умолчанию.
   - **План на 5.0.7:** добавить безопасный 1-скалярный и 64B-структурный опрос селекторов `IOHIDEventService t=2`, `IOGPU t=1`, `AGXAccelerator t=1`, `AppleM2ScalerCSCDriver t=0`.

---

## 2. XPC, `GenerationalStorage` и `libsystem_containermanager` (`v5.xpc.daemons`)

1. **`com.apple.revisiond` (`sb=0`, `GenerationalStorage.framework`):**
   - `permanentStorage(alloc=YES)` создал `docid:186` (`flags=0x0->0x40`, `ino=3184016`).
   - `stagingURL=/private/var/mobile/.DocumentRevisions-V100/staging/501-882-MCBVFyXt/9hE6a3od`: `parentLstat=0(mode=040700,uid=501)`, `access(R_OK|W_OK)=0` — каталог staging доступен процессу `uid=501` на чтение/запись.
   - `createAdditionStagedAtURL:` вернул живой `<GSAddition ns:"com.apple.documentversions" n:"kp_add1" o:1, cr:0>`, `additionsWithNames=1 err=none`.
   - `deallocateDocumentIDOfItemAtURL:` завершился ошибкой `GSLibraryErrorDomain error 2 - GSChflags(..., -40) failed`.
   - **План на 5.0.7:** проверить свойства созданного `GSAddition` (`url`, `sandboxExtension`, `size`, `userInfo`), поведение `prepareAdditionCreationWithItemAtURL:` / `replaceDocumentWithContentsOfAddition:`, изоляцию `symlink()`/`link()` внутри `tmp` и `stagingURL` между собственными тестовыми файлами приложения, а также реакцию `revisiond` на пути с `..` в метаданных `creationInfo`.

2. **`com.apple.containermanagerd` (`sb=0`, `libsystem_containermanager`):**
   - С флагом `0x100000000` (`CONTAINER_QUERY_INCLUDE_PATH`) `container_query` успешно вернул путь собственного контейнера (`/private/var/mobile/Containers/Data/Application/5DA34DF1-197E-4E3A-94F0-08DFDE346E8B`), в отличие от `flags=0x1..0x3` (`path=<nil>`).
   - Запрос к сторонним bundle ID (`com.apple.Preferences`, `com.apple.mobilesafari`) отклонён: `err=3->(55) NOT_ENTITLED_FOR_OPERATION`.
   - **План на 5.0.7:** просканировать классы контейнеров `1..14` с `flags=0x100000000` для проверки доступных системных/групповых записей из `uid=501`.

3. **`com.apple.coremedia.mediaplaybackd.bytestream.xpc` и `com.apple.mobileassetd` (`sb=0`):**
   - `mediaplaybackd` sub-endpoint вернул тот же ответ (`token=296`, `err=-16151`, `.ProcessStateMonitorEndpoint`).
   - **План на 5.0.7:** интроспекция `CoreMedia.framework`, `MediaToolbox.framework` и `MobileAsset.framework` (`dlopen` + классы/символы) для получения валидных ключей XPC-схемы.

---

## 3. VM CoW и граница external-object (`v5.kernel.mitigations`)

- `vmShareWrite` (`MAP_MEM_VM_SHARE` = `0x400000`): `make=0x0`, `map=0x0`, запись по смещению `2` отразилась на `IOSurface` (`surf2=0x66`, `SHARED_ALIAS`), а `vm_remap(copy=1)` поверх `shAddr` остался `COW_ISOLATED` (`surf2=0x66`).
- `cpRW` (`MAP_MEM_VM_COPY | VM_PROT_READ | VM_PROT_WRITE`): `make=0x0`, `copy=0` -> `0x0`, `copy=1` -> `0x0`, запись через `copy=1` изолирована (`surf2=0x42`).
- `VM_BEHAVIOR_ZERO_WIRED_PAGES` (`7`) на `extRemap` вернул `0x0`.
- **План на 5.0.7:** проверить запись через `cpRwFalse` (`MAP_MEM_VM_COPY`, `copy=0`), параметры `vm_region_64` для `cpRwFalse`/`cpRwTrue`, поведение 2-страничного `IOSurface` (`32768` байт) с `offset=16384` в `mach_make_memory_entry_64` / `vm_map`, эффект `VM_BEHAVIOR_ZERO_WIRED_PAGES` и `VM_BEHAVIOR_DONTNEED` на содержимое страниц, а также `vm_protect` (`RO -> RW`) на `extRemap(copy=0, SHARE)` и отложенный CoW.
