# KexProofV5 (5.0.8) — Результаты прогона на iOS 27.0.1 (iPhone 15 Pro)

- **Дата отчёта:** 2026-12-06
- **Источник лога:** `kexproofv5-share-20261206-041445-550.txt` (`5.0.8`, `04:14:39–04:14:45`, все 11 из 11 модулей завершены без сбоев и таймаутов)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`, `hw.pagesize=16384`, RAM `8054767616`
- **Контекст:** `pid=906`, `uid=501`, `euid=501`, `csflags=0x22003305` (`valid=1`, `get_task_allow=1`, `platform=0`)

---

## 1. Ключевые результаты `5.0.8`

### 1.1 `com.apple.revisiond` и `GenerationalStorage` (`v5.xpc.daemons`)
- **Исправленный `replaceDocumentWithContentsOfAddition:...` отработал без падений:** `GS replaceDoc=YES`, демон сохранил текущую версию в `preserved=<GSAddition ns:"com.apple.documentversions" n:"kp_prev1" o:1, cr:0>` (`url=/private/var/mobile/.DocumentRevisions-V100/PerUID/501/bd/com.apple.documentversions/kp_prev1`, `err=none`).
- **Свойства созданного `GSAddition` (`kp_add1`):** `sz=0`, `sbExt=_NSInlineData`, `lstat=0 (uid=501, mode=040500, nlink=2)` — объект в `PerUID/501/...` создан как каталог с правами `0500` и прикреплённым `sandboxExtension` (`NSData`).
- **`link()` / `symlink()` в `tmp` и в каталоге staging (`revisiond`):** `GS fsLinks: tmp(link=0/0,sym=0/0) stg(link=0/0,sym=0/0)` — оба системных вызова разрешены песочницей `container` и внутри `tmp`, и внутри `/private/var/mobile/.DocumentRevisions-V100/staging/501-.../`.
- **Имя с `..` (`kGSAdditionName: "../kp_trav_test"`):** отсечено валидацией (`GSLibraryErrorDomain error 3 - invalid Name value`).
- **План на `5.0.9` (`revisiond`):**
  1. Прочитать содержимое `sbExt` (`NSData`), `userInfo`, `persistentIdentifier` и список файлов внутри каталога `addURL` (`PerUID/501/...`).
  2. Проверить поведение `createAdditionStagedAtURL:` при передаче `symlink()` на собственный файл приложения и `prepareAdditionCreationWithItemAtURL:byMoving:creationInfo:error:` / `replaceDocumentWithContentsOfItemAtURL:...` (копирует ли `revisiond` содержимое по ссылке, сохраняет ли саму ссылку или отклоняет).
  3. Вызвать прямые методы протокола `GSProtocol` через `NSXPCConnection` (`permanentStorageIDForHandle:reply:`, `permanentStoragePrefixForHandle:reply:`, `checkItemAtURLValidInsidePermanentStorage:reply:`, `getFileIdForDocumentId:onDevice:reply:`) и `stagingPrefixForDocumentID:` на `GSStorageManager`.

### 1.2 `MobileAsset`, `containermanagerd` и прочие `sb=0` XPC (`v5.xpc.daemons`)
- **`com.apple.mobileassetd` (`sb=0`):** `MAAssetQuery(Font7)` успешно отработал: `res=0 count=535` (прямая связь с `mobileassetd` подтверждена).
- **`com.apple.containermanagerd` (`sb=0`):** `container_classes(1..14)` вернул только собственные контейнеры приложения (`1` = bundle, `2` = data).
- **`CoreMedia` / `MediaToolbox`:** библиотеки загружены, но `FigByteStreamCreateRemote` и `FigByteStreamFactoryCreateRemote` отсутствуют под этими именами (`0x0`).
- **План на `5.0.9`:** проверить атрибуты/URL результатов `MAAssetQuery`, перечислить `FigByteStream*` / `container_*` / `LSApplicationWorkspace` (`com.apple.lsd.mapdb`, `sb=0`) символы и классы.

### 1.3 `IOKit` UserClients и селекторы (`v5.iosurface.iofb`, `v5.iokit.selectors`)
- **`AppleM2ScalerCSCDriver t=0..4`:** `sel[11]` устойчиво возвращает `0x0` (`st=664`) и на `0`-входах, и на `inSt64`. В `5.0.9` проверяется содержимое `664`-байтной выходной структуры `sel[11]` и `64`-байтных структур `IOGPU t=1 sel[0, 1]` / `AGXAccelerator t=1 sel[0, 1]`.
- **Почему `1-sc` / `2-sc` / `st64` на `IOSurfaceRoot`, `IOGPU`, `AGXAccelerator`, `IOHIDEventService` вернули `0` попаданий:** передача `outCnt=4/8` и `outStC=256/1024` в `IOConnectCallMethod` отсекается диспетчером `IOExternalMethodDispatch` с кодом `0xe00002c2` (`kIOReturnBadArgument`) до входа в метод, если целевой селектор ожидает `0` выходных скаляров/структур или точный размер структуры.
- **План на `5.0.9`:** применить матрицу выходных форматов (`{0,0}`, `{1,0}`, `{2,0}`, `{0,4}`, `{0,8}`, `{0,16}`, `{0,64}`, `{0,4096}`) при опросе `1-sc`, `2-sc` и `inSt` на `IOSurfaceRoot t=0` (с реальным `sid`, пропуская `sel[1]`), `IOGPU t=1`, `AGXAccelerator t=1`, `IOHIDEventService t=2`, `AppleM2ScalerCSCDriver t=0`, `AppleJPEGDriver t=0` и `IOMobileFramebuffer t=0` (под сторожевым таймером).

### 1.4 VM CoW и граница external-object (`v5.kernel.mitigations`, `CVE-2026-112576`)
- **`aliasMeta` (`vm_region_64`, `vm_purgable_control`, `mincore`):** `sBase`, `shAddr` (`MAP_MEM_VM_SHARE`) и `srRemap` (`vm_remap copy=0, SHARE`) имеют идентичный профиль (`sm=5, ref=7, ext=0, res=1, purg=0x0/0, mc=0/0x87`); `cpRo` (`MAP_MEM_VM_COPY`) имеет `sm=1, ref=2, purg=0x4/-1`.
- **2-страничный `IOSurface` (`32768` Б):** `me0=0x0`, `me1Off16k=0x0`, `mapOff16k=0x0`, запись по смещению `16384` отразилась на `IOSurface` (`page1Surf=0x9a`); `srProt(RO=0x0, RW=0x0)` разрешён на shared-алиасе.
- **План на `5.0.9`:** проверить `mach_msg` с `MACH_MSG_OOL_DESCRIPTOR` (`MACH_MSG_VIRTUAL_COPY` vs `MACH_MSG_PHYSICAL_COPY`) поверх `sBase`, `srRemap` и `shAddr` (изоляция при записи до/после получения), `mlock` + `user_wired_count` на `sBase`/`srRemap`, а также `VM_BEHAVIOR_REUSABLE` / `VM_BEHAVIOR_DONTNEED` / `msync(MS_INVALIDATE)` на shared-алиасах.
