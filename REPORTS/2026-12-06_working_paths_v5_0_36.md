# KexProofV5 (5.0.36) — Итоги полного прогона, оценка прогресса и сборка `5.0.37`

- **Дата отчёта:** 2026-12-06
- **Источник лога:** `kexproofv5-share-20261206-144143-099.txt` (`5.0.36`, `pid=1034`, `uid=501`, все `11` из `11` модулей завершены без сбоев и таймаутов)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`, `hw.pagesize=16384`, RAM `8054767616` байт

---

## 1. Ключевые результаты прогона `5.0.36`

### 1.1 `XNU VM` — `Phase 2C.4` (`fileSnapPureLazy`, дифф `27.3b2 vmo_snapshot_policy`)
- **`fileSnapPureLazy(trunc0=0, mc=00,00->c5,c5->c5,c7): priv=(0x0:0xb2) sh=(0x1:0x00) postRem=(0x0,rd=0x0:0xb2)`**
  - До `ftruncate(tfd3, 0)` страницы `MAP_PRIVATE` (`lzPriv`) не были резидентными (`mc=00,00`), и обращения к ним не выполнялись.
  - После усечения файла до `0` байт:
    - `MAP_SHARED` (`lzSh`) вернул `KERN_INVALID_ADDRESS` (`0x1:0x00`) — общая файловая проекция корректно отсекла чтение за новым EOF.
    - `MAP_PRIVATE` (`lzPriv`) и последующий `vm_remap(..., VM_INHERIT_COPY)` (`postRem`) после `ftruncate(0)` прочитали страницу 1 (`0x0:0xb2`).
  - **Вывод:** на iOS `27.0.1` отсутствует проверка `vmo_snapshot_policy`, добавленная в `27.3b2` (`Attempted fault on a copy of a file beyond snapshotted file size via vm_fault_page`). В `5.0.37` проверяется, сохраняется ли этот эффект при изолированном `MAP_PRIVATE` с `PROT_READ | PROT_WRITE`, `vm_write`, `unlink()` и перезаписью освобождённых блоков, а также на 4-страничном файле (`64 KiB`).

### 1.2 `IOSurfaceAccelerator` и `AppleM2ScalerCSCDriver` (`OPEN_OK`, `t=0..8`)
- `IOSurfaceAccelerator 27.3`:
  - `hwFlags` (`HighPriority`, `ReadOnly`, `HtpcLargeHeaders`, `VraScaling`, `LockInScaler`, `PixelAveraging`, `NoPowerEarlyBail`): все 7 флагов приняты с `0x0`.
  - `bins`: `HistogramBinMode=1` и `1+HistogramMaxPixelValue=255` приняты с `0x0`; режимы `2/4/8` с короткими массивами вернули `0xe00002c2`.
  - `nv12Off=0x0`: планарная поверхность `420v` со смещением плоскостей (`4096` / `16384`) и шагом `128` отработала с `0x0`.
  - `comm`: передача `NSNumber` (`@0..@3`) для `kIOSurfaceAcceleratorComm` вызвала `NSInvalidArgumentException` — требуется проверка нечисловых типов (`NSDictionary`, `NSData`, `NSArray`, `NSString`).
- `AppleM2ScalerCSCDriver`:
  - `props=0x0(cnt=2)`, `setConn=0xe00002e2`, `setSvc=0xe00002e2`.
  - `sel[7]` (`st8=0x1`), `sel[9]` (`st16=0xe00002bd`), `sel[11]` (`664B`, `0x0`), при передаче `664B` в `sel[7]`/`sel[9]` возвращается `0xe00002c2`.

### 1.3 `IOGPU` / `AGXAccelerator` (`t=1` и `t=33`, `OPEN_OK`)
- После перевода чтений на `vm_read_overwrite` (`KPSafeReadU8`/`KPSafeWriteU8`) модуль `8` завершился полностью без сбоев:
  - `IOGPU sel13 lifecycle`: после `sel[13]` базовый `origVa` удалён (`postVa=(ex=0,ref=0)`), алиасы `mapVa` и `remVa` остались валидными (`ref=3`), а повторный `sel[12]` выдал новый `vm_object` (`sameObj=0/0`, `b=[0x00,0x00]`). Повторный `sel[13]` вернул `0xe00002c2`; перекрёстный `sel[13]` на другом соединении вернул `0xe00002c2`.
  - В `IOGPU t=1` остаются неисследованными точные формы входа для `sel[8]` (`0xe00002be` на `96/104B`), `sel[34]` (`0xe00002c1`), `sel[42]` (`0xe00002c9`) и `sel[54]`.

### 1.4 `XPC` (`sb=0`) и `Sandbox` границы (`uid=501`, `container`)
- `com.apple.revisiond` (`sb=0`): `GSProtocol` полностью активен; `replaceWithStgDirSym` создаёт директорию с симлинком на `/etc/hosts` внутри `.DocumentRevisions-V100`, но `listAdditionsUnderPath:` для сторонних путей стабильно отклоняется (`GSLibraryErrorDomain error 6`), а `permStorageOpenForHandle:` для `.GlobalPreferences.plist` (владелец `501`) даёт `error 7 - File has no storage`.
- `com.apple.coremedia.mediaplaybackd.bytestream.xpc` (`sb=0`): выдаёт `.ProcessStateMonitorEndpoint` и `.Token=291`, `FigNSXPCConnection` инициализируется.
- `linkd`, `aned`, `fileproviderd`, `mediaanalysisd`, `cache_delete`, `appledepthd`, `SharedWebCredentials`: закрыты песочницей (`sb=1`).

---

## 2. Оценка прогресса к целям (`Sandbox Escape -> KRW -> Root`)

1. **Карта поверхности (Surface Mapping): ~95% выполнено.**
   - Полностью отсеяны ложные/закрытые пути и подтверждены все открытые точки входа из одноприложенческого контекста `uid=501`: `IOSurfaceRoot`, `IOMobileFramebuffer` (`t=0..8`), `IOGPU`/`AGXAccelerator` (`t=1, 33`), `AppleM2ScalerCSCDriver` (`t=0..8`), `AppleJPEGDriver` (`t=0..8`), `IOHIDEventService` (`t=2`), XNU VM (`vm_remap` / `MAP_PRIVATE` / `mach_make_memory_entry_64`), а также живые XPC-демоны `revisiond`, `mediaplaybackd.bytestream.xpc`, `containermanagerd`.
2. **Этап 1 — Sandbox Escape (или прямой вход в ядро без него): ~35–40% выполнено.**
   - Прямой межконтейнерный переход и `linkd`/`aned`/`fileproviderd` закрыты (`sb=1`).
   - В `sb=0` открыты `revisiond` (`CVE-2026-112487`) и `mediaplaybackd` (`FigNSXPCConnection`), но рабочий примитив чтения/записи вне контейнера через них пока не найден.
   - При этом **ключевой вывод аудита:** для `KRW` выход из песочницы не является обязательным — все приоритетные драйверные и VM-цели (`XNU VM`, `IOSurfaceRoot`, `M2Scaler`/`IOSurfaceAccelerator`, `IOMobileFramebuffer`, `IOGPU`) открываются **напрямую из `uid=501`**.
3. **Этап 2 — Kernel Read/Write (KRW): ~25–30% выполнено (есть подтверждённые поведенческие отличия на `27.0.1`, но примитив повреждения/утечки памяти ещё не подтверждён).**
   - Подтверждено отсутствие `27.3b2 vmo_snapshot_policy` в XNU VM (`Phase 2C.4`), но пока неизвестно, даёт ли этот путь устаревшие страницы, перезапись данных или UAF после `ftruncate`/`unlink` + повторного выделения блоков.
   - Подтверждён прямой доступ к `IOSurfaceAccelerator` (`hwFlags`, `420v` `PlaneOffset`, `Histogram`) и `AppleM2ScalerCSCDriver` / `IOMobileFramebuffer` / `IOSurfaceRoot`, где в `27.2`/`27.3` были закрыты ошибки границ и жизненного цикла, но конкретные граничные триггеры на `27.0.1` ещё находятся в процессе поиска.
4. **Этап 3 — Root / Post-KRW (`SPTM/TXM + PAC + kalloc_type`): ~5% выполнено.**
   - На устройстве активны `SPTM/TXM + PAC + kalloc_type`, а бинарные ресурсы целевой прошивки (`kernelcache`, `sptm.img4`, `txm.img4`) в комплект пока не добавлены (`0 of 3`).

---

## 3. Что добавлено в `5.0.37`

1. **`Sources/KPKernelMitigationProbeModule.m` (`Phase 2C.5`):**
   - `fileSnapWriteUnlink`: изолированный `MAP_PRIVATE` (`PROT_READ | PROT_WRITE`, без `MAP_SHARED`) + `ftruncate(0)` + `vm_write` (`0xCC`) + `unlink()` + запись нового файла `0xEE` для проверки сохранения/переиспользования страниц за усечённым EOF.
   - `fileSnap4pLazy`: 4-страничный (`64 KiB`) `F_NOCACHE` файл + `ftruncate(ps)` + чтение страниц `0..3` и сравнение `MAP_MEM_VM_SHARE` vs `MAP_MEM_VM_COPY`.
2. **`Sources/KPIOKitSelectorAuditModule.m`:**
   - `IOSurfaceAccelerator 27.3`: проверка нечисловых типов для `kIOSurfaceAcceleratorComm` (`dict`, `data`, `arr`, `str`), `256`-элементные `HistogramPixelBins` для режимов `2/4/8`, и `420v` `nv12Off` в паре с `HtpcLargeHeaders` + `PixelAveraging`.
   - `AppleM2ScalerCSCDriver`: полный скан `sel[0..15]` по размерам структур `8..664` байт и комбинации `accId`/`liveSid` для `sel[7]` и `sel[9]`.
   - `IOGPU t=1`: скан размеров входа `sel[8]` (`8..256` с шагом `8`) и числа скаляров `0..6` для `sel[32, 33, 34, 42, 54]`.
3. **`Sources/KPXPCDaemonProbeModule.m`:**
   - `com.apple.revisiond`: проверка `permStorageOpenForHandle:` на root-файлах в `/private/var` (`/private/var/db/timezone/zoneinfo/UTC`, `/private/var/preferences/SystemConfiguration/preferences.plist`), сигнатура `hintDocIDCreationForFileHandle:`, и скан `listAdditionsOfStorage:` в пространствах имён `com.apple.FileProvider` и `com.apple.bird`.
   - `com.apple.coremedia.mediaplaybackd.bytestream.xpc`: инспекция `remoteObjectInterface` / `exportedInterface` у `FigNSXPCConnection`.
4. **`control` и `Resources/Info.plist`:** версия обновлена до `5.0.37` (`37`).
