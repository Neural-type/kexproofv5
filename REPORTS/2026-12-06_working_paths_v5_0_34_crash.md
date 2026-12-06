# KexProofV5 (5.0.34) — Анализ сбоя по USB-логам и сборка `5.0.35`

- **Дата отчёта:** 2026-12-06
- **Источники (USB `00008130-000E255A0C92001C`):**
  - Краш-логи:
    - `out/crashlogs_v34/KexProofV5-2026-12-06-140353.ips` (`5.0.33`, `bug_type=309`)
    - `out/crashlogs_v34/KexProofV5-2026-12-06-140359.ips` (`5.0.33`, `bug_type=309`)
    - `out/crashlogs_v34/KexProofV5-2026-12-06-141604.ips` (`5.0.34`, `pid=1001`, `bug_type=309`)
  - Контейнерный лог до падения:
    - `out/devicelogs_v34/kexproofv5-prev-20261206-141610.log` (модули `1..7` завершились без ошибок; последняя контрольная строка — `[iokit.selectors] IOSA 27.3 bins start`)
    - `out/devicelogs_v34/kexproofv5-v5.xpc.daemons-20261206-141604-528.txt` (`v5.xpc.daemons` завершён полностью)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`, `uid=501`.

---

## 1. Причина сбоя в `5.0.33` и `5.0.34`

- **Поток сбоя (`com.stealth.kexproofv5.audit`, `141604.ips`):**
  - `EXC_BAD_ACCESS` (`SIGSEGV`, `KERN_INVALID_ADDRESS at 0x0000000000000000`) в `CoreFoundation`: `__CF_IS_OBJC` <- `CFArrayGetCount` <- `IOSurfaceAccelerator` (`prepareTransformBuffersAndOptions + 1448` <- `convertToTransform + 188` <- `IOSurfaceAcceleratorTransferSurface + 44`), `x0=19` (`__kCFArrayTypeID`), `x1=0` (`NULL`).
- **Точка в коде (по `kexproofv5-prev-20261206-141610.log`):**
  - Секции `IOSA 27.3 comm start` и `IOSA 27.3 hwFlags start` завершились; падение произошло сразу после `[iokit.selectors] IOSA 27.3 bins start`.
  - В `bmOpts` устанавливались `HistogramBinMode` (`@0, @2, @4, @8, @16`) и `HistogramMaxPixelValue` (`@255`) **без** ключа `kIOSurfaceAcceleratorHistogramPixelBins`. При неединичном режиме бинов (или наличии `HistogramMaxPixelValue`) `prepareTransformBuffersAndOptions` считывает значение `kIOSurfaceAcceleratorHistogramPixelBins` и передаёт `NULL` напрямую в `CFArrayGetCount` без проверки на `NULL` (по тем же причинам в `5.0.32` до изоляции `@try/@catch` возникало исключение `-[__NSCFNumber count]`, когда в другой ключ ожидался `NSArray`/`CFArray`).

---

## 2. Полезные данные из лога `5.0.34` (`v5.xpc.daemons`)

- **`com.apple.revisiond` (`NSXPC GSProtocol`, `sb=0`):**
  - `NSXPC(iso-get) rem=2 num=305: cnt=1(__NSDictionaryI) d1=0 d2=0 err=none (nx=LIVE)` — `getAdditionsInStorage:` успешно вернул словарь метаданных для `kp5_stg_reg_1001`.
  - `NSXPC(iso-opt0) permOpen(pref+ownDoc | pref+docid_5 | pref+docid_10)` вернули `GSLibraryErrorDomain error 7 - File has no storage` (файл на `/private/var` проверен, в отличие от `/etc/hosts` на корневом томе).
- **Сравнение с `blacktop/ipsw-diffs` (`27.0 -> 27.2 -> 27.3`):**
  - В `27.0 -> 27.2` (`GenerationalStorage.framework` / `revisiond`) добавлена проверка `"\"%s\" is not owned by the caller"` и замена `_doArchive` на `_doArchiveWithOwnerUID`.
  - В `27.2 -> 27.3` (`AppleM2ScalerCSCDriver`) добавлены проверки границ `validateBufferRegions`, `Comm API` и ограничения debug-only для `GetDiag` / `setProperties`.
  - В `27.3` (`com.apple.kernel`) добавлена `vmo_snapshot_policy` (`Attempted fault on a copy of a file beyond snapshotted file size via vm_fault_page`), поэтому прогон `v5.kernel.mitigations` (`Phase 2C.4 fileSnapPureLazy`) остаётся приоритетным после устранения сбоя в `v5.iokit.selectors`.

---

## 3. Изменения в `5.0.35`

1. **`Sources/KPIOKitSelectorAuditModule.m` (`v5.iokit.selectors`):**
   - `hwFlags` разбиты на изолированные поключевые вызовы внутри `@try/@catch`, чтобы точно зафиксировать статус каждого флага (`HighPriority`, `ReadOnly`, `HtpcLargeHeaders`, `VraScaling`, `LockInScaler`, `PixelAveraging`, `NoPowerEarlyBail`).
   - В ветке `IOSA 27.3 bins` при любом тесте `HistogramBinMode` (`@1, @2, @4, @8`) и `HistogramMaxPixelValue` (`@255`) обязательно передаётся валидный `NSArray<NSNumber *>` для `kIOSurfaceAcceleratorHistogramPixelBins` (исключён режим `@0` без массива, вызывавший `CFArrayGetCount(NULL)`), с контрольными метками `KPLog.shared` перед каждым шагом.
   - Добавлены контрольные метки перед `M2Scaler sel[7]/sel[9]` и `IOConnectAddClient(matrix)`, чтобы модуль 8 дошёл до конца и разблокировал модули `9..11` (включая `Phase 2C.4 fileSnapPureLazy`).
2. **`control` и `Resources/Info.plist`:** версия обновлена до `5.0.35` (`35`).
