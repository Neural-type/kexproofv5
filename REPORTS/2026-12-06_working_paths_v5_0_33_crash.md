# KexProofV5 (5.0.33) — Разбор сбоя без лога и сборка `5.0.34`

- **Дата отчёта:** 2026-12-06
- **Контекст:** По сообщению пользователя сборка `5.0.33` (`34486db`) завершилась аварийно на устройстве до экспорта нового share-лога.
- **Базовый прогон:** `kexproofv5-share-20261206-135451-483.txt` (`5.0.32`, iPhone 15 Pro, iOS `27.0.1`, `24A446`).

---

## 1. Анализ изменений `5.0.33`, вызвавших переход к падению

1. **Разблокировка ветки `IOSurfaceAccelerator 27.3` (`Sources/KPIOKitSelectorAuditModule.m`):**
   - В `5.0.32` модуль `v5.iokit.selectors` прерывался исключением `NSInvalidArgumentException` (`-[__NSCFNumber count]`) на одном из словарей опций `IOSurfaceAcceleratorTransferSurface` до завершения секции.
   - В `5.0.33` циклы `commRes`, `hwFlagOpts` и `binRes` были обёрнуты в `@try/@catch`, что позволило впервые дойти до граничных значений `HistogramBinMode` (`256`, `512` с `HistogramMaxPixelValue=255`), `nv12Off` (`420v` со смещениями плоскостей `4096` / `16384` без `kIOSurfaceBytesPerElement`) и `M2Scaler` (`sel[7]` / `sel[9]` с 664-байтным буфером `m2Cfg`).
   - Вызовы `IOSurfaceAcceleratorTransferSurface` с параметрами, выходящими за допустимые границы буфера или таблицы бинов, способны вызывать нативный сбой (`SIGSEGV` / `SIGTRAP`) внутри фреймворка без записи отчёта модуля в `kexproofv5-live.log` (так как `[report]` сбрасывается только после возврата `[module runReport]`).
2. **Дополнительные изменения `5.0.33` (`v5.xpc.daemons`, `v5.kernel.mitigations`):**
   - `KPXPCDaemonProbeModule.m`: в `NSXPC(iso-get)` передано реальное имя записи `kp5_stg_reg_<pid>` (вместо отсутствующей), а в матрицу `permStorageOpen` добавлены кейсы `pref+ownDoc`, `pref+docid_5`, `pref+docid_10`.
   - `KPKernelMitigationProbeModule.m`: добавлена фаза `Phase 2C.4` (`fileSnapPureLazy`) на системных вызовах без прямого разыменования указателей.

---

## 2. Изменения в `5.0.34`

1. **`Sources/KPIOKitSelectorAuditModule.m` (`v5.iokit.selectors`):**
   - Ограничен безопасный диапазон `HistogramBinMode` (`@0, @2, @4, @8, @16` вместо `@256, @512`), а вызов `fTransfer` для `nv12Off` обёрнут в `@try/@catch`.
   - Добавлены синхронно сбрасываемые на диск контрольные метки `KPLog.shared` перед каждой крупной подсекцией (`IOGPU`, `IOSurfaceRoot`, `AppleJPEGDriver`, `IOFB/IOHID/M2Scaler`, `IOSurfaceAccelerator`, `IOSA 27.3 comm/hwFlags/bins/nv12Off`, `M2Scaler 664B`, `AppleJPEG + IOConnectAddClient`), чтобы при любом нативном сбое точно фиксировать шаг в `kexproofv5-live.log`.
2. **`Sources/KPXPCDaemonProbeModule.m` (`v5.xpc.daemons`):**
   - Добавлены контрольные метки `KPLog.shared` перед `iso list/get`, `openCases` и `replaceWithStgDirSym`; в `iso-get` дополнительно логируется класс первого элемента массива `arr`.
3. **`Sources/KPKernelMitigationProbeModule.m` (`v5.kernel.mitigations`):**
   - Добавлена контрольная метка `KPLog.shared` перед `Phase 2C.4` (`fileSnapPureLazy`).
4. **`control` и `Resources/Info.plist`:** версия обновлена до `5.0.34` (`34`).
