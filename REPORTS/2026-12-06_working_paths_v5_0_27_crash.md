# KexProofV5 (5.0.27) — Анализ падения по USB-логу и сборка `5.0.28`

- **Дата отчёта:** 2026-12-06
- **Источники (USB `00008130-000E255A0C92001C`):**
  - Краш-лог: `out/crashlogs/KexProofV5-2026-12-06-125944.ips` (`bug_type=309`, `app_version=5.0.27`, `build=27`, `pid=893`, `2026-12-06 12:59:44.6083 +0300`)
  - Контейнерный лог до падения: `out/devicelogs_v27/Documents/kexproofv5-live.log` (завершены первые 4 модуля: `device.info`, `resources.loader`, `v5.sandbox.surface`, `v5.container.boundary`, падение произошло на модуле 5 `v5.xpc.daemons`)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`, `uid=501`.

---

## 1. Причина падения `5.0.27`

1. **Исключение и поток:**
   - Поток `3` (`com.stealth.kexproofv5.audit`): `EXC_BAD_ACCESS` (`SIGSEGV`), `KERN_INVALID_ADDRESS at 0x00000450011c9f98` в `objc_retain + 16`.
   - Адрес возврата (`lr`): `KexProofV5 + 0x2dd04` (`0x10002dd04`), непосредственно после вызова `-[GSStorageManager storeImportCookieData:forVolumeURL:error:]` (`x23 = "storeImportCookieData:forVolumeURL:error:"`, `x19 = "deleteImportCookieDataForVolumeAtURL:"`).
   - По дизассемблированию `KexProofV5-arm64e.ipa` (`0x10002dcdc..0x10002dd04`):
     - В `0x10002dcec` вызывался прямой `IMP` метода `storeImportCookieData:forVolumeURL:error:` с передачей стекового указателя `&ckErr` (`[sp, #0x4a0]`) в `x4`.
     - После возврата из метода инструкция `0x10002dcf4` (`ldr x0, [sp, #0x4a0]`) передала записанное значение (`0x10ff26f20`, со сбитым/невалидным `isa = 0x450011c9f78`) в `objc_retain`, что вызвало `Data Abort` на `0x450011c9f98`.
2. **Дефект в `Sources/KPXPCDaemonProbeModule.m`:**
   - Вызов `storeImportCookieData:forVolumeURL:error:` выполнялся через жёсткое приведение `[mgr3 methodForSelector:storeCkSel]` к `(BOOL (*)(id, SEL, NSData *, NSURL *, NSError **))` без проверки `method_getTypeEncoding` / `NSMethodSignature` и с передачей ненулевого выходного указателя `&ckErr`.
   - Так как `KPViewController` записывает отчёт модуля в `kexproofv5-live.log` только после возврата `[module runReport]`, падение на строке 2285 оборвало сохранение результатов `v5.xpc.daemons` и не дало запуститься модулям `6..11` (включая новые проверки `v5.iokit.selectors` из `5.0.27`).

---

## 2. Исправления в `5.0.28`

1. **`Sources/KPXPCDaemonProbeModule.m` (`v5.xpc.daemons`):**
   - Перед вызовом `storeImportCookieData:forVolumeURL:error:` добавлена проверка `method_getTypeEncoding` (для `storeImportCookieData:forVolumeURL:error:` и `deleteImportCookieDataForVolumeAtURL:`) и `NSMethodSignature` (аргументы, число аргументов, тип возврата).
   - Вызов переведён на `objc_msgSend` с `NULL` в параметре `error:` (по аналогии с `permanentStorageForItemAtURL:allocateIfNone:error:`), исключая разыменование невалидного writeback-указателя в `objc_retain`.
2. **`Sources/KPIOKitSelectorAuditModule.m` (`v5.iokit.selectors`):**
   - Список `isaKeySyms` для `IOSurfaceAccelerator.framework` выровнен по реальным экспортам фреймворка (`kIOSurfaceAcceleratorHistogramBinMode`, `kIOSurfaceAcceleratorSharpener`, `kIOSurfaceAcceleratorDisablePseudoLinearScaling`, `kIOSurfaceAcceleratorUnwireSurfaceKey`, `kIOSurfaceAcceleratorZeroFill`, `kIOSurfaceAcceleratorSkipAsyncCallback` и др.).
3. **`control` и `Resources/Info.plist`:**
   - Версия обновлена до `5.0.28` (`28`).
