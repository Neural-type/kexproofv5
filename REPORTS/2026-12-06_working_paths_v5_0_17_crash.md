# KexProofV5 (5.0.17) — Анализ падения и исправление `5.0.18`

- **Дата отчёта:** 2026-12-06
- **Источник краш-лога (USB):**
  - `KexProofV5/out/crashlogs/KexProofV5-2026-12-06-055646.ips` (`bug_type=309`, `app_version=5.0.17`, `build=17`)
  - Частичный лог контейнера подтвердил завершение первых 4 модулей (`device.info`, `resources.loader`, `v5.sandbox.surface`, `v5.container.boundary`) и падение на 5-м модуле (`v5.xpc.daemons`).
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `pid=663`, `uid=501`.

---

## 1. Причина падения `5.0.17`

1. **Исключение и поток:**
   - `EXC_BAD_ACCESS` (`SIGSEGV`), `KERN_INVALID_ADDRESS at 0x99e8c93e3b3a8280 -> 0xffffffbe3b3a8280 (possible pointer authentication failure)` в потоке `6` (`com.stealth.kexproofv5.audit`).
   - Стек: `_platform_strlen` <- `__CFStringAppendFormatCore` <- `_CFStringAppendFormatAndArgumentsAux2` <- `-[__NSCFString appendFormat:]` <- `KexProofV5 + 0x2316c`.
   - Регистр `x0 = 0x99e8c93e3b3a8282` (arm64e `NSTaggedPointerString`).
2. **Дефект в `Sources/KPXPCDaemonProbeModule.m`:**
   - В `5.0.17` вызов `[iface replyBlockSignatureForSelector:]` был приведён к `const char *(*)(id, SEL, SEL)` и передавался в `appendFormat:` со спецификатором `%s`.
   - На iOS `27.0.1` метод `-[NSXPCInterface replyBlockSignatureForSelector:]` возвращает `NSString *` (включая tagged pointer для коротких сигнатур). Передача `NSString *` в `%s` приводила к чтению по адресу tagged pointer внутри `_platform_strlen` и немедленному `SIGSEGV`.

---

## 2. Исправление в `5.0.18`

1. **`Sources/KPXPCDaemonProbeModule.m` (`v5.xpc.daemons`):**
   - Добавлена проверка типа возврата `replyBlockSignatureForSelector:` через `method_getReturnType`: при `@` результат читается как `id` (`[val description]`), при `*` конвертируется через `stringWithUTF8String:`.
   - Форматные строки `permID(fh)`, `getFileId` и `stagingPrefix` обновлены с `[sig=%s]` на `[sig=%@]`.
2. **`control` и `Resources/Info.plist`:**
   - Версия обновлена до `5.0.18` (`18`) для чистого полного прогона всех 11 модулей (включая пробы `5.0.17` для `IOGPU sel[12]` / `shmem` и `anonPurgChain`).
