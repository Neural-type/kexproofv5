# KexProofV5 (5.0.13) — Анализ снятого panic-лога и обновление `5.0.14`

- **Дата отчёта:** 2026-12-06
- **Источник краш-логов (USB):**
  - `KexProofV5/out/crashlogs/panic-full-2026-12-06-051225.0002.ips` (`bug_type=210`, `2026-12-06 05:12:25 +0300`)
  - `KexProofV5/out/crashlogs/ResetCounter-2026-12-06-051241.ips`
  - Дополнительно сняты: `KexProofV5-2026-12-06-040439.ips`, `KexProofV5-2026-12-06-040509.ips` (ранние падения `5.0.7`), `kexproofv5-prev-20261206-051351.log` (`5.0.12`).
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`, `SPTM-820.0.22`.

---

## 1. Подтверждённая причина перезагрузки на `5.0.13`

1. **Точка паники ядра:**
   - `panic(cpu 5 caller 0xfffffff0376903ac): "IOMFB: withAddressRangeAligned Failed to allocate memory descriptor\n" @MemDescRelay.cpp:324`
   - Задача: `pid 986: KexProofV5` (`uid=501`, `container`), поток `tid=132986` (`com.stealth.kexproofv5.audit`).
2. **Стек ядра:**
   - `is_io_connect_method` -> `IOUserClient::externalMethod` -> `IOMobileGraphicsFamily + 0x98a8` -> `IOMobileGraphicsFamily-DCP + 0x6610 -> 0x674 -> 0x16968 -> 0x16868 -> 0x2a9ec` (`MemDescRelay::withAddressRangeAligned`).
3. **Точное место вызова в `KexProofV5` (`5.0.13`, UUID `cb45e77dfba33b319316f5be1cc08447`):**
   - Кадр `0xbf88` (`blraaz x10` по `0xbf84`) внутри `KPIOKitSelectorAuditModule.m` (цикл struct-sweep `IOMobileFramebuffer t=0`, `sel = 0..105`, `fbDyn` с `liveSid` в байтах `0..3` и нулями в `4..255`, размеры `{16, 32, 64, 128, 256}`).
4. **Практический вывод:**
   - Из стандартного sandbox-приложения `uid=501` без дополнительных entitlements метод `IOMobileFramebuffer` (`t=0`, `AppleCLCD2` / `IOMobileGraphicsFamily-DCP`) доходит до `MemDescRelay::withAddressRangeAligned` и при некорректной/нулевой структуре вызывает необработанный `panic()` ядра (подтверждённый локальный DoS в `IOMobileGraphicsFamily-DCP` на iOS `27.0.1`).
   - Из-за немедленного ребута внутри `v5.iokit.selectors` результаты новых проб `5.0.13` (`v5.xpc.daemons`, `IOGPU sel[12/8/42]`, `Metal postMap16`, `AppleM2ScalerCSCDriver`, `v5.kernel.mitigations` `mlockPurge`/`mapPurgDetail`) не успели зафиксироваться на диске.

---

## 2. Что изменено в `5.0.14`

1. **`Sources/KPIOKitSelectorAuditModule.m`:**
   - Из общего прогона `IOMobileFramebuffer t=0` исключён struct-sweep `fbDyn` (`16..256`), вызывавший панику `MemDescRelay.cpp:324`; оставлен скалярный sweep (`2..4` скаляра) и `mapMemory(0..16)`.
2. **`control` и `Resources/Info.plist`:**
   - Версия поднята до `5.0.14` (`14`) для чистого прогона всех 11 модулей и сбора результатов проб `5.0.13`/`5.0.14`.
