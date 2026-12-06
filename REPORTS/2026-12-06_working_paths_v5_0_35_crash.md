# KexProofV5 (5.0.35) — Разбор сбоя по USB-логам и сборка `5.0.36`

- **Дата отчёта:** 2026-12-06
- **Источники (USB `00008130-000E255A0C92001C`):**
  - Краш-лог: `out/crashlogs_v35/KexProofV5-2026-12-06-143139.ips` (`5.0.35`, `pid=1025`, `bug_type=309`)
  - Контейнерные логи:
    - `out/devicelogs_v35/kexproofv5-live.log` (модули `1..7` завершились; последняя контрольная строка — `[iokit.selectors] start IOGPU t=1 probe`)
    - `out/devicelogs_v35/kexproofv5-v5.xpc.daemons-20261206-143139-261.txt` (`v5.xpc.daemons` завершён полностью)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`, `uid=501`.

---

## 1. Причина сбоя в `5.0.35`

- **Поток сбоя (`com.stealth.kexproofv5.audit`, `143139.ips`):**
  - `EXC_BAD_ACCESS` (`SIGSEGV`, `KERN_INVALID_ADDRESS at 0x00000001024dc002`, `Data Abort byte read Translation fault`) в бинарнике `KexProofV5` по смещению `0xcc18` (`52248`, вызвано из `0x2313c`).
  - По `vmRegionInfo` адрес `0x1024dc002` находится в невыделенном промежутке `0x1024c4000..0x1024e0000` (`GAP OF 0x1c000 BYTES`).
- **Точная строка в коде (`Sources/KPIOKitSelectorAuditModule.m`, секция `IOGPU sel13 lifecycle`):**
  - Дизассемблирование `0x10000cbf8..0x10000cc20` однозначно соответствует строкам после повторного `sel[13]` (`r13_2`) и повторного `sel[12]` (`reVa = x20 = 0x1024d4000`):
    - `mapVa` (`x8 = 0x1024dc000`, алиас `mach_make_memory_entry_64` + `vm_map`) прошёл проверку `mapExactPost` до вызова `r13_2` / `l12ReKr` (строки `898–903`).
    - После `r13_2` (`sel[13]`) и `l12ReKr` (`sel[12]`) регион `mapVa` (`0x1024dc000`) уже отсутствовал в адресном пространстве задачи, однако код использовал кэшированный флаг `mapExactPost == YES` и выполнил прямое чтение `((volatile uint8_t *)mapVa)[2]` (`ldrb w22, [x8, #2]`), что вызвало `SIGSEGV`.

---

## 2. Изменения в `5.0.36`

1. **`Sources/KPIOKitSelectorAuditModule.m` (`v5.iokit.selectors`):**
   - Добавлены безопасные VM-хелперы `KPSafeReadU8` (`vm_read_overwrite`) и `KPSafeWriteU8` (`vm_write`), которые возвращают `NO` вместо `EXC_BAD_ACCESS` при обращении к освобождённым или защищённым страницам.
   - На все чтения/записи shared-памяти `IOGPU sel[12]` и VM-алиасов (`sel12 inspect`, `sel12 matrix`, `postClose`, `IOGPU sel13 lifecycle`, `IOGPU closeAlias`) переведены на `KPSafeReadU8` / `KPSafeWriteU8`.
   - Перед чтением `mapB2FromRe` и `remB2FromRe` добавлена повторная верификация `KPQueryRegionTopObjID` после `r13_2` и `l12ReKr`.
   - Добавлены контрольные метки `KPLog.shared` перед `IOGPU sel13 lifecycle` и `IOGPU closeAlias`.
2. **`control` и `Resources/Info.plist`:** версия обновлена до `5.0.36` (`36`).
