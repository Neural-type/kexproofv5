# KexProofV5 (v5.0.61) — Разбор лога `5.0.60`, селектор `IOSurfaceRoot sel=36` (`IOSurfaceSharedEvent`) и срез `cmd_type = 7`

- **Дата:** 2026-12-07
- **Источник лога:** `kexproofv5-share-20261207-120957-610.txt` (`5.0.60`, `pid=1895`, `uid=501`, завершены все `11` из `11` модулей без сбоев)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`, `hw.pagesize=16384`

---

## 1. Офлайн-анализ результатов `5.0.60` (`kernelcache 27.0.1`)

### 1.1 Почему `sel=35` не прошёл `OSMetaClassBase::safeMetaCast` в `AGX cmd_type = 6`
1. По `kernelcache 27.0.1`:
   - `IOSurfaceRootUserClient` `sel=35` (`0xfffffff00a029344` -> `0xfffffff00a036e40` / `0xfffffff00a037458`) экспортирует объекты классов **`IOSurfaceSendRight`** (`arg1 = 0`) и **`IOSurfaceWiredSendRight`** (`arg1 = 1`), поэтому `OSMetaClassBase::safeMetaCast` (`0xfffffff0083420bc`) в `AGXG16P` отклонял порты `p0=0x11913` и `p1=0x1440b` с кодом `0xa`.
   - Искомый класс **`IOSurfaceSharedEvent`** (`0xfffffff00793d42a`, `0xfffffff00a0065e8` -> `0xfffffff00a006680` -> `0xfffffff00a00615c`) создаётся селектором **`IOSurfaceRootUserClient` `sel=36`** (`0xfffffff00a0293c0` -> `0xfffffff00a02d62c`, `scalarIn=1`, `scalarOut=2`).
   - В `0xfffffff00a006700` стоит ограничение `cmp x21, #3; b.hi` — вход `scalarIn[0]` является полем флагов (`0..3`), а **не** `surfaceID`. Ранее передававшийся `surfaceID` (> 3) вызывал возврат `0xe00002bd`. При `scalarIn[0] = 0` `sel=36` возвращает `scalarOut[0]` (`IKOT 0x26` Mach-порт) и `scalarOut[1]` (`uint64_t eventID`).

### 1.2 Почему `c7_nested_c2` и `c7_nested_c3` вернули `0x100` в `5.0.60`
- По `0xfffffff0083d2c48..0xfffffff0083d2c88`:
  - Второй вызов `AGXParser` (`0xfffffff0083962b4` через `[x19 + 0x268]`) получает `x1 = x20` — тот же подпоток `sliceStream` (`[x19 + 0xd0]`), из которого только что были прочитаны первые `0x9a8` байт (`0xfffffff0083d2bf0`), а не остаток основного потока `tailBytes`.
  - В `5.0.60` `sliceBytes` равнялся `0x9a8`, поэтому на входе `0xfffffff0083d2c88` оставалось `0` байт и парсер возвращал `0x100`.
- Решение: поместить вложенный `0xc0`-байтный дескриптор и его данные **внутрь `sliceBytes`** (`sliceBytes = 0x9a8 + 0xc0 + 0x488 = 0xef0` для `c7_nested_c2`, `0xcd0` для `c7_nested_c3`, `tailBytes = 0`).

### 1.3 Задержка чтения `IODataQueue` (`usleep`)
- В `5.0.60` на нескольких тестах (`c3_oob10e`, `c3_res_oob`, `c3_f252_1`) вторая запись завершения GPU не успевала поступить за `3000 мкс` (`st=0x0/0xffffffff`) и попадала в окно следующего теста (`c3_wrap2c` `st=0x5/0x0`). Задержка увеличена до `6000 мкс`.

---

## 2. Изменения в сборке `5.0.61`

1. **`Sources/KPIOKitSelectorAuditModule.m`:**
   - В инициализации перед циклом `IOGPU cmd_type2` добавлен вызов `IOSurfaceRoot sel=36` с `scalarIn[0] = 0` (`evPort36`, `evId36`); добавлен вывод `s36=0x%x:0x%x/id=0x%llx`.
   - Тесты `c6_evport`, `c6_evport_oob` и `c6_evport_0` используют порт `evPort36` и идентификатор `evId36` от `IOSurfaceSharedEvent` (`sel=36`).
   - В `c7_nested_c2` и `c7_nested_c3` размер `sliceBytes` расширен до `0xef0` и `0xcd0` (`tailBytes = 0`), чтобы вложенный дескриптор располагался внутри `sliceStream`.
   - Пауза чтения `IODataQueue` после `sel[25]` увеличена с `3000` до `6000` мкс.
2. **Версия:**
   - `control` и `Resources/Info.plist` обновлены до `5.0.61` (`61`).
