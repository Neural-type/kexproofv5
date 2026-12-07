# KexProofV5 (v5.0.62) — Разбор лога `5.0.61`, проход `cmd_type = 6` (`st=0x0`) и требования `cmd_type = 7` (`ctype == 1`)

- **Дата:** 2026-12-07
- **Источник лога:** `kexproofv5-share-20261207-122909-255.txt` (`5.0.61`, `pid=1926`, `uid=501`, завершены все `11` из `11` модулей без сбоев)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`, `hw.pagesize=16384`

---

## 1. Офлайн-анализ результатов `5.0.61` (`kernelcache 27.0.1`)

### 1.1 `IOSurfaceRoot sel=36` (`IOSurfaceSharedEvent`) и `cmd_type = 6`
1. **Получен валидный объект `IOSurfaceSharedEvent`:**
   - Вызов `IOSurfaceRoot sel=36` (`scalarIn[0] = 0`) вернул `s36=0x0:0x994b/id=0x10ee18050`.
2. **Первое успешное прохождение `cmd_type = 6` (`c6_evport_oob` -> `st=0x0/0x0`):**
   - В `5.0.61` проба `c6_evport_oob` (`val0=0xffffffffffffffff`, `val1=evId36`, `val2=1`, оба порта `evPort36`) завершилась со статусом **`st=0x0/0x0`**, подтвердив прохождение обеих веток `0xfffffff00834200c` и `0xfffffff008341e94` в `AGXG16P`.
   - При этом `c6_evport` (`val0=1`) зафиксировала `tail=0x764` (`+0x2c`, сдвиг на 1 запись в окно `usleep(6000)`), а `c6_evport_oob` сдвинула `tail` до `0x7e8` (`+0x84`). В `5.0.62` добавлены раздельные пробы `c6_sig_only` (только `p36b = evPort36`, `val1 = 1`), `c6_wait_zero` (`val0 = 0`, `val1 = 2`), `c6_wait_one` (`val0 = 1` после сигнализации `1`, `val1 = 3`) и `c6_evport_oob`, а чтение `IODataQueue` переведено на `volatile`.

### 1.2 Причина `st=0x106` в `c7_nested_c2` и `c7_nested_c3`
- По `0xfffffff0083d2c88..0xfffffff0083d2d44` (`cmd_type = 7`):
  - После разбора вложенного `0xc0`-байтного дескриптора в `[x19 + 0x268]` (`AGXParser`, `0xfffffff0083962b4`) адрес `0xfffffff0083d2ca0` проверяет `ldr w8, [x19, #0x318]; cmp w8, #1; b.ne 0xfffffff0083d2d40`, выставляя код **`0x106`**.
  - Смещение `0x318` относительно базы `x19` соответствует `[nestedParser + 0xb0]`, то есть полю `ctype` (`desc + 0xa0`) вложенного дескриптора.
  - Обработчик `cmd_type = 7` принимает **только** вложенный дескриптор с **`ctype == 1`** (Compute, `sliceBytes = 0x9a8`), после чего передаёт внутренний поток `[x19 + 0x338]` парсеру `[x19 + 0x3e0]` (`0xfffffff0083b0798`) и последовательно вызывает два этапа исполнения `0xfffffff008342e04`.
- Решение: в `5.0.62` размер `sliceBytes` для `cmd_type = 7` расширен до `0x9a8 + 0xc0 + 0x9a8 = 0x1410` (суммарно `0x14d8` байт в пределах `0x4000` страницы `cmdShm`), очистка `cmdShm` увеличена с `0x1000` до `0x2000` байт, а вложенный дескриптор переведён на `innerType = 1` (`c7_nested_c1` и `c7_nested_c1_grid`).

### 1.3 `cmd_type = 1` (`c1_grid`, `c1_grid_ext` -> `st=0x114`)
- В `0xfffffff008348a54` ошибка `0x114` возвращается из vtable `+0x90` объекта `[x19 + 0x820] -> [+0x230]` (реализация `0xfffffff00833a254`, проверяющая внутреннее состояние `[x19 + 0x1b8]` / привязку буферов). В `5.0.62` добавлена проба `c1_grid_res` с привязкой активного `resId` через `kSeg[11] = 1`.

---

## 2. Изменения в сборке `5.0.62`

1. **`Sources/KPIOKitSelectorAuditModule.m`:**
   - Массив проверок расширен до `24` позиций: добавлены `c6_sig_only`, `c6_wait_zero`, `c6_wait_one`, `c6_evport_oob`, `c1_grid_res`, а тесты `cmd_type = 7` заменены на `c7_nested_c1` и `c7_nested_c1_grid` (`innerType = 1`, `sliceBytes = 0x1410`).
   - Расширена очистка `cmdShm` до `0x2000` байт; указатели чтения `IODataQueue` (`nqOut[0]`) переведены на `volatile`.
2. **Версия:**
   - `control` и `Resources/Info.plist` обновлены до `5.0.62` (`62`).
