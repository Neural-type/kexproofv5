# KexProofV5 (v5.0.66) — Разбор лога `5.0.65`, маршрутизация `UpdateMappings` / `SetResourceGroups` и проверка 32-битного wrap в `allocateSpillBufferData`

- **Дата:** 2026-12-07
- **Источник лога:** `kexproofv5-share-20261207-143252-452.txt` (`5.0.65`, `pid=616`, `uid=501`, завершены все `11` из `11` модулей без сбоев)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`, `hw.pagesize=16384`

---

## 1. Офлайн-анализ результатов `5.0.65` (`kernelcache 27.0.1` vs `27.2`)

### 1.1 `IOGPUCommandQueue::processKernelCommand` (`cmd_id = 2..18`, `0xfffffff009d66f2c`)
1. **Подтверждено прохождение `6` ветвей маршрута `0xC0000001`:**
   - В логе `5.0.65` команды `kc_sig3` (`cmd_id=3`), `kc_wait4` (`4`), `kc_purge8` (`8`), `kc_prot9` (`9`), `kc_task14` (`14`) и все три `kc_cpy17_*` (`17`) завершились со статусом **`0x0(st=0x0/0x0)`**.
2. **Причина `st=0xa/0xa` в `kc_upd16_surf`, `kc_upd16_anon`, `kc_upd16_pmwait18` (`cmd_id = 16`, `UpdateMappings`):**
   - По дизассемблированию `0xfffffff009d677dc` в `kernelcache 27.0.1`:
     - `ldp w22, w24, [x20, #8]` читает **`+0x08` (`srcResID`, опциональный; при `0` ветвь `cbz x21` допускает `NULL`)** и **`+0x0c` (`dstResID`, обязательный ресурс)**.
     - В `5.0.65` целевой ID записывался в `+0x08`, а `+0x0c` оставался `0`, из-за чего `lookupResource(w24=0)` (`0xfffffff009d54758`) возвращал `NULL` и выставлял `st=0xa` (`0xfffffff009d67d98`).
     - Исправление полей (`+0x08 = 0` или `srcResID`, `+0x0c = dstResID`) переводит все пробы `cmd_id = 16` в `IOGPUMappingCommandDescriptor::performMappings()` (`0xfffffff009d5e5ac`), которая в `27.2` получила дополнительный виртуальный вызов `+0x6c0` (`+40` Б) после сброса маппинга.
3. **Причина `st=0xa/0xa` в `kc_rg15` (`cmd_id = 15`, `SetResourceGroups`):**
   - В `0xfffffff009d686e4` (`fn#1646`) для каждого ресурса проверяется `ldrb w8, [res, #0x10]; cmp w8, #3`.
   - По `IOGPU` `s_new_resource` (`0xfffffff009d55b10` -> `0xfffffff009d436d0`) ресурс типа `3` создаётся через `sel=8` с `rType = 3` и степенью двойки `>= 0x40` по смещению `+0x38`.
4. **Смещение окна `IODataQueue` в `kc_sleep2` (`st=0x3/0x0`):**
   - В `c1_spill_oob` при паузе `12000 мкс` успела прийти только первая запись (`st=0x0`, `tail=0xb00 -> 0xb2c`), а завершение `st=0x3` пришло в окно следующей пробы `kc_sleep2` (`tail=0xb2c -> 0xbb0`), где параметр `DebugSleep` также был выставлен в `1000` (`1` с). Паузы увеличены (`30000 мкс` в `c2` для `ctype == 1 / 6 / 7`, `15000 мкс` в `kc`), а `kc_sleep2` переведён на `1` мс.

### 1.2 `AGXG16P` `cmd_type = 1 / 7` и `allocateSpillBufferData` (`0xfffffff008336530`)
1. **Снятие `st=0xc` (`cmdData[0x888] |= 1`):**
   - В `5.0.65` все пробы `c1_grid_ext` (`st=0x0/0x5`), `c1_grid_res` (`st=0x0/0xffffffff`), `c1_spill_1` (`st=0x0/0x3`), `c1_spill_oob` (`st=0x0/0xffffffff`) и `c7_nested_c1_grid` (`st=0x0/0xffffffff`) прошли проверку `0xfffffff008343048` и перешли в `copyPassthroughData` (`0xfffffff008348b70`).
2. **Параметры 32-битного переполнения в `0xfffffff008336530` (`27.0.1` vs `27.2`):**
   - Таблицы коэффициентов в `kernelcache 27.0.1`:
     - `0xfffffff007115fd0[15] = 0x400000` (`4 МБ`), `0xfffffff007116010[15] = 1`.
   - При `f28 = 15`, `c1Counts[15] = 0x100` (`<= 0x10d`) и `f2c = 0x180`:
     - В `27.0.1` вычисляется `w1 = 0x100 + (0x180 << 1) = 0x400`, далее в 32-битном `madd w10, w5, w1, w10` произведение `0x400000 * 0x400 = 0x100000000` сворачивается в **`w10 = 0`** при ненулевом `w23 = 1` и `w11 = 0x400000` (`4 МБ` аллокация вместо `1.12 ГБ` при `f2c = 0x40000000`).
   - В `27.2` (`0xfffffff00834a5d8`, `+252` Б) все расчёты переведены на 64 бита с `umulh` и верхним порогом `cmp w10, #0xf4898`.

---

## 2. Изменения в сборке `5.0.66`

1. **`Sources/KPIOKitSelectorAuditModule.m`:**
   - Через `sel=8` добавлено создание ресурса `resId4` (`rType = 3`, `+0x38 = 0x40`) с освобождением через `sel=9` и выводом `r4=` в `ev26`.
   - Массив `cmd_type2` расширен до `27` проб: добавлена проба `c1_spill_wrap` (`f28 = 15`, `f2c = 0x180`, `c1Counts[15] = 0x100`); пауза ожидания `IODataQueue` для `ctype == 1 / 6 / 7` увеличена до `30000 мкс` (остальные `8000 мкс`).
   - В матрице `IOGPU kernel_cmds` (`15` проб):
     - исправлены поля `cmd_id = 16` (`+0x08 = src`, `+0x0c = dst`) для `kc_upd16_surf`, `kc_upd16_anon`, `kc_upd16_pmwait18`;
     - `kc_rg15` переведён на `resId4` (`type = 3`);
     - `kc_sleep2` переведён на `1` мс;
     - добавлены граничные пробы `kc_upd16_wrap` (`cmd_id=16`, `dstOffset + count` wrap) и `kc_cpy17_wrap` (`cmd_id=17`, `srcOffset + count` wrap); пауза ожидания унифицирована на `15000 мкс`.
2. **Версия:**
   - `control` и `Resources/Info.plist` обновлены до `5.0.66` (`66`).
