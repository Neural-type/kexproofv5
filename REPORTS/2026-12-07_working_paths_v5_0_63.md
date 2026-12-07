# KexProofV5 (v5.0.63) — Разбор лога `5.0.62`, устранение `st=0x114` в `cmd_type = 1 / 7` и проба `copyPassthroughData`

- **Дата:** 2026-12-07
- **Источник лога:** `kexproofv5-share-20261207-130631-968.txt` (`5.0.62`, `pid=1959`, `uid=501`, завершены все `11` из `11` модулей без сбоев)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`, `hw.pagesize=16384`

---

## 1. Офлайн-анализ результатов `5.0.62` (`kernelcache 27.0.1`)

### 1.1 `cmd_type = 1` и `cmd_type = 7` (`st=0x114`)
1. В логе `5.0.62`:
   - `c7_nested_c1` (`innerType = 1`, нулевые поля сетки) перешёл от `0x106` к `0x10d/0x10d`.
   - `c7_nested_c1_grid`, `c1_grid`, `c1_grid_ext` и `c1_grid_res` дошли до `st=0x114/0x114`.
2. По дизассемблированию парсера `cmd_type = 1` (`0xfffffff0083b0798`), vtable-таблиц `0xfffffff007dc1450` / `0xfffffff007dc76a0` и методов `+0x88` (`0xfffffff0083b0d3c`), `+0xb8` (`0xfffffff00838e808`), `+0x90` (`0xfffffff0083b0ab8`):
   - `0xfffffff0083b08f4` копирует **96 байт (`0x60` Б)** из `cmdData + 0x818..0x878` в `parsed + 0x1e0..0x240`, которые `vt_88` переносит в `[state + 0x40..0x9f]`.
   - В `vt_b8` (`0xfffffff00838e89c`) читается `ldr w14, [x0, #0x98]`, что соответствует `cmdData + 0x818 + 0x58 = cmdData + 0x870`.
   - Из-за того что в `5.0.62` передавались только 24 байта (`dims[6]`) по `+0x818`, поле `cmdData + 0x870` (`w14`) оставалось равным `0`, обнуляя все размеры `[x19 + 0x140..0x178]` и суммарный размер `x20` в `vt_90` (`0xfffffff0083b0ab8` -> возврат `0` -> код `0x114`).
   - В `5.0.62` блок `grid3` также ошибочно записывался в `cmdData + 0x1e0` вместо `cmdData + 0x818..0x878`.
3. По `0xfffffff008348b70`, сразу после прохождения `vt_90` (`0xfffffff008348a54`), `AGXRenderHardwareKernelCommand::copyPassthroughData` дважды вызывает `0xfffffff008336530` (`allocateSpillBufferData`) для блоков `cmdData + 0xc8..0x140` и `cmdData + 0x4b8..0x530`.

### 1.2 `cmd_type = 6` (`IOSurfaceSharedEvent` `sel=36`)
- В `5.0.62` пробы `c6_sig_only` (`st=0xa/0xffffffff`), `c6_wait_zero` (`st=0x0/0xffffffff`, `tail=0x790`), `c6_evport_0` (`st=0xa/0xa`, `tail=0x974`), `c6_wait_one` (`st=0x0/0xffffffff`, `tail=0x9a0`) и `c6_evport_oob` (`st=0x0/0x0`, `tail=0xa50`) подтвердили, что асинхронное завершение `cmd_type = 6` может приходить позже `6000 мкс`. Задержка чтения `IODataQueue` для `ctype == 6` увеличена до `12000 мкс`.

---

## 2. Изменения в сборке `5.0.63`

1. **`Sources/KPIOKitSelectorAuditModule.m`:**
   - Массив `cmd_type2` расширен до `26` проб: добавлены `c1_spill_1` (`counts[1] = 1` в `cmdData + 0xc8`) и `c1_spill_oob` (`field_28 = 15`, `field_2c = 0x40000000`, `counts[15] = 0x10d` в `cmdData + 0xc8`).
   - В `c1_grid`, `c1_grid_ext`, `c1_grid_res`, `c1_spill_1`, `c1_spill_oob` и `c7_nested_c1_grid` массив `dims[24]` (`0x60` байт по `+0x818..+0x878`) полностью заполнен ненулевыми значениями, включая `+0x868..+0x870 = {8, 8, 1}` для прохождения `vt_b8` / `vt_90`; флаг `+0x240 |= 1` выставлен по смещению парсера `0xfffffff0083b08c0`.
   - Пауза чтения `IODataQueue` для `cmd_type = 6` увеличена до `12000 мкс`.
2. **Версия:**
   - `control` и `Resources/Info.plist` обновлены до `5.0.63` (`63`).
