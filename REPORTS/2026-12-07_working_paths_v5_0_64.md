# KexProofV5 (v5.0.64) — Разбор лога `5.0.63`, исправление `cmd_type = 1 / 7` (`0x7b8`) и матрица `IOGPUKernelCommand` (`cmd_id = 2..18`)

- **Дата:** 2026-12-07
- **Источник лога:** `kexproofv5-share-20261207-133530-061.txt` (`5.0.63`, `pid=1992`, `uid=501`, завершены все `11` из `11` модулей без сбоев)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`, `hw.pagesize=16384`

---

## 1. Офлайн-анализ результатов `5.0.63` (`kernelcache 27.0.1` vs `27.2`)

### 1.1 `AGXG16P` `cmd_type = 1` и `cmd_type = 7`
1. **Прохождение `c1_grid` (`st=0x0/0xffffffff`):**
   - В логе `5.0.63` проба `c1_grid` впервые прошла парсер `0xfffffff0083b0798`, вызовы `vt+0x88` / `vt+0x90` и `copyPassthroughData` со статусом `st=0x0` (`tail=0x7bc`).
2. **Причина `st=0xa/0xa` в `c1_grid_ext`, `c1_grid_res`, `c1_spill_1`, `c1_spill_oob`:**
   - В конце `0xfffffff0083b0798` (`0xfffffff0083b0948..0xfffffff0083b0974`):
     - `ldrb w11, [x8, #0x240]` сравнивается с `ldrb w8, [x8, #0x7b8]` (`eor w8, w8, w11; tbnz w8, #0, 0xfffffff0083b096c`), выставляя код `0xa`.
     - В `5.0.63` выставлялся только бит `cmdData[0x240] |= 1`, а `cmdData[0x7b8]` оставался `0`, из-за чего все 4 пробы с флагом `0x240` (включая `c1_spill_1` и `c1_spill_oob`) отсекались парсером ещё до входа в `copyPassthroughData` (`0xfffffff008348b70`) и `0xfffffff008336530`.
   - Поля `cmdData[0x1b8]` / `cmdData[0x1bc]` парсером `0xfffffff0083b0798` не читаются (удалены).
3. **Маскирование `0xa` в `c7_nested_c1_grid` (`st=0x0/0x0`):**
   - В `0xfffffff0083d2c44 -> 0xfffffff0083d2cf4` при ошибке внешнего парсера `[x19 + 0x10]` (`0xfffffff0083d2cf4: ldr w8, [x19, #0x3ec]; str w8, [x19, #0xc]`) драйвер считывает поле ошибки **второго** парсера (`[x19 + 0x3ec] == 0`) вместо `[x19 + 0x1c] == 0xa`, зануляя статус при раннем отказе. Добавление `cmdData[0x7b8] |= 1` и `innerData[0x7b8] |= 1` переводит `c7_nested_c1_grid` на реальный путь исполнения `0xfffffff008343be8 -> 0xfffffff008342e04`.

### 1.2 Сравнение `IOGPUFamily` и `AGXG16P` (`27.0.1` vs `27.2`)
1. **`AGXG16P` `0xfffffff008336530` (`+252` Б в `27.2`):**
   - В `27.2` добавлены 64-битные проверки переполнения `umulh` при умножении счётчиков и верхний предел `cmp w10, #0xf4898`.
2. **`IOGPUCommandQueue::processKernelCommand` (`0xfffffff009d66f2c`, `+88` Б в `27.2`), `IOGPUMappingCommandDescriptor::performMappings` (`0xfffffff009d5e5ac`, `+40` Б) и `IOGPUSysMemory::wire` (`0xfffffff009d706a4`, `+24` Б):**
   - Вся подсистема `sIOGPUKernelCommand` (`cmd_id = 2..18`, включая `UpdateMappings` `0x10`, `CopyMappings` `0x11`, `PostMappingWaitEvent` `0xe`, `PurgeResources` `0x9`, `SetResourceGroups` `0xf`, `Signal/WaitSharedEvent` `0x3/0x4`) напрямую достижима через `sel=25`, но ранее в `KexProofV5` тестировался только `cmd_id = 0x10000`.

---

## 2. Изменения в сборке `5.0.64`

1. **`Sources/KPIOKitSelectorAuditModule.m`:**
   - В `cmd_type = 1` (`c1_grid_ext`, `c1_grid_res`, `c1_spill_1`, `c1_spill_oob`) и `cmd_type = 7` (`c7_nested_c1_grid`) синхронизированы биты `cmdData[0x240] |= 1` и `cmdData[0x7b8] |= 1` (и `innerData[0x7b8] |= 1`), убраны неиспользуемые записи по `+0x1b8/+0x1bc`; пауза ожидания `IODataQueue` для `cmd_type = 1 / 6 / 7` унифицирована на `12000 мкс`.
   - Через `sel=8` дополнительно выделяются два ресурса (`resId2` типа `0x82` и `resId3` анонимный `type=0, 16384B`) с последующим освобождением через `sel=9`.
   - Добавлена матрица из `13` проверок `IOGPUKernelCommand` (`IOGPU kernel_cmds`): `kc_sleep2` (`cmd_id=2`), `kc_sig3` (`3`), `kc_wait4` (`4`), `kc_prot8` (`8`), `kc_purge9` (`9`), `kc_rg15` (`15`), `kc_task18` (`18`), `kc_upd16_surf` / `kc_upd16_anon` (`16`), `kc_cpy17_s2s` / `kc_cpy17_s2a` / `kc_cpy17_oob` (`17`), а также связка `kc_upd16_pmwait14` (`cmd_id=16 + 14` в одном буфере отправки).
2. **Версия:**
   - `control` и `Resources/Info.plist` обновлены до `5.0.64` (`64`).
