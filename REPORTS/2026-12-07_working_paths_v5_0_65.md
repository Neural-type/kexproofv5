# KexProofV5 (v5.0.65) — Разбор лога `5.0.64`, снятие `st=0xc` (`0x888`) и корректный маршрут `IOGPUKernelCommand` (`0xC0000001`)

- **Дата:** 2026-12-07
- **Источник лога:** `kexproofv5-share-20261207-141555-344.txt` (`5.0.64`, `pid=2029`, `uid=501`, все `11` модулей завершены без сбоев)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`, `hw.pagesize=16384`

---

## 1. Офлайн-анализ результатов `5.0.64` (`kernelcache 27.0.1`)

### 1.1 Причина `st=0xc` в `c1_grid_ext`, `c1_grid_res`, `c1_spill_1`, `c1_spill_oob`, `c7_nested_c1_grid`
1. В логе `5.0.64` добавление `cmdData[0x7b8] |= 1` сняло отсечение `st=0xa` в парсере `0xfffffff0083b0798`, и все 5 проб с битом `cmdData[0x240] & 1` дошли до стадии `0xfffffff008342e04`, где получили единый статус `st=0xc`.
2. По дизассемблированию `0xfffffff0083b0798` (`0xfffffff0083b08c0..0xfffffff0083b08d4`) и `0xfffffff008343040..0xfffffff00834304c` / `0xfffffff0083435ec..0xfffffff008343610`:
   - `cmdData[0x240] & 1` пишется в `parsed[0x1b8]`, а `cmdData[0x888] & 1` пишется в `parsed[0x1b9]`.
   - Далее `0xfffffff008343040..0xfffffff00834304c` проверяет: если `parsed[0x1b8] & 1 == 1` и `parsed[0x1b9] & 1 == 0`, выполняется переход на `0xfffffff0083435ec -> mov w8, #0xc; str w8, [x19, #0x520]`.
   - Таким образом, `c1_spill_1` и `c1_spill_oob` в `5.0.64` ещё не доходили до `0xfffffff008336530` (`allocateSpillBufferData`). Установка `cmdData[0x888] |= 1` (и `innerData[0x888] |= 1` для `c7_nested_c1_grid`) снимает ограничение `st=0xc`.

### 1.2 Причина `st=0xa` во всех 13 пробах `IOGPU kernel_cmds`
1. По дизассемблированию `IOGPUCommandQueue` (`0xfffffff009d68bec..0xfffffff009d68cfc`, `0xfffffff009d687e0`, `0xfffffff009d66f2c` и таблицы переходов `0xfffffff009d684a0`):
   - В заголовке сегментного буфера `segShm` поле `+0x0c` (`kSeg[3]`) задаёт тип блока:
     - `0` — обычный GPU-сегмент (`submit_seg` -> `processSegmentKernelCommands` -> `processSegmentKernelCommand` `0xfffffff009d66438`, которая принимает только `cmd_id` `0` и `1`, а остальные отклоняет с кодом `0xa`).
     - `0x40000001` (или `0xC0000001` с битом завершения `0x80000000`) — список пар `[startOff, endOff]` в `segShm + 0x10` (`kSeg[4..5]`) с числом пар в `kSeg[2]`, направляющий буфер `cmdShm` в `processKernelCommands` (`vtable+0xc8`, `0xfffffff009d687e0`) и далее в `processKernelCommand` (`vtable+0xd0`, `0xfffffff009d66f2c`).
   - В `5.0.64` `kSeg[3]` оставался `0`, из-за чего все `13` проб `kc_*` уходили по ветке обычных сегментов и отсекались с `st=0xa`.
2. Точная карта `cmd_id = 2..18` в таблице `0xfffffff009d684a0` (`27.0.1`):
   - `2`: `DebugSleep` (`sz=0x10`, `+8=us`)
   - `3`/`4`: `SignalSharedEvent` / `WaitSharedEvent` (`sz=0x18`, `+8=port`, `+0x10=val64`)
   - `8`: `PurgeResources` (`sz=0x10`, `+8=count`, `+0xc=resId[]`)
   - `9`: `SetProtectionOptions` (`sz=0x10`, `+8=opts < 0x10`)
   - `14`: `ResponsibleTaskIDs` (`sz=0x10`, `+8=count`, `+0xc=pid32[]`)
   - `15`: `SetResourceGroups` (`sz=0xac`)
   - `16`: `UpdateMappings` (`sz=0x24`, `+8=dstResID`, `+0x10=count`, `+0x14=entries[count]`)
   - `17`: `CopyMappings` (`sz=0x24`, `+8=srcResID`, `+0xc=dstResID`, `+0x10=count`, `+0x14=entries[count]`)
   - `18`: `PostMappingWaitEvent` (`sz=0x18`, `+8=port`, `+0x10=val64`)

---

## 2. Изменения в сборке `5.0.65`

1. **`Sources/KPIOKitSelectorAuditModule.m`:**
   - Добавлен `cmdData[0x888] |= 0x01U` (и `innerData[0x888] |= 0x01U` для `c7_nested_c1_grid`) во все пробы `cmd_type = 1 / 7` с флагом `0x240` для прохождения проверки `0xfffffff008343048`.
   - В матрице `IOGPU kernel_cmds` заголовок `segShm` переведён на `kSeg[2]=1, kSeg[3]=0xC0000001U, kSeg[4]=0, kSeg[5]=kcEnd`, а `cmd_id` и поля приведены к таблице `0xfffffff009d684a0`: `kc_purge8` (`cmd_id=8`), `kc_prot9` (`cmd_id=9`), `kc_task14` (`cmd_id=14`), `kc_upd16_surf` / `kc_upd16_anon` (`cmd_id=16`, `+8=dstResID`, `+0x10=count`), `kc_upd16_pmwait18` (`cmd_id=16 + 18`).
2. **Версия:**
   - `control` и `Resources/Info.plist` обновлены до `5.0.65` (`65`).
