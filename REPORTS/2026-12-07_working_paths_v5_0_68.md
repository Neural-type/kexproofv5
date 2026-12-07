# KexProofV5 (v5.0.68) — Разбор лога `5.0.67`, удаление `cinder27`, исправление `IODataQueue` и изоляция `spill_iso`

- **Дата:** 2026-12-07
- **Источник лога:** `kexproofv5-share-20261207-153009-512.txt` (`5.0.67`, `pid=1104`, `uid=501`, завершены все `12` из `12` модулей)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`, `hw.pagesize=16384`

---

## 1. Проверка проб `cinder27` в `5.0.67`

1. **`cm.fdleak` (`com.apple.coremedia.mediaplaybackd.bytestream.xpc`):**
   - Рукопожатие `.rp1` / `.rp2` / `.org` прошло (`handshake established=YES`), получен read-only `fd` на каталог `/private/var/mobile/Media/iTunes_Control/iTunes` и файлы `MediaLibrary.sqlitedb*`, `IC-Info.sidf/sidv`.
   - При этом проверка 15 внешних путей показала `denied(-12203)=11` (только `/etc/hosts` и `.GlobalPreferences.plist` открылись как `open=2`, они же доступны напрямую), а все 8 дополнительных опкодов (`read`, `fdsc`, `getL`, `File`, `Open`, `Stat`, `List`, `Ping`) вернули `opcode_sealed(-16158)`. Для общей смены контейнера или перехода к ядру путь не продвигает.
2. **`kern.ipc` (`mach_port_request_notification`):**
   - На реальном устройстве (iOS `27.0.1`) `SEND_POSSIBLE` и `DEAD_NAME` вернули `-300` (`(ipc/mig) client type check failure`, `12288` отказов в гонке), `refused=0`. Ветка заблокирована в текущем контексте.
3. **`kern.decmpfs` (`com.apple.decmpfs`):**
   - Проверены 6 вариантов (`cinder_t4_4x4096`, `cinder_t4_2x1`, `empty_t4_4x4096_flg`, `empty_t4_2x1_flg`, `flgFirst_t4_4x4096`, `empty_t3_16B_flg`): `total_kernel_ptr_candidates=0` (`empty_t4_2x1_flg` отклонён с `err=93`, `empty_t3_16B_flg` дополнен нулями `nzNon41=0`).
4. **`sbx.toctou` (`sandbox_extension_issue_file` symlink swap):**
   - Итог: `bypassed=0 no_sandbox=10 blocked=1` (`/etc/master.passwd` отклонён с `err=2`).
5. **Вывод:** пробы `cinder27` не дают рабочего продвижения к цели и удалены из `KexProofV5` (`KPCinderSurfaceProbeModule.h/.m`, `KPViewController.m`, `.github/workflows/arm64e.yml`).

---

## 2. Анализ `IOGPU` / `AGXG16P` в логе `5.0.67` и исправления в `5.0.68`

1. **Подтверждено прохождение `SetResourceGroups` и `UpdateMappings` (`5.0.66`):**
   - `kc_rg15=0x0(st=0x0/0x0)`, `kc_upd16_surf=0x0(st=0x0/0x0)`, `kc_upd16_anon=0x0(st=0x0/0x0)` и `kc_upd16_pmwait18=0x0(st=0x0/0x0)` перешли из `st=0xa` в `st=0x0/0x0` (после исправления `resId4` `type=3` и смещений `+0x08/+0x0c`).
2. **Причина `st=0xffffffff/0xffffffff` в `kc_cpy17_oob`, `kc_upd16_wrap`, `kc_cpy17_wrap`:**
   - По заголовку очереди `nqM=[0x5005, 0x2800000058, 0x18]` реальный `queueSize` равен `0x5005` (`20485` Б), но парсер в `KPIOKitSelectorAuditModule.m` ограничивал чтение по константе `<= 0x1000U`. Когда `tail` дошёл до `0xfd0 -> 0x1028 -> 0x1080 -> 0x10d8`, три последние пробы пропустились при чтении буфера.
   - В `5.0.68` добавлен helper `KPReadIODataQueueEntries()`, который сверяет размер VM-региона через `KPQueryRegionTopObjID`, читает `qSz = nq32[0]` и корректно обрабатывает кольцевой перенос.
3. **Расширение `IOGPU kernel_cmds` (`18` проб):**
   - Добавлены `kc_cpy17_bad_res` (`cmd_id=17`, несуществующий `srcResID`), `kc_cpy17_self` (`src == dst`) и `kc_upd16_bad_res` (`cmd_id=16`, несуществующий `dstResID`) для сравнения ветвей `CopyMappings` / `UpdateMappings` (`27.0.1` vs `27.2`).
4. **Изоляция `allocateSpillBufferData` (`IOGPU spill_iso`):**
   - В `5.0.67` проба `c1_spill_wrap` выполнялась на общем `gpuConn` после `c1_spill_1`, где ёмкость spill-пула уже могла быть выделена. В `5.0.68` добавлены `spill_w10_wrap` (`f28=15, f2c=0x180, cnt15=0x100`) и `spill_w1_wrap` (`f28=15, f2c=0x7fffff80, cnt15=0x100`) на свежих `IOGPU t=1` соединениях с собственными `cq` и `nq`.
5. **Версия:** `control` и `Resources/Info.plist` обновлены до `5.0.68` (`68`).
