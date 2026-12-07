# KexProofV5 (v5.0.58) — Разбор лога `5.0.57`, порт `IKOT 0x26` (`IOSurface sel=35`) для `AGX cmd_type=6` и новые поверхности `27.0.1 -> 27.2`

- **Дата:** 2026-12-07
- **Источник лога:** `kexproofv5-share-20261207-095740-245.txt` (`5.0.57`, `pid=1770`, `uid=501`, завершены все `11` из `11` модулей без сбоев)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`, `hw.pagesize=16384`

---

## 1. Офлайн-анализ результатов `5.0.57` и `diff 27.0.1 -> 27.2`

### 1.1 Результаты `AGX` в `5.0.57` (`cmd_type = 3 / 6 / 1 / 7`)
1. **`cmd_type = 3` (`c3_f252_1`, `c3_f252_oob`):**
   - Обе пробы вернули `st=0x0/0x5` (`sz=0x28`), подтвердив прохождение цикла по `[x24 + 0x18]` в `0xfffffff00834284c..0xfffffff0083428a8` на `AGXG16P`.
2. **`cmd_type = 6` (`c6_nonzero`, `st=0xa/0xa`):**
   - В `0xfffffff0083440d4` -> `0xfffffff00834200c` -> `0xfffffff00af655fc` -> `0xfffffff00a90b4c4(port, 0x26, ipc_space)` драйвер ожидает в `cmdData + 0x18` (`w1`) валидный Mach-порт типа `IKOT 0x26` (и `w20` в `cmdData + 0x1c`). При нулевом `cmdData + 0x18` поиск порта возвращал ошибку и выставлял `st=0xa`.
   - По разбору `IOSurface` в `kernelcache 27.0.1`, селектор **`IOSurfaceRoot` `sel=35`** (`0xfffffff00a029344` -> `0xfffffff00a02b550` -> `0xfffffff00a023644` -> `0xfffffff00a03938c`) по `scalarIn = { surfaceID, flag }` (`scIn=2, scOut=1`) экспортирует Mach-порт именно типа `IKOT 0x26` в `scalarOut[0]`.
3. **`cmd_type = 1` (`c1_probe`, `st=0x10d/0x10d`) и `cmd_type = 7` (`agx[7] = 0x100`):**
   - В `cmd_type = 1` код `0x10d` выставляется в `0xfffffff008348a10` (`cbz x0, 0xfffffff008348f6c`) при нулевых параметрах сетки/памяти (`cmdData + 0x234`, `cmdData + 0x818`).
   - В `cmd_type = 7` (`0xfffffff0083d2bb0`) на входе `0xfffffff0083d2bf0` требуется минимум `0x9a8` байт буфера (`agxDataBytes[5]` в `5.0.57` был `0x40`).

### 1.2 Сравнение `kernelcache 27.0.1` vs `27.2` (достижимые поверхности `uid=501`)
1. **`IOSurface` (`CVE-2026-112477`, 2 изменённые по размеру функции в `com.apple.iokit.IOSurface`):**
   - `0xfffffff00a0253c0` (`+16` байт в `27.2`, вызывается из `IOSurfaceRootUserClient` `sel=17` `0xfffffff00a028bc4`).
   - `0xfffffff00a025634` (`+8` байт в `27.2`, вызывается только из `IOSurfaceRootUserClient::stop()` `0xfffffff00a02a5ac`).
   - В `27.2` функция `0xfffffff00a06db14` под блокировкой `[IOSurfaceRoot + 0x150]` устанавливает флаг `[client + 0xf1] = 1`, а `0xfffffff00a06d890` (`sel=17`) проверяет `ldrb w8, [x21, #0xf1]; tbz w8, #0` и при установленном бите возвращает `0xe00002d8`. В `27.0.1` обе инструкции отсутствуют.
   - При этом `5.0.57` подтвердил доставку уведомлений из `[IOSurfaceRoot + 0x188]` через `IOSurfaceIncrementUseCount` / `IOSurfaceDecrementUseCount` (`0xfffffff00a012cb0` -> `0xfffffff00a0255c0` -> `0xfffffff00a02f218(client, ...)`), где `0xfffffff00a02f258` читает `[client + 0xd8]`.
2. **`XNU uipc_usrreq.c` (`fg_removeuipc` / `unp_gc`) и `vm_map_remap`:**
   - В `com.apple.kernel` (`27.0.1 -> 27.2`) зафиксированы заметные правки в `fg_removeuipc` (`0xfffffff00ad75460 -> 0xfffffff00adc0fc0`, `+120` байт, `23` новых сравнения, `2` проверки переполнения) и `vm_map_remap` (`0xfffffff00a8a8a14 -> 0xfffffff00a8f1244`, `+216` байт, проверки флага `w4` бит 8 и `x4` бит 43).

---

## 2. Изменения в сборке `5.0.58`

1. **`Sources/KPIOKitSelectorAuditModule.m`:**
   - В базовом цикле `agx[7]` размер данных увеличен с `0x40` до `0x9a8` (требование `0xfffffff0083d2bf0`).
   - Перед циклом `IOGPU cmd_type2` через `IOSurfaceRoot` `sel=4` + `sel=35` (`{ liveSid, 0 }`) запрашивается порт `IKOT 0x26` (`evPort26`).
   - Таблица проверок расширена до `18` позиций: добавлены `c6_evport`, `c6_evport_oob` (`cmd_type = 6` с `evPort26` в `cmdData + 0x18`), `c1_grid` (`cmd_type = 1` с ненулевыми полями `+0x234` и `+0x818`) и `c7_probe` (`cmd_type = 7`, `0x9a8`).
2. **`Sources/KPIOSurfaceIOFBProbeModule.m`:**
   - Добавлена телеметрия `IOSurfaceRoot` `sel=35` для `arg1 = 0` и `arg1 = 1` с проверкой `mach_port_type` и освобождением портов.
3. **`Sources/KPKernelMitigationProbeModule.m`:**
   - Добавлена фаза `Phase 3B` (`AF_UNIX` `socketpair` + `SCM_RIGHTS` передача дескриптора и замкнутая пара сокетов для безопасной проверки пути `unp_gc` / `fg_removeuipc`).
   - Добавлена фаза `Phase 3C` (проверка граничных флагов `vm_remap`: `VM_FLAGS_ANYWHERE`, `0x20`, `0x40`, `0x100`, `0x4000`, `0x100000`).
4. **Версия:**
   - `control` и `Resources/Info.plist` обновлены до `5.0.58` (`58`).
