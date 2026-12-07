# KexProofV5 (v5.0.74) — Разбор лога `5.0.73`, бинарный анализ `vm_map_remap` / `NECP` / `IOSurface` и новые зонды (`27.0.1` vs `27.2`)

- **Дата:** 2026-12-07
- **Источник лога:** `kexproofv5-share-20261207-183257-876.txt` (`5.0.73`, `pid=1423`, `uid=501`, завершены `11` из `11` модулей)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`, `hw.pagesize=16384`

---

## 1. Разбор лога `5.0.73` и верификация по бинарному диффу (`27.0.1` vs `27.2`)

1. **`IOSurfaceRoot` (`Phase 1C`, `old#799`, `old#802`, `old#945`):**
   - Конкурентная проба `race8` дала `ok=6, nr=0, oth=2, last=0x0, rx=0`. Код `0xe00002d8` (`nr`) в `27.0.1` не проявился (поле `[uc + 0xf1]` отсутствует), а `6` из `8` регистраций `sel=17` завершились с `KERN_SUCCESS`.
   - По разбору `0xfffffff00a02a5ac` (`stop` в `27.0.1`) вызов `0xfffffff00a025634` (`func=802`) выполняется в конце `stop()` после снятия `[uc + 0xf0]` и очистки `0x27be0` / `0x24380`.
2. **`vm_map_remap` (`old#2990` `0xfffffff00a8a8a14` -> `new#2995` `0xfffffff00a8f1244`, `+216` Б):**
   - В `5.0.73` пробы `wired=(ml=0, kr=0x0:3/7)` и `splitNone=(kr=0x0:0/7, rcs=0x0:1/1)` вернули `KERN_SUCCESS (0x0)`.
   - По полному разбору `0xfffffff00a8a8a14`, `0xfffffff00a8a7b88`, `0xfffffff00a8a4234` и `0xfffffff00a8a4608` в `kernelcache 27.0.1`:
     - При вызове через `mach_vm_remap_external` (`0xfffffff00a903c78`) с `VM_FLAGS_FIXED | 0x4000` внутренние флаги преобразуются в `w3 = 0x830` (`bit 11` = `0x800` всегда выставлен, поэтому `w20 == 0` и ветвь `mlock` на `0xfffffff00a8a44fc` пропускается).
     - Ошибка `0xfffffff00a8a7b88` (`0xfffffff00a8a8f2c`, после которой в `27.0.1` отсутствует очистка `[sp + 0x70]`, добавленная в `27.2`) достигается при перезаписи **целевой** записи с флагом `permanent` (`bit 21 = 0x200000` в `entry + 0x38`, переход `0xfffffff00a8a43a0 -> 0xfffffff00a8a45bc -> return 2`) либо при превышении лимита размера адресного пространства (`[target_map + 0x68]` / `RLIMIT_AS` в `0xfffffff00a8a4884 -> return 3`).
3. **`Phase 3B` (`uipc`):**
   - `ioctl(FIONREAD)` вернул `0:29`, `recvmsg(..., MSG_PEEK)` вернул `1(q=2, fds=4)`, а `postShutRc` после закрытия переданных `pA/pB` дескрипторов вернул `-1 (EBADF=9)`.
4. **`Phase 3D` (`NECP` `necp_client_request_nexus`, `old#7459` -> `new#7467`, `+260` Б):**
   - После `connect()` на `csfd` действие `COPY_RESULT (4)` вернуло `123` байта (`post4=123(0)`), тогда как `COPY_UPDATED_RESULT (5)` вернуло `-1 (EACCES=13)`.
   - По диффу `27.2#7467` в `necp_client_request_nexus` добавлена проверка `[x22 + 0x480]` (`Disallow request nexus with flow divert result`) и скорректированы проверки `[x22 + 0x538]` / `+0x500`.
5. **Дополнительные цели диффа `27.0.1` vs `27.2`:**
   - В `com.apple.kernel` (`in_mcast.c` `old#8280`, `in6_mcast.c` `old#9571`, `mld6.c` `old#9642/#9645`) усилены проверки счётчиков ссылок (`casa`/`casl`), а в `com.apple.filesystems.tmpfs` изменены функции `old#13` (`+72` Б) и `old#81` (`-180` Б).

---

## 2. Изменения в `5.0.74`

1. **`Sources/KPIOSurfaceIOFBProbeModule.m`:**
   - В `race8` добавлена фиксация первого ненулевого/не-`0xe00002d8` кода возврата (`othCode`) и последующий запуск `IOSurfaceIncrementUseCount`/`DecrementUseCount` и `IOSurfaceSetPurgeable` по завершении цикла для проверки `postRx` на `raceWake`.
2. **`Sources/KPKernelMitigationProbeModule.m`:**
   - **`Phase 3C` (`vm_remap_ovw_perm`):** добавлены проверки путей отказа `0xfffffff00a8a7b88` через `VM_FLAGS_PERMANENT` (`0x10000`) и временное ограничение `RLIMIT_AS` с замером `ref_count` (`VM_REGION_EXTENDED_INFO`) на `IOSurface`-источнике до и после отказов (`refPre -> refPostPerm -> refPostRlim`), а также вывод типа ФС (`statfs`) для `NSTemporaryDirectory()`.
   - **`Phase 3D` (`NECP` и `mcast`):** добавлены hex-префикс `post4`, вызовы `FLOW_ADD(17)` и `REQUEST_NEXUS(6)` после `connect()` для TCP и UDP (`udpPostFlow`, `udpPostNex`), а также проверка доступности `IP_ADD_MEMBERSHIP` / `IPV6_JOIN_GROUP` в контексте `uid=501`.
3. **Версия:** `control` и `Resources/Info.plist` обновлены до `5.0.74` (`74`).
