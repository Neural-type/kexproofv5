# KexProofV5 (v5.0.72) — Разбор лога `5.0.71`, бинарный анализ `IOSurface` / `vm_map_remap` / `NECP` и новые зонды (`27.0.1` vs `27.2`)

- **Дата:** 2026-12-07
- **Источник лога:** `kexproofv5-share-20261207-170408-355.txt` (`5.0.71`, `pid=1295`, `uid=501`, завершены `11` из `11` модулей без сбоев)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`, `hw.pagesize=16384`

---

## 1. Разбор лога `5.0.71` и статического диффа `27.0.1` vs `27.2`

1. **`NECP` (`Phase 3D`):**
   - В `5.0.71` `a3=13(0:cb080000006b70357465737400)` подтвердил сохранённый TLV `0xcb`, `epAdd=0(0)`, `epRes=0(0,t=0x00)`, `epFlow=0(0)`, `epRemFlow=0(0)`, `epConn=-1(36 / EINPROGRESS)`.
   - При проверке kernelcache `27.0.1` vs `27.2` установлено, что строка и логика `necp_set_socket_resolver_signature_from_parameters` (`Invalid TLV length (%u)`) **отсутствуют** в `27.0.1` (добавлены только в `27.2` внутри `new#7407`). Ветка `0x1111` resolver signature не является уязвимостью `27.0.1`.
2. **`com.apple.iokit.IOSurface` (`old#799` `0xfffffff00a0253c0`, `old#802` `0xfffffff00a025634` — `CVE-2026-112477`):**
   - В `27.2` единственные два изменения размера в `IOSurface`: `old#802` (удаление уведомлений клиента при `IOSurfaceRootUserClient::stop`, `0xfffffff00a02a5ac -> 0xfffffff00a02a65c`) выставляет `[uc + 0xf1] = 1` под замком `[surfaceRoot + 0x150]`, а `old#799` (`sel=17`, `0xfffffff00a028bc4 -> 0xfffffff00a0253c0`) проверяет `[uc + 0xf1]` и возвращает `0xe00002d8`.
   - В `27.0.1` `externalMethod` (`0xfffffff00a02e968`) диспетчеризует `sel=17` без блокировки `uc` и без проверки `[uc + 0xf1]`. В `5.0.71` зафиксированы `add=0x0`, доставка `rx=(cnt=2)` через `0xfffffff00a0255c0 -> 0xfffffff00a02f218` (читает `[uc + 0xd8]`) и `rem=0x0`.
3. **`vm_map_remap` (`old#2990` `0xfffffff00a8a8a14` -> `new#2995` `0xfffffff00a8f1244`, `+216` Б):**
   - В `27.2` на пути ошибки после вызова `0xfffffff00a8f1774` (`old: 0xfffffff00a8a8f2c`) при активном `VM_FLAGS_OVERWRITE` (`0x4000`) добавлена очистка временной записи `[sp + 0x70]` (`0xfffffff00a8f1798..0xfffffff00a8f1920`), которая отсутствует в `27.0.1`.
4. **`uipc_send` (`old#12342`, `+88` Б) и `com.apple.kec.Compression` (`old#13`, `old#19`, `old#21`):**
   - В `uipc_send` (`27.2`) перестроена ранняя валидация `cmsg_level == SOL_SOCKET` / `cmsg_type == SCM_RIGHTS` (`EINVAL`).
   - В `com.apple.kec.Compression` (`27.2`) добавлена проверка `x15 = length + 3` против остатка выходного буфера `x1 - dst` до быстрого копирования (`CVE-2026-113910`).

---

## 2. Изменения в `5.0.72`

1. **`Sources/KPIOSurfaceIOFBProbeModule.m`:**
   - В `Phase 1C` на изолированном `srConnB` добавлена проверка кросс-клиентской изоляции `sel=18` (`xRem` с `srConn` не удаляет узел `srConnB`, так как `old#800` фильтрует `node->uc == uc`; `sRem` на `srConnB` штатно очищает узел перед `IOServiceClose`).
2. **`Sources/KPKernelMitigationProbeModule.m`:**
   - **`Phase 3B` (`uipc`):** добавлены пробы `sendmsg` с `cmsg_type = 2` (`badT`) и `cmsg_level = 0` (`badL`).
   - **`Phase 3C` (`vm_remap`):** добавлена проба `vm_remap_ovw_fail` — `VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE (0x4000)` поверх 2-страничного диапазона с освобождённой второй страницей и проверкой `vm_region_64` после ошибки.
   - **`Phase 3D` (`NECP`):** добавлены пробы с нулевой/переполненной длиной TLV `0xcb` (`tlvBad`) и клиент с `IPPROTO_UDP` (`udp=[add,res,nex]`).
3. **`Sources/KPAudioCompressionProbeModule.m`:**
   - **`Phase 1B`:** расширены проверки границ декодирования на малых буферах (`dstSize = 1, 7, 16, 17`) и переполнении смещения (`lz4Dist`, `lz4_1B`, `lzfse_7B`, `zlib_17B`).
4. **Версия:** `control` и `Resources/Info.plist` обновлены до `5.0.72` (`72`).
