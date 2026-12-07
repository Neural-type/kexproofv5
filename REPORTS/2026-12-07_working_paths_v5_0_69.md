# KexProofV5 (v5.0.69) — Разбор лога `5.0.68`, проверка `IOGPU` / `AGXG16P` и новый зонд `NECP` (`27.0.1` vs `27.2`)

- **Дата:** 2026-12-07
- **Источник лога:** `kexproofv5-share-20261207-155028-936.txt` (`5.0.68`, `pid=1169`, `uid=501`, завершены `11` из `11` модулей без `cinder27`)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`, `hw.pagesize=16384`

---

## 1. Разбор лога `5.0.68`

1. **`IOGPU kernel_cmds` (`18` проб после исправления `KPReadIODataQueueEntries`):**
   - `kc_cpy17_oob=0x0(st=0x0/0x0,tail=0x1028)`, `kc_upd16_wrap=0x0(st=0x0/0x0,tail=0x1080)`, `kc_cpy17_wrap=0x0(st=0x0/0x0,tail=0x10d8)` и `kc_cpy17_self=0x0(st=0x0/0x0,tail=0x1188)` вернули `st=0x0/0x0`.
   - `kc_cpy17_bad_res=0x0(st=0xa/0xa,tail=0x1130)` и `kc_upd16_bad_res=0x0(st=0xa/0xa,tail=0x11e0)` подтвердили корректную диагностику ошибок в `IODataQueue` при переходе за `0x1000`.
2. **`IOGPU spill_iso` (`spill_w10_wrap`, `spill_w1_wrap`):**
   - Обе изолированные пробы на свежих `IOGPU t=1` соединениях вернули `0x0(st=0x0/0x3,tail=0x58)`.
   - По разбору `0xfffffff008348bd0 -> 0xfffffff008349e90` в `AGXG16P`: при отказе `allocateSpillBufferData` (`w0 == 0`) выставляется статус `0x201`, а возврат `st=0x3` означает прохождение `allocateSpillBufferData` и штатное завершение `cmd_type=1` без привязанного шейдера. При этом все записи в буфер `sp+0x80` в `0xfffffff008336530` защищены проверкой `cmp x0, x2; b.hs`.
3. **`KPQueryRegionTopObjID` (`sel14 reg=0x0`):**
   - При смежном слиянии VM-регионов `vm_region_64` возвращает базовый адрес `qa < addr`, из-за чего условие `qa == addr` давало `reg=0x0`. В `5.0.69` проверка расширена до `qa <= addr && addr < (qa + qsz)`.

---

## 2. Поиск по диффу ядра `27.0.1` vs `27.2` — ветка `NECP` (`necp_set_socket_resolver_signature_from_parameters`)

1. В `com.apple.kernel` между `27.0.1` (`0xfffffff00aabd07c`) и `27.2` (`0xfffffff00ab06468`, `+800` байт) переработана `necp_set_socket_resolver_signature_from_parameters`:
   - В `27.2` добавлены строгий парсинг и проверка границ TLV-параметров (`tag = 0xcb`, `Invalid TLV length (%u)`), `kalloc` буфера подписи и синхронизация через `casa`/`casl` перед записью в сокет (`[so + 0x208]`, `[so + 0x200]`).
   - В `27.0.1` эта проверка отсутствует; вызов достижим из `sosetoptlock` (`0xfffffff00ad62320` / `0xfffffff00ad625e0`) для опций `SOL_SOCKET` `0x1111` (`SO_NECP_CLIENTUUID`) и `0x1120` (`SO_NECP_LISTENUUID`), а также из `mptcp_subflow_socreate` (`0xfffffff00abe3184`).
2. **В `5.0.69` добавлена проверка `Phase 3D` в `Sources/KPKernelMitigationProbeModule.m`:**
   - Проверка доступности `necp_open(0)` и `necp_client_action` (`NECP_CLIENT_ACTION_ADD` с TLV `0xcb`, `NECP_CLIENT_ACTION_LIST`, `REMOVE`) в контексте `uid=501` (`container`).
   - Проверка `setsockopt(SOL_SOCKET, 0x1111 / 0x1120 / 0x1109)` на сокете `AF_INET / SOCK_STREAM`.
3. **Версия:** `control` и `Resources/Info.plist` обновлены до `5.0.69` (`69`).
