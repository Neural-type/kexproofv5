# KexProofV5 (v5.0.71) — Разбор лога `5.0.70` и расширение зондов `NECP`, `vm_remap/msync` и `uipc`

- **Дата:** 2026-12-07
- **Источник лога:** `kexproofv5-share-20261207-162929-810.txt` (`5.0.70`, `pid=1245`, `uid=501`, завершены `11` из `11` модулей)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`, `hw.pagesize=16384`

---

## 1. Разбор лога `5.0.70` и статического диффа `27.0.1` vs `27.2`

1. **`IOGPU sel14` (`reg=0x8000`):**
   - После переноса `KPQueryRegionTopObjID` до вызова `sel=15` размер маппинга уведомлений `IOGPU sel14` корректно зафиксирован (`reg=0x8000`).
2. **`Phase 3C` (`vm_map_remap` и `ubc_msync`):**
   - `fixed` (`VM_FLAGS_FIXED | OVERWRITE`) и `surfOvw` поверх `IOSurface` (`sm=5`) отработали с `0x0` (`prot=3/7`). При проверке `MAP_JIT` (`0x800`) `mmap` вернул `EPERM (1)` в текущем контейнере без JIT-entitlement.
   - По диффу ядра `27.0.1` vs `27.2` дополнительно выделены `ubc_msync` (`0xfffffff00ad4505c` -> `0xfffffff00ad90b1c`, `+28` Б, `new_overflow_check` в `vm_param.h`) и `fg_removeuipc` (`0xfffffff00ad75460` -> `0xfffffff00adc0fc0`, `+120` Б).
3. **`Phase 3D` (`NECP`):**
   - В `5.0.70` подтверждены: `necp_open(0) -> fd=4`, `ADD(1) -> rc=0`, `a3=13(0)`, `a4=0(0)`, `a11=0(0)`, `a17=0(0)` (`necp_client_flow_add`), а также `setsockopt(0x1111) -> 0` и `setsockopt(0x1109) -> 0`.
   - Действие `a6` (`necp_client_request_nexus`, `0xfffffff00aacb48c` -> `0xfffffff00ab14c1c`, `+260` Б в `27.2`) вернуло `-1 (ENETDOWN=50)`, так как у клиента с одним TLV `0xcb` пуст список `assigned_results` (`[x22 + 0x538] == 0`), а `setsockopt(0x1120)` на неслушающем сокете вернул `EINVAL (22)`.
   - По разбору `necp_client_parse_parameters` (`0xfffffff00aabf054`) и таблицы переходов `necp_client_action` (`0xfffffff00aac7bf8`) определены теги `LOCAL_ADDRESS (200, 28B)`, `REMOTE_ADDRESS (201, 28B)`, `IP_PROTOCOL (230, 1B)`, `0xcb (203)` и действия `7, 12, 13, 18, 20..24, 27`.

---

## 2. Изменения в `5.0.71` (`27.0.1` vs `27.2`)

1. **`Sources/KPKernelMitigationProbeModule.m`:**
   - **`Phase 3B` (`AF_UNIX SCM_RIGHTS`):** добавлена отправка 4-х дескрипторов через `socketpair` с закрытием приёмной стороны без `recvmsg` (`fg_removeuipc` / `sorflush`).
   - **`Phase 3C` (`vm_remap` / `msync`):** добавлены `roOvw` (`VM_PROT_READ` -> `RW` с `VM_FLAGS_FIXED | 0x4000`) и `msync` (`MS_SYNC`, `MS_SYNC | MS_INVALIDATE`, граничный `size_t` с `MS_INVALIDATE`) для проверки ветви `ubc_msync`.
   - **`Phase 3D` (`NECP`):** добавлен дамп hex-буфера `a3`, второй клиент `necp_ep` с полными адресными TLV (`200`, `201`, `230`, `0xcb`), прогон `COPY_RESULT (4)`, `FLOW_ADD (17)`, `REQUEST_NEXUS (6)` (`16B` и `64B`), `FLOW_REMOVE (18)`, дополнительных действий `7, 12, 13, 20..24, 27`, а также `setsockopt(0x1120)` на `bind()/listen()` сокете и неблокирующий loopback `connect()` с `0x1111`.
2. **Версия:** `control` и `Resources/Info.plist` обновлены до `5.0.71` (`71`).
