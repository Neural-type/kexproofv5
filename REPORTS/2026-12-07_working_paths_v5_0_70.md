# KexProofV5 (v5.0.70) — Разбор лога `5.0.69`, расширение зондов `NECP` и `vm_remap` (`27.0.1` vs `27.2`)

- **Дата:** 2026-12-07
- **Источник лога:** `kexproofv5-share-20261207-161351-585.txt` (`5.0.69`, `pid=1207`, `uid=501`, завершены `11` из `11` модулей, `cinder27` отсутствует)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`, `hw.pagesize=16384`

---

## 1. Разбор лога `5.0.69`

1. **`Phase 3D` (`NECP`):**
   - Подтверждена доступность `necp_open(0) -> fd=4`, `necp_client_action(ADD=1) -> rc=0` (`cid0=0xb5`), `setsockopt(SOL_SOCKET, 0x1111 / SO_NECP_CLIENTUUID) -> rc=0` и `setsockopt(0x1109 / SO_NECP_ATTRIBUTES) -> rc=0` в контексте `uid=501`.
   - `act=9` с пустым `client_id` вернул `EINVAL (22)`, так как по таблице переходов `necp_client_action` (`0xfffffff00aac794c`) `act=9` соответствует `COPY_INTERFACE` (`0xfffffff00aacc804`), а не `LIST`.
2. **`AGX` `updateUMAPoolEvent` (`0xfffffff008338574` vs `0xfffffff00834c784`):**
   - По разбору `0xfffffff008338368` в `27.0.1` блокировка `[x8 + 0x210]`, удержание `UMA fList` (`[x8 + 0x1e0]`) и повторная проверка после разблокировки уже присутствовали во вспомогательной функции, а в `27.2` были заинлайнены.
3. **`IOGPU sel14` `reg=0x0`:**
   - Причина нулевого размера `reg=0x0` в `5.0.69` — вызов `KPQueryRegionTopObjID(nqOut[0])` выполнялся после вызова `sel=15` (`destroy_notification_queue`), когда регион уже был отмаплен.

---

## 2. Изменения в `5.0.70` (`27.0.1` vs `27.2`)

1. **`Sources/KPIOKitSelectorAuditModule.m`:**
   - Запрос `KPQueryRegionTopObjID((vm_address_t)nqOut[0], NULL, &nqRegSz)` перенесён до `sel=15`.
2. **`Sources/KPKernelMitigationProbeModule.m`:**
   - **`Phase 3C` (`vm_map_remap`, `0xfffffff00a8a8a14` -> `0xfffffff00a8f1244`, `+216` Б):** добавлены проверки `VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE` (`0x4000` без `ANYWHERE`) и `0x4020` (`OVERWRITE | RESILIENT_CODESIGN`) поверх анонимного и `IOSurface`-маппинга (`sm=5`), а также `MAP_JIT` (`0x800`) + `vm_remap(ANYWHERE | 0x20)`.
   - **`Phase 3D` (`NECP`):** с живым `cid` добавлен прогон действий `3, 4, 5, 6 (request_nexus, +260 Б в 27.2), 8, 9, 11, 14, 15, 17, 19` и обратное чтение `getsockopt(0x1111)`.
3. **Версия:** `control` и `Resources/Info.plist` обновлены до `5.0.70` (`70`).
