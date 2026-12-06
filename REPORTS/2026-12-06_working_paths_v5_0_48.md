# KexProofV5 (v5.0.48) — Разбор прогона `5.0.47`, офлайн-RE (`AGXCommandQueue` / `IOSurface` / `M2Scaler`) и обновление проб

- **Дата:** 2026-12-06
- **Источник лога:** `kexproofv5-share-20261206-180836-155.txt` (`5.0.47`, `pid=690`, `uid=501`, все `11` из `11` модулей завершены без сбоев)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`

---

## 1. Подтверждённые результаты `5.0.47` и офлайн-RE (`kernelcache 27.0.1` vs `27.2`)

### 1.1 `IOGPU` / `AGXAcceleratorG16P` (`t=1` `OPEN_OK`)
- В `5.0.47` впервые полностью замкнулся весь контур создания очередей и отправки буферов из `uid=501`:
  - `sel[6]` (`s_new_command_queue`) -> `kr=0x0`, `qid=1`, `shm=0x1502add0`;
  - `sel[14]` (`create_notificationqueue`) -> `kr=0x0`, `nq=1`, `shm=0x114270000`;
  - `sel[24]` (`setNotificationQueue`) -> `kr=0x0`;
  - `sel[8]` (`s_new_resource`, `type=0x82`, `in=104`, `out=4096`) -> `kr=0x0`, `rid=1`;
  - `sel[25]` (`s_submit_command_buffers`, `sz=64`) -> `kr=0x0`.
- По дизассемблированию `IOGPUCommandQueue::processKernelCommands` (`0xfffffff009d665dc`), `IOGPUCommandQueue::processKernelCommand` (`0xfffffff009d66438`) и `AGXCommandQueue::vt+0xa8` (`0xfffffff008342460`):
  - `IOGPUCommandQueue::processKernelCommand` принимает только `cmd_id` `0` и `1`; прошлое значение `12` отклонялось как неизвестное.
  - Для входа в обработчик `AGXCommandQueue` (`0xfffffff008342460`) и парсер `0xfffffff0083962b4` заголовок команды в `cmdShm` должен иметь `cmd_id = 0x10000`, за которым следует `0xc0`-байтный дескриптор с ненулевым `cmd_data_bytes` (`+0x9c`) и `cmd_type` (`+0xa0` из `{0, 2, 3, 6}`) при шести счётчиках `+0xa4..+0xb8 <= 0x3ff`.
  - В `5.0.48` добавлена отправка `IOGPU cmd_id=1`, `AGX cmd_id=0x10000` (`cmd_type = 0, 2, 3, 6`) и чтение заголовка shared-памяти `nqOut[0]`.

### 1.2 `AppleM2ScalerCSCDriver` (`t=0`, `sel[1]`, `sel[4]`)
- По разбору `sel[1]` (`0xfffffff008f8f1a0` -> `0xfffffff008fd73bc`): первое 64-битное слово входной структуры `432B` передаётся в `IOMemoryDescriptor::withAddressRange(userAddr, [uc+0x148], ...)`, поэтому нулевой указатель в `5.0.47` давал `0xe00002f0`. В `5.0.48` туда передаётся выделенный через `vm_allocate` пользовательский буфер `64 KiB` с проверкой ненулевых байт `s1Nz`.
- По разбору `SetCustomFilter` (`sel[4]`, `0xfffffff008f8ed44`) и таблицы `0xb439f04` / `0xfffffff008f805a8`:
  - Коэффициенты масштабирования `vRatio`/`hRatio` декодируются как `Q17.15` (`0x8000 = 1.0`).
  - В ветви `< 0x17` драйвер сверяет раздельно вертикальные и горизонтальные `taps` (в таблице MSR23 фигурируют `15` и `9`, а также `16` и `5` при `phases=32`). В `5.0.48` в перебор `sel[4]` добавлены `0x8000` и `taps` `{15, 16}`.

### 1.3 `IOSurfaceRootUserClient` (`t=0`)
- По сравнению `IOSurface` `27.0.1` vs `27.2` подтверждён точный 2-функционный дифф (`fn#799` `0xfffffff00a0253c0` и `fn#802` `0xfffffff00a025634`): в `27.2` при `clientClose` (`0xfffffff00a02a5ac`) устанавливается флаг `[client+0xf1] = 1`, который проверяется в `fn#799` (вызываемом через `sel[17]`).
- В `5.0.48` для `srConn` дополнительно проверяются `sel[38]` (`outSc=4`), `sel[41]` и `sel[30]` (`outSc=1`) с привязанным `realSid`.

### 1.4 `revisiond` (`GenerationalStorage`)
- В `5.0.47` подтверждён полный цикл `NSXPC GSProtocol`: `createAdditionInStorage` и `replaceWithStgDirSym` (`ok=1`) с сохранением симлинка `sym_hosts -> /etc/hosts` внутри заменённой директории `kp5_gs_xpc_probe_690` (`mode=040755`, `uid=501`).

---

## 2. Изменения в сборке `5.0.48`

1. **`Sources/KPIOKitSelectorAuditModule.m`:**
   - `IOGPU deep`: добавлены `IOGPU cmd_id=1`, серия `AGX cmd_id=0x10000` (`cmd_type = 0, 2, 3, 6`) и чтение `nqOut[0]`.
   - `M2Scaler ptrTraps`: выделен `vm_allocate` буфер `64 KiB` в `*(uint64_t *)s1In432` для `sel[1]`, а перебор `sel[4]` расширен на `Q17.15` `0x8000` и `taps` `{15, 16}`.
2. **`Sources/KPIOSurfaceIOFBProbeModule.m`:** добавлен опрос `sel[38]`, `sel[41]` и `sel[30]` на `srConn`.
3. **Метаданные версии:** `control` и `Resources/Info.plist` обновлены до `5.0.48` (`48`).
