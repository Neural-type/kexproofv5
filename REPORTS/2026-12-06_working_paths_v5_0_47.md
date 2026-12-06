# KexProofV5 (v5.0.47) — Разбор прогона `5.0.46`, офлайн-RE (`IOGPUFamily` / `M2Scaler` / `IOSurface`) и обновление проб

- **Дата:** 2026-12-06
- **Источник лога:** `kexproofv5-share-20261206-174645-544.txt` (`5.0.46`, `pid=679`, `uid=501`, все `11` из `11` модулей завершены без сбоев)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`

---

## 1. Подтверждённые результаты `5.0.46` и офлайн-RE (`kernelcache 27.0.1`)

### 1.1 `IOGPUDeviceUserClient` (`t=1` `OPEN_OK`)
- В `5.0.46`:
  - `getters=[s2=0x0(w=340000,1,8), s3=0x0(0x0), s4=0x0, s5=0x0, s16=0x0(0x100230ae), s17=0x0(0x1), s21=0x0]`
  - `sel[6]` (`s_new_command_queue`) вернул `0x0`, создав очередь `qid=1` (`shm=0x12023126`) при размере входа `1040` байт (`0x410`).
  - `sel[25]` (`s_submit_command_buffers`) прошёл проверку размера структуры `[device+0x260] == 64`, но внутри `IOGPUCommandQueue::submitCommandBuffers` (`fn#1629`) вернул `0xe00002bc`.
  - `sel[8]` (`s_new_resource`) вернул `0xe00002bc`.
- По дизассемблированию `fn#1629` (`0xfffffff009d65cb4`), `fn#1627` (`setNotificationQueue`), `fn#308` (`sel[24]`) и `fn#1190` (`sel[14]`):
  - `fn#1629` проверяет `[queue + 0x428] != NULL` (`notificationQueue`) до цикла отправки; без вызова `sel[14]` (`IOGPUDevice::create_notificationqueue`, `scIn={0x1000, 1}`, `stOut=16`) и `sel[24]` (`setNotificationQueue`, `scIn={cqId, nqId}`) поле `[queue + 0x428]` оставалось пустым.
  - В `IOGPUDevice::new_resource` (`fn#1207`) ветвь `type=0x82` (`fn#759`, `newResourceWithIOSurface`) принимает `IOSurfaceID` по смещению `+0x38` и номер плоскости `+0x3c`, тогда как `type=0` требует корректных флагов (`+0x14`) и размеров.
  - `sel[55]` (`fn#1233`) выполняет ожидание на `[device+0xe8]` до установки флага завершения и не должен вызываться синхронно без параллельного обработчика.
- В `5.0.47` добавлен полный контур `sel[6] -> sel[14] -> sel[24] -> sel[25]` (с очисткой через `sel[15]`, `sel[9]`, `sel[7]`), а `sel[8]` проверяет как `type=0x82` (`liveSid`), так и `type=0` (`flags=0x400`).

### 1.2 `AppleM2ScalerCSCDriver` (`t=0`, `sel[1]`, `sel[4]`, `sel[8]`)
- В `5.0.46` `sel[8]` (`GetDiag`) успешно вернул `0x0` (`nz=8841`, `w=[0x0, 0x2, 0x7d, 0x3, 0x0, 0x1000040]`).
- `sel[1]` (`432B`) вернул `0xe00002f0` при передаче обнулённого буфера. Разбор `fn#2853 -> fn#2846 -> fn#2847` показал ветвление по `*(uint64_t *)(in + 8)` и состоянию соединения; в `5.0.47` добавлена проверка `sel[1]` на отдельном чистом соединении `m2CFresh` с заполненной геометрией `64x64`.
- В `sel[4]` (`SetCustomFilter`, `fn#2855`) `vRatio`/`hRatio` могут требовать формат `Q16.16` (`0x10000`); в `5.0.47` перебор проверяет как `0x10000`, так и `1`.

### 1.3 `IOHIDEventService` (`t=2`, `AppleARMPMUPowerSensor`) и `IOSurfaceRoot`
- `IOHID t=2` подтвердил отклик `sel[1](1sc)=0x0` (поверхность закрыта проверкой TCC в `27.2`); в `5.0.47` добавлена фиксация выходных скаляров `sel[1]` для аргументов `0` и `1`.
- `IOSurfaceRoot`: стабильная доставка `sel[17]` (`id=0x35`, `sz=120`) и чтение `sel[32]` (`kr=0x0`) после `lu4=0x0` на `srConn` и `srConn32`.

---

## 2. Изменения в сборке `5.0.47`

1. **`Sources/KPIOKitSelectorAuditModule.m`:**
   - `IOGPU deep`: добавлены `sel[14]` (`create_notificationqueue`), `sel[24]` (`setNotificationQueue`), освобождение `sel[15]`/`sel[9]`, проверка `sel[8]` для `type=0x82` (`IOSurface`) и `type=0` (`flags=0x400`), и повторная подача `sel[25]` (`cmd_id=12`).
   - `IOHID t=2`: снятие выходных значений `sel[1]` при `scIn=0` и `scIn=1`.
   - `M2Scaler ptrTraps`: проба `sel[1]` (`432B`) на чистом соединении `m2CFresh` и перебор `sel[4]` с `Q16.16` коэффициентом `0x10000`.
2. **Метаданные версии:** `control` и `Resources/Info.plist` обновлены до `5.0.47` (`47`).
