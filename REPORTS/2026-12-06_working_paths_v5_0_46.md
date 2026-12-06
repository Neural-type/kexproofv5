# KexProofV5 (v5.0.46) — Разбор прогона `5.0.45`, офлайн-RE (`IOGPUFamily` / `IOSurface` / `M2Scaler`) и обновление проб

- **Дата:** 2026-12-06
- **Источник лога:** `kexproofv5-share-20261206-172859-892.txt` (`5.0.45`, `pid=668`, `uid=501`, все `11` из `11` модулей завершены без сбоев)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`

---

## 1. Подтверждённые результаты `5.0.45` и офлайн-RE (`kernelcache 27.0.1 vs 27.2`)

### 1.1 `IOSurfaceRootUserClient` (`sel=4`, `sel=17/18`, `sel=32`)
- В `5.0.45` доставка Mach-уведомлений `sel=17` остаётся стабильной (`rx=(cnt=2, id=0x35, sz=120, q=[0x9600000014, 0x0, 0x1122334455667788, 0x16])`).
- В `srConn32` (`sid=24`) вызов `sel=32` перед `sel=4` дал `sh=0x102a80000(0x0)`, но последующий `sel=4` (`lu4`) вернул `0xe00002c2`.
- Разбор таблицы `IOSurfaceRootUserClient::sMethods` (`0xfffffff0081ee890`, шаг `40` байт) и `fn#870` (`0xfffffff00a0285fc` -> `fn#952` `0xfffffff00a02b180`) + `fn#898` (`sel=32` `0xfffffff00a0292b8`) показал, что `sel=32` читает shared-память из `[uc+0x138]`, а `fn#952` проверяет отсутствие `surfaceID` в `uc->surfaces` (`fn#1003`) и ищет глобальную поверхность в `fn#769` (`0xfffffff00a0235bc`).
- В `5.0.46` проверка `sel=32` выполняется также на `srConn` уже **после** успешного `lu4=0x0` (`sel32_c1`), а на `srConn32` `surf32` создаётся с `IOSurfaceIsGlobal=YES` и `sel=4` вызывается **до** `sel=32`.

### 1.2 `AppleM2ScalerCSCDriver` (`sel=1`, `sel=4`, `sel=6`)
- В `5.0.45` `sel=4` (`SetCustomFilter`, `scIn=0`) вернул `0xe00002c2` для `{4, 8, 9} x {16, 32}`.
- Разбор `fn#2855` (`0xfffffff008f8ed44`) и форматной строки `0xfffffff00762178e` уточнил порядок полей в 32-байтной структуре: `[+0]=vRatio`, `[+4]=vTaps`, `[+8]=vPhases`, `[+12]=hRatio`, `[+16]=hTaps`, `[+20]=hPhases`, `[+24]=coeffPtr`.
- Также разобраны обёртки `sMethods[1]` (`fn#2853`, `stIn=432`) и `sMethods[6]` (`fn#2860`/`fn#4672`, `stIn=4008`, `u32[0] <= 1000`, `u8[4004] != 0`), не попадавшие в прежний список размеров `704..4096`.
- В `5.0.46` добавлены прямые пробы `sel=1(432B)` и `sel=6(4008B)`, а перебор `sel=4` расширен на `taps={2..12}` x `phases={4,8,16,32,64}` (сначала симметричные пары, затем асимметричные).

### 1.3 `IOGPU` / `AGXAccelerator` (`t=1` `OPEN_OK`) — новая приоритетная поверхность `27.0.1 -> 27.2`
- По полному диффу `kernelcache 27.0.1 -> 27.2` подтверждены крупные изменения в доступных с `uid=501` кекстах:
  - `com.apple.iokit.IOGPUFamily`: `IOGPUCommandQueue::processKernelCommand` (`fn#1643`, `+88B`), `IOGPUMappingCommandDescriptor::performMappings` (`fn#1390`, `+40B`), `IOGPUWorkQueue::addCommandToTail_slow` (`fn#956`, `+108B`), `IOGPUEventMachine::waitForStamp` (`fn#407`, `+40B`).
  - `com.apple.AGXG16P`: `AGXInternalResource::makeGPUMapping` (`fn#425`, `+252B`), а также `fn#504/505/510/511`.
- Из `0xfffffff00816ff10` извлечена полная таблица `IOGPUDeviceUserClient::sMethods` (`sel=0..55`):
  - `sel[2..5, 16, 17, 21]` — геттеры параметров устройства и `commandQueue`/`resource` размеров;
  - `sel[6]` (`s_new_command_queue`, `stIn >= 0x408`, `stOut=16`) — создание `IOGPUCommandQueue` (`queueId`);
  - `sel[8]` (`s_new_resource`, `stIn >= 0x58`, `stOut >= 0x58 + [dev+0x22c]`) — создание ресурса GPU;
  - `sel[25]` (`s_submit_command_buffers`, `scIn=4`, `stIn = cmdBufCount * cmdBufStructSize`) — отправка `sIOGPUKernelCommand` (`cmd_id=2..18`) из `shmem` в `processKernelCommands` / `processKernelCommand`.
- В `5.0.46` добавлен прямой аудит `sel[2..5, 16, 17, 21]`, свип `sel[6]` (`0x408..0x600`), `sel[8]` (`88..256`, `stOut=4096`) и `sel[25]` (`0x18..0x120`) с `shmem` (`sel[12]`) и очисткой через `sel[7]` / `sel[13]`.

### 1.4 `IOMobileFramebuffer` (`t=1..2`) и `IOHIDEventService` (`t=2`, `AppleARMPMUPowerSensor`)
- `IOFB sel79bc(t1..2)=[0x0:0, 0x0:0]` подтвердил пустой список `pbt` для `sel=79(0xbc)` на `t=0..2`.
- В `IOHID t=2` (`OPEN_OK` на `27.0.1`, закрыт TCC в `27.2`) в `5.0.45` зафиксирован отклик `sel[1](1sc)=0x0`; в `5.0.46` добавлен скан `scIn=1..4` и `stIn=8..128` по `sel=0..15`.

---

## 2. Изменения в сборке `5.0.46`

1. **`Sources/KPIOSurfaceIOFBProbeModule.m`:** чтение `sel[32]` на `srConn` после `lu4=0x0`, `IOSurfaceIsGlobal=YES` и порядок `sel=4 -> sel=32` на `srConn32`.
2. **`Sources/KPIOKitSelectorAuditModule.m`:** добавлен аудит `IOGPU t=1` (`sel[2..5,16,17,21]`, `sel[6]`, `sel[8]`, `sel[25]`), расширен `IOHID t=2` (`scIn=1..4`, `stIn=8..128`), добавлены `M2Scaler sel[1](432B)`, `sel[6](4008B)` и расширенный свип `sel[4]`.
3. **Метаданные версии:** `control` и `Resources/Info.plist` обновлены до `5.0.46` (`46`).
