# KexProofV5 (v5.0.51) — Разбор лога `5.0.50`, офлайн-RE (`AGX` / `M2Scaler` / `IOSurface`) и новые пробы

- **Дата:** 2026-12-06
- **Источник лога:** `kexproofv5-share-20261206-205232-550.txt` (`5.0.50`, `pid=1377`, `uid=501`, завершены все `11` из `11` модулей без сбоев и panic)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`, `hw.pagesize=16384`

---

## 1. Подтверждённые результаты `5.0.50` и офлайн-разбор (`27.0.1` vs `27.2`)

### 1.1 `IOGPU` / `AGXG16P` (`t=1` `OPEN_OK`)
- Прогон `5.0.50` подтвердил стабильное прохождение всего контура (`sel[6] -> sel[14] -> sel[24] -> sel[8] -> sel[25]`):
  - `agx=[0:0, 1:0, 2:0, 3:0, 6:0, 7:0]`, счётчик очереди уведомлений `nq` продвинулся с `0x58` (`nqM`) до `0x268`.
- По дизассемблированию `AGXCmdQ_vt_a8` (`0xfffffff008342460`), `AGXParser` (`0xfffffff0083962b4`), `fn#694` (`0xfffffff008353efc`), `fn#527` (`0xfffffff008343648`), `fn#537` (`0xfffffff008346938`) и `fn#425` (`0xfffffff008336530`):
  - Для `cmd_type = 2` (`0x488B` `cmdData`) структура на входе `fn#425` берётся из `cmdData + 0x208`:
    - `cmdData + 0x230` (`+0x28`), `cmdData + 0x234` (`+0x2c`), `cmdData + 0x238` (`+0x30`),
    - `cmdData + 0x23c` (`+0x34`): массив из 16 `uint32_t` счётчиков (`counts[1..15] <= 0x10d`).
  - В `5.0.50` буфер `cmdData` был обнулён, поэтому `fn#425` завершался на `cbz w23` (`0xfffffff008336798`) без выделения и маппинга.
  - Сравнение `fn#425` (`27.0.1`) с `fn#426` (`27.2`) подтверждает добавление 64-битных проверок `umulh`/`adds` на переполнение для `counts[1..15]`, `cmdData + 0x234` (`+0x2c`) и `cmdData + 0x238` (`+0x30`).

### 1.2 `AppleM2ScalerCSCDriver` (`t=0`, `sel[1]`, `sel[4]`)
- **Причина `guard4k = 0x0` в `5.0.50`:** в `SetCustomFilter` (`0xfffffff008f8ed44`) вызов `fn#2839` (`0xfffffff008f8e2a8`) при неполном `readBytes` (`4096B` < `6144B`) освобождает дескриптор и возвращает `NULL`, после чего `cbz x0, #0xfffffff008f8f064` в `SetCustomFilter` возвращает `KERN_SUCCESS` (`0x0`), не применяя фильтр.
- **Причина `sel[1] = 0xe00002f0`:** `sel[1]` (`0xfffffff008f8f19c`) вызывает `IOMemoryDescriptor::withAddressRange(userAddr, [uc+0x148], 3, task)` и `prepare()`, а затем `fn#4725` (`0xfffffff008fd7410`) пишет `[uc+0x148]` байт из `[uc+0x150]`. Пока поле `[uc+0x148]` не инициализировано, `prepare()` возвращает `kIOReturnNotReady` (`0xe00002f0`).

### 1.3 `IOSurfaceRootUserClient` (`t=0`)
- По таблице диспетчеризации `0xfffffff0081ee890` (`27.0.1`, 60 селекторов):
  - `sel[38]`: `scalarIn=1, scalarOut=4` (в `5.0.50` передавался `structIn=16 / structOut=32`),
  - `sel[30]`: `scalarIn=1, structOut=variable` (в `5.0.50` передавался `scalarOut=1`),
  - `sel[36]`: `scalarIn=1, scalarOut=2` (в `5.0.50` передавалось `scalarIn=2 / structOut=16`).

---

## 2. Изменения в сборке `5.0.51`

1. **`Sources/KPIOKitSelectorAuditModule.m`:**
   - **`IOGPU cmd_type2`:** добавлена серия проверок `cmd_type = 2` с заполненными полями `cmdData + 0x23c` (`cnt1: counts[1]=1`, `max1: counts[1]=0x10d`, `oob10e: counts[1]=0x10e`, `adj1: counts[1]=1` + `field_28/2c/30=1`) и фиксацией кода возврата `sel[25]` и позиции `nq`.
   - **`M2Scaler ptrTraps`:** добавлен повторный вызов `sel[1]` (`432B` + `64 KiB` буфер) после завершения `IOSurfaceAcceleratorTransferSurface`.
2. **`Sources/KPIOSurfaceIOFBProbeModule.m`:**
   - **`postBind`:** параметры `sel[38]`, `sel[30]` (`structOut=4096`) и `sel[36]` приведены в соответствие с таблицей диспетчеризации `27.0.1`, добавлен вывод первых 3 слов `luOut` после `sel[4]`.
3. **Версия:** `control` и `Resources/Info.plist` обновлены до `5.0.51` (`51`).
