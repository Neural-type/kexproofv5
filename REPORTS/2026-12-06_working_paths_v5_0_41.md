# KexProofV5 (v5.0.41) — Разбор прогона `5.0.40`, офлайн-RE `27.0.1 -> 27.2` и обновление проб

- **Дата:** 2026-12-06
- **Источник лога:** `kexproofv5-share-20261206-155314-617.txt` (`5.0.40`, `pid=1097`, `uid=501`, все `11` из `11` модулей завершены без сбоев)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`

---

## 1. Подтверждённые результаты `5.0.40` и офлайн-RE (`kernelcache 27.0.1 vs 27.2`)

### 1.1 `IOSurfaceRootUserClient` (`OPEN_OK`, `sel=17/18`, `CVE-2026-112477`)
- По логу `5.0.40`: `IOSurfaceRoot notify(sel17/18): nullWake=0xe00002c2 add=0x0 dup=0xe00002c9 rx=(cnt=0,first=0x10004003,id=0x0) rem=0x0 rem2=0xe00002c2`.
- Разбор `27.0.1` `kernelcache` (`IOSurfaceRootUserClient::sMethods` по смещению `0x11ea890`, шаг `40` байт, `fn#799`, `fn#800`, `fn#801`, `fn#883`, `fn#945`):
  - `fn#801` (`notify_send`) вызывает `0xfffffff00a02f218 -> 0xfffffff00a02eb9c(uc, surfaceID, &surf)` и проверяет наличие `surfaceID` в локальной таблице хэндлов соединения (`[uc+0x108]`). Так как `probeSurf` создавался через `IOSurfaceCreate()` без вызова `sel=4` (`lookup_surface`, `in=(1,0), out=(0,0xc68)`) на `srConn`, `rx` оставался `0`.
  - В `closeB` проверка `reAdd` по ошибке вызывалась на `srConn` вместо `srConnB`.
  - В `27.0.1` подтверждено: `fn#945` (`clientClose`) вызывает `fn#802` позже и не устанавливает `[uc+0xf1] = 1`, а `fn#799` не проверяет `[uc+0xf1]`.

### 1.2 `IOMobileFramebufferUserClient` (`OPEN_OK t=0..8`, `CVE-2026-112459` / `IOMobileGraphicsFamily`)
- Извлечена полная таблица `IOMobileFramebufferUserClient::sMethods` (`0x11a57d0`, `sel=0..99`, шаг `40` байт) в `27.0.1`:
  - `old#311 -> new#311` (`va=0xfffffff009e90358`, `sz=580->572`): в `27.0.1` `stop()` проверяет `[x24+0x7c]` перед освобождением ресурсов по циклу `0..11`, тогда как `27.2` освобождает их безусловно.
  - Выявлены открытые без entitlement-проверки (`f=(0x1,0x0)`) селекторы со структурным/переменным входом: `sel=68` (`pbt != 0x11`, при `pbt=0xb` управляет счётчиком `[uc+0xfc]`, используемым в `stop()`), `sel=79` (`get_block_dcp`), `sel=85`, `sel=99` (`in=16B`), `sel=27` (`out=0xc0c`), `sel=54` (`out=0x48`), `sel=75` (`in=0x8008`).

### 1.3 `AppleM2ScalerCSCDriver` (`OPEN_OK t=0..8`)
- В `5.0.40` подтверждены прямые вызовы:
  - `sel=10`: `0x0` при `idx=0`, `0xe00002c2` при `idx=4`
  - `sel=9`: `0x0` (`f=0.01, q=[0x0,0x3d]`)
  - `sel=8` (`GetDiag`): `0x0`, записано `9022` ненулевых байт в `diagBuf` (на `27.0.1` работает без ограничения `debug-only` из `27.3`)
  - `sel=7` (`GetHistogram`): `0x0`
  - `sel=4` (`SetCustomFilter`, `0xfffffff008f8ed44`): отклонил `{9, 32, 9, 32}` (`0xe00002c2`), так как размеры filter taps/phases сверяются с аппаратными возможностями `[x23]` (`+0xe8/+0xf0`).

### 1.4 `XNU VM` (`Phase 2C.8`)
- `fileSnapEvictBeforeFault`: `pipe=16(err=0,rd=16,b0=0xb2)`, `p0=(0x0:0xa1)`, `p1=(0x0:0xb2)` — даже при `F_NOCACHE + ftruncate(0) + fsync + msync(MS_INVALIDATE) + madvise(MADV_DONTNEED)` до фолта чтение/копирование возвращает исходные байты.
- `fileSnapTruncRegrow`: после `ftruncate(0) -> ftruncate(2*ps) -> pwrite(0xDD)` отображение `rgVa` прочитало `0xa1, 0xb2` вместо `0xDD`.

---

## 2. Изменения в сборке `5.0.41`

1. **`Sources/KPIOSurfaceIOFBProbeModule.m`:**
   - В **Phase 1C** добавлен вызов `sel=4` (`lookup_surface`) для привязки `realSid` к `srConn` и `srConnB`, а также `sel=14`/`sel=15` (`useCount`) и проверка `srConnB` после `serviceClose(srConnB)`.
   - Добавлена **Phase 2C** для `IOMobileFramebuffer t=0`: пробы `sel=68` (`pbt=0xb` + `0..20`), `sel=79` (`pbt=0..15`), `sel=85` (`pbt=0..8`), `sel=99`, `sel=27`, `sel=54`.
2. **`Sources/KPIOKitSelectorAuditModule.m`:**
   - Расширен блок `M2Scaler ptrTraps`: вывод первых 6 слов `sel=8` (`diagW[0..5]`), свип параметров `(hTaps, hPhases, vTaps, vPhases)` для `sel=4` (`SetCustomFilter`) с заполненным `coeffBuf`.
3. **`Sources/KPKernelMitigationProbeModule.m`:**
   - Добавлен тест `fileSnapDiskVsMap` (сравнение `pread(rtfd)` с существующим и новым `mmap(MAP_PRIVATE)` после `ftruncate(0) -> ftruncate(2*ps) -> pwrite(0xDD)`).
4. **Метаданные версии:** `control` и `Resources/Info.plist` обновлены до `5.0.41` (`41`).
