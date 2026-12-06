# KexProofV5 (v5.0.43) — Разбор прогона `5.0.42` и обновление проб

- **Дата:** 2026-12-06
- **Источник лога:** `kexproofv5-share-20261206-162812-275.txt` (`5.0.42`, `pid=579`, `uid=501`, все `11` из `11` модулей завершены без сбоев)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`

---

## 1. Подтверждённые результаты `5.0.42` и офлайн-RE (`kernelcache 27.0.1 vs 27.2`)

### 1.1 `IOSurfaceRootUserClient` (`sel=4`, `sel=17/18`, `CVE-2026-112477`)
- В `5.0.42` после привязки `realSid=170` через `sel=4` (`lu4=0x0`) асинхронный цикл `sel=17/18` впервые доставил Mach-уведомления в `wakePort`:
  - `IOSurfaceRoot notify(sel17/18): lu4=0x0 nullWake=0xe00002c2 add=0x0 dup=0xe00002c9 rx=(cnt=2,first=0x0,id=0x35) rem=0x0 rem2=0xe00002c2 closeB=(lu=0xe00002c2,add=0x0,cls=0x0,post=0x10000003)`
  - Получены 2 сообщения (`msgh_id=0x35`, `kOSAsyncCompleteMessageID`).
  - На `srConnB` `sel=4` для того же `realSid` вернул `0xe00002c2`, так как `srConn` ещё удерживал `realSid`; в `5.0.43` для `srConnB` выделяется отдельный `probeSurfB` и фиксируется тело полученного сообщения (`msgh_size`, `rxQ[0..3]`).

### 1.2 `IOMobileFramebufferUserClient` (`t=0`, `sel=68, 72, 73, 79, 85, 99, 27, 54`)
- Прогон `5.0.42` завершён полностью без паники `DCPUtils.cpp:57`:
  - `IOFB t=0 sMethods: s68(0xb)=(0x0,0x0) s68=[1=0x0,9=0x0,15=0x0] s79=[none] s85=[none] s99=0xe00002c7(out=0x0,diff=0,w0=0x41414141) s27=0xe00002c7(sz=3084) s54=0xe00002c2`
  - Вызов `sel=99` с выровненной 16 KiB областью `vm_allocate` прошёл `MemDescRelay::withAddressRange` и `map_memory_dart` без ошибки `genIOVMSegments (0xe00002e8)`, вернув `0xe00002c7` из DCP RPC (`'A432'`).
  - По `27.0.1` `kernelcache` (`0xfffffff009e90358` `stop()`, `0xfffffff009e91800`, `0xfffffff009e65948`, `0xfffffff009e65d48`): `sel=72` (`4` скаляра: `{val0, val1, slot 0..11, enable}`, `flg=0x1` без entitlement-проверки) регистрирует и снимает слоты `[uc+0x110 + slot*0xb0]` в связном списке `IOMobileFramebuffer` (отдельный путь `[fb+0x1d8]` и очистка `[slot+0x98/+0xa0]` при `slot == 3`), а `sel=73` обращается к `vtable+0x6a8` по индексу слота.

### 1.3 `AppleM2ScalerCSCDriver` (`sel=4`, `sel=7`, `sel=8`, `sel=9`, `sel=10`, `sel=11`)
- В `5.0.42`: `s10=(0x0, oob=0xe00002c2)`, `s9=(z=0x0, g=0x0, f=0.03, q=[0x0,0x43])`, `s8=(0x0, nz=8818)`, `s7=(0x0, nz=0)`.
- Разбор `sel=4` (`SetCustomFilter`, `0xfffffff008f8ed44`) и `caps32` (`@0=0x13 < 0x17`, `@40=0x4, @44=0x20`) показал, что драйвер сравнивает `(hTaps, hPhases, vTaps, vPhases)` с аппаратными значениями `[x23]` vtable `+0xe8/+0xf0` (и выводит диагностику `vTaps/vPhases/hTaps/hPhases`). В `5.0.42` не проверялись пары с `taps=4` при `phases=32` и полный скан `1..12 x {4,8,16,32}`.

### 1.4 `XNU VM` (`Phase 2C.8`)
- `fileSnapTruncRegrow` / `fileSnapDiskVsMap`: старое отображение `rgVa` (`MAP_PRIVATE`, до `ftruncate(0) -> ftruncate(2*ps) -> pwrite(0xDD)`) читает `0xa1, 0xb2`, тогда как `pread(rtfd)` и свежее `mmap` `rgVa2` читают `0xdd, 0xdd`.

---

## 2. Изменения в сборке `5.0.43`

1. **`Sources/KPIOSurfaceIOFBProbeModule.m`:**
   - В `Phase 1C`: логирование `msgh_size` и `rxQ[0..3]` для принятого Mach-уведомления `sel=17` (`id=0x35`), плюс отдельный `probeSurfB` для `srConnB`.
   - В `Phase 2C`: цикл регистрации/проверки/снятия слотов `0..11` через `sel=72` и `sel=73` (`IOMobileFramebuffer t=0`).
2. **`Sources/KPIOKitSelectorAuditModule.m`:**
   - В `M2Scaler ptrTraps`: вызов `sel=7` (`GetHistogram`) после `TransferSurface` с `HistogramBinMode=1` (с выводом `xf`, `kr`, `nz`, `w0`, `w1`) и полный свип `sel=4` (`taps=1..12` x `phases={4,8,16,32}`).
3. **Метаданные версии:** `control` и `Resources/Info.plist` обновлены до `5.0.43` (`43`).
