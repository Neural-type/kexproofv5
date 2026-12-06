# KexProofV5 (v5.0.44) — Разбор прогона `5.0.43`, офлайн-RE `IOMFB / M2Scaler` и обновление проб

- **Дата:** 2026-12-06
- **Источник лога:** `kexproofv5-share-20261206-164045-695.txt` (`5.0.43`, `pid=630`, `uid=501`, все `11` из `11` модулей завершены без сбоев)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`

---

## 1. Подтверждённые результаты `5.0.43` и офлайн-RE (`kernelcache 27.0.1 vs 27.2`)

### 1.1 `IOSurfaceRootUserClient` (`sel=4`, `sel=17/18`, `sel=32`)
- В `5.0.43` подтверждена полная доставка Mach-уведомлений `sel=17` (`id=0x35`, `sz=120`) и тело сообщения:
  - `IOSurfaceRoot notify(sel17/18): lu4=0x0 nullWake=0xe00002c2 add=0x0 dup=0xe00002c9 rx=(cnt=2,first=0x0,id=0x35,sz=120,q=[0x9600000014,0x0,0x1122334455667788,0x14]) rem=0x0 rem2=0xe00002c2 closeB=(lu=0x0,add=0x0,cls=0x0,post=0x10000003)`
  - Поля сообщения содержат `nIn[0]=0x1122334455667788` и `realSid=0x14` (`20`).
  - Разбор `fn#799` / `fn#800` / `fn#801` / `fn#802` / `fn#945` (`clientClose`) в `27.0.1` vs `27.2`:
    - В `27.0.1` `fn#945` (`clientClose`) вызывает `fn#845` и `fn#789`, и только после них вызывает `fn#802` (`0xfffffff00a025634`), причём не выставляет `[uc+0xf1] = 1`, а `fn#799` не проверяет `[uc+0xf1]`.
    - После `IOServiceClose(srConnB)` пользовательский send-right на `srConnB` отзывается (`post=0x10000003`, `MACH_SEND_INVALID_DEST`), поэтому окно между `fn#799` и `fn#945` достижимо только при конкурентном вызове до закрытия порта соединения.
  - В `5.0.44` добавлена проверка `sel=32` (shared page) уже **после** `sel=4` (`lookup_surface`) и `sel=14` (`useCount++`) на выделенном соединении `srConn32`.

### 1.2 `IOMobileFramebufferUserClient` (`sel=72`, `sel=73`, `sel=78`, `sel=79`, `sel=85`)
- В `5.0.43` на `t=0` цикл `sel=72`/`73` по слотам `0..11` показал:
  - `IOFB t=0 sel72/73(slots 0..11): [0=(0x0,73=0xe00002c2,u=0x0), 1=(0x0,73=0xe00002c2,u=0x0), 2=(0x0,73=0xe00002c2,u=0x0), 3=(0x0,73=0x0,u=0x0), 4=(0x0,73=0xe00002c2,u=0x0), ..., 11=(0x0,73=0xe00002c2,u=0x0)]`
  - Только `slot=3` вернул `sel=73 -> 0x0`, остальные слоты вернули `0xe00002c2`.
- Офлайн-RE `IOMobileGraphicsFamily` / `IOMobileGraphicsFamily-DCP` (`27.0.1` vs `27.2`):
  - **`sel=79` (`get_block_dcp`, `0xfffffff009e929dc` -> `vtable+0x728` `0xfffffff009e631ac`):** без проверки entitlement. При `sc[0] = 0xbc` и `structOutSize >= 0x104` возвращает массив поддерживаемых драйвером `pbt`-типов (`[fb+0x370]` счётчик, `[fb+0x270..]` список). В `5.0.43` проверялись только `pbt=0..15` с буфером `64` байта (`< 0x104`), поэтому `sel=79` не выдал список `pbt`.
  - **`sel=85` (`get_buf_block_dcp`, `0xfffffff009e92ab8` -> `vtable+0x738` `0xfffffff009e63408` -> `fn120` `0xfffffff009e62b24` -> `vtable+0xa00` `'A434'`):** без проверки entitlement.
  - По `27.0.1` `kernelcache` извлечена полная таблица `get_block_info` (`0xfffffff0081acd50`, `0..0xbc` записей). Примеры валидных `(pbt, tag, addr_offs, size_offs)`:
    - `pbt=0x16`: `tag=1`, `addr_offs=16`, `size_offs=24`
    - `pbt=0x1b`: `tag=5` / `6`, `addr_offs=24`, `size_offs=16`
    - `pbt=0x31`: `tag=1`, `addr_offs=16`, `size_offs=12`
    - `pbt=0x3a`: `tag=1`, `addr_offs=12`, `size_offs=8`
  - В `27.2` функция `fn120` переименована/расширена до `map_block_buf` (`704 -> 896` байт) с явными проверками размера `block_size < max(addr_offs+8, size_offs+4)` и ошибок `allocateBufferWithOptions`/`prepare`/`map`, а в `fn129` (`vtable+0xa10`) добавлена проверка `w2 <= 0xbc`.
  - **`sel=78` (`set_block_dcp`, `0xfffffff009e928e4` -> `0xfffffff009e9059c`):** при `ucType == 2` требует entitlement `com.apple.private.iomfb.set-block`, при `ucType == 1` сверяется с таблицей `0xfffffff0081a9780`.

### 1.3 `AppleM2ScalerCSCDriver` (`sel=4`, `sel=7`)
- В `5.0.43` `s7=(xf=0x0,kr=0x0,nz=0,w=[0x0,0x0])` и `s4=(def=0xe00002c2,hits=[none])`.
- По разбору `IOSurfaceAcceleratorClient::sMethods` (`0xfffffff007f99f68`):
  - `sMethods[4]` (`0xfffffff008f8f138`) объявлен с `scIn=3, stIn=32`; в `5.0.43` передавалось `scIn=0` (`NULL, 0`), что отклонялось до разбора `f32`. Кроме того, `f0`/`mode` могут требовать `0x10000` (1.0 в `Q16.16`), а `caps32[@40]=4, @44=0x20` задаёт `(hTaps=4, hPhases=32)`.

---

## 2. Изменения в сборке `5.0.44`

1. **`Sources/KPIOSurfaceIOFBProbeModule.m`:**
   - В `Phase 1C`: добавлена проверка `sel=32` (число ненулевых qwords и `slot[realSid]`) после `sel=4` (`lookup_surface`) и `sel=14` (`useCount++`) на соединении `srConn32`.
   - В `Phase 2C`: добавлен запрос `sel=79` (`sc={0xbc, 0}`, `out=260B`) для получения реального списка `pbt` устройства и их проба на `sel=79`, а также пробы `sel=85` (`pbt=0x16, 0x1b, 0x31, 0x3a` со странице-выровненным буфером `vm_allocate` + короткий `4B` буфер для проверки границы `map_block_buf`) и `sel=78` across `t=0..2`.
2. **`Sources/KPIOKitSelectorAuditModule.m`:**
   - В `M2Scaler ptrTraps`: проба `sel=4` переведена на `scIn=3` (`{0,0,0}` и `{1,0,0}`) с `f0/mode = {1, 0x10000}` и `taps = {4, 8, 9}` x `phases = {16, 32}`.
3. **Метаданные версии:** `control` и `Resources/Info.plist` обновлены до `5.0.44` (`44`).
