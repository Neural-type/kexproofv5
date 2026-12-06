# KexProofV5 (5.0.14) — Результаты прогона на iOS 27.0.1 и план `5.0.15`

- **Дата отчёта:** 2026-12-06
- **Источник лога:** `kexproofv5-share-20261206-052203-155.txt` (`5.0.14`, все 11 из 11 модулей завершены без перезагрузок и таймаутов)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`, `hw.pagesize=16384`, RAM `8054767616`
- **Контекст:** `pid=576`, `uid=501`, `euid=501`, `csflags=0x22003305` (`valid=1`, `get_task_allow=1`, `platform=0`)

---

## 1. Ключевые результаты прогона `5.0.14`

### 1.1 `IOGPU t=1` (`AGXAcceleratorG16P` / `AGXDeviceUserClient`) — главный результат `IOKit`
- **Селектор `12` (`sel12`) возвращает маппинг памяти в адресное пространство процесса и 64-битный дескриптор:**
  - `(0, 0) -> 0xe00002bd` (`kIOReturnNoMemory` / отклонён)
  - `(1, 0) -> 0x0 (sz=16, [0x112e8c000, 0x200000001])`
  - `(171, 0) -> 0x0 (sz=16, [0x112ffc000, 0x3000000ab])` (`171 == 0xab == liveSid`)
  - `(171, 1) -> 0x0 (sz=16, [0x113458000, 0x4000000ab])`
  - `(117491138, 0) -> 0x0 (sz=16, [0x114000000, 0x50700c5c2])` (`0x700c5c2 == g28a[1]`)
  - Старшие 32 бита второго слова монотонно растут (`2, 3, 4, 5`), младшие 32 бита повторяют `arg0`, а первое слово (`0x112e8c000`, `0x112ffc000`, `0x113458000`, `0x114000000`) — виртуальные адреса в `mach_task_self()`.
- **Прочие селекторы и дочерние узлы `IOGPU`:**
  - `sel[8]` (`st96 -> st128`) вернул `0xe00002be` (`kIOReturnNoResources`); `sel[42]` (`2sc -> 2sc`) вернул `0xe00002c9`; `sel[41]` вернул `0x0`; `sel[34]` вернул `0xe00002c1`.
  - `ucTypes(0..24)` открыл только `t=1` (`addClient=0xe00002c7`); в IORegistry под `AGXAcceleratorG16P` присутствуют `14` дочерних узлов `AGXDeviceUserClient`.
  - `Metal`: `AGXG16Device`, `queue=1`, `ev=1`, `ioTex=1`, `cmd=1(st=4)`, `postSel28=0x0[0x3,0x800c612]`, `postMap16=[none]`.

### 1.2 `IOSurfaceRoot`, `IOMobileFramebuffer`, `AppleM2ScalerCSCDriver`, `AppleJPEGDriver`
- **`IOSurfaceRoot t=0`:** `sel[19](sid=171)=0x0`, `sel[30]=0xe00002c1`, `sel[36]=0xe00002bd`, `sel[37]=(0xe00002bf,0xe00002bf)`, `map=[t0..t4=0xe00002c2]`, `rich(0..47)=[none]`.
- **`IOMobileFramebuffer t=0`:** безопасные скалярные попадания `hits=[12,13,19,22,31,33,49(0x1),51]` и `rich=[3(2sc)=0xe00002bc, 6(3sc)=0xe00002e3, 14(2sc)=0x0, 15(2sc)=0xe00002bc, 20(2sc)=0xe00002bc, 23(2sc)=0xe00002c1, 50(2sc)=0x0, 53(2sc)=0x0, 72(4sc)=0x0, 78(2sc)=0xe00002c1, 81(2sc)=0x0]`. Непроверенный struct-sweep `0..105` оставлен отключённым (`MemDescRelay.cpp:324`).
- **`AppleM2ScalerCSCDriver t=0`:** `sel[5](st64)=0x0 out=0x1`, `sel[11]=0x0(st=664)`, `rich=[9(st16)=0xe00002bd]`, `map=[none]`.
- **`AppleJPEGDriver t=0,1`:** все `0..31` с `2sc/st32/st128` вернули `0xe00002c2/0xe00002c7`.

### 1.3 `com.apple.revisiond` и `GenerationalStorage` (`v5.xpc.daemons`)
- **`GS sbExtConsume`:** `nul=1 h=2 R=(0->0) RW=(-1->-1) open=(0->0) perUidR=-1(e=13) items=(1->1)`. Чтение и `open(kp_item.txt, O_RDONLY)` внутри каталога добавления `kp_add1` (`mode=040500, uid=501`) проходят до и после `sandbox_extension_consume`, тогда как родительский каталог `PerUID/501/c2` остаётся с `EACCES` (`errno=13`).
- **`GS replaceWithSymDir` и `tmpLeft`:** вызов `replaceDocumentWithContentsOfAddition:` для `symDirAdd` вернул `YES err=none`, при этом `docLs=-1(e=2)` (`ENOENT`), создано сохранение `pres2=.../kp_prev_sym`, а в `tmp/` остался объект `tmpLeft=[kp5_gs_probe]`.
- **`GS listAdditionsUnderTmp` и `NSXPC GSProtocol fh=0`:** после `temporaryStorageForItemAtURL:locatedAtURL:tmp` + `removeTemporaryStorage:` вызов `_listAdditionsInNamespace:underPath:tmp` вернул `No such file or directory`, а создание `kp5_gs_xpc_probe.txt` в `NSTemporaryDirectory()` вернуло `fh=0 dev=0x0 ino=0`, из-за чего 5 прямых вызовов `GSProtocol` (`isPermanentStorageSupportedForHandle:reply:` и др.) были пропущены.

### 1.4 Граница VM (`v5.kernel.mitigations`)
- **`mlockPurge`:** при активном `mlock(shAddr)` вызов `IOSurfaceSetPurgeable(Empty)` вернул `0x0` (`setPurge=0x2`), но страница осталась резидентной (`res=1, mc=0x87, b9=0xb3`). После `munlock` страница также осталась резидентной (`res=1, mc=0x85, nvKr=0x0, old=2, b9=0xb3`).
- **`mapPurgDetail` (найдена ошибка констант в `5.0.14`):**
  - В `5.0.14` использовались неверные битовые маски: `0x100000` (это `MAP_MEM_USE_DATA_ADDR`, тогда как реальный `MAP_MEM_PURGABLE = 0x040000`) и `0x10000` (для `vm_allocate` реальный `VM_FLAGS_PURGABLE = 0x00000002`). Из-за этого `anonPurg` вернул `0x4` (`KERN_INVALID_ARGUMENT`), а `pMemEntry` создался как обычный non-purgable entry (`pget=0x0:0`).

---

## 2. Что добавлено в `5.0.15`

1. **`Sources/KPIOKitSelectorAuditModule.m` (`v5.iokit.selectors`):**
   - Детальная инспекция адреса и дескриптора из `IOGPU t=1 sel[12]`: `vm_region_64` (`size`, `prot`, `max_prot`, `share_mode`, `ref_count`, `pages_resident`, `user_tag`, `object_id`), тест чтения/записи и сверка пересечения памяти с `IOSurfaceGetBaseAddress(liveSurf)`, проверка `sel[12]` с несуществующим `sid` и сопоставление с `sel[41]` / `sel[13..20]` (проверка освобождения ресурса и повторного `vm_region_64` без dangling-утечек).
   - Безопасная проверка скалярных выходов `IOMobileFramebuffer t=0` на уже подтверждённых селекторах (`14, 50, 53, 72, 81`) и дамп заголовка `664`-байтной структуры `AppleM2ScalerCSCDriver t=0 sel[11]`.
2. **`Sources/KPXPCDaemonProbeModule.m` (`v5.xpc.daemons`):**
   - Исправление `fh=0`: перенос `NSXPC GSProtocol` пробы в гарантированно существующий каталог (`Caches` / явное пересоздание `tmp`) с логированием `writeErr`/`errno`, чтобы отработали все 5 прямых RPC `GSProtocol` (`isPermanentStorageSupportedForHandle:reply:`, `permanentStorageIDForHandle:reply:`, `permanentStoragePrefixForHandle:reply:`, `getFileIdForDocumentId:onDevice:reply:`, `stagingPrefixForDevice:volumeUUID:reply:`) плюс тест `permanentStorageOpenForHandle:withRemoteID:andDocumentID:reply:`.
   - Диагностика остатка `tmpLeft=[kp5_gs_probe]` (`lstat`, `readlink`, `contentsOfDirectory`), содержимого `pres2` и поведения `replaceDocumentWithContentsOfAddition:` с обычным файлом (`kp_regfile`).
   - Проверка `read(preFd)` и доступности `PerUID/501/...` в `GS sbExtConsume`, а также тест расширенного словаря ключей `com.apple.containermanagerd` (`Command`/`ContainerClass`/`Identifier`).
3. **`Sources/KPKernelMitigationProbeModule.m` (`v5.kernel.mitigations`):**
   - Исправление констант: `MAP_MEM_PURGABLE = 0x040000`, `MAP_MEM_PURGABLE_KERNEL_ONLY = 0x004000`, `VM_FLAGS_PURGABLE = 0x00000002`.
   - Повторный замер `mapPurgDetail` и `anonPurg` с правильными флагами: `mach_make_memory_entry_64(MAP_MEM_PURGABLE)` на `sBase` и `shAddr`, `vm_map`, `vm_purgable_control(SET_STATE, EMPTY)`, `vm_remap` и поведение `munlock` + `VM_BEHAVIOR_DONTNEED` на `IOSurface`.
4. **`control` и `Resources/Info.plist`:** обновление версии до `5.0.15` (`15`).
