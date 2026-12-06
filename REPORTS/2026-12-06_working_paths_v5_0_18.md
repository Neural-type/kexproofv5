# KexProofV5 (5.0.18) — Результаты прогона на iOS 27.0.1 и план `5.0.19`

- **Дата отчёта:** 2026-12-06
- **Источник лога:** `kexproofv5-share-20261206-060449-508.txt` (`5.0.18`, все 11 из 11 модулей завершены без падений и таймаутов)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`, `hw.pagesize=16384`, RAM `8054767616`
- **Контекст:** `pid=678`, `uid=501`, `euid=501`, `csflags=0x22003305` (`valid=1`, `get_task_allow=1`, `platform=0`)

---

## 1. Ключевые результаты прогона `5.0.18`

### 1.1 `IOGPU t=1` (`AGXAcceleratorG16P` / `AGXDeviceUserClient`) — селектор `13` и флаги `sel[12]`
- **Свип селекторов `0..55` с живым дескриптором `sel[12]` (`shProbeOut`):**
  - `13(f1=0xe00002c2,i1=0x0,f2=0xe00002c2,i2=0xe00002c2,ref=2->153,vm=0x0)` — вызов `sel[13]` с одним скаляром `shIdx` (`shFull >> 32`) вернул `0x0` (`KERN_SUCCESS`), после чего `vm_region_64` на `shProbeOut[0]` показал `ref=2->153` (смещение к следующему региону в карте процесса после анмапа `shProbeOut[0]`; последующие вызовы `32, 33, 41, 42` уже читали тот же соседний регион `ref=153->153`).
  - В предыдущем коде `KPIOKitSelectorAuditModule.m` при `vm_region_64` не проверялось равенство `sa2 == shProbeOut[0]`, поэтому точное поведение анмапа / переживания алиасов при `sel[13]` нужно зафиксировать напрямую.
- **Матрица флагов и границ `sel[12]` (`arg0`, `arg1`):**
  - `(0x4000, 2)` вернул `p=0x1` (read-only маппинг, в отличие от `p=0x3` для `arg1 = 0, 1, 3, 4, 8, 16`).
  - Размеры `(0x100000, 0)` -> `sz=0x100000` (1 MiB) и `(0x1000000, 0)` -> `sz=0x1000000` (16 MiB) мапятся успешно (`0x0`, `sm=5, ref=2`); `(0x7fffffff, 0)` и `(0xffffffff, 0)` отклоняются с `0xe00002be` (`kIOReturnNoResources`).
  - `postClose` после `IOServiceClose(gpuConn2)`: `kr=0x0(addr=0x112e0c000,sz=0x4000,ref=2->2,obj=0x4dbc46e1,res=1,b0=0xc2)` — `ref_count` остаётся `2`, регион сохраняется после закрытия `user client`.

### 1.2 `com.apple.revisiond` и `NSXPC GSProtocol` (`v5.xpc.daemons`)
- **Установлена причина ошибок `NSCocoaErrorDomain:4097` в `5.0.18`:**
  - `permID(fh)` имеет сигнатуру reply-блока `[sig=v@?Q@"NSError"]` (первый аргумент — примитив `uint64_t`, не `id`; к тому же код вызывал `setClasses:` на индекс `0`).
  - `getFileId(doc=203,dev=0x1000009)` имеет сигнатуру `[sig=v@?Qqi]` (три аргумента reply-блока вместо двух).
  - `stagingPrefix(dev=0x1000009,data16)` имеет сигнатуру `[sig=v@?@"NSString"@"NSData"@"NSError"]` (три аргумента reply-блока: строка префикса, данные sandbox-расширения и ошибка).
  - При `opt=0` вызовы `isPermSup(fh)` (`ok=1`) и `permPrefix(fh)` (`res=/private/var/mobile/.DocumentRevisions-V100/PerUID/501/cb/`) отработали успешно без разрыва соединения.
- **High-level `GenerationalStorage`:**
  - `replaceWithRegFile=YES` (`kp5_gs_probe2` без `.txt`, `uid=501, m=0100644, body=kp_reg_file_v16`), `replaceWithItemURL=YES` (`doc3Ls=0, body=gs_probe3_new`) и `prepareAddition(moveDirSym)` (`create=OK` с сохранением симлинка `mode=0120755` в `PerUID/501/cc/...`) подтверждены.

### 1.3 Граница VM (`v5.kernel.mitigations`)
- **`anonPurgChain`:**
  - `sh=(make=0x0, map=0x0, get=0x0:0, set=0x0, post=0x0:2)` и `namedCreate=(make=0x0, map=0x0, get=0x0:0, set=0x0)` успешно проходят через `mach_make_memory_entry_64(MAP_MEM_VM_SHARE)` и `MAP_MEM_NAMED_CREATE | MAP_MEM_PURGABLE`.
  - `cow=(0x0, get=0x4:-1, b11=0xa9->0xa9)` — `vm_remap(copy=TRUE)` создаёт независимую копию без статуса purgable.

---

## 2. Что добавлено в `5.0.19`

1. **`Sources/KPIOKitSelectorAuditModule.m` (`v5.iokit.selectors`):**
   - Исправление проверки в `shmem sel(0..55)`: добавлен флаг `exact=(sa2 == (vm_address_t)shProbeOut[0])`, чтобы отличать реальное изменение `ref_count` от смещения `vm_region_64` на следующий регион после анмапа.
   - Детальная проба `IOGPU sel13 lifecycle`: создание `sel[12]` маппинга (`0x4000, 0`), создание алиасов через `mach_make_memory_entry_64` + `vm_map` и `vm_remap(copy=FALSE)`, вызов `sel[13](shIdx)` (и повторный вызов `sel[13]` на тот же индекс), проверка `exact` / `ref_count` / `res` / сигнатурного байта на оригинале и обоих алиасах, а также проверка повторного использования индекса при следующем `sel[12]`.
   - Проверка `max_protection`, `vm_protect(RW)` и `mach_make_memory_entry_64(RW)` на RO-маппинге `sel[12]` с `arg1=2`, а также тест связки `sel[28]` -> `sel[41]` / `sel[34]` на `gpuConn`.
2. **`Sources/KPXPCDaemonProbeModule.m` (`v5.xpc.daemons`):**
   - Исправление сигнатур reply-блоков `NSXPC GSProtocol` (`permID`: `uint64_t, NSError *`; `getFileId`: `uint64_t, int64_t, int32_t`; `stagingPrefix`: `NSString *, NSData *, NSError *`) и снятие некорректного `setClasses:` с примитивного аргумента `permID`.
   - Замер возвращаемого `NSData` sandbox-расширения из `stagingPrefixForDevice:volumeUUID:reply:` (проверка `sandbox_extension_consume` и доступности возвращённого пути), инспекция сигнатур остальных селекторов `GSProtocol` (`permanentStorageOpenForHandle:withRemoteID:andDocumentID:reply:`, `createAdditionInStorage:stagedFileDescriptor:creationInfo:completionHandler:`, `listAdditionsUnderPath:...`), а также проверка `permanentStorageForItemWithDocID:deviceID:allocateIfNone:error:` на соседних `docid` и `URLforReplacingItemWithError:`.
3. **`Sources/KPKernelMitigationProbeModule.m` (`v5.kernel.mitigations`):**
   - Проверка `pages_resident`, `mincore` и `VM_BEHAVIOR_REUSABLE` после `VM_PURGABLE_EMPTY` / `VOLATILE` на `anonPurgChain` (`sh` и `namedCreate`).
4. **`control` и `Resources/Info.plist`:** обновление версии до `5.0.19` (`19`).
