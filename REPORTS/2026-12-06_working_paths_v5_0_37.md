# KexProofV5 (5.0.37) — Результаты прогона на iOS 27.0.1 и обновление `5.0.38`

- **Дата отчёта:** 2026-12-06
- **Источник лога:** `kexproofv5-share-20261206-145934-370.txt` (`5.0.37`, `pid=1046`, `uid=501`, все `11` из `11` модулей завершены без сбоев и таймаутов)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`

---

## 1. Подтверждённые результаты прогона `5.0.37`

### 1.1 `XNU VM` — `Phase 2C.5` (`27.3b2 vmo_snapshot_policy`)
- **`fileSnapWriteUnlink(trunc0=0,unl=0,mc=00,00->c5,c5->85,c7): pre=(0x0:0xb2) wr=0x0(0x0:0xcc) postUnl=(0x0:0xcc) rem=(0x0,0x0:0xcc)`**
  - Изолированный `MAP_PRIVATE` (`PROT_READ | PROT_WRITE`, без `MAP_SHARED`) после `ftruncate(0)` допускает как чтение (`0xb2`), так и запись `vm_write` (`0xcc`), а также сохраняет данные после `unlink()` и перезаписи нового файла (`0xEE`), включая `vm_remap(..., VM_INHERIT_COPY)`.
- **`fileSnap4pLazy(trunc1=0,mcPre=00,00,00,00,mcPost=00,c5,c5,c5): rd=[0:11,0:22,0:33,0:44] entSh=(0x0,0x0,0x0:44) entCp=(0x0,0x0,0x0:44)`**
  - На 4-страничном (`64 KiB`) файле после `ftruncate(ps)` все страницы `1..3` за новым EOF читаются с исходными байтами, а `mach_make_memory_entry_64` с `MAP_MEM_VM_SHARE` и `MAP_MEM_VM_COPY` успешно создаёт и отображает память.
- **Следующий шаг (`5.0.38`, `Phase 2C.6`):** проверить поведение в случае, когда обращение к странице за усечённым EOF выполняется **после** `ftruncate(0)` + `unlink()` + повторного выделения блоков (`0xEE`) или перезаписи файла (`0xDD`), а также через ядерный `copyin` (`write(pipe)` -> `vm_fault_page`) и `mlock`, чтобы отделить удержание старой страницы в `UBC` от реального фолта за EOF.

### 1.2 `IOSurfaceAccelerator` & `AppleM2ScalerCSCDriver` (`OPEN_OK`, `t=0..8`)
- `kIOSurfaceAcceleratorComm`: `NSDictionary` (`@{}`) и `NSArray` (`@[]`) приняты с `0x0`, тогда как `NSData` и `NSString` вызывают `NSInvalidArgumentException`.
- Все 7 флагов `hwFlags`, `420v` `nv12Off` (включая `HtpcLargeHeaders` + `PixelAveraging`) и `HistogramBinMode=1` (`256` и `1+max`) вернули `0x0`; режимы `2/4/8` с `256` бинами вернули `0xe00002c2`.
- `AppleM2ScalerCSCDriver`: `sweep` на `t=0` в диапазоне `8..664` байт подтвердил `sel[11]=0x0(o664)` при всех размерах; `sel[7]` (`st8=0x1`), `sel[9]` (`st16=0xe00002bd`).
- **Ориентиры из `blacktop/ipsw-diffs` (`27.0 -> 27.2` и `27.2 -> 27.3`):**
  - В `27.3` (`AppleM2ScalerCSCDriver.md`) добавлены проверки: `validateBufferRegions`, `Plane %u tile-data offset`, `region offset + yOffset`, `Comm API outbound size`, `HCU API entry header`, а также блокировка `GetDiag` и `setProperties` как debug-only.
  - В `5.0.38` добавлен безопасный скан `__TEXT,__cstring` загруженного `IOSurfaceAccelerator.framework` для получения точных имён ключей `Comm`/`HCU`/`Tile`/`Region`, прямые пробы `IOSurfaceAcceleratorGetDiag`, `IOSurfaceAcceleratorSetProperties`, `IOSurfaceAcceleratorGetHistogram`, и расширенный свип `AppleM2ScalerCSCDriver t=0` для структур `704..4096` байт.

### 1.3 `IOGPU` / `Metal` (`IOGPUFamily` `27.2 -> 27.3`)
- `IOGPU sel13 lifecycle` и `closeAlias` полностью подтвердили изоляцию `vm_object` в `t=1`.
- По диффу `27.2 -> 27.3` (`com.apple.iokit.IOGPUFamily.md`) обнаружены правки в `IOGPUGroupMemory::evict(uint64_t)` и `IOGPUScheduler::freeToWireSysMemoryStrictLRU` (`"Disable residency-set reclaim mitigations: demand full-teardown instead of partial evict(bytes)"`, `"Evicted member not found in main set"`).
- В `5.0.38` добавлен аудит `MTLResidencySet` (`MTLResidencySetDescriptor` + `newResidencySetWithDescriptor:error:`) и перечень методов класса residency set.

### 1.4 `com.apple.revisiond` (`sb=0`, `GenerationalStorage`, `CVE-2026-112487`)
- `permOpen(tz+ownDoc)`, `permOpen(tz+docid_5)` и `permOpen(etc_hosts+ownDoc)` вернули `num=nil err=none`.
- `NSXPC(iso-ns:com.apple.FileProvider / com.apple.bird)` выдали `SKIP_NO_SID`, так как запускались после `replaceWithStgDirSym` (заменившего исходный файл на директорию) и с неполным `openIface`.
- По диффу `27.0 -> 27.2` (`revisiond.md` и `GenerationalStorage.md`): `_CopyfileCallbackCtx` заменил `doArchive` на `doArchiveWithOwnerUID` с проверкой `"%s\" is not owned by the caller"`.
- В `5.0.38` порядок запуска `iso-ns` исправлен (до `replaceWithStgDirSym`, через `openIface`), добавлены интроспекция `_CopyfileCallbackCtx` и тест `hintDocIDCreationForFileHandle:`.

---

## 2. Изменения в сборке `5.0.38`

1. **`Sources/KPKernelMitigationProbeModule.m` (`Phase 2C.6`):**
   - `fileSnapTruncBeforeFault`: `ftruncate(0)` + `unlink()` + перезапись блоков `0xEE` **до** первого фолта через `pipe write` (`copyin` -> `vm_fault_page`), `mlock` и `vm_read_overwrite`.
   - `fileSnapTruncRewrite`: `ftruncate(0)` + `pwrite(0xDD)` в тот же файл до первого фолта `MAP_PRIVATE`.
   - `fileSnapOvermapEOF`: `mmap(MAP_PRIVATE)` на `4` страницы поверх `1`-страничного файла + `vm_remap(VM_INHERIT_COPY)` + `mach_make_memory_entry_64(MAP_MEM_VM_COPY)`.
2. **`Sources/KPIOKitSelectorAuditModule.m`:**
   - Аудит `MTLResidencySet` (`IOGPUGroupMemory::evict` цель `27.2 -> 27.3`).
   - Скан `__TEXT,__cstring` в `IOSurfaceAccelerator`, пробы `GetDiag` / `SetProperties` / `GetHistogram`, свип структур `704..4096` байт для `AppleM2ScalerCSCDriver t=0`, ключи `Comm` и граничные `420v` плоскости (`8192` байт).
3. **`Sources/KPXPCDaemonProbeModule.m`:**
   - Интроспекция `_CopyfileCallbackCtx`, тест `hintDocIDCreationForFileHandle:`, исправленный `iso-ns` (`FileProvider`, `bird`, `DocumentManager`).
4. **`Sources/KPAudioCompressionProbeModule.m`:**
   - Проверка граничной устойчивости `compression_decode_buffer` (`LZ4`, `LZFSE`) на усечённых буферах (`27.2 -> 27.2.1`).
5. **`control` и `Resources/Info.plist`:** версия обновлена до `5.0.38` (`38`).
