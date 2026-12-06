# KexProofV5 (5.0.38) — Разбор сбоя по USB-логам и сборка `5.0.39`

- **Дата отчёта:** 2026-12-06
- **Источники (USB `00008130-000E255A0C92001C`):**
  - Краш-лог: `out/crashlogs_v38/KexProofV5-2026-12-06-151429.ips` (`5.0.38`, `pid=1060`, `bug_type=309`)
  - Контейнерные логи до сбоя:
    - `out/devicelogs_v38/kexproofv5-live.log` (модули `1..7` завершились без ошибок; последняя контрольная строка — `[iokit.selectors] IOSA cstring/diag/sweep start`)
    - `out/devicelogs_v38/kexproofv5-v5.xpc.daemons-20261206-151428-791.txt` (`v5.xpc.daemons` завершён полностью)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`, `uid=501`.

---

## 1. Причина сбоя в `5.0.38`

- **Поток сбоя (`com.stealth.kexproofv5.audit`, `151429.ips`):**
  - `EXC_BREAKPOINT` (`SIGTRAP`) в `libsystem_malloc.dylib`: `_xzm_xzone_malloc_freelist_outlined` (`BUG IN CLIENT OF LIBMALLOC: memory corruption of free block`, `Abort Cause 4549725472`), вызвано из `IOSurfaceCreate + 44` (`KexProofV5 + 0x16508` / `dstDeep = IOSurfaceCreate(...)` в `Sources/KPIOKitSelectorAuditModule.m`).
  - По `kexproofv5-live.log` (строка `451`) сбой произошёл сразу после `[iokit.selectors] IOSA cstring/diag/sweep start`: в `5.0.38` были повторно добавлены прямые вызовы `IOSurfaceAcceleratorGetDiag`, `IOSurfaceAcceleratorSetProperties` и `IOSurfaceAcceleratorGetHistogram` с неподтверждёнными C-прототипами (та же причина, что в `5.0.31`), что повредило свободный блок кучи перед последующим `IOSurfaceCreate`.

---

## 2. Полезные данные из `5.0.38` (снятые до сбоя)

1. **`com.apple.revisiond` (`sb=0`, `GenerationalStorage.framework`):**
   - `GS _CopyfileCallbackCtx`: методы `[progress,.cxx_destruct,initWithPath:error:,setDoUnarchive:,doArchive,doUnarchive,generationSize,setDoArchive:,setGenerationSize:]`, поля `[_doArchive(B),_doUnarchive(B),_progress(@"NSProgress"),_generationSize(Q)]`.
   - `GSProtocol hintDocIDCreationForFileHandle:` (`v24@0:8@16`): вызов `NSXPC hintDocIDCreation` приводит к `nx=INVALIDATED`, `gen=0`, `flags=0x0` (без выделения `docid`).
   - `NSXPC(iso-ns:...)` при запуске до `replaceWithStgDirSym`:
     - `com.apple.FileProvider`: `cnt=0 d1=0 d2=0 st=N err=none (nx=LIVE)`
     - `com.apple.bird`: `cnt=0 d1=0 d2=0 st=N err=none (nx=LIVE)`
     - `com.apple.DocumentManager`: `cnt=0 d1=0 d2=0 st=N err=none (nx=LIVE)`
2. **`IOGPU` / `Metal` (`t=1`):**
   - Секция `MTLResidencySet` отработала без ошибок и завершилась до `IOSurfaceRoot`.
3. **Ориентиры из `blacktop/ipsw-diffs` (`27.0 -> 27.2 -> 27.3`):**
   - `com.apple.kernel` (`27.0 -> 27.2`): добавлены проверки переполнения `!os_add_overflow(*__counter, page_count, __counter)`, `!os_sub_overflow(*__counter, e->vmsk_page_count, __counter)`, `VM entry %p lock shared lock overflow`, и `vm_protect_privileged_from_untrusted`.
   - `com.apple.kernel` (`27.3b2`): добавлена проверка `vmo_snapshot_policy` (`Attempted fault on a copy of a file beyond snapshotted file size via vm_fault_page`).
   - `com.apple.driver.AppleM2ScalerCSCDriver` (`27.0 -> 27.2` и `27.2 -> 27.3`): изменение `Histogram bin count (%d -> %ld)`, `validateBufferRegions`, а также `get_iosaDiag_gated(IOMemoryDescriptor *)` / debug-only запрет `GetDiag` и `setProperties`.

---

## 3. Изменения в сборке `5.0.39`

1. **`Sources/KPIOKitSelectorAuditModule.m`:**
   - Убраны прямые вызовы `IOSurfaceAcceleratorGetDiag`, `IOSurfaceAcceleratorSetProperties` и `IOSurfaceAcceleratorGetHistogram` по неподтверждённым прототипам (заменены на безопасную проверку наличия символов `dlsym`).
   - В сканер `__TEXT,__cstring` добавлена постраничная проверка `KPSafeReadU8` для каждой 16 KiB страницы.
   - Сохранены безопасные пробы `m2BigHits` (`704..4096B`), `commDeep` и `nvTight` (`420v` `8192B`) с раздельными контрольными метками `KPLog.shared`.
2. **`Sources/KPKernelMitigationProbeModule.m`:**
   - Разблокирован прогон `Phase 2C.6` (`fileSnapTruncBeforeFault`, `fileSnapTruncRewrite`, `fileSnapOvermapEOF`) для проверки `vmo_snapshot_policy` на `27.0.1`.
   - Добавлена `Phase 2C.7` (`vmSharedEntryLockProbe`): безопасная проверка `mach_make_memory_entry_64` + `vm_remap(VM_INHERIT_SHARE)` + `vm_protect(VM_PROT_COPY)` через `vm_read_overwrite`.
3. **`control` и `Resources/Info.plist`:** версия обновлена до `5.0.39` (`39`).
