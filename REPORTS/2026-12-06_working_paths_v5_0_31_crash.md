# KexProofV5 (5.0.31) — Анализ падения по USB-логам и сборка `5.0.32`

- **Дата отчёта:** 2026-12-06
- **Источники (USB `00008130-000E255A0C92001C`):**
  - Краш-логи:
    - `out/crashlogs/KexProofV5-2026-12-06-134347.ips` (`bug_type=309`, `app_version=5.0.31`, `build=31`, `pid=950`)
    - `out/crashlogs/KexProofV5-2026-12-06-134353.ips` (`bug_type=309`, `app_version=5.0.31`, `build=31`, `pid=953`)
  - Контейнерный лог до падения:
    - `out/devicelogs_v31/kexproofv5-live.log` (модули `1..7` завершились без ошибок; сбой в модуле `8` `v5.iokit.selectors`)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`, `uid=501`.

---

## 1. Причины сбоев в `5.0.31`

1. **Повреждение кучи (`134347.ips`, `pid=950`):**
   - Поток `3` (`com.stealth.kexproofv5.audit`): `EXC_BREAKPOINT` (`SIGTRAP`) в `libsystem_malloc.dylib` (`_xzm_xzone_malloc_freelist_outlined`: `BUG IN CLIENT OF LIBMALLOC: memory corruption of free block`), вызвано внутри `IOSurfaceCreate` (`KexProofV5 + 0x13524`), сразу после прямых вызовов `IOSurfaceAcceleratorSetProperties` / `IOSurfaceAcceleratorGetDiag` / `IOSurfaceAcceleratorGetHistogram` по неподтверждённым прототипам.
2. **Обращение по нулевому указателю (`134353.ips`, `pid=953`):**
   - Поток `5` (`com.stealth.kexproofv5.audit`): `EXC_BAD_ACCESS` (`SIGSEGV`, `KERN_INVALID_ADDRESS at 0x0000000000000098`) в `IOSurfaceClientGetWidth + 0` (`x0=0`), вызванной из `prepareTransformBuffersAndOptions` -> `convertToTransform` -> `IOSurfaceAcceleratorTransferSurface` (`KexProofV5 + 0x136a4`), сразу после `dstBlit = IOSurfaceCreate(...)` при вызове `IOSurfaceAcceleratorBlitSurface` / `IOSurfaceAcceleratorTransferSurfaceWithSwap` с предположенной сигнатурой, что сдвинуло `NULL` на место `IOSurfaceRef`.

---

## 2. Полезные данные из лога `5.0.31` (до модуля `8`)

1. **`com.apple.revisiond` (`NSXPC GSProtocol`, `sb=0`, `CVE-2026-112487`):**
   - `NSXPC(iso mergeInfo binPlist): ok=1 err=none (nx=LIVE)`
   - `NSXPC(iso mergeInfo xmlPlist): ok=1 err=none (nx=LIVE)`
   - Подтверждено, что `mergeAdditionInfoValueInStorage:` принимает сериализованный `NSData` (бинарный и XML plist) без разрыва соединения.
   - `getFileIdSweep`: `1=0(0,2)`, `2=0(0,2)`, `3=0(0,2)`, **`5=81628`**, **`10=81633`**, **`11=81634`** (`dev=1790111468`).
   - `GS replaceWithStgDirSym`: `ok=1 err=none docLs=-1 curDoc=kp5_gs_xpc_probe_953(ls=0,m=040755) symLs=0(m=0120755,rl=/etc/hosts,open=0)` — подтверждена замена документа на директорию с рабочим симлинком внутри.
2. **`CoreMedia` (`mediaplaybackd.bytestream.xpc`, `sb=0`):**
   - `MediaToolbox.framework` загружен (`mt=0x42e80365e20670`), но `FigByteStreamCreateRemote` не экспортируется ни `CoreMedia`, ни `MediaToolbox`.

---

## 3. Изменения в `5.0.32`

1. **`Sources/KPIOKitSelectorAuditModule.m` (`v5.iokit.selectors`):**
   - Убраны вызовы `IOSurfaceAcceleratorSetProperties`, `GetDiag`, `GetHistogram`, `BlitSurface`, `TransferSurfaceWithSwap` с неподтверждёнными прототипами.
   - Добавлены безопасные пробы через проверенный 7-аргументный `IOSurfaceAcceleratorTransferSurface` и реальные ключи из `IOSurfaceAccelerator.tbd`: `kIOSurfaceAcceleratorComm` (`0..3`), `HighPriority`, `ReadOnly`, `HtpcLargeHeaders`, `VraScaling`, `LockInScaler`, `PixelAveraging`, `NoPowerEarlyBail`, `HistogramMaxPixelValue`, а также сохранены `HistogramBinMode` (`0,2,4,256,512`), `nv12Off` (`420v` 64 KiB), `IOGPU props` и `M2Scaler props` / `s7_664` / `s9_664`.
2. **`Sources/KPXPCDaemonProbeModule.m` (`v5.xpc.daemons`):**
   - После успешного `mergeAdditionInfoValueInStorage:` (`binPlist`) добавлено обратное чтение `getAdditionInStorage:` (`readback`) для проверки сохранённых ключей словаря.
   - В матрицу `permStorageOpen` добавлены проверки `fh+docid_5` и `fh+docid_10`.
3. **`Sources/KPKernelMitigationProbeModule.m` (`v5.kernel.mitigations`):**
   - В `5.0.32` после устранения сбоя в модуле `8` впервые отработает `Phase 2C.3` (`fileSnapNoCache` с `F_NOCACHE` + `fsync` + `ftruncate(0)`).
4. **`control` и `Resources/Info.plist`:** версия обновлена до `5.0.32` (`32`).
