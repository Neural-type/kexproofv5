# KexProofV5 — Разбор лога `044649` (`5.0.9`) и обновление `5.0.10` -> `5.0.11`

- **Дата отчёта:** 2026-12-06
- **Новый лог:** `kexproofv5-share-20261206-044649-016.txt` (`01:46:21–01:46:49 UTC` / `04:46:21–04:46:49`, сборка `5.0.9`, `pid=946`)
- **Причина повтора `5.0.9`:** на момент запуска локальный `KexProofV5-arm64e.ipa` был ещё от `5.0.9` (`04:31`), а сборка `5.0.10` (`57eb588`) завершилась в GitHub Actions и не была выгружена на диск.

---

## 1. Подтверждённые данные из `kexproofv5-share-20261206-044649-016.txt` (`5.0.9`)

- **Стабильность всех 11 модулей:** без таймаутов и падений (`open_iokit_clients=19`).
- **`IOSurface` и `IOKit`:**
  - `IOSurfaceCreate` (`sid=175`, `base=0x10c61c000`), `sel[32]` даёт shared-регион (`0x105028000`, `prot=0x1/0 sm=5`), `sel[19]` (`st64`) возвращает `0x0`, `sel[30]` — `0xe00002c1`, `sel[36]` — `0xe00002bd(sc=2)`, `sel[37]` — `0xe00002bf`.
  - `IOGPU t=1` / `AGXAccelerator t=1` (`AGXAcceleratorG16P`): `sel[28]` инкрементируется (`[0x1, 0x190c5817]` -> `[0x1, 0x190c581d]`), `sel[41]` принимает `in1`.
  - `AppleM2ScalerCSCDriver t=0..4`: `sel[5]` (`inSt64`, `sc=1`) и `sel[11]` (`sc=15, st=664`) возвращают `0x0`.
  - `IOMobileFramebuffer t=0`: `in1_hits=[12,13,19,22,31,33,49,51]`, `sel[77]` — 24 МГц счётчик (`diff=302339` за 10 мс).
- **`com.apple.revisiond` / `GenerationalStorage`:**
  - `stagingURL=/private/var/mobile/.DocumentRevisions-V100/staging/501-946-NuSKNsGk/d4omJ7Fy` создаётся сразу на диске (`lstat=0`), поэтому `stagedSymlinkProbe` на `5.0.9` упёрся в `EEXIST(17)` при `unlink()`.
  - `addMeta` выдаёт 231-байтный `sbExt`, `NSXPC GSProtocol checkItemValid(tmp)` отвечает `ok=1`.
- **Граница VM (`v5.kernel.mitigations`):**
  - `MAP_MEM_VM_SHARE` и `vm_remap(copy=0, SHARE)` дают общий алиас (`sm=5 ref=7`).
  - Все `copy=1`, `MAP_MEM_VM_COPY` и `MACH_MSG_VIRTUAL_COPY` (`ool6=0xd0 ool7=0xd2 surf7=0xd0`) изолируются в `SM_PRIVATE` (`sm=2 ref=1`).

---

## 2. Что войдёт в новую сборку `5.0.11` (на базе `5.0.10`)

Сборка `5.0.11` включает все невыполненные на устройстве пробы `5.0.10` плюс новый пакет диагностик `5.0.11`:
1. **`v5.xpc.daemons` (`KPXPCDaemonProbeModule.m`):**
   - Из `5.0.10`: `S_ISDIR` + файл внутри `stagingURL`, `rmdir+symlink` и `dirInnerSymlinkProbe`, `prepareAdditionCreationWithItemAtURL`, полный дамп `sbExt` и сигнатур `GSProtocol`.
   - Новое в `5.0.11`: полный дамп всех сигнатур `GSProtocol` (required + optional), вызовы `_listAdditionsInNamespace:underPath:error:` и `readImportCookieDataForVolumeAtURL:handler:`, `MessageType=Ping` на `.ProcessStateMonitorEndpoint` (`mediaplaybackd`), проверка `FigXPCRemoteClientCreate` / `FigRemoteOperationSenderCreate` (`CoreMedia` / `MediaToolbox`), и базовый тест `SecItemCopyMatching` + `com.apple.securityd` (`operation=SecItemCopyMatching`).
2. **`v5.iokit.selectors` и `v5.iosurface.iofb`:**
   - Из `5.0.10`: связанные вызовы `IOSurface` (`sid`) -> `IOGPU t=1`, `IOFB t=0`, `M2Scaler t=0`, `IOSurfaceRoot sel[19/36/conn2_sel32]`.
   - Новое в `5.0.11`: `IOGPU t=1` с `inSt64` (`sid` + токен `sel[28]`), проверка `Metal.framework` (`MTLDevice` + `MTLCommandQueue` + `IOSurface`-текстура) со сверкой счётчика `sel[28]`, `IOSurfaceRoot t=0 mapMemory(0..4)` и `sel[30/36/37]`, а также sweep `AppleJPEGDriver t=0,1` для `2-sc`, `st32` и `st128`.
3. **`v5.kernel.mitigations` (`KPKernelMitigationProbeModule.m`):**
   - Из `5.0.10`: связанная цепочка `aliasChain` (`IOSurface` + `srRemap` + `shAddr` + `REUSABLE` + `CAN_REUSE` + `mlock/ZWP` + `Purgeable`).
   - Новое в `5.0.11`: `vm_purgable_control(VM_PURGABLE_GET_STATE)`, `mincore()` и `vm_inherit(SHARE/NONE)` до и после `IOSurfaceSetPurgeable`.
