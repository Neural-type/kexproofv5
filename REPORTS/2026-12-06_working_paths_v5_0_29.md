# KexProofV5 (5.0.29) — Результаты полного прогона на iOS 27.0.1 и план `5.0.30`

- **Дата отчёта:** 2026-12-06
- **Источник лога:** `kexproofv5-share-20261206-132727-661.txt` (`5.0.29`, все 11 из 11 модулей завершены без падений и таймаутов)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`, `uid=501`, `pid=936`

---

## 1. Подтверждённые результаты прогона `5.0.29`

### 1.1 `com.apple.revisiond` (`NSXPC GSProtocol`, `sb=0`, `CVE-2026-112487`)
- **Уникальные имена по PID и полная работа `createAdditionInStorage:` / `getAdditionInStorage:`:**
  - `NSXPC(staged stgReg) createAddition`: `info=6 u=file:///private/var/mobile/.DocumentRevisions-V100/PerUID/501/10e/com.apple.documentversions/kp5_stg_reg_936 sID=270 sz=24 o=1 d1=0 d2=0 err=none`
  - `NSXPC(staged stgDirSym) createAddition`: `info=6 u=file:///private/var/mobile/.DocumentRevisions-V100/PerUID/501/10e/com.apple.documentversions/kp5_stg_dir_936/ sID=270 sz=10 o=1 d1=0 d2=0 err=none`
  - `NSXPC(same-nx sid=1) getOne('kp5_stg_reg_936')` и `getOne('kp5_stg_dir_936')`: оба вернули `info=6`, корректные `PerUID/501/10e` URL и `err=none` (исправлено `XPCERR(4101)` из `5.0.28`).
  - `NSXPC(same-nx sid=1) setOptions(t=Q): ok=1 err=none` подтверждён на свежем дополнении.
- **Сбой соединения на `mergeAdditionInfoValueInStorage:`:**
  - `NSXPC(same-nx sid=1) mergeInfo(t=@)` вернул `XPCERR(4097:Couldn’t communicate with a helper application.)` и перевёл `nxOpen` в состояние `INTERRUPTED` (`permStorageOpen ... nx=INTERRUPTED`).
  - Из-за разрыва `nxOpen` следующий за ним вызов `listAdditionsUnderPath('/private/var/mobile/.DocumentRevisions-V100/PerUID/501/10e')` также получил `XPCERR(4097)` до автоматического переподключения `NSXPCConnection` на проверке `staging/501-936-oKIQdIwQ` (`err=6`).
  - В `5.0.30` `listAdditionsUnderPath` и `mergeInfo` разносятся по изолированным `NSXPCConnection` с настройкой `setClasses:` до `resume`, чтобы точно разделить ошибку сериализации и реакцию `revisiond`.

### 1.2 `IOSurfaceAccelerator.framework` и `AppleM2ScalerCSCDriver` (`OPEN_OK`, `t=0..8`)
- **`IOSurfaceAccelerator.framework` (`tid=130`):**
  - Все расширенные пробы `27.2/27.3` отработали с `0x0` (`kIOReturnSuccess`):
    - `IOSurfaceAcceleratorTransformSurface`: `transform=0x0`
    - `Histogram` (`ok`): `0x0`, `Histogram` (`oob: OffsetX=60, Width=32`): отклонён с `0xe00002c2`
    - `extraOpts` (`BorderFillX/Y`, `Sharpener`, `DitherControl`, `ZeroFill`, `UnwireSurfaceKey`): `0x0`
    - Планарный `420v` (`NV12`, `kIOSurfacePlaneInfo`) туда и обратно с `BGRA`: `nv12=(toBgra:0x0, fromBgra:0x0)`
    - `IOSurfaceAcceleratorCreate` со словарём свойств: `createOpt=0x0`
- **`AppleM2ScalerCSCDriver` (`t=0..8`):**
  - `ucType=1..8` ведут себя идентично `t=0` (`sel[5]=0x0`, `sel[11]=0x0 (sz=664)`, `sel[7]=0x1`, `sel[9]=0xe00002bd`).
  - В `sel[11]` снят дамп первых 16 ненулевых qword (`@0=0xe000400000013`, `@8..@32=0x1010101...`, `@232..@272=0xfffe00000100...`).

### 1.3 `XNU VM` (`File-Copy Snapshot Boundary`, `27.3b2 vmo_snapshot_policy`)
- В `Phase 2C` на `27.0.1` после `ftruncate(sfd, 16384)` на 2-страничном файле (`page 0 = 0xa1`, `page 1 = 0xb2`):
  - `sh` (`MAP_SHARED`): `rd=0x1:0x00` (`KERN_INVALID_ADDRESS` за пределами нового размера).
  - `priv` (`MAP_PRIVATE`, вторая страница не фолтилась до `ftruncate`), `remap` (`vm_remap(..., VM_INHERIT_COPY)`) и `entryCopy` (`mach_make_memory_entry_64` + `vm_map`): все вернули `rd=0x0:0xb2` (доступ к снапшоту страницы за усечённым размером файла на `27.0.1` открыт).

### 1.4 `IOGPU` (`t=1`) и `CoreMedia` (`mediaplaybackd.bytestream.xpc`)
- `IOGPU t=1`: `sel[12]` / `sel[13]` / `sel[28]` / `sel[41]` работают штатно; `sel[34]` возвращает `0xe00002c1`, `sel[42]` — `0xe00002c9`, `sel[8](st96/st104)` — `0xe00002be`.
- `CoreMedia`: `FigXPCRemoteClientCreate` разрешается в `CoreMedia` (`0xad536001a3dea7dc`), `FigNSXPCConnection` инициализируется без сбоев.

---

## 2. Что добавлено в `5.0.30`

1. **`Sources/KPXPCDaemonProbeModule.m` (`v5.xpc.daemons`):**
   - Конфигурация `setClasses:` для `openIface` перенесена строго до `[nxOpen setRemoteObjectInterface:]` и `[nxOpen resume]`.
   - `listAdditionsUnderPath:` с активным токеном `com.apple.revisiond.revision` перенесена на чистое изолированное соединение (`PerUID/501/10e`, `PerUID/501/10e/com.apple.documentversions`, `liveStgPfx` и соседний `PerUID/501/10d`).
   - `mergeAdditionInfoValueInStorage:` тестируется на отдельных изолированных соединениях с аргументами `NSDictionary`, `NSString` и `NSData`.
   - Добавлен свип `getFileIdForDocumentId:onDevice:reply:` (`doc=1, 2, 10, own-1, own`) и проверка `replaceDocumentWithContentsOfAddition:` для staged-директории с симлинком `sym_hosts -> /etc/hosts`.
2. **`Sources/KPIOKitSelectorAuditModule.m` (`v5.iokit.selectors`):**
   - Расширение проверок `IOGPU t=1` (`sel[34]` с токенами `sel[28]`, `sel[8]` со структурами `96`/`104` байт) и `IOSurfaceAccelerator` / `AppleM2ScalerCSCDriver` (`sel[7]`/`sel[9]` с `accId` и граничными параметрами `TransformSurface` / `420v`).
3. **`Sources/KPKernelMitigationProbeModule.m` (`v5.kernel.mitigations`):**
   - Расширение `Phase 2C` (`File-Copy Snapshot Boundary`): добавлен тест `MAP_MEM_VM_COPY` (`0x200000`) с `copy=FALSE`/`TRUE` и `ftruncate(sfd, 0)` до чтения второй страницы.
4. **`control` и `Resources/Info.plist`:** обновление версии до `5.0.30` (`30`).
