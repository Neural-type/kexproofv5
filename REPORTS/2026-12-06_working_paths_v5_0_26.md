# KexProofV5 (5.0.26) — Результаты полного прогона на iOS 27.0.1 и план `5.0.27`

- **Дата отчёта:** 2026-12-06
- **Источник лога:** `kexproofv5-share-20261206-125101-036.txt` (`5.0.26`, 11 из 11 модулей завершены без сбоев и таймаутов)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`, `uid=501`, `pid=877`

---

## 1. Подтверждённые результаты прогона `5.0.26`

### 1.1 `com.apple.revisiond` (`NSXPC GSProtocol`, `sb=0`, `CVE-2026-112487`)
- **Полный прямой цикл `stagingPrefix` -> `createAdditionInStorage:` по `NSXPC` подтверждён:**
  - `NSXPC(same-nx) liveStgPfx=/private/var/mobile/.DocumentRevisions-V100/staging/501-877-ybrTyX5g sbH=8` — выданное расширение песочницы даёт прямой доступ на запись в staging (`NSXPC(staged) writeFile=1 err=none`).
  - `NSXPC(staged stgReg) createAddition: info=6 keys=[ns,u,sID,sz,cr,o] d1=0 d2=0 err=none` — прямой вызов `createAdditionInStorage:stagedFileDescriptor:creationInfo:completionHandler:` с `sid=1` принял дескриптор обычного файла и переместил его из staging в постоянное хранилище (`stgRegTrav` после этого получил `open_err=2`, т.к. указывал на тот же файл).
  - `NSXPC(staged stgDirSym) createAddition: info=6 keys=[ns,u,sID,sz,cr,o] d1=0 d2=0 err=none` — аналогично принята staging-директория с вложенным симлинком `sym_hosts -> /etc/hosts`.
  - `NSXPC(same-nx sid=1) listAdditions: cnt=2 d1=0 d2=0 st=N err=none` и `NSXPC(iso-list) rem=2 num=252: cnt=2 d1=0 d2=0 st=N err=none` подтвердили сохранение обеих записей (`cnt=2`) в `PerUID/501/fc`.
- **Выявленные уточнения для `5.0.27`:**
  - Ключ URL в словаре ответа `createAdditionInStorage:` имеет короткое имя `u` (а не `kGSAdditionURL`).
  - `setAdditionOptionsInStorage:` вернул `XPCERR(4097)` из-за несовпадения числа аргументов reply-блока (`setOpt=v@?B@"NSError"`, 2 аргумента `(BOOL, NSError *)`, тогда как в `5.0.26` передавался 1 аргумент `(NSError *)`).
  - `getAdditionInStorage:` (`v@?@"NSDictionary"@"NSData"@"NSData"@"NSError"`), `mergeAdditionInfoValueInStorage:` (`v@?B@"NSError"`), `storeImportCookieData:forVolumeURL:error:` и `listAdditionsUnderPath:` с активным `com.apple.revisiond.revision` токеном ещё не проверялись.

### 1.2 `IOSurfaceAccelerator.framework` и `AppleM2ScalerCSCDriver` (`OPEN_OK`, `t=0..8`)
- `IOSurfaceAccelerator.framework` загружен (`tid=130`), `IOSurfaceAcceleratorCreate` -> `0x0`, `IOSurfaceAcceleratorGetID` -> `0x0 (0x1)`, `IOSurfaceAcceleratorTransferSurface` между двумя `64x64` `BGRA` `IOSurfaceRef` -> **`0x0`** (`kIOReturnSuccess`).
- `IOSurfaceAcceleratorGetServiceObject` вернул `0xe00002bc` при одноаргументном вызове — в `5.0.27` вызов переводится на безопасную 2-аргументную форму `(accel, &svcOut)`.
- На прямом `AppleM2ScalerCSCDriver t=0` подтверждены: `sel[5]=0x0(out=0x1)`, `sel[11]=0x0(sz=664)`, `sel[7](st8)=0x1`, `sel[9](st16)=0xe00002bd`.

### 1.3 `IOGPU`, `IOMobileFramebuffer`, `AppleJPEGDriver`, `sb=0` XPC
- **`IOGPU t=1`:** `sel[12]` / `sel[13]` / `sel[28]` / `sel[41]` и `Metal(AGXG16Device)` работают штатно. `IOGPU t=33` не содержит селекторов и маппингов.
- **`IOMobileFramebuffer t=0..8`:** `t=0..8` открываются (`0x0`), `sel[4]` возвращает `0x77..0x7f`, `sel[7]=0x1`, `sel[8]=[0x1000, 0x870]`.
- **`AppleJPEG.framework`:** загружен (`6` экспортов `applejpeg_*`).
- **`sb=0` XPC-сервисы:** `com.apple.CARenderServer`, `com.apple.diagnosticd`, `com.apple.mediaremoted.xpc`, `com.apple.lsd.mapdb`, `com.apple.CoreAuthentication.daemon`, `com.apple.nesessionmanager`, `com.apple.pasteboard.pasted`, `com.apple.iconservices` доступны по `mach-lookup` (`sb=0`), `com.apple.tccd` возвращает пустой словарь, `com.apple.securityd` отвечает `NSOSStatusErrorDomain -50`, `com.apple.coremedia.mediaplaybackd.bytestream.xpc` возвращает `.ProcessStateMonitorEndpoint` и `.Token = 291`.

---

## 2. Что добавлено в `5.0.27`

1. **`Sources/KPXPCDaemonProbeModule.m` (`v5.xpc.daemons`):**
   - Отдельный staged-файл `kp5_stg_trav_src.txt` для `stgRegTrav` (исправляет `open_err=2` после перемещения `kp5_stg_reg.txt`), полный разбор `info[@"u"]`, `info[@"sID"]`, `info[@"sz"]`, `info[@"o"]` и `d2` в `createAdditionInStorage:`.
   - Исправленная сигнатура reply-блока `setAdditionOptionsInStorage:` (`^(BOOL ok, NSError *e)`) с проверкой типа аргумента через `NSMethodSignature`, вызовы `getAdditionInStorage:` (включая проверку `lstat`/`readlink`/`open` на `sym_hosts` при активированном `gd2` токене) и `mergeAdditionInfoValueInStorage:`.
   - Проверка `listAdditionsUnderPath:` при активном токене `com.apple.revisiond.revision` (`PerUID/501/xx` и `liveStgPfx`) и `storeImportCookieData:forVolumeURL:error:` / `deleteImportCookieDataForVolumeAtURL:`.
   - Интроспекция `CAContext` (`CARenderServer`), `MediaRemote.framework` и структурированные `sb=0` XPC-пробы (`diagnosticd`, `CARenderServer`, `mediaremoted.xpc`, `pasteboard.pasted`, `lsd.mapdb`).
2. **`Sources/KPIOKitSelectorAuditModule.m` (`v5.iokit.selectors`):**
   - Расширенный аудит `IOSurfaceAccelerator`: безопасный вызов `GetServiceObject`, поиск `kIOSurfaceAccelerator*` ключей опций через `dlsym`, тесты `TransferSurface` с масштабированием (`64x64 -> 128x128`), конвертацией форматов (`2vuy -> BGRA`) и словарём опций.
   - Двусторонняя матрица `IOConnectAddClient` между `AppleM2ScalerCSCDriver`, `IOMobileFramebuffer`, `AppleJPEGDriver` и `IOSurfaceRoot`.
3. **`control` и `Resources/Info.plist`:** обновление версии до `5.0.27` (`27`).
