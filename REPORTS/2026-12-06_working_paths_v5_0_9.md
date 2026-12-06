# KexProofV5 (5.0.9) — Результаты прогона на iOS 27.0.1 (iPhone 15 Pro)

- **Дата отчёта:** 2026-12-06
- **Источник лога:** `kexproofv5-share-20261206-043209-844.txt` (`5.0.9`, `01:31:56–01:32:09 UTC` / `04:31:56–04:32:09`, все 11 модулей завершены без падений и таймаутов)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`, `hw.pagesize=16384`, RAM `8054767616`
- **Контекст:** `pid=921`, `uid=501`, `euid=501`, `csflags=0x22003305` (`valid=1`, `get_task_allow=1`, `platform=0`)

---

## 1. Ключевые результаты прогона `5.0.9`

### 1.1 `com.apple.revisiond` и `GenerationalStorage` (`v5.xpc.daemons`)
- **`addMeta` для `kp_add1`:** `url=/private/var/mobile/.DocumentRevisions-V100/PerUID/501/be/com.apple.documentversions/kp_add1`, `sz=0`, `sbExt=Data(231B:'7c885787c03f4edb04dc7be94d070ee2284347c442ab042b')`, `lstat=0 (uid=501, mode=040500, nlink=2)`, `children=[]`.
- **`stagingURL` и права:** `/private/var/mobile/.DocumentRevisions-V100/staging/501-921-5xduRQWG/JjICLNDD`, `lstat=0`, `parentLstat=0 (mode=040700, uid=501)`, `access(R_OK|W_OK)=0`. То, что `lstat=0` фиксируется сразу после `stagingURLforCreatingAdditionWithError:`, объясняет и `sz=0`/`children=[]`, и `GS stagedSymlinkProbe=SYMLINK_ERR(17)` (`EEXIST`): сам вызов `stagingURLforCreatingAdditionWithError:` уже создаёт узел на диске (каталог/заготовку), поэтому `unlink()` не удаляет каталог и `symlink()` возвращает `17` (`EEXIST`).
- **Прямой `NSXPCConnection` по `GSProtocol`:** `checkItemAtURLValidInsidePermanentStorage:reply:` на `tmp` вернул `ok=1 err=none` (`types=v32@0:8@16@?24`).
- **Следующий шаг (`5.0.10`):** проверить `S_ISDIR` на `stURL` перед созданием вложения, протестировать `rmdir(stURL)` + `symlink()` и вложение файла/ссылки внутрь каталога `stURL`, проверить `prepareAdditionCreationWithItemAtURL:byMoving:creationInfo:error:` и `replaceDocumentWithContentsOfItemAtURL:...`, а также вызвать `permanentStorageIDForHandle:reply:`, `permanentStoragePrefixForHandle:reply:` и `getFileIdForDocumentId:onDevice:reply:`.

### 1.2 `MobileAsset`, `LaunchServices` и `containermanagerd` (`v5.xpc.daemons`)
- **`com.apple.mobileassetd` (`sb=0`):** `MAAssetQuery(Font7)` вернул `res=0 count=535`, `firstId=4dd79186659117902461cd5dc475661aad20e38a`, `url=nil`, `attrKeys=17`.
- **`LSApplicationWorkspace` (`com.apple.lsd.mapdb`, `sb=0`):** `apps=0 prefInstalled=0` (список сторонних приложений скрыт политикой изоляции контейнера).
- **`com.apple.coremedia.mediaplaybackd.bytestream.xpc` (`sb=0`):** стабильно возвращает `.ProcessStateMonitorEndpoint => <endpoint>`, `.ErrorReturn => -16151`, `.Token => 296`.

### 1.3 `IOKit` селекторы и структуры (`v5.iosurface.iofb`, `v5.iokit.selectors`)
- **Точные попадания с матрицей выходных форматов:**
  - `IOSurfaceRoot t=0` (`sid=51`): `1-sc=[30=0xe00002c1(sc=0,st=0), 36=0xe00002bd(sc=2,st=0)]`, `2-sc=[37=0xe00002bf(sc=0,st=0)]`, `st64=[19=0x0(sc=0,st=0)]`. Селектор `19` принял `64`-байтную структуру с `sid=51` и вернул `0x0`. Селекторы `30` (`0xe00002c1` `kIOReturnNotPrivileged`), `36` (`0xe00002bd` с `outSc=2`) и `37` (`0xe00002bf`) прошли проверку формата диспетчера.
  - `IOGPU t=1` / `AGXAccelerator t=1` (`AGXAcceleratorG16P`): `getter_0x0=[0(sc=0,st=64), 1(sc=0,st=64), 23(sc=1,st=0), 28(sc=2,st=0)]`, `in1_hits=[34=0xe00002c1(sc=1,st=0), 41=0x0(sc=0,st=0)]`. В `sel[1]` по `@0` возвращается сигнатура `"AGXG16P"` (`0x50363147584741`), в `sel[0]` — смещения/лимиты `@0=0x4340, @24=0x2, @32=0x155558000, @40=0x100000000`, в `sel[28]` — `[0x1, 0x180b8a90]` / `[0x1, 0x180b8a9f]`.
  - `AppleM2ScalerCSCDriver t=0..4`: `inSt64_hits=[5=0x0(sc=1,st=0), 11=0x0(sc=0,st=0)]`, `sel[11]` (`sc=15, st=664`) стабильно возвращает структуру возможностей драйвера (`@0=0xe000400000013`, ...).
  - `IOHIDEventService t=2` (`AppleARMPMUPowerSensor`): `in1_hits=[0=0xe00002c5(sc=0,st=0), 1=0x0(sc=0,st=0)]`.
  - `IOMobileFramebuffer t=0` (`AppleCLCD2`): `in1_hits=[12=0x0, 13=0x0, 19=0x0, 22=0x0, 31=0x0, 33=0x0, 49=0x0(sc=1,st=0), 51=0x0]`; `sel[77]` продолжает давать ~24 МГц монотонный счётчик (`diff=302786` за 10 мс).
- **Следующий шаг (`5.0.10`):** связать `IOSurface` (`sid`) с найденными селекторами (`IOSurfaceRoot sel[19/36]`, `IOGPU t=1 sel[41]` и др., `IOMobileFramebuffer t=0 sel[12,13,19,22,31,33,49,51]`, `AppleM2ScalerCSCDriver t=0 sel[5,11]`) и вывести возвращаемые скаляры/структуры.

### 1.4 VM CoW, `mlock` и `MACH_MSG_VIRTUAL_COPY` (`v5.kernel.mitigations`, `CVE-2026-112576`)
- **`mlock` на `IOSurface` (`sBase`) и `srRemap`:** оба вызова завершились успешно (`mlock(surf=0/0 res=1 ref=7, sr=0/0)`).
- **`vm_behavior_set` и `msync` на `srRemap`:** `VM_BEHAVIOR_REUSABLE=0x0`, `VM_BEHAVIOR_CAN_REUSE=0x0`, `msync(MS_INVALIDATE)=0/0`.
- **`oolVirtualCopy(surf)` (`MACH_MSG_VIRTUAL_COPY`):** отправка и приём прошли (`snd=0x0 rcv=0x0`), однако мутация `sBase[6]` до `mach_msg(RCV)` (`0xD1`) и запись в `oolPtr[7]` (`0xD2`) остались изолированными (`ool6=0xd0 ool7=0xd2 surf7=0xd0`, `sm=2 ref=1 ext=0`).
- **Общий итог по границе VM:** на 27.0.1 `MAP_MEM_VM_SHARE` и `vm_remap(copy=0, SHARE)` создают настоящий shared-алиас (`sm=5 ref=7`), тогда как все `copy=1`, `MAP_MEM_VM_COPY` и `MACH_MSG_VIRTUAL_COPY` варианты изолируются в `SM_PRIVATE` (`sm=2 ref=1`) или `SM_COW` (`sm=1 ref=2`).
- **Следующий шаг (`5.0.10`):** проверить связанную последовательность на одном и том же `IOSurface` + `srRemap`: состояние `pages_resident`/`ref_count` и байтов при переходе `REUSABLE -> CAN_REUSE -> IOSurfaceLock/Purge`, а также при `mlock` + `VM_BEHAVIOR_ZERO_WIRED_PAGES` + `munlock` + `vm_deallocate`.
