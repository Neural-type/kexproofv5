# KexProofV5 (5.0.7) — Результаты прогона и разбор краша на iOS 27.0.1

- **Дата отчёта:** 2026-12-06
- **Источник лога:** `kexproofv5-share-20261206-040607-352.txt` (`5.0.7`, `04:05:51–04:06:07`, 10 из 11 модулей)
- **Краш-логи с устройства (USB):** `KexProofV5-2026-12-06-040439.ips`, `KexProofV5-2026-12-06-040509.ips` (`pid=892`, `EXC_BAD_ACCESS` / `KERN_INVALID_ADDRESS at 0x0000000000000001`)
- **Устройство:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`

---

## 1. Причина краша в `XPC Daemon Reachability` (`v5.xpc.daemons`)

- **Точка падения:** `objc_retain + 0x8` (`x0 = 0x1`, caller offset `+0x16b60` в `KexProofV5`), поток `com.stealth.kexproofv5.audit`.
- **Контекст регистров:** `x24 = "replaceDocumentWithContentsOfAddition:preservingCurrentVersionWithCreationInfo:createdAddition:error:"`, `x2 = OBJC_CLASS_$_GSAddition`, `x28 = -[GSPermanentStorage createAdditionStagedAtURL:creationInfo:completionHandler:]`.
- **Корневая причина:** в `KPXPCDaemonProbeModule.m` метод `-[GSPermanentStorage replaceDocumentWithContentsOfAddition:preservingCurrentVersionWithCreationInfo:createdAddition:error:]` был приведён к сигнатуре `NSURL *(*)(...)` вместо `BOOL (*)(...)`.
- **Ключевой вывод из краша:** вызов реально вернул `YES` (`x0 = 0x1`), после чего ARC попытался сделать `objc_retainAutoreleasedReturnValue((id)0x1)`, что и вызвало `SIGSEGV` по адресу `0x1`. То есть операция замены документа через `revisiond` (`GSPermanentStorage`) из `uid=501` успешно отработала.
- **Дополнительное исправление:** в `sendDict:onConn:` при `KP_HAS_XPC == 0` разбор `.ProcessStateMonitorEndpoint` / `.Token` / `.ErrorReturn` перенесён внутрь reply-блока (`onRawReply`), чтобы исключить обращение к освобождённому `xpc_object_t`.

---

## 2. Итоги 10 модулей `5.0.7`

### 2.1 `IOSurface` и `IOKit` (`v5.iosurface.iofb`, `v5.iokit.selectors`)
- `IOSurface` lock/concurrency (`CVE-2026-112477`): `nested(RO->RW)=0x0`, `crossHandle(RW->lookupRO)=0x0`, `machPortAlias(RW->RW)=0x0`, `concurrent2x200`: `lockErr=0`, `unlockErr=0`, `seed=5->5`, `useCount=0->0`; `purgeEmpty(old=0)`: `kr=0x0`, `aliasLock=0x0`, `restore=0x0(old=2)`, `propRT=YES`.
- `IOSurfaceRoot t=0 sel[32]`: адрес стабильно `0x10313c000` (`sz=0x4000`, `prot=0x1`, `sm=5`), все 2048 qword-слотов равны `0` при активном заблокированном `IOSurface`.
- `IOMobileFramebuffer t=0 sel[77]`: монотонный счётчик `0x5ca2dbf1be -> 0x5ca2e00968` (`diff=268202` за 10 мс, ~24 МГц Mach continuous time).
- **Обнаруженный баг в `KPIOKitSelectorAuditModule.m`:** `io->objectRelease(svc)` вызывался до повторного `io->serviceOpen(svc, ...)` для `in1_hits`/`inSt64_hits`, из-за чего 1-скалярный и 64B-структурный проход не выполнялся. Исправлено в `5.0.8`.

### 2.2 Граница VM CoW / external-object (`v5.kernel.mitigations`, `CVE-2026-112576`)
- `cpRW` (`MAP_MEM_VM_COPY | VM_PROT_READ | VM_PROT_WRITE`): `c0` (`copy=0`) получил `sm=5 ref=3`, но запись в `c0[4]` и отложенная запись в `surf[5]=0xcc` не пересекли границу (`surf4=0x42`, `read=0x42`).
- `vmShareWrite` (`MAP_MEM_VM_SHARE`, `0x400000`) и `extRemap(copy=0, SHARE)`: обе записи напрямую отразились на `IOSurface` (`surf2=0x66`, `byte1_surf=0x55`, `SHARED_ALIAS`), тогда как `vm_remap(copy=1)` и `rwEntry` (`copy=1`) остались `COW_ISOLATED` (`sm=2, ref=1`).
- 2-страничный `IOSurface` (`32768` байт): `me0=0x0`, `me1Off16k=0x0`, `mapOff16k=0x0`, запись по смещению `16384` отразилась на `IOSurface` (`page1Surf=0x9a`); `srProt(RO=0x0, RW=0x0)` разрешён на shared remap.

---

## 3. Что добавлено в `5.0.8`

1. **`KPXPCDaemonProbeModule.m`:** исправлена `BOOL`-сигнатура `replaceDocumentWithContentsOfAddition:...`, добавлена инспекция методов и `sandboxExtension` у `GSAddition` и сохраняемой версии (`kp_prev1`), безопасный `onRawReply` для `mediaplaybackd`, а также проба `MAAssetQuery` (`com.apple.mobileassetd`).
2. **`KPIOKitSelectorAuditModule.m`:** исправлен порядок `objectRelease(svc)` — включён реальный 1-скалярный и 64B-структурный опрос `IOGPU t=1`, `AGXAccelerator t=1`, `IOHIDEventService t=2`, `AppleM2ScalerCSCDriver t=0` и `AppleJPEGDriver t=0`.
3. **`KPIOSurfaceIOFBProbeModule.m`:** опрос `1-sc`, `2-sc` и `st64` на `IOSurfaceRoot t=0` переведён на живой `IOSurfaceGetID` (с пропуском `sel[1]` release).
4. **`KPKernelMitigationProbeModule.m`:** добавлен замер `vm_region_64`, `vm_purgable_control`, `mincore` и `vm_copy` для `sBase`, `shAddr`, `srRemap` и `cpRo`.
