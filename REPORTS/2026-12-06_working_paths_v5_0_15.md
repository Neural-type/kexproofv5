# KexProofV5 (5.0.15) — Результаты прогона на iOS 27.0.1 и план `5.0.16`

- **Дата отчёта:** 2026-12-06
- **Источник лога:** `kexproofv5-share-20261206-053414-052.txt` (`5.0.15`, все 11 из 11 модулей завершены без паник и таймаутов)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`, `hw.pagesize=16384`, RAM `8054767616`
- **Контекст:** `pid=629`, `uid=501`, `euid=501`, `csflags=0x22003305` (`valid=1`, `get_task_allow=1`, `platform=0`)

---

## 1. Ключевые результаты прогона `5.0.15`

### 1.1 `IOGPU t=1` (`AGXAcceleratorG16P` / `AGXDeviceUserClient`) — инспекция `sel[12]`
- **`sel[12]` возвращает RW-маппинг памяти процесса, но он не разделяет backing с `IOSurface` (при передаче `liveSid`):**
  - `s12Kr=0x0 [addr=0x107b60000 sz=0x4000 prot=0x3/0x3 sm=5 ext=0 ref=2 res=0 tag=100 obj=0x7ecf95c3]`
  - `alias=g0=(0x00->0x00) s1=0x00(SEPARATE_BUF)`
  - Проверка освобождения через `sel[41]` с `full` (`s12Out[1]`) и `hi` (`s12Out[1] >> 32`): оба вернули `0x0`, но `vmAfter=(kr=0x0,addr=0x107b60000,sz=0x4000)` остался замаплен.
  - Передача невалидного первого аргумента `0xdeadbeef` в `sel[12]` вернула `0xe00002be` (`kIOReturnNoResources`), тогда как `{1, 0}`, `{21, 0}`, `{21, 1}` и `{184653283, 0}` вернули `0x0` с новыми VA (`0x1079f0000`, `0x107ac0000`, `0x107ae0000`, `0x112800000`) и растущим старшим 32-битным индексом (`2, 3, 4, 5`).
- **`Metal` + `IOMobileFramebuffer` + `AppleM2ScalerCSCDriver`:**
  - `Metal(dev=AGXG16Device queue=1 ev=1 ioTex=1 cmd=1(st=4))` прошёл полностью (`MTLCommandBufferStatusCompleted == 4`), `postSel28=0x0[0x3,0xc019633]`.
  - `IOMobileFramebuffer t=0 safeOut`: `[14=0x0[0x0], 50=0x0[0x0], 53=0x0[0x0], 72=0x0[0x0], 81=0x0[0x0]]`.
  - `AppleM2ScalerCSCDriver t=0`: `sel[11]=0x0(sz=664,q=[0xe000400000013,0x101010101010101,0x101010100010101,0x101010101010101])`, `sel[9](st16)=0xe00002bd`.

### 1.2 `com.apple.revisiond` и `GenerationalStorage` (`v5.xpc.daemons`)
- **Обработка симлинков внутри добавлений (`revisiond`):**
  - `GS stagedRegFileProbe=OK(ls=0,mode=0100444,sz=15)` — одиночный файл в staging принимается.
  - `GS dirInnerSymlinkProbe=OK(inner_ls=0,mode=0120755,sz=107 | ext_ls=0,ext_mode=0120755,readlink=/etc/hosts)` — при передаче директории с внутренним симлинком на `/etc/hosts` `revisiond` сохраняет симлинк внутри `PerUID/501/c3/com.apple.documentversions/kp_sym_dir`.
  - `GS prepareAddition(moveDirSym)=.../kp_prep_mv err=none symLs=0(mode=0120755) create=OK(path=.../kp_prep_mv,symLs=0,mode=0120755)` — перенос директории с симлинком через `prepareAdditionCreationWithItemAtURL:byMoving:YES` также сохраняет симлинк внутри `.DocumentRevisions-V100/PerUID/501/c3/...`.
  - `GS replaceWithSymDir=YES err=none docLs=-1(e=2)` — исходный `kp5_gs_probe.txt` исчез, создано сохранение `kp_prev_sym`, а в `tmp/` появился каталог `tmpLeft=[kp5_gs_probe(ls=0,m=040755,sz=128)]`.
- **`NSXPC GSProtocol` (`com.apple.revisiond`):**
  - `fh=1 wrote=1` исправлено (файл в `Caches/kp5_gs_xpc_probe.txt`, `dev=0x1000009`, `ino=3195121`).
  - `isPermSup(fh): ok=1 err=none`; `permPrefix(fh): res=nil err=File has no storage`; `NSXPC revisiond (opt=4096 proto=GSProtocol): LIVE`.
  - `permID(fh)` и `getFileId(doc=193)` ушли в `WAIT` (для `Caches/kp5_gs_xpc_probe.txt` не было выделено permanent storage, а `doc=193` устарел относительно `docid:195`; метод `stagingPrefixForDevice:volumeUUID:reply:` не вызвался из-за флага `isRequiredMethod=NO`).

### 1.3 Граница VM (`v5.kernel.mitigations`)
- **После исправления флагов `MAP_MEM_PURGABLE = 0x040000`, `MAP_MEM_PURGABLE_KERNEL_ONLY = 0x004000`, `VM_FLAGS_PURGABLE = 0x00000002`:**
  - `mapPurgDetail`: `make=0x0`, `map=0x0(sm=5,ref=8,res=1,pget=0x0:0,pset=0x2:2,b9=0xb3)`, `shPurg=0x0` (`MAP_MEM_VM_SHARE | MAP_MEM_PURGABLE`), `koPurg=0x0` (`MAP_MEM_PURGABLE_KERNEL_ONLY`), `anonPurg=(0x0,set=0x0,remap=0x0,rget=0x0:2)`.
  - `IOSurfaceSetPurgeable(Empty)` + `vm_behavior_set(shAddr, VM_BEHAVIOR_DONTNEED)` сбросил резидентность (`res=0`, `mc=0x80`) и обнулил страницу самого `IOSurface` (`sB9=0x00`).
  - При активном `mlock(shAddr)` вызов `IOSurfaceSetPurgeable(Empty)` вернул `0x0`, но страница оставалась резидентной (`res=1, b9=0xb3`) до и после `munlock`.

---

## 2. Что добавлено в `5.0.16`

1. **`Sources/KPIOKitSelectorAuditModule.m` (`v5.iokit.selectors`):**
   - Матрица параметров `IOGPU t=1 sel[12]` (`{1,0}, {1,1}, {2,0}, {4,0}, {16,0}, {4096,0}, {16384,0}, {0x10000,0}`): замер размера VM-региона (`sz`), `res` до и после записи в `gpuPtr`, проверка переживания маппинга после `sel[41]` (с `relH` / `relLo` / `{relH,0}`) и `IOServiceClose(gpuConn)`, а также корреляция `sel[8]` / `sel[42]` с хэндлами из `sel[12]` и `sel[28]`.
2. **`Sources/KPXPCDaemonProbeModule.m` (`v5.xpc.daemons`):**
   - Инспекция содержимого `tmpLeft` (`tmp/kp5_gs_probe`: `contentsOfDirectory`, `lstat`, `readlink`) после `replaceWithSymDir`, а также проверка `replaceDocumentWithContentsOfAddition:` для `regFileAdd2` на своём же `alloc2` (фикс кросс-хранилища из `5.0.15`).
   - Исправление `NSXPC GSProtocol`: аллокация permanent storage для `Caches/kp5_gs_xpc_probe.txt`, чтение реального `docid`, проверка `stagingPrefixForDevice:volumeUUID:reply:` с `isRequiredMethod=YES` и разрешённые reply-классы (`GSDocumentIdentifier` и базовые типы Foundation) на `NSXPCInterface`.
3. **`Sources/KPKernelMitigationProbeModule.m` (`v5.kernel.mitigations`):**
   - Реальный `vm_map` для `pShEntry` (`MAP_MEM_VM_SHARE | MAP_MEM_PURGABLE`) и `pKoEntry` (`MAP_MEM_PURGABLE_KERNEL_ONLY`), тест `VM_PURGABLE_VOLATILE` (`1`) против `EMPTY` (`2`), а также цепочка `mlock` + `IOSurfaceSetPurgeable(Empty)` + `VM_BEHAVIOR_ZERO_WIRED_PAGES` + `munlock` + `IOSurfaceSetPurgeable(NonVolatile)` на `shAddr`.
4. **`control` и `Resources/Info.plist`:** обновление версии до `5.0.16` (`16`).
