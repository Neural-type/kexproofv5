# KexProofV5 (5.0.16) — Результаты прогона на iOS 27.0.1 и план `5.0.17`

- **Дата отчёта:** 2026-12-06
- **Источник лога:** `kexproofv5-share-20261206-054543-380.txt` (`5.0.16`, все 11 из 11 модулей завершены без паник и таймаутов)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`, `hw.pagesize=16384`, RAM `8054767616`
- **Контекст:** `pid=653`, `uid=501`, `euid=501`, `csflags=0x22003305` (`valid=1`, `get_task_allow=1`, `platform=0`)

---

## 1. Ключевые результаты прогона `5.0.16`

### 1.1 `IOGPU t=1` (`AGXAcceleratorG16P` / `AGXDeviceUserClient`) — матрица `sel[12]` и переживание `IOServiceClose`
- **Матрица параметров `sel[12]` (`{arg0, arg1}`):**
  - `(0x1,0)->sz=0x4000,res=0->1,h=0x700000001` ... `(0x4000,0)->sz=0x4000,res=0->1,h=0xd00004000`, `(0x10000,0)->sz=0x10000,res=0->1,h=0xe00010000`.
  - Подтверждено: `arg0` задаёт размер разделяемого буфера (выравнивается до страницы `16384` байт), старшие 32 бита возвращённого дескриптора — монотонный индекс (`2..0xe`), младшие 32 бита — запрошенный `arg0`.
  - Запись в `gpuPtr[0] = 0x5E` увеличивает `pages_resident` с `0` до `1`.
- **Выживание маппинга после закрытия user client:**
  - `postClose=kr=0x0(addr=0x110480000,sz=0x4000,res=1,b0=0xc2)` — регион, выданный `sel[12]` на `gpuConn2`, остаётся замапленным и доступным для чтения/записи (`b0=0xc2`) после `IOServiceClose(gpuConn2)`.
- **Проверка освобождения и корреляции:**
  - `k41(full=0x0,lo=0x0,hi=0x0,2sc=0xe00002c2)` — `sel[41]` с `1` скаляром вернул `0x0` для `full`, `lo` и `hi`, но `vmAfter=(kr=0x0,addr=0x11041c000,sz=0x4000)` остался в карте процесса; `s42g=0xe00002c9`, `s8g=0xe00002be`.

### 1.2 `com.apple.revisiond` и `GenerationalStorage` (`v5.xpc.daemons`)
- **Анализ `tmpLeft` и `replaceWithSymDir` / `replaceWithRegFile`:**
  - `tmpLeft=[kp5_gs_probe(ls=0,m=040755,sz=128,sub=[ext_sym.txt(0,0120755->/etc/hosts),inner_sym.txt(0,0120755->/private/var/mobile/Containers/Data/Application/.../tmp/kp5_sym_target.txt)])]`
  - Причина исчезновения `kp5_gs_probe.txt` и `kp5_gs_probe2.txt` (`docLs=-1`, `doc2Ls=-1`) установлена: `replaceDocumentWithContentsOfAddition:` заменяет документ под именем/расширением добавления (`kp_sym_dir` и `kp_regfile2` были без `.txt`), поэтому итоговый объект в `tmp/` создаётся как `kp5_gs_probe` / `kp5_gs_probe2` без суффикса `.txt`, причём внешние и внутренние симлинки (`/etc/hosts`) сохраняются в замещённом каталоге.
- **`NSXPC GSProtocol` (`com.apple.revisiond`):**
  - Выделение постоянного хранилища на `Caches/kp5_gs_xpc_probe.txt` прошло: `fh=1 wrote=1 store=1 docid=199 dev=0x1000009 ino=3195607`.
  - `isPermSup(fh): ok=1 err=none`, `permPrefix(fh): res=/private/var/mobile/.DocumentRevisions-V100/PerUID/501/c7/ err=none`.
  - `permID(fh)`, `getFileId(doc=199,dev=0x1000009)` и `stagingPrefix(dev=0x1000009)` ушли в `WAIT`, а `opt=0` завершился с `INTERRUPTED` (в отличие от `opt=4096`, который остался `LIVE`).

### 1.3 Граница VM (`v5.kernel.mitigations`)
- **`mapPurgDetail` с исправленными масками (`MAP_MEM_PURGABLE=0x040000`, `MAP_MEM_PURGABLE_KERNEL_ONLY=0x004000`, `VM_FLAGS_PURGABLE=0x02`):**
  - `make=0x0 map=0x0(sm=5,ref=8,res=1,pget=0x0:0,pset=0x2:2,pvol=0x2:1,b9=0xb3)` и `shPurg=(0x0,map=0x0,sm=5,ref=8,get=0x0:0,vol=0x2:1)` — `vm_purgable_control(GET_STATE)` на mapped entry от `IOSurface` возвращает `0x0` (state `0`), тогда как `SET_STATE` (`EMPTY` / `VOLATILE`) отклоняется с `0x2` (`KERN_PROTECTION_FAILURE`).
  - `koPurg=(0x0,map=0x0,get=0x0:0)` также мапится без ошибки.
  - `anonPurg=(0x0,set=0x0,remap=0x0,rget=0x0:2)` — на анонимной purgable-странице `SET_STATE(EMPTY)` и `vm_remap` сохраняют состояние `2`.
- **`zwpMl` (`mlock` + `IOSurfaceSetPurgeable(Empty)` + `VM_BEHAVIOR_ZERO_WIRED_PAGES` + `munlock`):**
  - `ml=0,emp=0x0,zwp=0x0,pre=0xd7,post=0xd7,res=1,mc=0x85,nv=0x0,sB10=0xd7` — страница не обнулилась и осталась резидентной (`res=1`); `parentEntry=0x4` (`KERN_INVALID_ARGUMENT`) на простом `VM_PROT_READ|WRITE`.

---

## 2. Что добавлено в `5.0.17`

1. **`Sources/KPIOKitSelectorAuditModule.m` (`v5.iokit.selectors`):**
   - Расширенный sweep `IOGPU t=1 sel[12]` по флагам `arg1` (`0,1,2,3,4,8,16`) и граничным размерам `arg0` (`0x4000 .. 0xffffffff`) с замером `prot`, `share_mode`, `ref_count` и последующим `vm_deallocate`.
   - Свип селекторов `0..55` на `gpuConn` с живым дескриптором `sel[12]` (`full` и `hi`, 1 и 2 скаляра) и отслеживанием изменений `ref_count`/`vm_region_64` для точного определения селектора освобождения shmem.
   - Замер `ref_count` и `obj_id` до и после `IOServiceClose(gpuConn2)` в `postClose`, а также проверка `IOSurfaceRoot t=0` `sel[36]` (`2-sc`) и `sel[32]` (`nz` после `sel[19]`/`sel[36]`).
2. **`Sources/KPXPCDaemonProbeModule.m` (`v5.xpc.daemons`):**
   - Проверка `kp5_gs_probe2` (без `.txt`), `alloc2.documentURL`, `uid`/`mode` и тест `replaceDocumentWithContentsOfItemAtURL:preservingCurrentVersionWithCreationInfo:createdAddition:error:` с сохранением `.txt`.
   - Диагностика `NSXPC GSProtocol` для обоих `opt=0` и `opt=4096` (`NSXPCConnectionPrivileged`) с отдельным `errorHandler` на каждый RPC, выводом `[iface replyBlockSignatureForSelector:]`, метаданными `GSDocumentIdentifier`, вызовом `[GSStorageManager stagingPrefixForDocumentID:]` и передачей 16-байтного `NSData` UUID в `stagingPrefixForDevice:volumeUUID:reply:`.
3. **`Sources/KPKernelMitigationProbeModule.m` (`v5.kernel.mitigations`):**
   - Цепочка на `anonPurg` (`VM_FLAGS_PURGABLE`): `vm_remap(copy=TRUE)`, `mach_make_memory_entry_64(MAP_MEM_VM_SHARE)` + `vm_map` + `vm_purgable_control(GET_STATE / SET_STATE)`, а также `MAP_MEM_NAMED_CREATE | MAP_MEM_PURGABLE` (`0x060000`).
   - Повторный тест `parent_handle` на `shEntry` с флагами `MAP_MEM_VM_SHARE` (`0x400000`) и `MAP_MEM_VM_COPY` (`0x200000`).
4. **`control` и `Resources/Info.plist`:** обновление версии до `5.0.17` (`17`).
