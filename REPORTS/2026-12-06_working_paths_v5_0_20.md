# KexProofV5 (5.0.20) — Результаты прогона на iOS 27.0.1 и изменения `5.0.21`

- **Дата отчёта:** 2026-12-06
- **Источник лога:** `kexproofv5-share-20261206-062938-061.txt` (`5.0.20`, все 11 из 11 модулей завершены без падений и таймаутов)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`, `hw.pagesize=16384`, RAM `8054767616`
- **Контекст:** `pid=710`, `uid=501`, `euid=501`, `csflags=0x22003305` (`valid=1`, `get_task_allow=1`, `platform=0`)

---

## 1. Подтверждённые результаты прогона `5.0.20`

### 1.1 `IOGPU t=1` (`AGXAcceleratorG16P` / `AGXDeviceUserClient`) — жизненный цикл `sel[12]` + `sel[13]`
- **Свип селекторов `0..55` с живым дескриптором `sel[12]`:**
  - `13(f1=0xe00002c2,i1=0x0,f2=0xe00002c2,i2=0xe00002c2,ex=0,ref=2->0,vm=0x0)` — подтверждено с проверкой `obj_id`: `sel[13](shIdx)` действительно анмапит регион `shProbeOut[0]` (`ex=0`).
- **Жизненный цикл алиасов через `sel[13]`:**
  - `IOGPU sel13 lifecycle: h=0x1700004000(hi=0x17) pre=(ex=1,ref=2) me=0x0/map=0x0(b0=0xa5) rem=0x0(b0=0xa5) midRef=5 | s13=(0x0,dup=0xe00002c2) postVa=(ex=0,ref=0) postAlias=(mapEx=1,ref=3,b0=0xa5 | remEx=1,ref=3,b0=0xa5,b1=0x5b) reuseHi=0x17(kr=0x0)`.
  - Подтверждено: после `sel[13](hi=0x17)` исходный адрес `origVa` анмапится (`postVa=(ex=0,ref=0)`), индекс `0x17` немедленно освобождается для повторной выдачи следующим `sel[12]` (`reuseHi=0x17`), а оба созданных до `sel[13]` алиаса (`mach_make_memory_entry_64`+`vm_map` и `vm_remap(copy=FALSE)`) остаются в карте с `ref=3` и сквозной видимостью записи (`b0=0xa5`, `b1=0x5b`).
- **Граница защиты `sel[12](RO arg1=2)`:**
  - `prot=0x1/0x1 vm_protect_rw=0x2 me_rw=0x2` (`KERN_PROTECTION_FAILURE`) — `max_protection` жёстко ограничен `VM_PROT_READ`.
- **Корректировка `sel[28]`:**
  - В `5.0.20` вызов `sel[28]` с 1 входным скаляром не прошёл (`sel[28]` принимает `0` входных скаляров, возвращая 2 выходных `[idx, tokId]`), поэтому ветка `sel28->34/41` не печаталась.

### 1.2 `com.apple.revisiond` и `GenerationalStorage` (`v5.xpc.daemons`)
- **`GSStorageManager stagingPrefix(docID=docid:221 ...)`:** `<GSStagingPath ... /private/var/mobile/.DocumentRevisions-V100/staging/501-710-ea8iY1zX>`.
- **Прямой `NSXPC` (`GSProtocol`):**
  - `isPermSup(fh)`, `permID(fh)` (`id=221`), `permPrefix(fh)` (`/private/var/mobile/.DocumentRevisions-V100/PerUID/501/dd/`), `getFileId(doc=221)` (`fid=3197290`) стабильно работают для `opt=0` и `opt=4096`.
  - `stagingPrefix(dev=0x1000009,vol=61706673-...)` вернул `XPCERR(NSCocoaErrorDomain:4097)` при передаче `NSData(16)` и вызвал разрыв `nx`, из-за чего последующий `permStorageOpen(doc=221)` получил `4097` (`nx=INTERRUPTED`).
- **Симлинки и замена документов через `GenerationalStorage`:**
  - Подтверждены `replaceWithSymDir=YES`, `replaceWithRegFile=YES`, `replaceWithItemURL=YES`, `prepareAddition(moveDirSym)` (`symLs=0, mode=0120755`, `create=OK` с сохранением симлинка в `PerUID/501/da/com.apple.documentversions/kp_prep_mv`).

### 1.3 Граница VM (`v5.kernel.mitigations`)
- `anonPurgChain`:
  - `namedCreate=(make=0x0,map=0x0,get=0x0:0,set=0x0,re=0x0,mc=0x87->0x80,res=0)` — `MAP_MEM_NAMED_CREATE | MAP_MEM_PURGABLE` корректно сбрасывает резидентность при `VM_PURGABLE_EMPTY` + `VM_BEHAVIOR_REUSABLE`.

---

## 2. Что добавлено в `5.0.21`

1. **`Sources/KPIOKitSelectorAuditModule.m` (`v5.iokit.selectors`):**
   - В `IOGPU sel13 lifecycle` проверка переиспользования слота `reuseHi=0x17`: удержание `mapVa`/`remVa` во время повторного `sel[12]`, сравнение `obj_id` (`sameObj`), `ref_count` и сквозной видимости байтов (`b0, b1, b2`) между новым `sel[12]` и выжившими алиасами.
   - Проверка изоляции `sel[13]` между разными `IOGPU t=1` соединениями (`crossConn sel13`) и проверка `closeAlias` (удержание `mem_entry`+`vm_map` алиаса после `IOServiceClose(c1Conn)` и повторное открытие `sel[12]` на `c2Conn`).
   - Исправлен вызов `sel[28]` (`0` входных скаляров) + тест `sel[34]`, `sel[41]`, `sel[32]`, `sel[33]` и повторного `sel[28]`.
2. **`Sources/KPXPCDaemonProbeModule.m` (`v5.xpc.daemons`):**
   - Инспекция реального `GSDaemonInterface()` (`dlsym`) и `classesForSelector:argumentIndex:ofReply:` для аргументов и ответов `stagingPrefixForDevice:volumeUUID:reply:` и `permanentStorageOpenForHandle:withRemoteID:andDocumentID:reply:`.
   - Изолированные `opt=0` `NSXPCConnection` пробы (без взаимного обрыва соединения): `stagingPrefix` с `NSUUID` и `NSData`, а также `permStorageOpen` с настоящим `GSDocumentIdentifier` (`[xpcStore valueForKey:@"documentID"]`) и декодированием возвращаемых `d1`/`d2`.
3. **`Sources/KPKernelMitigationProbeModule.m` (`v5.kernel.mitigations`):**
   - Цепочка `namedZwp`: `MAP_MEM_NAMED_CREATE | MAP_MEM_PURGABLE` + `MAP_MEM_VM_SHARE` алиас + `mlock` + `VM_PURGABLE_EMPTY` + `VM_BEHAVIOR_ZERO_WIRED_PAGES` + `munlock` + `VM_PURGABLE_NONVOLATILE` с проверкой `mincore` и состояния на обоих отображениях.
4. **`control` и `Resources/Info.plist`:** версия обновлена до `5.0.21` (`21`).
