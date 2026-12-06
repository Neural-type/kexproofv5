# KexProofV5 (5.0.19) — Анализ падения, USB-телеметрия и сборка `5.0.20`

- **Дата отчёта:** 2026-12-06
- **Источники (USB `00008130-000E255A0C92001C`):**
  - Краш-лог: `out/crashlogs/KexProofV5-2026-12-06-062005.ips` (`bug_type=309`, `app_version=5.0.19`, `build=19`, `pid=692`)
  - Контейнерный лог до падения: `out/devicelogs/kexproofv5-live.log` (строки 1–360)
  - Сохранённый отчёт 5-го модуля: `out/devicelogs/kexproofv5-v5.xpc.daemons-20261206-062005-201.txt`
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`, `uid=501`.

---

## 1. Причина падения `5.0.19` (`v5.iokit.selectors`)

1. **Исключение и поток:**
   - Поток `0` (`com.apple.main-thread`): `EXC_BAD_ACCESS` (`SIGSEGV`), `KERN_INVALID_ADDRESS at 0x0000000105358000` в `CA::Render::release_shmem_bitmap(void const*, void*) + 8` (`CA::Layer::free_transaction` -> `CABackingStoreReleaseImages`).
   - По `vmRegionInfo`: адрес `0x105358000` оказался в разрыве `0x10000` байт между двумя регионами `CoreAnimation` (`10534c000-105358000` и `105368000-105370000`).
   - В момент падения рабочий поток `7` (`com.stealth.kexproofv5.audit`) находился внутри модуля `v5.iokit.selectors` (`KPIOKitSelectorAuditModule.m`, секция `IOMobileFramebuffer`), а `kexproofv5-live.log` оборвался на строках `IOFB`.
2. **Дефект в `Sources/KPIOKitSelectorAuditModule.m`:**
   - Вызовы `IOGPU sel[13]` (`shHi` / `shIdx`) освобождают и анмапят разделяемый регион `sel[12]` из адресного пространства процесса.
   - При обновлении интерфейса на главном потоке (`[self.tableView reloadData]`) `CoreAnimation` повторно занимала освобождённый виртуальный диапазон под `CA::Render::shmem_bitmap`.
   - После этого `KPIOKitSelectorAuditModule.m` без повторной проверки `obj_id` вызывал `vm_deallocate` на сохранённые до `sel[13]` адреса (`shProbeOut[0]` на строке 730, `l12ReOut[0]` на строке 851, `roOut[0]` на строке 882, а также возможную гонку на `origVa`/`mapVa`/`remVa`), снимая чужой маппинг `CoreAnimation`.

---

## 2. Подтверждённые результаты `5.0.19` из `v5.xpc.daemons` (до падения)

Модуль `v5.xpc.daemons` в `5.0.19` завершился полностью и сохранил отчёт `kexproofv5-v5.xpc.daemons-20261206-062005-201.txt`:
- `NSXPC(opt=0) permID(fh)[sig=v@?Q@"NSError"]`: `id=211 err=none (nx=LIVE)`
- `NSXPC(opt=0) permPrefix(fh)`: `res=/private/var/mobile/.DocumentRevisions-V100/PerUID/501/d3/ err=none`
- `NSXPC(opt=0) getFileId(doc=211,dev=0x1000009)[sig=v@?Qqi]`: `fid=3196775 v2=1796527205 v3=0 (nx=LIVE)`
- То же подтверждено для `opt=4096` (`id=212`, `PerUID/501/d4/`, `fid=3196777`, `nx=LIVE`).
- `NSXPC(opt=0) stagingPrefix(dev=0x1000009,data16)`: `XPCERR(NSCocoaErrorDomain:4097)` при `nx=LIVE` (передавался случайный `NSUUID`, не UUID тома, и не логировалась сигнатура аргументов `t=...`).
- Зафиксированы сигнатуры `GSProtocol`:
  - `permanentStorageOpenForHandle:withRemoteID:andDocumentID:reply:` -> `[t=v48@0:8@16Q24@32@?40, r=v@?@"NSNumber"@"NSData"@"NSData"@"NSError"]`
  - `createAdditionInStorage:stagedFileDescriptor:creationInfo:completionHandler:` -> `[t=v48@0:8q16@24@32@?40, r=v@?@"NSDictionary"@"NSData"@"NSData"@"NSError"]`
  - `listAdditionsUnderPath:withNameSpace:withOptions:withoutOptions:andEnumerationState:completionHandler:` -> `[t=v64@0:8@16@24Q32Q40@48@?56, r=v@?@"NSArray"@@"NSError"]`
- `GS URLforReplacingItem`: `/private/var/mobile/Containers/Data/Application/.../tmp/NSIRD_KexProofV5_B76vZm ls=0(m=040700,uid=501) err=none`
- `GS docIDProbe(dev=0x1000009)`: `[211=OK(err=none), 210=nil(err=2), 1=nil(err=2)]`

---

## 3. Исправления и дополнения в `5.0.20`

1. **`Sources/KPIOKitSelectorAuditModule.m` (`v5.iokit.selectors`):**
   - Добавлены помощники `KPQueryRegionTopObjID` (`VM_REGION_TOP_INFO`) и `KPDeallocateIfSameObj`.
   - Любое освобождение адресов после `IOGPU sel[13]` (`shProbeOut[0]`, `origVa`, `mapVa`, `remVa`, `l12ReOut[0]`, `roOut[0]`) и проверка `exact` выполняются только при совпадении `obj_id` с исходным объектом до `sel[13]`.
2. **`Sources/KPXPCDaemonProbeModule.m` (`v5.xpc.daemons`):**
   - В `stagingPrefixForDevice:volumeUUID:reply:` добавлены вывод `stgMd.types` и передача реального `NSURLVolumeUUIDStringKey` рабочего тома.
   - На `opt=0` добавлен вызов `permanentStorageOpenForHandle:withRemoteID:andDocumentID:reply:` для собственного `fh` и `xpcDocId` с замером возвращаемых `NSNumber` и двух `NSData`.
3. **`control` и `Resources/Info.plist`:** версия обновлена до `5.0.20` (`20`).
