# KexProofV5 (v5.0.45) — Разбор прогона `5.0.44`, офлайн-RE и обновление проб

- **Дата:** 2026-12-06
- **Источник лога:** `kexproofv5-share-20261206-170915-357.txt` (`5.0.44`, `pid=642`, `uid=501`, все `11` из `11` модулей завершены без сбоев)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`

---

## 1. Подтверждённые результаты прогона `5.0.44`

### 1.1 `IOSurfaceRootUserClient` (`sel=17/18`, `sel=32`, `sel=4`)
- Подтверждена стабильная доставка Mach-уведомлений `sel=17` (`id=0x35`, `sz=120`, `q=[0x9600000014, 0x0, 0x1122334455667788, 0x16]`).
- `sel[32] post-lu4` в `5.0.44` вернул `sh=0x100b50000(0x0) lu4=0xe00002c2 nz=0 sidSlot=0x0`: вызов `sel=4` (`lookup_surface`) на `srConn32` вернул `0xe00002c2`, так как `realSid` в этот момент ещё удерживался соединением `srConn`.
- В `5.0.45` для `srConn32` создаётся отдельная поверхность `surf32` и дополнительно выполняется `IOSurfaceLock` + `sel=14` перед чтением shared-страницы `sel[32]`.

### 1.2 `IOMobileFramebufferUserClient` (`t=0..2`, `sel=79`, `sel=85`, `sel=78`)
- `IOFB t=0 sel79(0xbc)`: вернул `kr=0x0, sz=260, cnt=0, pbts=[none]` — на `ucType=0` (`AppleCLCD2`) список `pbt`-блоков пуст.
- `IOFB sel85`: `[0x16=(0xe00002c7,sh=0xe00002bc), 0x1b=(0xe00002c7,sh=0xe00002bc), 0x31=(0xe00002c7,sh=0xe00002bc), 0x3a=(0xe00002bc,sh=0xe00002bc)]` — валидный буфер для `0x16/0x1b/0x31` проходит до DCP-уровня (`0xe00002c7` `kIOReturnUnsupported`), тогда как короткий буфер `4B` отклоняется локально (`0xe00002bc`).
- `IOFB sel78(t0..2)`: во всех типах `0..2` вернул `0xe00002c1` (`kIOReturnUnsupported` / отказ без entitlement).
- В `5.0.45` добавлена проверка `sel=79(0xbc)` на `ucType=1` и `ucType=2`.

### 1.3 `AppleM2ScalerCSCDriver` (`sel=4`, `SetCustomFilter`)
- В `5.0.44` `s4=(def=0xe00002c2, hits=[none])` при `scIn=3`.
- Повторный разбор таблицы `sMethods` (`0xfffffff007f99f60`, шаг `48` байт `IOExternalMethod`) в `kernelcache` `27.0.1` подтвердил:
  - `sel[4]` (`0xfffffff008f8f138`): `flags=3` (`kIOUCScalarIStructI`), `count0=32` (`structInSize=32`), `count1=0` (`scalarInCount=0`).
  - Передача `scIn=3` отклонялась диспетчером `IOUserClient` до входа в `SetCustomFilter` (`0xfffffff008f8ed44`), а внутри `SetCustomFilter` параметры `(hTaps, hPhases)` и `(vTaps, vPhases)` сверяются раздельно (допускается асимметричная пара `H != V`), и размер буфера коэффициентов должен покрывать `(hTaps * hPhases + vTaps * vPhases) * 8` байт.
- В `5.0.45` вызов `sel=4` переведён на `scIn=0`, страницу `vm_allocate(65536)` для `coeffBuf` и полный перебор асимметричных пар `{4, 8, 9} x {16, 32}` для `H` и `V`.

### 1.4 Остальные модули (`5.0.44`)
- `v5.xpc.daemons`: подтверждена достижимость `revisiond` (`NSXPC` `GSProtocol`, `opt=0` и `opt=4096`), `containermanagerd`, `mediaplaybackd.bytestream.xpc`, `securityd`, `tccd`, `mobileassetd`.
- `v5.kernel.mitigations`: завершены без сбоев все проверки CoW `Phase 2B` и `vnode_pager` / `fileSnap` `Phase 2C`.

---

## 2. Изменения в сборке `5.0.45`

1. **`Sources/KPIOSurfaceIOFBProbeModule.m`:**
   - Выделена отдельная `surf32` для `srConn32` (`sel=4` + `IOSurfaceLock` + `sel=14` -> проверка `sel=32`).
   - Добавлен опрос `sel=79(0xbc)` на `IOMobileFramebuffer` `t=1` и `t=2`.
2. **`Sources/KPIOKitSelectorAuditModule.m`:**
   - `M2Scaler sel=4`: возвращён `scIn=0` по реальной таблице `0xfffffff007f99f60`, добавлен буфер `vm_allocate(65536)` и асимметричный свип `(hTaps, hPhases) x (vTaps, vPhases)`.
3. **Метаданные версии:** `control` и `Resources/Info.plist` обновлены до `5.0.45` (`45`).
