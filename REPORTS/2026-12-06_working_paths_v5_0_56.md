# KexProofV5 (v5.0.56) — Разбор лога `5.0.55`, причина `0x8` в `fn#531`/`fn#537` и привязка `IOGPUSegmentResourceGroup`

- **Дата:** 2026-12-06
- **Источник лога:** `kexproofv5-share-20261206-233830-876.txt` (`5.0.55`, `pid=1527`, `uid=501`, все `11` из `11` модулей завершены без сбоев)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`, `hw.pagesize=16384`

---

## 1. Офлайн-анализ результатов `5.0.55` в `kernelcache 27.0.1`

### 1.1 Продвижение по конвейеру `AGX` в `5.0.55`
- Исправление `desc + 0x9c = dataBytes` провело `cmd_type = 1, 2, 3` за стадию `AGXParser` / `fn#694` / `AGX_cmd3_parser`:
  - `cmd_type = 1` вернул `0x10d`,
  - `cmd_type = 2` и `cmd_type = 3` (`agx[2,3]` и `c2_cnt1..c3_wrap30`) перешли с `0x100` на `0x8`.

### 1.2 Источник статуса `0x8` (`0xfffffff00839f3dc`) и условие `[x24 + 0x78]` в `fn#425`
1. **Поиск индекса ресурса в `0xfffffff00839f3dc`:**
   - В `fn#531` (`0xfffffff008344954`) и `fn#537` (`0xfffffff008346fc8`) вызывается `0xfffffff00839f3dc` с аргументом `x3 = x26 + 0xe0` (`cmdData + 0x388` для `cmd_type = 2`, `cmdData + 0x254` для `cmd_type = 3`).
   - При значении `0xffffffff` (`cmn w8, #1; b.eq #0xfffffff00839f46c`) функция возвращает `1` сразу. При `0` (занулённый буфер) она ищет ресурс в пустом списке `[x2, #0x20]` (`kSeg[11] == 0`) и возвращает `0`, после чего `fn#531` (`0xfffffff0083449e4`) и `fn#537` (`0xfffffff008347058`) выставляют `0x8`.
2. **Формат `IOGPUSegmentResourceGroup` (`0xfffffff008332788` / `0xfffffff0083b8ae0`):**
   - `kSeg[11]` (`+0x2c`) задаёт число 64-байтных групп ресурсов начиная с `kSeg + 0x30` (`&kSeg[12]`): `resourceID[0]` по `+0x00`, `resourceFlags[0]` по `+0x30` (`0x1`), `count` (`<= 6`) по `+0x3e`.
   - При отсутствии привязанных ресурсов `[x24 + 0x78] == NULL`, и `fn#425` (`0xfffffff008336570`) выходит с `1` до цикла подсчёта `counts[1..15]`.

---

## 2. Изменения в сборке `5.0.56`

1. **`Sources/KPIOKitSelectorAuditModule.m`:**
   - В `agxTypes` (`cmd_type = 2, 3`) и во всех тестах `c2_*` / `c3_*` задано значение-маркер `0xffffffffU` (`cmdData + 0x388` / `cmdData + 0x254`) для прохождения `0xfffffff00839f3dc`.
   - Добавлены две проверки с реальным GPU-ресурсом `resId = 1` в `kSeg[11] = 1` (`IOGPUSegmentResourceGroup` по `kSeg + 0x30`): `c3_res_oob` (`counts[1] = 0x10e`) и `c3_res_wrap` (`counts[1] = 1, field_2c = 0x200000`).
2. **Версия:**
   - `control` и `Resources/Info.plist` обновлены до `5.0.56` (`56`).
