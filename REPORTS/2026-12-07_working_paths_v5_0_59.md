# KexProofV5 (v5.0.59) — Разбор лога `5.0.58` и доработка `cmd_type = 1 / 6 / 7` на `AGXG16P`

- **Дата:** 2026-12-07
- **Источник лога:** `kexproofv5-share-20261207-103213-760.txt` (`5.0.58`, `pid=1810`, `uid=501`, все `11` из `11` модулей завершены без сбоев)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`, `hw.pagesize=16384`

---

## 1. Офлайн-анализ результатов `5.0.58`

### 1.1 `AGX` (`cmd_type = 1 / 6 / 7`) и `IOSurface sel=35`
1. **`cmd_type = 1` (`c1_grid`, `st=0x114/0x114`):**
   - Заполнение `+0x234` и `+0x818` в `5.0.58` прошло первую проверку `0xfffffff008348a10` (`0x10d`) и дошло до вызова `[x26 + 0x230]` vtable `+0x90` (`0xfffffff008348a54 -> 0xfffffff008348f74`), выставившего код `0x114`.
2. **`cmd_type = 7` (`c7_probe`, `st=0x100/0x100`):**
   - По разбору `0xfffffff0083962b4` (парсер дескриптора `0xc0`) и `0xfffffff008343be8 -> 0xfffffff0083d2bb0`:
     - парсер дескриптора продвигает курсор потока `[x1 + 0x10]` на величину `sliceBytes` (`[desc + 0x9c]`);
     - `0xfffffff0083d2bb0` читает ещё `0x9a8` байт **после** `sliceBytes` (`0xfffffff0083d2bf0: adds x9, x8, #0x9a8; cmp x9, x10`).
   - В `5.0.58` поле `sliceBytes` было задано равным `0x9a8`, из-за чего весь буфер потреблялся парсером дескриптора и для `0xfffffff0083d2bb0` оставалось `0` байт (`0x100`).
3. **`cmd_type = 6` (`c6_evport`, `c6_evport_oob`, `ev26=(kr=0xe00002c2, p=0x0)`):**
   - Строки в `com.apple.AGXG16P` подтверждают имя дескриптора `AGXIOSurfaceSharedEventCommandDescriptor` (`cmd_type = 6`).
   - В модуле `v5.iosurface.iofb` вызов `IOSurfaceRoot sel=35` вернул оба права `IKOT 0x26`: `k0=0x0:0x921f/t=0x10000` и `k1=0x0:0x9223/t=0x10000`.
   - В `v5.iokit.selectors` на отдельном `srEvConn` вызов `sel=35` вернул `0xe00002c2` (без `sel=32` и без резервного `IOSurfaceCreate` на случай отказа `sel=4`).

### 1.2 `XNU` (`Phase 3B` / `Phase 3C` в `5.0.58`)
- **`Phase 3B` (`AF_UNIX` `SCM_RIGHTS`):** `sp=0/0 sent1=1 recv1=1 rxFd=8 mflg=0x0 | cyc=0 sentCyc=1` — пересылка дескрипторов и замкнутый цикл `socketpair` отрабатывают штатно на `27.0.1`.
- **`Phase 3C` (`vm_remap`):** `any=0x0(3/7), resCS=0x0(1/1), resMed=0x4(0/0), bit8=0x4(0/0), ovw=0x0(3/7), retData=0x0(3/7)` — флаг `bit8` (`0x100`) на `27.0.1` уже возвращает `KERN_INVALID_ARGUMENT (0x4)`.

---

## 2. Изменения в сборке `5.0.59`

1. **`Sources/KPIOKitSelectorAuditModule.m`:**
   - Перед циклом `IOGPU cmd_type2` для `srEvConn` добавлены инициализация `sel=32`, логирование `sel=4` (`lu`), резервное создание локального `IOSurface` при отказе `sel=4` и перебор `arg1 = 0 / 1` для `sel=35`.
   - Для `cmd_type = 7` разделены `sliceBytes` (`[desc + 0x9c]`) и хвостовой блок `0x9a8` байт: добавлены `c7_probe` (`sliceBytes = 0, tailBytes = 0x9a8`) и `c7_slice40` (`sliceBytes = 0x40, tailBytes = 0x9a8`).
   - Для `cmd_type = 1` добавлен расширенный вариант `c1_grid_ext` с ненулевыми полями сетки/блока в `+0x1b8..+0x230`.
2. **Версия:**
   - `control` и `Resources/Info.plist` обновлены до `5.0.59` (`59`).
