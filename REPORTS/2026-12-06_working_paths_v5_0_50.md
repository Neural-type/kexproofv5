# KexProofV5 (v5.0.50) — Разбор сбоев `5.0.49` по USB-логам, офлайн-RE и исправления

- **Дата:** 2026-12-06
- **Источники (USB `00008130-000E255A0C92001C`):**
  - Краш-логи:
    - `out/crashlogs_v49/KexProofV5-2026-12-06-203911.ips` (`5.0.49`, `pid=1361`, `bug_type=309`)
    - `out/crashlogs_v49/KexProofV5-2026-12-06-203917.ips` (`5.0.49`, `pid=1364`, `bug_type=309`)
  - Контейнерные логи:
    - `out/devicelogs_v49/Documents/kexproofv5-prev-20261206-203913.log` (`pid=1361`, оборвался на `[iokit.selectors] M2Scaler direct ptr-traps start`)
    - `out/devicelogs_v49/Documents/kexproofv5-prev-20261206-203921.log` (`pid=1364`, оборвался на `[iokit.selectors] IOGPU closeAlias start`)
    - `out/devicelogs_v49/Documents/kexproofv5-v5.iosurface.iofb-20261206-203917-158.txt` (`v5.iosurface.iofb` завершён полностью)
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`, `hw.pagesize=16384`, `uid=501`.

---

## 1. Причины сбоев в `5.0.49`

1. **Сбой `203911.ips` (`_platform_memset`, `KexProofV5 + 0x18c18` на потоке `com.stealth.kexproofv5.audit`):**
   - `EXC_BAD_ACCESS` (`KERN_INVALID_ADDRESS at 0x0000000107278000`) внутри пробы `SetCustomFilter` (`Sources/KPIOKitSelectorAuditModule.m`, секция `M2Scaler ptrTraps`).
   - Вызов `vm_allocate(mach_task_self(), &p4k, 8192, VM_FLAGS_ANYWHERE)` на ARM64 с размером страницы `16384` байт выделяет ровно одну страницу (`0x4000`). Последующий `vm_deallocate(mach_task_self(), p4k + 4096, 4096)` выравнивает диапазон на границу 16 KiB и снимает **всю** выделенную страницу `p4k`, после чего `memset(p4k, 0x01, 4096)` падает по `SIGSEGV`.

2. **Сбой `203917.ips` (`CA::Render::Shmem::copy_image`, поток `com.apple.main-thread`):**
   - `EXC_BAD_ACCESS` (`KERN_INVALID_ADDRESS at 0x00000001139f0020`, разрыв `0x4000` внутри региона `CoreAnimation`) во время работы `IOGPU sel[12]` / `sel[13]` (`IOGPU closeAlias`).
   - Повторный вызов `KPDeallocateIfSameObj` после `IOGPU sel[13]` (`KERN_SUCCESS`) создаёт гонку по виртуальному адресу с аллокациями `CoreAnimation` на главном потоке. Если `sel[13]` уже вернул `KERN_SUCCESS`, маппинг снят ядром и дополнительный `vm_deallocate` вызывать не нужно.

---

## 2. Новые данные из `5.0.49` и офлайн-RE (`kernelcache 27.0.1`)

1. **`IOSurfaceRootUserClient` (`v5.iosurface.iofb` из `203917`):**
   - `postBind=(s38=0xe00002c2[0x0,0x0], s41=0xe00002c2, s30=0xe00002c2(0x0), s36=0xe00002c2[0x0,0x0])`: после привязки `realSid` через `sel[4]` (`lu4=0x0`) все четыре селектора по-прежнему возвращают `0xe00002c2` при текущих форматах аргументов.
2. **`IOGPUCommandQueue` / `AGXG16P` (`27.0.1`):**
   - `AGXCmdQ_vt_a8` (`0xfffffff008342460`) проверяет тип очереди `[x20+0x548]` по маске `0x8b` (`{0, 1, 3, 7}`) и код `0x10000`.
   - `AGXParser` (`0xfffffff0083962b4`) считывает `desc+0x9c` (`cmd_data_bytes`), `desc+0xa0` (`cmd_type`), счётчики `desc+0xa4..+0xb8 <= 0x3ff` и дополнительный размер `desc+0x90`.
   - Для `cmd_type = 2` (`0xfffffff008353efc` -> `0xfffffff008343648` -> `0xfffffff008346938` -> `makeGPUMapping` `0xfffffff008336530`) входные 16-элементные массивы считываются из `cmdData + 0x208` (`+0x34` внутри блока = `cmdData + 0x23c`), а привязанный ресурс `AGXInternalResource` извлекается из списка групп ресурсов (`kSeg[11] = resourceGroupCount`, группы по `64B` начиная с `seg[0] + 0x20`).
3. **`AppleM2ScalerCSCDriver` (`sel[1]` `0xfffffff008f8f1a0`, `SetCustomFilter` `0xfffffff008f8ed44`):**
   - `sel[1]` проверяет флаги состояния `[x0+0x15c]` / `[x0+0x158]`, затем создаёт дескриптор по `*(uint64_t *)in` и пишет в `[x1+0x150]` размером `[x1+0x148]`.

---

## 3. Изменения в сборке `5.0.50`

1. **`Sources/KPIOKitSelectorAuditModule.m`:**
   - **Фикс `M2Scaler SetCustomFilter` guard-теста:** выделение `pgSz * 2` (`32768B` на `16K` страницах), снятие второй страницы `p4k + pgSz` и установка `pTail = p4k + pgSz - 4096` (`4096B` доступного хвоста перед невыделенной страницей).
   - **Фикс `KPReleaseIOGPUShmem` и циклов `sel[13]`:** проверка возврата `sel[13]`; `KPDeallocateIfSameObj` вызывается только если `sel[13] != KERN_SUCCESS`.
2. **Версия:** `control` и `Resources/Info.plist` обновлены до `5.0.50` (`50`).
