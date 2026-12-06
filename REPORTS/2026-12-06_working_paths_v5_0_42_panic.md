# KexProofV5 (v5.0.42) — Разбор panic-лога `5.0.41` (`DCPUtils.cpp:57`) и обновление проб

- **Дата:** 2026-12-06
- **Снятые USB-логи (`5.0.41`):**
  - `KexProofV5/out/crashlogs_v41/panic-full-2026-12-06-161253.0002.ips` (`bug_type=210`, `2026-12-06 16:12:53 +0300`)
  - `KexProofV5/out/crashlogs_v41/ResetCounter-2026-12-06-161322.ips`
- **Устройство и система:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`

---

## 1. Подтверждённая причина перезагрузки на `5.0.41`

1. **Точка panic ядра:**
   - `panic(cpu 5 caller 0xfffffff0392d2f24): "IOReturn map_memory_dart(IOMapper *, IOMemoryDescriptor *, IODirection, IODMACommand **, dva_t *): IODMACommand::genIOVMSegments failed with 0xe00002e8\n" @DCPUtils.cpp:57`
   - Задача: `pid 1105: KexProofV5` (`uid=501`, sandbox-контейнер `com.stealth.kexproofv5.ZK3K3TZ6JR`, версия `5.0.41 (41)`), поток `tid=175447`.
   - Примечание по APFS: из-за мгновенного panic внутри `v5.iosurface.iofb` транзакция ротации/записи `Documents/kexproofv5-live.log` не успела закоммититься на диск (в контейнере остался предыдущий лог `5.0.40`).

2. **Стек ядра (после вычета `KernelCache slide = 0x2f43c000` в `27.0.1`):**
   - `0xfffffff00af6c69c` (`is_io_connect_method`) -> `0xfffffff00af6c3f4` (`IOUserClient::externalMethod`)
   - `0xfffffff009e92e58`: `IOMobileFramebufferUserClient::sMethods[99]` (`0xfffffff009e92df4`, `stIn=16B`, `scOut=1`, `flg=0x1` — без entitlement-проверки)
   - `0xfffffff009e63fd0`: `vtable+0x770` (`0xfffffff009e63f6c`) читает `userAddr = *(uint64_t *)in` и `size = *(uint32_t *)(in + 8)`, вызывает `0xfffffff009e80fa4`
   - `0xfffffff009e5e034`: `0xfffffff009e5dff8` -> `0xfffffff009e74228` (`IOMFB::MemDescRelay::withAddressRange`, `0xfffffff009e73f04`)
   - `0xfffffff009e7438c`: `0xfffffff009e7a330` -> `map_memory_dart` (`0xfffffff009e96cc8`)
   - `0xfffffff009e96f24`: `IODMACommand::genIOVMSegments` вернул `0xe00002e8`, что вызвало безусловный `panic()` в `DCPUtils.cpp:57`.

3. **Причина сбоя и поведение в `27.0.1` vs `27.2`:**
   - В `5.0.41` проба `Phase 2C` вызвала `IOMobileFramebuffer` (`t=0`) `sel=99` с нулевой структурой `in99 = { 0, 0 }`.
   - `IOMemoryDescriptor::withAddressRange(0, 0, kIODirectionInOut, task)` возвращает валидный дескриптор нулевой длины, `prepare()` не отклоняет его, а `IODMACommand::genIOVMSegments` возвращает `0xe00002e8`, приводя к `panic()` из-под обычного приложения `uid=501`.
   - По разбору `vtable+0x768` (`sel=100`, `set_gain_map_cap_buffer`) и `vtable+0x770` (`sel=99`, DCP RPC `'A432'` через `0xfffffff009e7614c`), оба селектора принимают `16`-байтную структуру `{ uint64_t addr; uint32_t size; uint32_t pad; }`, маппят пользовательский буфер в DCP DART через `MemDescRelay::withAddressRange` и возвращают ответ DCP (в `sel=99` — `out[0]` = `uint32_t`). В `kernelcache` `27.2` (`0xfffffff009ead100`) логика `MemDescRelay::withAddressRange` и `map_memory_dart` сохранена аналогично.

---

## 2. Изменения в сборке `5.0.42`

1. **`Sources/KPIOSurfaceIOFBProbeModule.m`:**
   - В `Phase 2C` (`IOMobileFramebuffer t=0`) вызов `sel=99` переведён с `{0, 0}` на валидную выровненную по странице (`16384` байт) область `vm_allocate` (`buf99`, заполненную `0x41`), с проверкой возвращённого `out99` и числа изменённых байт `diff`/`w0` после DCP-вызова, и последующим `vm_deallocate`.
   - Это устраняет ошибку `genIOVMSegments (0xe00002e8)` и позволяет безопасно завершить пробы `sel=99`, `sel=27`, `sel=54` и остальные модули `5.0.41`/`5.0.42`.
2. **`Sources/KPLog.m`:**
   - В `KPOpenLiveLog()` добавлен `fsync` дескриптора директории `Documents` после `rename()` ротации лога, чтобы метаданные ротации фиксировались на APFS сразу при старте прогона.
3. **Метаданные версии:**
   - `control` и `Resources/Info.plist` обновлены до `5.0.42` (`42`).
