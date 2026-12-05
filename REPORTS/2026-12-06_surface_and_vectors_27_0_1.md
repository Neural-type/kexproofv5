# KexProofV5 — iOS 27.0.1 (24A446) Surface Analysis & Vector Selection

- **Date:** 2026-12-06
- **Target Device:** iPhone 15 Pro (`iPhone16,1`, `D83AP`), 8 GB RAM (`8054767616` bytes), 6 CPUs
- **OS / Kernel:** iOS `27.0.1` (`24A446`), `xnu-13432.2.10~2/RELEASE_ARM64_T8122`, `hw.pagesize=16384`
- **Execution Context:** `pid=795`, `uid=501`, `euid=501`, `csflags=0x22003305` (`valid=1`, `get_task_allow=1`, `platform=0`)
- **Log Source:** `kexproofv5-share-20261206-022931-860.txt`

---

## 1. Runtime Posture & Entitlements

Observed via `SecTaskCopyValueForEntitlement`:
- **Active:** `get-task-allow=1`, `com.apple.developer.kernel.increased-memory-limit=1`, `application-identifier=ZK3K3TZ6JR.com.stealth.kexproofv5.ZK3K3TZ6JR`, `com.apple.developer.team-identifier=ZK3K3TZ6JR`.
- **Stripped / Absent:** `platform-application`, `com.apple.private.security.no-container`, `com.apple.private.security.container-required`, `com.apple.security.application-groups`, `com.apple.private.amfi.can-load-cdhash`, `com.apple.private.ane.allow-set-client-hints`.

Result: The app runs in the standard `container` sandbox profile at `uid=501` without App Group provisioning or private system entitlements.

---

## 2. Ground-Truth Return Codes from Device Probes

### 2.1 IOKit UserClients (`IOServiceOpen`)

| Service | `ucType` | Return Code | `IOReturn` Meaning | Status in `container` |
|---|---|---|---|---|
| `IOSurfaceRoot` | `0` | `0x0` | `kIOReturnSuccess` | **OPEN_OK** (`conn=0x6f0f` / `0x9393`) |
| `IOMobileFramebuffer` | `0` | `0x0` | `kIOReturnSuccess` | **OPEN_OK** (`conn=0x6b17` / `0x93b3`) |
| `AppleM2ScalerCSCDriver` | `0` | `0x0` | `kIOReturnSuccess` | **OPEN_OK** (`conn=0x6f7b`) |
| `AppleJPEGDriver` | `0` | `0x0` | `kIOReturnSuccess` | **OPEN_OK** (`conn=0x673f`) |
| `IOHIDEventService` | `0` | `0xe00002c2` | `kIOReturnBadArgument` | **MATCH_ONLY** (type/args mismatch, not `NotPermitted`) |
| `IOGPU` | `0` | `0xe00002c7` | `kIOReturnUnsupported` | **MATCH_ONLY** (requires non-zero `ucType` enumeration) |
| `AGXAccelerator` | `0` | `0xe00002c7` | `kIOReturnUnsupported` | **MATCH_ONLY** (requires non-zero `ucType` enumeration) |
| `H11ANEIn` | `0, 1, 2` | `0xe00002c7` | `kIOReturnUnsupported` | **MATCH_ONLY** |
| `AppleAVE2Driver` | `0` | `0xe00002bd` | `kIOReturnNoMemory` | **MATCH_ONLY** |
| `AppleSPUHIDDevice` | `0` | `0xe00002e2` | `kIOReturnNotPermitted` | **BLOCKED** |
| `AppleMobileFileIntegrity` | `0` | `0xe00002e2` | `kIOReturnNotPermitted` | **BLOCKED** |
| `IOPMrootDomain` | `0` | `0xe00002e2` | `kIOReturnNotPermitted` | **BLOCKED** |
| `AppleH16ANEInterface` | `0` | `NOT_FOUND` | — | Driver class name, not IORegistry service |

**Key Observations:**
1. `IOSurfaceCreate` (`id=52`, `allocSize=16384`), `IOSurfaceLock`, and `IOSurfaceUnlock` all returned `0x0`.
2. `IOConnectCallMethod(..., selector=0, NULL, ...)` on both `IOSurfaceRoot` and `IOMobileFramebuffer` returned `0xe00002c2` (`kIOReturnBadArgument`), confirming external method dispatch is reachable and validating inputs.
3. `KPSandboxCheckSoft("iokit-open-user-client", 4, ...)` returned `DENIED(1)` even for `IOSurfaceRootUserClient` and `IOMobileFramebufferUserClient` despite `IOServiceOpen` succeeding with `0x0`; `filterType=4` cannot be treated as a reliable negative filter on iOS 27.0.1.

### 2.2 XPC Mach Services (`mach-lookup` & `xpc_connection_send_message_with_reply`)

| Service | `sb` | XPC Reply | Interpretation |
|---|---|---|---|
| `com.apple.containermanagerd` | `0` | `type=dictionary` (`"Reply..."`) | **Reachable & active** |
| `com.apple.coremedia.mediaplaybackd.bytestream.xpc` | `0` | `type=dictionary` (`".Proc..."`) | **Reachable & active** |
| `com.apple.securityd` | `0` | `type=dictionary` (`"error..."`) | **Reachable & active** (parsed message) |
| `com.apple.revisiond` | `0` | `type=error` | **Sandbox allows lookup**; dummy probe dict rejected |
| `com.apple.lsd.mapdb` | `0` | `type=error` | **Sandbox allows lookup**; dummy probe dict rejected |
| `com.apple.mobileassetd` | `0` | `TIMEOUT` | **Sandbox allows lookup**; no reply to dummy probe |
| `com.apple.linkd.registry` | `1` | `type=error` | **Blocked by sandbox** in `container` |
| `com.apple.linkd.extension` | `1` | `type=error` | **Blocked by sandbox** in `container` |
| `com.apple.aned` | `1` | `type=error` | **Blocked by sandbox** in `container` |
| `com.apple.fileproviderd` | `1` | `type=error` | **Blocked by sandbox** in `container` |
| `com.apple.mediaanalysisd` | `1` | `type=error` | **Blocked by sandbox** in `container` |

### 2.3 Container & Filesystem Boundary

- `MobileContainerManager.framework` loads cleanly (`MCMContainer` and `MCMAppDataContainer` resolved).
- All 5 system/app container parent directories (`/var/containers/Data/System`, `/var/containers/Shared/SystemGroup`, `/var/mobile/Containers/Data/Application`, `/var/mobile/Containers/Shared/AppGroup`, `/var/mobile/Containers/Data/PluginKitPlugin`) returned `stat=OK(0)`, `open=Operation not permitted(1)`, `readdir=-1`.
- **Probe False Positive Identified:** `KPContainerBoundaryModule.m` emitted `VERDICT: CROSS_CONTAINER_VISIBLE` only because `readableCount > 1` counted `/etc/hosts` and `.GlobalPreferences.plist` (`readableCount = 2`). No container directory was readable.

### 2.4 Kernel VM & Mitigation Posture

- `vm_allocate` + `vm_protect(VM_PROT_READ)` + `vm_remap(VM_INHERIT_COPY)` succeeded (`0x0`, `curProt=0x1`, `maxProt=0x7`).
- `mach_msg` OOL port array (`4xNULL`) succeeded (`0x0`).
- `compression_encode_buffer` / `compression_decode_buffer` (`LZ4`, `libcompression.dylib`) round-tripped cleanly (`enc=147`, `dec=512`, `match=YES`).
- Platform mitigations (`SPTM/TXM`, `PAC`, `kalloc_type`) isolate `pipebuf` / `IOSurface` allocations from general `ZONE_HEAP` typed kernel objects.

---

## 3. Prioritized Working Vectors for Next Phase

### Tier 1 — Immediately Reachable from Single App (`uid=501`, `container`)

1. **`IOSurfaceRoot` (`OPEN_OK`, `0x0`) — Lock/Concurrency State (`CVE-2026-112477`)**
   - **Why:** `IOSurfaceRootUserClient` opens directly without additional entitlements, and `IOSurfaceLock`/`Unlock` + external methods are live. In `27.2`, Apple modified 2 functions in `com.apple.iokit.IOSurface` (`402.8.0 -> 403.1.0`) addressing lock race conditions.
   - **Next Probe:** Enumerate valid `IOSurfaceRootUserClient` selector indices (`0..60`) and test concurrent surface lock/lookup/release state transitions.

2. **`IOMobileFramebuffer` (`OPEN_OK`, `0x0`) — UserClient Lifecycle (`CVE-2026-112459`)**
   - **Why:** Opens directly with `0x0` from `container`. In `27.2`, Apple modified `IOMobileFramebufferUserClient::stop` and `IOMobileFramebufferLegacy::start`.
   - **Next Probe:** Enumerate reachable selectors and inspect connection open/close/teardown behavior.

3. **Core VM CoW / Mach OOL / `libcompression` Surface (`CVE-2026-112576`, `CVE-2026-113910`)**
   - **Why:** `vm_remap` (CoW external objects), Mach OOL descriptors, and `com.apple.kec.Compression` / `libcompression` are reachable directly from `uid=501`.
   - **Next Probe:** Test CoW external-object `vm_remap` edge cases and typed-object alignment constraints under `kalloc_type`.

4. **`AppleM2ScalerCSCDriver` & `AppleJPEGDriver` (`OPEN_OK`, `0x0`)**
   - **Why:** Both opened cleanly (`0x0`) from `container` and provide additional in-kernel driver surface without needing any sandbox transition first.

### Tier 2 — Reachable IPC / UserClient Enumeration (Protocol Refinement Needed)

1. **`com.apple.revisiond` (`sb=0`, `CVE-2026-112487`)**
   - **Why:** `mach-lookup` is allowed by the `container` sandbox (`sb=0`), unlike `linkd`, `aned`, `fileproviderd`, and `mediaanalysisd` (`sb=1`). It dropped the synthetic `{kp_probe: "status"}` dictionary.
   - **Next Probe:** Send protocol-valid `revisiond` / `GenericStore` handshake keys to map which endpoints are exposed to `container` processes.

2. **`com.apple.containermanagerd` & `com.apple.coremedia.mediaplaybackd.bytestream.xpc` (`sb=0`, live dictionary replies)**
   - **Why:** Both services actively accepted the connection and returned structured XPC dictionaries with vouchers.
   - **Next Probe:** Audit accepted operations in `containermanagerd` and `mediaplaybackd.bytestream.xpc` as potential userspace privilege-transition hops if a second stage requires daemon-level entitlements.

3. **`IOGPU` / `AGXAccelerator` / `IOHIDEventService` / `H11ANEIn` (`ucType` Sweep)**
   - **Why:** Returned `0xe00002c7` (`kIOReturnUnsupported`) or `0xe00002c2` (`kIOReturnBadArgument`), NOT `0xe00002e2` (`kIOReturnNotPermitted`).
   - **Next Probe:** Sweep `ucType = 0..16` in `IOServiceOpen` for `IOGPU`, `AGXAccelerator`, `IOHIDEventService`, and `H11ANEIn` to confirm exact accessible UserClients on 27.0.1.

### Tier 3 — Ruled Out for Unprivileged `container` Direct Hop

- `com.apple.linkd.registry`, `com.apple.linkd.extension`, `com.apple.aned`, `com.apple.fileproviderd`, `com.apple.mediaanalysisd` (`sb=1`).
- `AppleMobileFileIntegrity`, `IOPMrootDomain`, `AppleSPUHIDDevice` (`0xe00002e2` `kIOReturnNotPermitted`).
- AppGroup container traversal (`com.apple.security.application-groups` stripped unless added during re-signing with a matching provisioning profile).

---

## 4. Recommended Next Step

1. **Immediate Direct Kernel Path (No Sandbox Transition Required):** Target **`IOSurfaceRoot`** (`CVE-2026-112477` lock/race surface) and **`IOMobileFramebuffer`** (`CVE-2026-112459` `stop`/`start` lifecycle), alongside **`vm_remap` CoW** (`CVE-2026-112576`), because all three are already `0x0` reachable from `uid=501`.
2. **Parallel IPC Path:** Map valid XPC request schemas for **`com.apple.revisiond`** (`sb=0`), **`com.apple.containermanagerd`** (`sb=0`), and **`com.apple.coremedia.mediaplaybackd.bytestream.xpc`** (`sb=0`) while sweeping `ucType = 0..16` for `IOGPU`, `AGXAccelerator`, and `IOHIDEventService`.
3. **Probe Hygiene Fixes for Next KexProofV5 Iteration:** Fix `KPContainerBoundaryModule` false-positive `CROSS_CONTAINER_VISIBLE` check (exclude `/etc/hosts` and `.GlobalPreferences.plist` from `readableCount`) and replace `sandbox_check(..., 4, ...)` reliance with direct `IOServiceOpen` / `ucType` sweeps.
